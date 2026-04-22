#!/usr/bin/env python3

"""
Workspace hygiene helper.

Scans directories for exact duplicates, junk files, empty folders, cluttered
directories, and messy names. It writes a plan you can review, edit, and apply
reversibly by moving files into a review folder.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import sys
from pathlib import Path
from typing import Any


DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
}

JUNK_FILE_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
JUNK_FILE_SUFFIXES = {".tmp", ".temp", ".part", ".crdownload"}

MESSY_NAME_PATTERNS = (
    re.compile(r"(?i)\bcopy\b"),
    re.compile(r"(?i)\bbackup\b"),
    re.compile(r"(?i)\bfinal(?:[-_ ]?final)?\b"),
    re.compile(r"\(\d+\)"),
    re.compile(r"(?i)^untitled"),
)

ARCHIVE_PATH_PATTERNS = (
    re.compile(r"(?i)/(?:backup(?:[-_][^/]+)?|archive(?:[-_][^/]+)?)(?:/|$)"),
    re.compile(r"(?i)/[^/]*\.bak(?:/|$)"),
    re.compile(r"(?i)/[^/]*_bak(?:/|$)"),
    re.compile(r"(?i)/[^/]*backup(?:/|$)"),
    re.compile(r"(?i)/files_\d{6,8}(?:/|$)"),
)

HYGIENE_SCAN_PRESETS = {
    "default": {
        "description": "General-purpose cleanup defaults.",
        "stale_days": 180,
        "stale_min_size_mb": 500,
        "clutter_threshold": 25,
        "exclude_dirs": [],
        "exclude_path_contains": [],
    },
    "mac": {
        "description": "Mac-oriented cleanup defaults for personal workstations.",
        "stale_days": 120,
        "stale_min_size_mb": 250,
        "clutter_threshold": 30,
        "exclude_dirs": [],
        "exclude_path_contains": [],
    },
    "linux-live-server": {
        "description": "Conservative cleanup defaults for live Linux servers, avoiding common runtime and node data dirs.",
        "stale_days": 180,
        "stale_min_size_mb": 500,
        "clutter_threshold": 40,
        "exclude_dirs": [
            "cache",
            "db",
            "immutable",
            "ipc",
            "ledger",
            "log",
            "logs",
            "run",
            "sockets",
            "state",
            "tmp",
            "volatile",
        ],
        "exclude_path_contains": [
            "/monitoring/prometheus/data/",
            "/monitoring/grafana/public/",
            "/cnode/db",
            "/dbsync/",
        ],
    },
}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat()


def hash_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def normalize_record(payload: dict[str, Any]) -> dict[str, Any]:
    record = dict(payload)
    record["_key"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:20]
    return record


def format_bytes(size: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    unit = units[0]
    for candidate in units:
        unit = candidate
        if value < 1024.0 or candidate == units[-1]:
            break
        value /= 1024.0
    return f"{value:.1f} {unit}"


def is_junk_file(path: Path) -> bool:
    return path.name in JUNK_FILE_NAMES or path.suffix.lower() in JUNK_FILE_SUFFIXES


def messy_name_reason(path: Path) -> str | None:
    for pattern in MESSY_NAME_PATTERNS:
        if pattern.search(path.name):
            return pattern.pattern
    return None


def suggest_clean_name(path: Path) -> str | None:
    stem = path.stem
    clean = re.sub(r"(?i)\bcopy\b", "", stem)
    clean = re.sub(r"(?i)\bbackup\b", "", clean)
    clean = re.sub(r"(?i)\bfinal(?:[-_ ]?final)?\b", "final", clean)
    clean = re.sub(r"\(\d+\)", "", clean)
    clean = re.sub(r"\s+", " ", clean).strip(" -_")
    if not clean or clean == stem:
        return None
    return f"{clean}{path.suffix}"


def path_is_archive_like(path: Path) -> bool:
    lowered = str(path).lower()
    return any(pattern.search(lowered) for pattern in ARCHIVE_PATH_PATTERNS)


def should_skip_path(path: Path, excluded_path_fragments: set[str]) -> bool:
    if not excluded_path_fragments:
        return False
    rendered = str(path).lower()
    return any(fragment in rendered for fragment in excluded_path_fragments)


def iter_files_and_dirs(
    paths: list[str],
    excluded_dirs: set[str],
    excluded_path_fragments: set[str],
) -> tuple[list[Path], list[Path]]:
    files: list[Path] = []
    dirs: list[Path] = []
    for raw in paths:
        root = Path(raw).expanduser().resolve()
        if should_skip_path(root, excluded_path_fragments):
            continue
        if root.is_file():
            files.append(root)
            continue
        for current_root, dirnames, filenames in os.walk(root):
            current = Path(current_root)
            if should_skip_path(current, excluded_path_fragments):
                dirnames[:] = []
                continue
            dirs.append(current)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in excluded_dirs and not should_skip_path(current / name, excluded_path_fragments)
            )
            for filename in filenames:
                candidate = current / filename
                if should_skip_path(candidate, excluded_path_fragments):
                    continue
                files.append(candidate)
    return files, dirs


def apply_scan_preset(args: argparse.Namespace) -> dict[str, Any]:
    preset = HYGIENE_SCAN_PRESETS[args.preset]
    if args.stale_days is None:
        args.stale_days = preset["stale_days"]
    if args.stale_min_size_mb is None:
        args.stale_min_size_mb = preset["stale_min_size_mb"]
    if args.clutter_threshold is None:
        args.clutter_threshold = preset["clutter_threshold"]
    args.exclude_dir = list(dict.fromkeys([*preset["exclude_dirs"], *args.exclude_dir]))
    args.exclude_path_contains = list(
        dict.fromkeys([*preset.get("exclude_path_contains", []), *args.exclude_path_contains])
    )
    return preset


def choose_duplicate_keep(paths: list[Path]) -> Path:
    def score(path: Path) -> tuple[int, int, int, float]:
        archive = 1 if path_is_archive_like(path) else 0
        messy = 1 if messy_name_reason(path) else 0
        depth = len(path.parts)
        name_len = len(path.name)
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0
        return (archive, messy, depth, name_len, -mtime)

    return min(paths, key=score)


def build_tidy_plan(args: argparse.Namespace) -> dict[str, Any]:
    preset = apply_scan_preset(args)
    excluded_dirs = set(DEFAULT_EXCLUDED_DIRS)
    excluded_dirs.update(args.exclude_dir)
    excluded_path_fragments = {fragment.lower() for fragment in args.exclude_path_contains}
    files, dirs = iter_files_and_dirs(args.paths, excluded_dirs, excluded_path_fragments)

    size_map: dict[int, list[Path]] = {}
    junk_files: list[dict[str, Any]] = []
    rename_candidates: list[dict[str, Any]] = []
    cluttered_dirs: list[dict[str, Any]] = []
    empty_dirs: list[dict[str, Any]] = []
    stale_large_files: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    stale_min_size_bytes = args.stale_min_size_mb * 1024 * 1024
    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()

    for path in files:
        try:
            stat_result = path.stat()
        except OSError:
            continue
        if is_junk_file(path):
            junk_files.append(
                normalize_record(
                    {
                        "path": str(path),
                        "size": stat_result.st_size,
                        "reason": "junk_file",
                    }
                )
            )
            actions.append(
                {
                    "action": "move_to_review",
                    "source": str(path),
                    "reason": "junk_file",
                }
            )
        rename_reason = messy_name_reason(path)
        if rename_reason:
            rename_candidates.append(
                normalize_record(
                    {
                        "path": str(path),
                        "reason": rename_reason,
                        "suggested_name": suggest_clean_name(path),
                    }
                )
            )
        age_days = max(0, int((now_ts - stat_result.st_mtime) // 86400))
        if stat_result.st_size >= stale_min_size_bytes and age_days >= args.stale_days:
            stale_large_files.append(
                normalize_record(
                    {
                        "path": str(path),
                        "size": stat_result.st_size,
                        "age_days": age_days,
                        "last_modified": dt.datetime.fromtimestamp(
                            stat_result.st_mtime,
                            tz=dt.timezone.utc,
                        ).astimezone().isoformat(),
                        "reason": "stale_large_file",
                    }
                )
            )
        if stat_result.st_size < args.min_size:
            continue
        size_map.setdefault(stat_result.st_size, []).append(path)

    duplicate_groups: list[dict[str, Any]] = []
    for _, same_size_paths in size_map.items():
        if len(same_size_paths) < 2:
            continue
        hash_groups: dict[str, list[Path]] = {}
        for path in same_size_paths:
            try:
                hash_groups.setdefault(hash_file(path), []).append(path)
            except OSError:
                continue
        for digest, dup_paths in hash_groups.items():
            if len(dup_paths) < 2:
                continue
            keep = choose_duplicate_keep(dup_paths)
            duplicates = [path for path in dup_paths if path != keep]
            total_size = sum(path.stat().st_size for path in dup_paths if path.exists())
            record = normalize_record(
                {
                    "digest": digest,
                    "keep": str(keep),
                    "duplicates": [str(path) for path in duplicates],
                    "total_size": total_size,
                }
            )
            duplicate_groups.append(record)
            for duplicate in duplicates:
                actions.append(
                    {
                        "action": "move_to_review",
                        "source": str(duplicate),
                        "reason": "exact_duplicate",
                        "keep": str(keep),
                        "digest": digest,
                    }
                )

    for directory in dirs:
        try:
            children = list(directory.iterdir())
        except OSError:
            continue
        files_only = [child for child in children if child.is_file()]
        dirs_only = [child for child in children if child.is_dir()]
        if not files_only and not dirs_only:
            empty_dirs.append(normalize_record({"path": str(directory)}))
            if args.add_empty_dir_actions:
                actions.append({"action": "remove_empty_dir", "path": str(directory)})
        if len(files_only) >= args.clutter_threshold:
            extensions: dict[str, int] = {}
            total_size = 0
            for child in files_only:
                try:
                    total_size += child.stat().st_size
                except OSError:
                    pass
                ext = child.suffix.lower() or "<no_ext>"
                extensions[ext] = extensions.get(ext, 0) + 1
            cluttered_dirs.append(
                normalize_record(
                    {
                        "path": str(directory),
                        "file_count": len(files_only),
                        "total_size": total_size,
                        "top_extensions": sorted(
                            extensions.items(),
                            key=lambda item: (-item[1], item[0]),
                        )[:5],
                    }
                )
            )

    plan = {
        "metadata": {
            "generated_at": now_iso(),
            "hostname": socket.gethostname(),
            "paths": [str(Path(path).expanduser().resolve()) for path in args.paths],
            "preset": args.preset,
            "preset_description": preset["description"],
            "stale_days": args.stale_days,
            "stale_min_size_mb": args.stale_min_size_mb,
            "clutter_threshold": args.clutter_threshold,
            "excluded_dirs": sorted(excluded_dirs),
            "excluded_path_contains": sorted(excluded_path_fragments),
            "review_dir_suggestion": str(Path("~/workspace-hygiene-review").expanduser()),
        },
        "summary": {
            "duplicate_groups": len(duplicate_groups),
            "duplicate_files": sum(len(group["duplicates"]) for group in duplicate_groups),
            "junk_files": len(junk_files),
            "empty_dirs": len(empty_dirs),
            "cluttered_dirs": len(cluttered_dirs),
            "rename_candidates": len(rename_candidates),
            "stale_large_files": len(stale_large_files),
            "stale_large_total_size": sum(item["size"] for item in stale_large_files),
            "actions": len(actions),
        },
        "duplicates": duplicate_groups,
        "junk_files": junk_files,
        "empty_dirs": empty_dirs,
        "cluttered_dirs": cluttered_dirs,
        "rename_candidates": rename_candidates,
        "stale_large_files": sorted(stale_large_files, key=lambda item: (-item["size"], -item["age_days"], item["path"])),
        "actions": actions,
        "notes": [
            "Actions default to moving files into a review folder instead of deleting them.",
            "You can edit this plan JSON before applying it.",
            "Custom actions supported by apply: move_to_review, move, rename, remove_empty_dir.",
            "Stale large files are review-only suggestions by default and do not create automatic actions.",
        ],
    }
    return plan


def render_plan(plan: dict[str, Any]) -> str:
    lines = [
        "Workspace Hygiene Plan",
        "=" * 22,
        f"Paths:              {', '.join(plan['metadata']['paths'])}",
        f"Preset:             {plan['metadata']['preset']}",
        f"Stale Threshold:    {plan['metadata']['stale_min_size_mb']} MB / {plan['metadata']['stale_days']} days",
        f"Duplicate groups:   {plan['summary']['duplicate_groups']}",
        f"Duplicate files:    {plan['summary']['duplicate_files']}",
        f"Junk files:         {plan['summary']['junk_files']}",
        f"Empty dirs:         {plan['summary']['empty_dirs']}",
        f"Cluttered dirs:     {plan['summary']['cluttered_dirs']}",
        f"Rename candidates:  {plan['summary']['rename_candidates']}",
        f"Stale large files:  {plan['summary']['stale_large_files']}",
        f"Stale large total:  {format_bytes(plan['summary']['stale_large_total_size'])}",
        f"Plan actions:       {plan['summary']['actions']}",
        "",
    ]
    if plan["duplicates"]:
        lines.append("Duplicate Groups")
        lines.append("----------------")
        for group in plan["duplicates"][:10]:
            lines.append(f"- Keep: {group['keep']}")
            for duplicate in group["duplicates"][:5]:
                lines.append(f"  duplicate: {duplicate}")
        lines.append("")
    if plan["cluttered_dirs"]:
        lines.append("Cluttered Dirs")
        lines.append("--------------")
        for directory in plan["cluttered_dirs"][:10]:
            lines.append(f"- {directory['path']} ({directory['file_count']} files)")
        lines.append("")
    if plan["rename_candidates"]:
        lines.append("Rename Candidates")
        lines.append("-----------------")
        for item in plan["rename_candidates"][:10]:
            suggestion = item.get("suggested_name") or "manual review"
            lines.append(f"- {item['path']} -> {suggestion}")
        lines.append("")
    if plan["stale_large_files"]:
        lines.append("Stale Large Files")
        lines.append("-----------------")
        for item in plan["stale_large_files"][:10]:
            lines.append(
                f"- {item['path']} ({format_bytes(item['size'])}, {item['age_days']} days old)"
            )
    return "\n".join(lines).rstrip()


def write_json(payload: dict[str, Any], path: str, pretty: bool) -> None:
    output_path = Path(path).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2 if pretty else None, default=str))


def safe_review_destination(review_dir: Path, source: Path) -> Path:
    relative = str(source.resolve()).lstrip("/")
    destination = review_dir / relative
    if not destination.exists():
        return destination
    counter = 1
    while True:
        candidate = destination.with_name(f"{destination.name}__{counter}")
        if not candidate.exists():
            return candidate
        counter += 1


def apply_action(
    action: dict[str, Any],
    *,
    review_dir: Path,
    dry_run: bool,
    allow_remove_empty_dirs: bool,
) -> dict[str, Any]:
    action_type = action.get("action")
    if action_type == "move_to_review":
        source = Path(action["source"]).expanduser()
        if not source.exists():
            return {"status": "skipped", "action": action, "reason": "missing_source"}
        destination = safe_review_destination(review_dir, source)
        if dry_run:
            return {"status": "dry_run", "action": action, "destination": str(destination)}
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        return {"status": "moved", "action": action, "destination": str(destination)}

    if action_type in {"move", "rename"}:
        source = Path(action["source"]).expanduser()
        target_raw = action.get("destination")
        if not target_raw:
            return {"status": "skipped", "action": action, "reason": "missing_destination"}
        destination = Path(target_raw).expanduser()
        if not destination.is_absolute():
            destination = source.parent / destination
        if dry_run:
            return {"status": "dry_run", "action": action, "destination": str(destination)}
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        return {"status": "moved", "action": action, "destination": str(destination)}

    if action_type == "remove_empty_dir":
        path = Path(action["path"]).expanduser()
        if not allow_remove_empty_dirs:
            return {"status": "skipped", "action": action, "reason": "remove_empty_dir_not_enabled"}
        if dry_run:
            return {"status": "dry_run", "action": action}
        try:
            path.rmdir()
            return {"status": "removed", "action": action}
        except OSError as exc:
            return {"status": "skipped", "action": action, "reason": str(exc)}

    return {"status": "skipped", "action": action, "reason": "unsupported_action"}


def do_scan(args: argparse.Namespace) -> int:
    plan = build_tidy_plan(args)
    print(render_plan(plan))
    if args.json_out:
        write_json(plan, args.json_out, args.pretty_json)
        print(f"\nPlan written to {Path(args.json_out).expanduser()}")
    return 0


def do_apply(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).expanduser().read_text())
    review_dir = Path(args.review_dir).expanduser()
    results = []
    for action in plan.get("actions", []):
        results.append(
            apply_action(
                action,
                review_dir=review_dir,
                dry_run=args.dry_run,
                allow_remove_empty_dirs=args.allow_remove_empty_dirs,
            )
        )
    summary = {
        "moved": sum(1 for result in results if result["status"] == "moved"),
        "removed": sum(1 for result in results if result["status"] == "removed"),
        "dry_run": sum(1 for result in results if result["status"] == "dry_run"),
        "skipped": sum(1 for result in results if result["status"] == "skipped"),
    }
    output = {
        "metadata": {
            "generated_at": now_iso(),
            "review_dir": str(review_dir),
            "dry_run": args.dry_run,
        },
        "summary": summary,
        "results": results,
    }
    print(json.dumps(output, indent=2))
    if args.json_out:
        write_json(output, args.json_out, True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Workspace hygiene planner and applier")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan directories and generate a cleanup plan")
    scan.add_argument("paths", nargs="+", help="Paths to scan")
    scan.add_argument("--json-out", help="Write plan JSON to this file")
    scan.add_argument("--pretty-json", action="store_true", help="Pretty-print plan JSON")
    scan.add_argument(
        "--preset",
        choices=sorted(HYGIENE_SCAN_PRESETS.keys()),
        default="default",
        help="Use a built-in cleanup preset such as `mac` or `linux-live-server`",
    )
    scan.add_argument("--exclude-dir", action="append", default=[], help="Directory name to skip while scanning")
    scan.add_argument(
        "--exclude-path-contains",
        action="append",
        default=[],
        help="Skip any file or directory whose path contains this fragment",
    )
    scan.add_argument("--min-size", type=int, default=1, help="Minimum file size in bytes for duplicate hashing")
    scan.add_argument(
        "--stale-days",
        type=int,
        default=None,
        help="Flag files not modified for at least this many days as stale-large candidates",
    )
    scan.add_argument(
        "--stale-min-size-mb",
        type=int,
        default=None,
        help="Minimum file size in MB for stale-large-file suggestions",
    )
    scan.add_argument(
        "--clutter-threshold",
        type=int,
        default=None,
        help="Flag directories with at least this many direct child files",
    )
    scan.add_argument(
        "--add-empty-dir-actions",
        action="store_true",
        help="Add remove_empty_dir actions to the generated plan",
    )
    scan.set_defaults(func=do_scan)

    apply = subparsers.add_parser("apply", help="Apply a cleanup plan")
    apply.add_argument("plan", help="Plan JSON generated by scan")
    apply.add_argument(
        "--review-dir",
        default=str(Path("~/workspace-hygiene-review").expanduser()),
        help="Folder where move_to_review actions should place files",
    )
    apply.add_argument("--dry-run", action="store_true", help="Show actions without moving anything")
    apply.add_argument(
        "--allow-remove-empty-dirs",
        action="store_true",
        help="Allow remove_empty_dir actions to actually remove directories",
    )
    apply.add_argument("--json-out", help="Write apply results JSON to this file")
    apply.set_defaults(func=do_apply)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
