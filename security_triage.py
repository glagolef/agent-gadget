#!/usr/bin/env python3

"""
Cross-platform security triage scanner for macOS and Linux.

This is a local, heuristic scanner intended for reusable operator workflows.
It focuses on common persistence points, suspicious startup hooks, keylogger-
adjacent permissions, optional signature scans, baseline diffing, and
reversible remediation plan generation.
"""

from __future__ import annotations

import argparse
import configparser
import datetime as dt
import getpass
import hashlib
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

SUSPICIOUS_PATH_PARTS = (
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/dev/shm/",
    "/run/user/",
    "/downloads/",
    "/library/caches/",
    "/.cache/",
)

SUSPICIOUS_NAME_PATTERNS = (
    r"keylog",
    r"surveil",
    r"\brat\b",
    r"backdoor",
    r"inject",
    r"credential",
    r"stealer",
)

BENIGN_NAME_PATTERNS = (
    r"^\[?idle_inject(?:/\d+)?\]?$",
)

MILD_NAME_TOKENS = ("agentupdate", "browserupdate", "helper", "updater")

SHELL_PATTERNS = (
    r"DYLD_INSERT_LIBRARIES",
    r"LD_PRELOAD",
    r"launchctl\s+load",
    r"launchctl\s+bootstrap",
    r"systemctl\s+(enable|link)",
    r"curl\s+.*\|\s*(sh|bash|zsh)",
    r"wget\s+.*\|\s*(sh|bash|zsh)",
    r"osascript",
    r"base64\s+-d",
    r"python[23]?\s+-c",
    r"perl\s+-e",
    r"ruby\s+-e",
    r"nohup\s+",
    r"/bin/sh\s+-c",
    r"/bin/bash\s+-c",
)

HIGH_SIGNAL_HISTORY_PATTERNS = (
    r"nc\s+-e",
    r"bash\s+-i\s+>&\s*/dev/tcp/",
    r"mkfifo\s+.+\|\s*/bin/sh",
    r"history\s+-c",
    r"unset\s+HISTFILE",
    r"export\s+HISTFILE=/dev/null",
    r"iptables\s+-F",
    r"nft\s+flush\s+ruleset",
    r"ufw\s+disable",
)

LOW_SIGNAL_HISTORY_PATTERNS = (
    r"curl\s+.*\|\s*(sh|bash|zsh)",
    r"wget\s+.*\|\s*(sh|bash|zsh)",
    r"chmod\s+777\b",
)

AUTH_FAILURE_PATTERNS = (
    r"Failed password",
    r"Invalid user",
    r"authentication failure",
    r"FAILED LOGIN",
)

AUTH_SUCCESS_ROOT_PATTERNS = (
    r"Accepted\s+\S+\s+for\s+root\s+from",
    r"session opened for user root",
)

CARDANO_SENSITIVE_NAME_PATTERNS = (
    r"\.skey$",
    r"cold.*\.key$",
    r"cold.*\.skey$",
    r"vrf.*\.skey$",
    r"kes.*\.skey$",
    r"payment.*\.skey$",
    r"stake.*\.skey$",
)

CARDANO_CONFIG_SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".service", ".sh", ".env"}
CARDANO_SKIP_DIRS = {"db", "immutable", "volatile", "ledger", "state", "ipc", "sockets", "logs", "log"}
INTEGRITY_SKIP_DIRS = CARDANO_SKIP_DIRS | {
    ".git",
    ".idea",
    ".venv",
    "dist",
    "build",
    "node_modules",
    "__pycache__",
}
INTEGRITY_HASHABLE_SUFFIXES = {
    ".bash",
    ".cfg",
    ".cnf",
    ".conf",
    ".crt",
    ".env",
    ".json",
    ".key",
    ".list",
    ".pem",
    ".pub",
    ".py",
    ".rules",
    ".service",
    ".sh",
    ".socket",
    ".target",
    ".timer",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
    ".zsh",
}
INTEGRITY_MAX_HASH_SIZE = 5 * 1024 * 1024

TCC_SERVICES_OF_INTEREST = {
    "kTCCServiceAccessibility",
    "kTCCServiceListenEvent",
    "kTCCServicePostEvent",
    "kTCCServiceScreenCapture",
    "kTCCServiceAppleEvents",
    "kTCCServiceSystemPolicyAllFiles",
}

BROWSER_ROOTS = {
    "darwin": {
        "Chrome": Path("~/Library/Application Support/Google/Chrome").expanduser(),
        "Brave": Path("~/Library/Application Support/BraveSoftware/Brave-Browser").expanduser(),
        "Edge": Path("~/Library/Application Support/Microsoft Edge").expanduser(),
        "Chromium": Path("~/Library/Application Support/Chromium").expanduser(),
        "Firefox": Path("~/Library/Application Support/Firefox/Profiles").expanduser(),
    },
    "linux": {
        "Chrome": Path("~/.config/google-chrome").expanduser(),
        "Brave": Path("~/.config/BraveSoftware/Brave-Browser").expanduser(),
        "Edge": Path("~/.config/microsoft-edge").expanduser(),
        "Chromium": Path("~/.config/chromium").expanduser(),
        "Firefox": Path("~/.mozilla/firefox").expanduser(),
    },
}

PROFILE_PRESETS = {
    "default": {
        "description": "General-purpose workstation or server defaults.",
        "skip_browser": False,
        "include_system_launchd": False,
        "osquery_mode": "auto",
        "integrity_mode": "auto",
        "integrity_paths": [],
        "recommended_scan_paths": [],
        "notes": [],
    },
    "mac-laptop": {
        "description": "macOS interactive workstation profile with browser checks enabled.",
        "skip_browser": False,
        "include_system_launchd": False,
        "osquery_mode": "auto",
        "integrity_mode": "auto",
        "integrity_paths": [
            "~/.zshrc",
            "~/.bash_profile",
            "~/Library/LaunchAgents",
        ],
        "recommended_scan_paths": [
            "~/Downloads",
            "~/Library/LaunchAgents",
            "~/Applications",
        ],
        "notes": [
            "Good default for personal Macs where browser extensions and launch agents matter.",
        ],
    },
    "linux-server": {
        "description": "Linux server profile tuned to focus on persistence and process/network state.",
        "skip_browser": True,
        "include_system_launchd": False,
        "osquery_mode": "auto",
        "integrity_mode": "auto",
        "integrity_paths": [
            "/etc/ssh",
            "/etc/systemd/system",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/usr/local/bin",
            "/var/spool/cron",
        ],
        "recommended_scan_paths": [
            "/etc",
            "/usr/local/bin",
            "/var/spool/cron",
        ],
        "osquery_pack": None,
        "notes": [
            "Skips browser inventory by default because many servers have no interactive browser state.",
        ],
    },
    "cardano-online": {
        "description": "Online Cardano operator host profile for relays, block producers, and hot admin Macs.",
        "skip_browser": True,
        "include_system_launchd": False,
        "osquery_mode": "auto",
        "integrity_mode": "auto",
        "integrity_paths": [
            "/etc/cardano",
            "/opt/cardano",
            "/home/cardano",
            "/etc/systemd/system",
            "/usr/local/bin",
        ],
        "recommended_scan_paths": [
            "/etc/cardano",
            "/var/lib/cardano",
            "/opt/cardano",
            "/home/cardano",
            "/etc/systemd/system",
            "/usr/local/bin",
        ],
        "osquery_pack": "query-packs/cardano_online_osquery_pack.json",
        "notes": [
            "Biases toward persistence, service drift, firewall/auth posture, and operator script paths rather than browser noise.",
            "Cardano-specific permission checks stay read-only and avoid changing running node/service files.",
        ],
    },
    "cardano-cold-adjacent": {
        "description": "Cold-adjacent operator workflow profile for machines used near signing and witness flows.",
        "skip_browser": True,
        "include_system_launchd": False,
        "osquery_mode": "auto",
        "integrity_mode": "auto",
        "integrity_paths": [
            "~/ops/cardano",
            "~/software/cardano",
            "~/dev/cardano",
        ],
        "recommended_scan_paths": [
            "~/ops/cardano",
            "~/software/cardano",
            "~/Downloads",
        ],
        "notes": [
            "Useful for machines that should stay especially clean around removable-media and signing workflows.",
        ],
    },
}

SECURITY_SCAN_PRESETS = {
    "default": {
        "description": "General-purpose defaults with the detailed report format.",
        "platforms": {"darwin", "linux", "other"},
        "profile": "default",
        "report_format": "full",
        "json_detail": "compact",
    },
    "mac": {
        "description": "Simple preset for an interactive Mac workstation.",
        "platforms": {"darwin"},
        "profile": "mac-laptop",
        "report_format": "short",
        "json_detail": "compact",
    },
    "linux-live-server": {
        "description": "Simple preset for a live Linux server with concise output.",
        "platforms": {"linux"},
        "profile": "linux-server",
        "report_format": "short",
        "json_detail": "compact",
    },
    "cardano-live-server": {
        "description": "Simple preset for Cardano relay or block-producer hosts.",
        "platforms": {"linux"},
        "profile": "cardano-online",
        "report_format": "short",
        "json_detail": "compact",
    },
}

OFFICIAL_URLS = {
    "osquery_downloads": "https://osquery.io/downloads",
    "yarax_install": "https://virustotal.github.io/yara-x/docs/intro/installation/",
    "yarax_commands": "https://virustotal.github.io/yara-x/docs/cli/commands/",
}

BUILTIN_ALLOWLIST = {
    "darwin": {
        "finding_titles": [],
        "path_prefixes": [
            "/System/Library/PrivateFrameworks/AppleCredentialManager.framework/",
        ],
        "path_patterns": [],
        "labels": [],
        "clients": [],
        "browser_extension_ids": [],
        "process_patterns": [
            r"applecredentialmanagerdaemon",
        ],
        "evidence_contains": [],
    },
    "linux": {
        "finding_titles": [],
        "path_prefixes": [],
        "path_patterns": [],
        "labels": [],
        "clients": [],
        "browser_extension_ids": [],
        "process_patterns": [],
        "evidence_contains": [],
    },
}

OSQUERY_QUERY_SETS = {
    "all": {
        "processes": "SELECT pid, parent, name, path, cmdline, uid FROM processes;",
        "listening_ports": (
            "SELECT l.pid, l.address, l.port, l.protocol, l.family, "
            "COALESCE(p.name, '') AS name, COALESCE(p.path, '') AS path "
            "FROM listening_ports l LEFT JOIN processes p USING (pid);"
        ),
    },
    "darwin": {
        "startup_items": "SELECT * FROM startup_items;",
    },
    "linux": {
        "systemd_units": "SELECT * FROM systemd_units;",
    },
}

_CODESIGN_CACHE: dict[str, dict[str, Any]] = {}
_SHELL_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in SHELL_PATTERNS]
_BENIGN_NAME_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in BENIGN_NAME_PATTERNS]
_HIGH_SIGNAL_HISTORY_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in HIGH_SIGNAL_HISTORY_PATTERNS]
_LOW_SIGNAL_HISTORY_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in LOW_SIGNAL_HISTORY_PATTERNS]
_AUTH_FAILURE_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in AUTH_FAILURE_PATTERNS]
_AUTH_SUCCESS_ROOT_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in AUTH_SUCCESS_ROOT_PATTERNS]
_CARDANO_SENSITIVE_REGEXES = [re.compile(pattern, re.IGNORECASE) for pattern in CARDANO_SENSITIVE_NAME_PATTERNS]


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    details: str
    path: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat()


def run(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def make_fingerprint(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:20]


def add_finding(
    findings: list[Finding],
    *,
    severity: str,
    category: str,
    title: str,
    details: str,
    path: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> None:
    evidence = evidence or {}
    fingerprint = make_fingerprint(
        {
            "severity": severity,
            "category": category,
            "title": title,
            "path": path,
            "evidence": evidence,
        }
    )
    findings.append(
        Finding(
            severity=severity,
            category=category,
            title=title,
            details=details,
            path=path,
            evidence=evidence,
            fingerprint=fingerprint,
        )
    )


def file_mode_string(path: Path) -> str | None:
    try:
        return stat.filemode(path.stat().st_mode)
    except OSError:
        return None


def is_world_writable(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & stat.S_IWOTH)
    except OSError:
        return False


def read_text(path: Path) -> tuple[str | None, str | None]:
    try:
        return path.read_text(errors="ignore"), None
    except OSError as exc:
        return None, str(exc)


def dedupe_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def detect_package_managers() -> list[str]:
    managers = []
    for name in ("brew", "apt-get", "dnf", "yum", "pacman", "zypper", "cargo"):
        if shutil.which(name):
            managers.append(name)
    return managers


def run_shell(command: str, timeout: int = 20) -> tuple[int, str, str]:
    shell = shutil.which("zsh") if shutil.which("zsh") else shutil.which("bash") or "/bin/sh"
    return run([shell, "-lc", command], timeout=timeout)


def systemd_service_state(name: str) -> str | None:
    if not shutil.which("systemctl"):
        return None
    rc, out, err = run(["systemctl", "is-active", name], timeout=10)
    state = (out or err).strip()
    if rc == 0 and state:
        return state
    return state or None


def looks_suspicious_path(path: Path | str | None) -> bool:
    if not path:
        return False
    lower = str(path).lower()
    return any(token in lower for token in SUSPICIOUS_PATH_PARTS)


def looks_suspicious_name(value: str | None) -> bool:
    if not value:
        return False
    lower = value.lower()
    if any(pattern.search(lower) for pattern in _BENIGN_NAME_REGEXES):
        return False
    return any(re.search(pattern, lower) for pattern in SUSPICIOUS_NAME_PATTERNS)


def looks_mildly_suspicious_name(value: str | None) -> bool:
    if not value:
        return False
    lower = value.lower()
    return any(token in lower for token in MILD_NAME_TOKENS)


def matches_shell_pattern(value: str | None) -> bool:
    if not value:
        return False
    return any(pattern.search(value) for pattern in _SHELL_REGEXES)


def stable_item_key(bucket: str, payload: dict[str, Any]) -> str:
    source = dict(payload)
    source.pop("_key", None)
    return make_fingerprint({"bucket": bucket, "payload": source})


def normalize_record(bucket: str, payload: dict[str, Any]) -> dict[str, Any]:
    record = dict(payload)
    record["_key"] = record.get("_key") or stable_item_key(bucket, record)
    return record


def summarize(findings: list[dict[str, Any]] | list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = finding["severity"] if isinstance(finding, dict) else finding.severity
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def severity_rank(severity: str) -> int:
    return {"high": 0, "medium": 1, "low": 2}.get(severity, 99)


def top_findings(findings: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda finding: (
            severity_rank(finding.get("severity", "")),
            finding.get("category", ""),
            finding.get("title", ""),
            finding.get("path") or "",
        ),
    )[:limit]


def truncate_text(value: str, limit: int = 160) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def compact_scalar(value: Any) -> Any:
    if isinstance(value, str):
        return truncate_text(value)
    if isinstance(value, list):
        return [compact_scalar(item) for item in value[:5]]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:5]:
            result[key] = compact_scalar(item)
        return result
    return value


def compact_record(record: dict[str, Any]) -> dict[str, Any]:
    preferred_keys = (
        "query",
        "tool",
        "path",
        "plist",
        "unit_path",
        "source",
        "browser",
        "profile",
        "name",
        "label",
        "port",
        "address",
        "pid",
        "uid",
        "mode",
        "error",
        "hit",
    )
    compact: dict[str, Any] = {}
    for key in preferred_keys:
        if key in record and record[key] not in (None, "", [], {}):
            compact[key] = compact_scalar(record[key])
        if len(compact) >= 6:
            return compact
    for key, value in record.items():
        if key.startswith("_") or key in compact or value in (None, "", [], {}):
            continue
        compact[key] = compact_scalar(value)
        if len(compact) >= 6:
            break
    return compact


def summarize_records(records: list[dict[str, Any]], sample_limit: int = 3) -> dict[str, Any]:
    summary: dict[str, Any] = {"count": len(records)}
    errors = [record for record in records if record.get("error")]
    if errors:
        summary["errors"] = [compact_record(record) for record in errors[:sample_limit]]
    sample = [record for record in records if not record.get("error")]
    if sample:
        summary["sample"] = [compact_record(record) for record in sample[:sample_limit]]
    return summary


def summarize_inventory_section(section: Any) -> Any:
    if isinstance(section, list):
        return summarize_records(section)
    if isinstance(section, dict):
        summary: dict[str, Any] = {}
        for key, value in section.items():
            if isinstance(value, list):
                summary[key] = summarize_records(value)
            elif isinstance(value, dict):
                summary[key] = summarize_inventory_section(value)
            else:
                summary[key] = compact_scalar(value)
        return summary
    return compact_scalar(section)


def build_compact_report(report: dict[str, Any]) -> dict[str, Any]:
    compact: dict[str, Any] = {
        "metadata": report.get("metadata", {}),
        "summary": report.get("summary", {}),
        "suppressed_summary": report.get("suppressed_summary", {}),
        "findings": report.get("findings", []),
    }
    if report.get("baseline_diff"):
        compact["baseline_diff"] = {"summary": report["baseline_diff"].get("summary", {})}
    allowlist = report.get("allowlist", {})
    compact["allowlist"] = {
        "path": allowlist.get("path"),
        "rule_counts": {key: len(value) for key, value in (allowlist.get("rules") or {}).items()},
    }
    if report.get("suppressed_findings"):
        compact["suppressed_findings_sample"] = top_findings(report["suppressed_findings"], limit=5)
    inventory_summary: dict[str, Any] = {}
    for key, value in report.items():
        if key in {
            "metadata",
            "summary",
            "suppressed_summary",
            "findings",
            "suppressed_findings",
            "allowlist",
            "baseline_diff",
        }:
            continue
        inventory_summary[key] = summarize_inventory_section(value)
    compact["inventory_summary"] = inventory_summary
    return compact


def allowlist_defaults() -> dict[str, Any]:
    return {
        "finding_titles": [],
        "path_prefixes": [],
        "path_patterns": [],
        "labels": [],
        "clients": [],
        "browser_extension_ids": [],
        "process_patterns": [],
        "evidence_contains": [],
    }


def merge_allowlists(*allowlists: dict[str, Any]) -> dict[str, Any]:
    merged = allowlist_defaults()
    for allowlist in allowlists:
        if not allowlist:
            continue
        for key in merged:
            value = allowlist.get(key)
            if isinstance(value, list):
                merged[key].extend(item for item in value if item not in merged[key])
    return merged


def builtin_allowlist_for_platform() -> dict[str, Any]:
    if sys.platform == "darwin":
        return BUILTIN_ALLOWLIST["darwin"]
    if sys.platform.startswith("linux"):
        return BUILTIN_ALLOWLIST["linux"]
    return allowlist_defaults()


def load_allowlist(path: str | None) -> dict[str, Any]:
    allowlist = merge_allowlists(builtin_allowlist_for_platform())
    if not path:
        return allowlist
    loaded = json.loads(Path(path).expanduser().read_text())
    return merge_allowlists(allowlist, loaded)


def current_platform_family() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return "other"


def get_scan_preset(name: str) -> dict[str, Any]:
    return SECURITY_SCAN_PRESETS.get(name, SECURITY_SCAN_PRESETS["default"])


def resolve_support_path(raw_path: str) -> Path:
    candidate = Path(raw_path).expanduser()
    if candidate.is_absolute():
        return candidate
    return (SCRIPT_DIR / candidate).resolve()


def apply_scan_preset(args: argparse.Namespace) -> dict[str, Any]:
    preset = get_scan_preset(args.preset)
    platform_family = current_platform_family()
    if platform_family not in preset.get("platforms", {platform_family}):
        supported = ", ".join(sorted(preset["platforms"]))
        raise ValueError(f"Preset `{args.preset}` is intended for {supported} hosts, not {platform_family}.")
    if args.profile is None:
        args.profile = preset["profile"]
    if args.report_format is None:
        args.report_format = preset["report_format"]
    if args.json_detail is None:
        args.json_detail = preset["json_detail"]
    return preset


def get_profile(name: str) -> dict[str, Any]:
    return PROFILE_PRESETS.get(name, PROFILE_PRESETS["default"])


def apply_profile_defaults(args: argparse.Namespace) -> dict[str, Any]:
    profile = get_profile(args.profile)
    if profile.get("skip_browser"):
        args.skip_browser = True
    if sys.platform == "darwin" and profile.get("include_system_launchd"):
        args.include_system_launchd = True
    if args.osquery == "auto":
        args.osquery = profile.get("osquery_mode", "auto")
    if getattr(args, "integrity", "auto") == "auto":
        args.integrity = profile.get("integrity_mode", "auto")
    if sys.platform.startswith("linux") and not getattr(args, "osquery_pack", None) and profile.get("osquery_pack"):
        candidate = resolve_support_path(profile["osquery_pack"])
        if candidate.exists():
            args.osquery_pack = str(candidate)
    if not getattr(args, "integrity_path", None):
        recommended_integrity = []
        for raw in profile.get("integrity_paths", []):
            expanded = Path(raw).expanduser()
            if expanded.exists():
                recommended_integrity.append(str(expanded))
        args.integrity_path = dedupe_strings(recommended_integrity)
    if not args.scan_path:
        recommended = []
        for raw in profile.get("recommended_scan_paths", []):
            expanded = Path(raw).expanduser()
            if expanded.exists():
                recommended.append(str(expanded))
        args.scan_path = dedupe_strings(recommended)
    return profile


def finding_allowlist_reason(finding: Finding, allowlist: dict[str, Any]) -> str | None:
    title_lower = finding.title.lower()
    if any(title_lower == item.lower() for item in allowlist["finding_titles"]):
        return "title"

    if finding.path:
        lower_path = finding.path.lower()
        if any(lower_path.startswith(prefix.lower()) for prefix in allowlist["path_prefixes"]):
            return "path_prefix"
        for pattern in allowlist["path_patterns"]:
            if re.search(pattern, finding.path, re.IGNORECASE):
                return "path_pattern"

    candidates = [
        str(finding.evidence.get("label", "")),
        str(finding.evidence.get("client", "")),
        str(finding.evidence.get("extension_id", "")),
        str(finding.evidence.get("name", "")),
        str(finding.evidence.get("comm", "")),
        str(finding.evidence.get("args", "")),
        str(finding.evidence.get("unit_name", "")),
        str(finding.evidence.get("executable", "")),
    ]
    lower_candidates = [candidate.lower() for candidate in candidates if candidate]
    if any(
        needle.lower() in candidate
        for needle in allowlist["labels"]
        for candidate in lower_candidates
    ):
        return "label"
    if any(
        needle.lower() in candidate
        for needle in allowlist["clients"]
        for candidate in lower_candidates
    ):
        return "client"
    if any(
        item.lower() == str(finding.evidence.get("extension_id", "")).lower()
        for item in allowlist["browser_extension_ids"]
    ):
        return "browser_extension_id"
    for pattern in allowlist["process_patterns"]:
        candidate_text = " ".join(lower_candidates)
        if re.search(pattern, candidate_text, re.IGNORECASE):
            return "process_pattern"

    evidence_text = json.dumps(finding.evidence, sort_keys=True, default=str).lower()
    if any(token.lower() in evidence_text for token in allowlist["evidence_contains"]):
        return "evidence_contains"

    return None


def apply_allowlist(findings: list[Finding], allowlist: dict[str, Any]) -> tuple[list[Finding], list[dict[str, Any]]]:
    active: list[Finding] = []
    suppressed: list[dict[str, Any]] = []
    for finding in findings:
        reason = finding_allowlist_reason(finding, allowlist)
        if reason:
            payload = asdict(finding)
            payload["suppressed_by"] = reason
            suppressed.append(payload)
        else:
            active.append(finding)
    return active, suppressed


def build_metadata() -> dict[str, Any]:
    return {
        "generated_at": now_iso(),
        "hostname": socket.gethostname(),
        "platform": sys.platform,
        "platform_detail": platform.platform(),
        "python": platform.python_version(),
        "user": getpass.getuser(),
    }


def codesign_status(path: Path) -> dict[str, Any]:
    cache_key = str(path)
    if cache_key in _CODESIGN_CACHE:
        return _CODESIGN_CACHE[cache_key]
    result = {"exists": path.exists(), "signed": None, "reason": None}
    if sys.platform != "darwin" or not path.exists() or not shutil.which("codesign"):
        return result
    rc, _, err = run(["codesign", "--verify", "--verbose=1", str(path)], timeout=5)
    result["signed"] = rc == 0
    result["reason"] = None if rc == 0 else err or "codesign verification failed"
    _CODESIGN_CACHE[cache_key] = result
    return result


def xattr_list(path: Path) -> list[str]:
    if not path.exists() or not shutil.which("xattr"):
        return []
    rc, out, _ = run(["xattr", str(path)])
    return [line.strip() for line in out.splitlines() if line.strip()] if rc == 0 else []


def expand_program_path(program: str | None, program_args: list[str] | None) -> Path | None:
    candidate = program
    if not candidate and program_args:
        candidate = program_args[0]
    if not candidate:
        return None
    candidate = os.path.expandvars(os.path.expanduser(candidate))
    if candidate.startswith("/"):
        return Path(candidate)
    resolved = shutil.which(candidate)
    return Path(resolved) if resolved else Path(candidate)


def parse_execstart_value(value: str | None) -> Path | None:
    if not value:
        return None
    cleaned = value.strip()
    while cleaned[:1] in ("-", "@", "+", "!", ":"):
        cleaned = cleaned[1:].lstrip()
    if not cleaned:
        return None
    try:
        parts = shlex.split(cleaned)
    except ValueError:
        parts = cleaned.split()
    if not parts:
        return None
    command = os.path.expandvars(os.path.expanduser(parts[0]))
    if command.startswith("/"):
        return Path(command)
    resolved = shutil.which(command)
    return Path(resolved) if resolved else Path(command)


def scan_shell_profiles(findings: list[Finding]) -> list[dict[str, Any]]:
    files = [
        Path("/etc/profile"),
        Path("/etc/bash.bashrc"),
        Path("/etc/bashrc"),
        Path("/etc/zprofile"),
        Path("/etc/zshrc"),
        Path("/etc/zshenv"),
        Path("/etc/profile.d"),
        Path("~/.zshrc").expanduser(),
        Path("~/.zprofile").expanduser(),
        Path("~/.zshenv").expanduser(),
        Path("~/.bash_profile").expanduser(),
        Path("~/.bashrc").expanduser(),
        Path("~/.profile").expanduser(),
    ]
    records: list[dict[str, Any]] = []
    for path in files:
        if not path.exists():
            continue
        if path.is_dir():
            try:
                children = sorted(child for child in path.iterdir() if child.is_file())
            except OSError as exc:
                records.append(normalize_record("shell_profiles", {"path": str(path), "error": str(exc)}))
                continue
            for child in children:
                records.extend(scan_shell_file(child, findings))
            continue
        records.extend(scan_shell_file(path, findings))
    return records


def scan_shell_file(path: Path, findings: list[Finding]) -> list[dict[str, Any]]:
    content, error = read_text(path)
    if error:
        return [normalize_record("shell_profiles", {"path": str(path), "error": error})]
    matches = []
    for idx, line in enumerate((content or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if matches_shell_pattern(stripped):
            matches.append({"line": idx, "text": stripped[:300]})
    record = normalize_record(
        "shell_profiles",
        {
            "path": str(path),
            "mode": file_mode_string(path),
            "matches": matches,
        },
    )
    if matches:
        add_finding(
            findings,
            severity="medium",
            category="shell",
            title="Suspicious shell startup command",
            details="Shell startup files contain code patterns commonly used for injection or silent background execution.",
            path=str(path),
            evidence={"matches": matches[:10], "file": str(path)},
        )
    if is_world_writable(path):
        add_finding(
            findings,
            severity="high",
            category="shell",
            title="World-writable shell startup file",
            details="A world-writable shell startup file can be modified to gain persistence or capture credentials.",
            path=str(path),
            evidence={"file": str(path), "mode": file_mode_string(path)},
        )
    return [record]


def scan_cron(findings: list[Finding]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if shutil.which("crontab"):
        rc, out, err = run(["crontab", "-l"])
        records.append(
            normalize_record(
                "cron",
                {"source": "user-crontab", "returncode": rc, "output": out, "error": err},
            )
        )
        if rc == 0 and matches_shell_pattern(out):
            add_finding(
                findings,
                severity="medium",
                category="cron",
                title="Suspicious user crontab entry",
                details="Crontab contains shell patterns commonly seen in persistence or download-and-exec flows.",
                evidence={"source": "user-crontab", "output": out[:1000]},
            )
    cron_paths = [
        Path("/etc/crontab"),
        Path("/etc/cron.d"),
        Path("/etc/cron.daily"),
        Path("/etc/cron.hourly"),
        Path("/etc/cron.weekly"),
        Path("/etc/cron.monthly"),
        Path("/usr/lib/cron/tabs"),
        Path("/var/spool/cron"),
        Path("/var/spool/cron/crontabs"),
    ]
    for path in cron_paths:
        if not path.exists():
            continue
        if path.is_file():
            content, error = read_text(path)
            records.append(normalize_record("cron", {"source": str(path), "output": content, "error": error}))
            if content and matches_shell_pattern(content):
                add_finding(
                    findings,
                    severity="medium",
                    category="cron",
                    title="Suspicious cron file content",
                    details="A cron file contains shell patterns commonly seen in malicious persistence.",
                    path=str(path),
                    evidence={"source": str(path), "output": content[:1000]},
                )
            continue
        try:
            children = sorted(child for child in path.iterdir())
        except OSError as exc:
            records.append(normalize_record("cron", {"source": str(path), "error": str(exc)}))
            continue
        for child in children:
            if not child.is_file():
                continue
            content, error = read_text(child)
            records.append(
                normalize_record("cron", {"source": str(child), "output": content, "error": error})
            )
            if content and matches_shell_pattern(content):
                add_finding(
                    findings,
                    severity="medium",
                    category="cron",
                    title="Suspicious cron file content",
                    details="A cron file contains shell patterns commonly seen in malicious persistence.",
                    path=str(child),
                    evidence={"source": str(child), "output": content[:1000]},
                )
            if child.suffix == "" and is_world_writable(child):
                add_finding(
                    findings,
                    severity="high",
                    category="cron",
                    title="World-writable cron entry",
                    details="A cron-managed file is world-writable and could be modified for persistence.",
                    path=str(child),
                    evidence={"source": str(child), "mode": file_mode_string(child)},
                )
    return records


def scan_processes(findings: list[Finding]) -> list[dict[str, Any]]:
    if not shutil.which("ps"):
        return []
    cmd = ["ps", "-eo", "pid=,ppid=,user=,comm=,args="]
    rc, out, err = run(cmd, timeout=30)
    if rc != 0:
        return [normalize_record("processes", {"error": err or "ps failed"})]
    records: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        pid, ppid, user, comm, args = parts
        record = normalize_record(
            "processes",
            {"pid": pid, "ppid": ppid, "user": user, "comm": comm, "args": args},
        )
        records.append(record)
        basename = Path(comm).name
        if looks_suspicious_name(basename) or looks_suspicious_name(args):
            add_finding(
                findings,
                severity="medium",
                category="process",
                title="Process name or args look suspicious",
                details="A running process contains suspicious keywords associated with malware families or credential capture.",
                path=comm,
                evidence={"pid": pid, "ppid": ppid, "user": user, "comm": comm, "args": args},
            )
        if comm.startswith("/") and looks_suspicious_path(comm):
            add_finding(
                findings,
                severity="high",
                category="process",
                title="Process executing from a suspicious path",
                details="A running process is executing from a temp, cache, or downloads-style location.",
                path=comm,
                evidence={"pid": pid, "ppid": ppid, "user": user, "comm": comm, "args": args},
            )
    return records


def scan_optional_clamav(findings: list[Finding], scan_paths: list[str]) -> list[dict[str, Any]]:
    if not scan_paths:
        return []
    if not shutil.which("clamscan"):
        return [normalize_record("clamav", {"error": "clamscan not found", "paths": scan_paths})]
    cmd = ["clamscan", "-ri", "--no-summary", *scan_paths]
    rc, out, err = run(cmd, timeout=300)
    hits = []
    for line in out.splitlines():
        if line.endswith("FOUND"):
            hits.append(line)
    record = normalize_record("clamav", {"command": cmd, "returncode": rc, "hits": hits, "stderr": err})
    if hits:
        for hit in hits[:50]:
            add_finding(
                findings,
                severity="high",
                category="signature",
                title="ClamAV signature hit",
                details="ClamAV reported a signature match on a scanned path.",
                evidence={"hit": hit},
            )
    return [record]


def scan_optional_yara(findings: list[Finding], rules: list[str], scan_paths: list[str]) -> list[dict[str, Any]]:
    return scan_optional_signatures(findings, rules, scan_paths, requested_engine="yara")


def detect_signature_engine(requested_engine: str) -> tuple[str | None, str | None]:
    if requested_engine == "off":
        return None, None
    if requested_engine in {"auto", "yarax"} and shutil.which("yr"):
        return "yarax", shutil.which("yr")
    if requested_engine == "yarax":
        return None, None
    if requested_engine in {"auto", "yara"} and shutil.which("yara"):
        return "yara", shutil.which("yara")
    return None, None


def scan_optional_signatures(
    findings: list[Finding],
    rules: list[str],
    scan_paths: list[str],
    *,
    requested_engine: str,
) -> list[dict[str, Any]]:
    if not rules or not scan_paths:
        return []
    engine, binary = detect_signature_engine(requested_engine)
    if not engine or not binary:
        return [
            normalize_record(
                "signatures",
                {
                    "requested_engine": requested_engine,
                    "error": "No supported YARA engine found",
                    "rules": rules,
                    "paths": scan_paths,
                },
            )
        ]
    records: list[dict[str, Any]] = []
    if engine == "yarax":
        for target in scan_paths:
            cmd = [binary, "scan", *rules, target]
            rc, out, err = run(cmd, timeout=300)
            matches = [line for line in out.splitlines() if line.strip()]
            records.append(
                normalize_record(
                    "signatures",
                    {
                        "engine": "yarax",
                        "target": target,
                        "rules": rules,
                        "returncode": rc,
                        "matches": matches,
                        "stderr": err,
                    },
                )
            )
            for match in matches[:100]:
                add_finding(
                    findings,
                    severity="high",
                    category="signature",
                    title="YARA-X match",
                    details="YARA-X reported a rule match on a scanned path.",
                    evidence={"engine": "yarax", "target": target, "match": match},
                )
        return records

    for rule in rules:
        cmd = [binary, "-r", rule, *scan_paths]
        rc, out, err = run(cmd, timeout=300)
        matches = [line for line in out.splitlines() if line.strip()]
        records.append(
            normalize_record(
                "signatures",
                {
                    "engine": "yara",
                    "rule": rule,
                    "returncode": rc,
                    "matches": matches,
                    "stderr": err,
                },
            )
        )
        for match in matches[:100]:
            add_finding(
                findings,
                severity="high",
                category="signature",
                title="YARA match",
                details="YARA reported a rule match on a scanned path.",
                evidence={"engine": "yara", "rule": rule, "match": match},
            )
    return records


def run_osquery_json(query: str, timeout: int) -> tuple[list[dict[str, Any]] | None, str | None]:
    binary = shutil.which("osqueryi")
    if not binary:
        return None, "osqueryi not found"
    rc, out, err = run([binary, "--json", query], timeout=timeout)
    if rc != 0:
        return None, err or out or "osquery query failed"
    try:
        payload = json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        return None, str(exc)
    if not isinstance(payload, list):
        return None, "unexpected osquery JSON payload"
    return payload, None


def scan_optional_osquery(
    findings: list[Finding],
    *,
    mode: str,
    timeout: int,
    pack_path: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {"enabled": False, "mode": mode, "binary": shutil.which("osqueryi")}
    if mode == "off":
        result["reason"] = "disabled_by_flag"
        return result
    if not shutil.which("osqueryi"):
        result["reason"] = "osqueryi_not_found"
        return result
    result["enabled"] = True
    query_sets = dict(OSQUERY_QUERY_SETS["all"])
    if sys.platform == "darwin":
        query_sets.update(OSQUERY_QUERY_SETS["darwin"])
    elif sys.platform.startswith("linux"):
        query_sets.update(OSQUERY_QUERY_SETS["linux"])
    if pack_path:
        try:
            loaded_pack = json.loads(Path(pack_path).expanduser().read_text())
            for query_name, query in loaded_pack.items():
                if isinstance(query_name, str) and isinstance(query, str):
                    query_sets[query_name] = query
            result["pack_path"] = str(Path(pack_path).expanduser())
        except Exception as exc:
            result["pack_error"] = str(exc)

    for query_name, query in query_sets.items():
        rows, error = run_osquery_json(query, timeout)
        if error:
            result[query_name] = [normalize_record("osquery", {"query": query_name, "error": error})]
            continue
        normalized_rows = [
            normalize_record("osquery", {"query": query_name, **row})
            for row in (rows or [])
        ]
        result[query_name] = normalized_rows
        if query_name == "processes":
            for row in normalized_rows:
                name = str(row.get("name", ""))
                path = str(row.get("path", ""))
                cmdline = str(row.get("cmdline", ""))
                if looks_suspicious_name(name) or looks_suspicious_name(cmdline):
                    add_finding(
                        findings,
                        severity="medium",
                        category="osquery",
                        title="osquery found suspicious process metadata",
                        details="osquery process inventory contains malware-adjacent names or command lines.",
                        path=path or name,
                        evidence=row,
                    )
                if path and looks_suspicious_path(path):
                    add_finding(
                        findings,
                        severity="high",
                        category="osquery",
                        title="osquery found process executing from a suspicious path",
                        details="osquery process inventory shows a process running from a temp, cache, or downloads-style path.",
                        path=path,
                        evidence=row,
                    )
        elif query_name == "listening_ports":
            for row in normalized_rows:
                address = str(row.get("address", ""))
                name = str(row.get("name", ""))
                path = str(row.get("path", ""))
                if address in {"0.0.0.0", "::", "*"} and (looks_suspicious_name(name) or looks_suspicious_path(path)):
                    add_finding(
                        findings,
                        severity="high",
                        category="osquery",
                        title="osquery found suspicious wildcard listener",
                        details="A suspicious-looking process is listening on a wildcard address.",
                        path=path or name,
                        evidence=row,
                    )
        elif query_name in {"startup_items", "systemd_units"}:
            for row in normalized_rows:
                joined_text = " ".join(str(value) for value in row.values())
                if looks_suspicious_name(joined_text):
                    add_finding(
                        findings,
                        severity="medium",
                        category="osquery",
                        title=f"osquery found suspicious {query_name}",
                        details="osquery startup inventory contains malware-adjacent names or paths.",
                        evidence=row,
                    )
        elif query_name.startswith("cardano_"):
            for row in normalized_rows:
                joined_text = " ".join(str(value) for value in row.values()).lower()
                if "cardano" in joined_text and any(token in joined_text for token in ("/tmp/", "/var/tmp/", "/downloads/")):
                    add_finding(
                        findings,
                        severity="high",
                        category="osquery",
                        title="Cardano-related process or artifact references a suspicious path",
                        details="A Cardano-related osquery result references a temp, cache, or download-style path.",
                        evidence=row,
                    )
    return result


def parse_key_value_config(paths: list[Path]) -> tuple[list[dict[str, Any]], dict[str, str], list[tuple[str, str, str]]]:
    records: list[dict[str, Any]] = []
    settings: dict[str, str] = {}
    matched_lines: list[tuple[str, str, str]] = []
    for path in paths:
        if not path.exists():
            continue
        content, error = read_text(path)
        records.append(normalize_record("config", {"path": str(path), "error": error}))
        if not content:
            continue
        for raw_line in content.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            value = parts[1].strip() if len(parts) > 1 else ""
            settings[key] = value
            matched_lines.append((str(path), key, value))
    return records, settings, matched_lines


def scan_firewall(findings: list[Finding]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    detected_tools: list[str] = []
    if shutil.which("ufw"):
        detected_tools.append("ufw")
        rc, out, err = run(["ufw", "status", "verbose"], timeout=20)
        record = normalize_record("firewall", {"tool": "ufw", "returncode": rc, "output": out, "error": err})
        records.append(record)
        if rc == 0 and "Status: inactive" in out:
            add_finding(
                findings,
                severity="medium",
                category="firewall",
                title="UFW is installed but inactive",
                details="The local firewall manager is present but currently inactive.",
                evidence=record,
            )
    if shutil.which("firewall-cmd"):
        detected_tools.append("firewalld")
        rc, out, err = run(["firewall-cmd", "--state"], timeout=20)
        records.append(normalize_record("firewall", {"tool": "firewalld", "returncode": rc, "output": out, "error": err}))
    if shutil.which("nft"):
        detected_tools.append("nftables")
        rc, out, err = run(["nft", "list", "ruleset"], timeout=20)
        record = normalize_record("firewall", {"tool": "nftables", "returncode": rc, "output": out[:4000], "error": err})
        records.append(record)
        if rc == 0 and not out.strip():
            add_finding(
                findings,
                severity="medium",
                category="firewall",
                title="nftables is installed but no ruleset was returned",
                details="nftables is present, but the ruleset appears empty.",
                evidence=record,
            )
    if shutil.which("iptables"):
        detected_tools.append("iptables")
        rc, out, err = run(["iptables", "-S"], timeout=20)
        record = normalize_record("firewall", {"tool": "iptables", "returncode": rc, "output": out[:4000], "error": err})
        records.append(record)
        if rc == 0 and not any(line.startswith("-A ") for line in out.splitlines()):
            add_finding(
                findings,
                severity="medium",
                category="firewall",
                title="iptables returned no explicit filter rules",
                details="iptables is present but did not report active append rules.",
                evidence=record,
            )
    if not detected_tools:
        records.append(normalize_record("firewall", {"tool": None, "error": "No common firewall tool detected"}))
        add_finding(
            findings,
            severity="medium",
            category="firewall",
            title="No common local firewall tool detected",
            details="The scanner did not find ufw, firewalld, nftables, or iptables.",
        )
    return records


def scan_auth_activity(findings: list[Finding]) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    candidate_paths = [Path("/var/log/auth.log"), Path("/var/log/auth.log.1"), Path("/var/log/secure")]
    lines: list[str] = []
    for path in candidate_paths:
        if not path.exists():
            continue
        content, error = read_text(path)
        sources.append(normalize_record("auth_activity", {"source": str(path), "error": error}))
        if content:
            lines.extend(content.splitlines()[-500:])
    if shutil.which("journalctl"):
        rc, out, err = run(["journalctl", "--no-pager", "-n", "500", "-u", "ssh", "-u", "sshd"], timeout=20)
        sources.append(normalize_record("auth_activity", {"source": "journalctl:ssh", "returncode": rc, "error": err}))
        if rc == 0 and out:
            lines.extend(out.splitlines())
    failed = [line for line in lines if any(pattern.search(line) for pattern in _AUTH_FAILURE_REGEXES)]
    root_success = [line for line in lines if any(pattern.search(line) for pattern in _AUTH_SUCCESS_ROOT_REGEXES)]
    if len(failed) >= 10:
        add_finding(
            findings,
            severity="medium",
            category="auth",
            title="Multiple failed authentication events found",
            details="Auth logs show repeated failed login activity. Review recent sources and exposed services.",
            evidence={"failed_count": len(failed), "sample": failed[:10]},
        )
    if root_success:
        add_finding(
            findings,
            severity="high",
            category="auth",
            title="Root login activity found in authentication logs",
            details="Auth logs show successful root login/session activity. Confirm this is intentional.",
            evidence={"root_success_count": len(root_success), "sample": root_success[:10]},
        )
    if shutil.which("last"):
        rc, out, err = run(["last", "-n", "20"], timeout=15)
        sources.append(normalize_record("auth_activity", {"source": "last", "returncode": rc, "output": out[:2000], "error": err}))
    return sources


def scan_sshd_hardening(findings: list[Finding]) -> list[dict[str, Any]]:
    paths = [Path("/etc/ssh/sshd_config")]
    include_dir = Path("/etc/ssh/sshd_config.d")
    if include_dir.exists():
        paths.extend(sorted(include_dir.glob("*.conf")))
    records, settings, matched_lines = parse_key_value_config(paths)
    normalized_records = [normalize_record("sshd_hardening", record) for record in records]
    if not settings:
        normalized_records.append(
            normalize_record("sshd_hardening", {"path": "/etc/ssh/sshd_config", "error": "No sshd config settings parsed"})
        )
        return normalized_records
    normalized_records.append(
        normalize_record(
            "sshd_hardening",
            {
                "settings": {
                    "permitrootlogin": settings.get("permitrootlogin"),
                    "passwordauthentication": settings.get("passwordauthentication"),
                    "pubkeyauthentication": settings.get("pubkeyauthentication"),
                    "maxauthtries": settings.get("maxauthtries"),
                }
            },
        )
    )
    permit_root = settings.get("permitrootlogin", "").lower()
    password_auth = settings.get("passwordauthentication", "").lower()
    pubkey_auth = settings.get("pubkeyauthentication", "").lower()
    max_auth_tries = settings.get("maxauthtries", "")
    if permit_root == "yes":
        add_finding(
            findings,
            severity="high",
            category="ssh",
            title="SSH permits direct root login",
            details="`PermitRootLogin yes` increases the impact of credential compromise and brute-force attempts.",
            path="/etc/ssh/sshd_config",
            evidence={"setting": "PermitRootLogin", "value": settings.get("permitrootlogin"), "sources": matched_lines[:10]},
        )
    if password_auth == "yes":
        add_finding(
            findings,
            severity="medium",
            category="ssh",
            title="SSH password authentication is enabled",
            details="Password-based SSH access is enabled. Consider restricting to keys for internet-facing servers.",
            path="/etc/ssh/sshd_config",
            evidence={"setting": "PasswordAuthentication", "value": settings.get("passwordauthentication"), "sources": matched_lines[:10]},
        )
    if pubkey_auth == "no":
        add_finding(
            findings,
            severity="medium",
            category="ssh",
            title="SSH public-key authentication is disabled",
            details="`PubkeyAuthentication no` is unusual for hardened servers and can force weaker auth paths.",
            path="/etc/ssh/sshd_config",
            evidence={"setting": "PubkeyAuthentication", "value": settings.get("pubkeyauthentication"), "sources": matched_lines[:10]},
        )
    if max_auth_tries.isdigit() and int(max_auth_tries) > 6:
        add_finding(
            findings,
            severity="low",
            category="ssh",
            title="SSH allows many authentication attempts per connection",
            details="A high `MaxAuthTries` setting can make brute-force attempts noisier before lockout or logging thresholds are hit.",
            path="/etc/ssh/sshd_config",
            evidence={"setting": "MaxAuthTries", "value": max_auth_tries},
        )
    return normalized_records


def scan_sudoers_hardening(findings: list[Finding]) -> list[dict[str, Any]]:
    paths = [Path("/etc/sudoers")]
    include_dir = Path("/etc/sudoers.d")
    if include_dir.exists():
        paths.extend(sorted(path for path in include_dir.iterdir() if path.is_file()))
    records: list[dict[str, Any]] = []
    nopasswd_lines: list[dict[str, Any]] = []
    weak_auth_lines: list[dict[str, Any]] = []
    for path in paths:
        if not path.exists():
            continue
        content, error = read_text(path)
        mode = file_mode_string(path)
        record = normalize_record("sudoers_hardening", {"path": str(path), "mode": mode, "error": error})
        records.append(record)
        try:
            st_mode = path.stat().st_mode
            if st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                add_finding(
                    findings,
                    severity="high",
                    category="sudo",
                    title="sudoers file is writable by group or others",
                    details="Sudo policy files should not be writable beyond the owner.",
                    path=str(path),
                    evidence={"path": str(path), "mode": mode},
                )
        except OSError:
            pass
        if not content:
            continue
        for line in content.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            if "nopasswd:" in stripped.lower():
                nopasswd_lines.append({"path": str(path), "line": stripped[:300]})
            if "!authenticate" in stripped.lower():
                weak_auth_lines.append({"path": str(path), "line": stripped[:300]})
    if nopasswd_lines:
        add_finding(
            findings,
            severity="medium",
            category="sudo",
            title="sudoers contains passwordless elevation rules",
            details="Passwordless sudo can be intentional for automation, but it expands the impact of a compromised operator account.",
            path=nopasswd_lines[0]["path"],
            evidence={"sample": nopasswd_lines[:10]},
        )
    if weak_auth_lines:
        add_finding(
            findings,
            severity="medium",
            category="sudo",
            title="sudoers disables authentication for some commands",
            details="`!authenticate` rules reduce friction for attackers who land in a privileged shell context.",
            path=weak_auth_lines[0]["path"],
            evidence={"sample": weak_auth_lines[:10]},
        )
    return records


def scan_fail2ban(findings: list[Finding]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    client = shutil.which("fail2ban-client")
    if not client:
        records.append(normalize_record("fail2ban", {"installed": False, "error": "fail2ban-client not found"}))
        add_finding(
            findings,
            severity="low",
            category="auth",
            title="fail2ban is not installed",
            details="For exposed SSH services, a lightweight ban layer can reduce repeated password-guess traffic.",
        )
        return records
    rc, out, err = run([client, "status"], timeout=20)
    record = normalize_record("fail2ban", {"installed": True, "returncode": rc, "output": out[:2000], "error": err})
    records.append(record)
    if rc != 0:
        combined = (err or out).strip()
        lowered = combined.lower()
        if "permission denied to socket" in lowered or "you must be root" in lowered:
            service_state = systemd_service_state("fail2ban.service")
            record["status_requires_root"] = True
            record["service_state"] = service_state
            if service_state == "active":
                return records
        add_finding(
            findings,
            severity="medium",
            category="auth",
            title="fail2ban is installed but status could not be read",
            details="The `fail2ban-client status` command failed. Verify the service is running and readable by this user.",
            evidence={"error": combined, "service_state": record.get("service_state")},
        )
        return records
    if "Jail list:" in out and not out.split("Jail list:", 1)[1].strip():
        add_finding(
            findings,
            severity="low",
            category="auth",
            title="fail2ban is running without active jails",
            details="fail2ban is present, but no active jails were reported.",
            evidence={"output": out[:500]},
        )
    return records


def scan_shell_history(findings: list[Finding]) -> list[dict[str, Any]]:
    history_files = [
        Path("~/.bash_history").expanduser(),
        Path("~/.zsh_history").expanduser(),
        Path("/root/.bash_history"),
        Path("/root/.zsh_history"),
    ]
    records: list[dict[str, Any]] = []
    for path in history_files:
        try:
            exists = path.exists()
        except OSError as exc:
            records.append(normalize_record("shell_history", {"path": str(path), "error": str(exc)}))
            continue
        if not exists:
            continue
        content, error = read_text(path)
        record = normalize_record("shell_history", {"path": str(path), "error": error})
        records.append(record)
        if not content:
            continue
        high_signal = []
        low_signal = []
        for line in content.splitlines()[-500:]:
            sample = line[:300]
            if any(pattern.search(line) for pattern in _HIGH_SIGNAL_HISTORY_REGEXES):
                high_signal.append(sample)
                continue
            if any(pattern.search(line) for pattern in _LOW_SIGNAL_HISTORY_REGEXES):
                low_signal.append(sample)
        if high_signal:
            add_finding(
                findings,
                severity="medium",
                category="history",
                title="Suspicious shell history command found",
                details="Shell history contains commands commonly associated with downloader execution, firewall flushing, or history tampering.",
                path=str(path),
                evidence={"path": str(path), "sample": high_signal[:10]},
            )
        elif low_signal:
            add_finding(
                findings,
                severity="low",
                category="history",
                title="Risky shell history command found",
                details="Shell history includes operator commands like pipe-to-shell installers or permissive chmod usage that are worth reviewing but can be intentional.",
                path=str(path),
                evidence={"path": str(path), "sample": low_signal[:10]},
            )
    return records


def should_hash_integrity_file(path: Path) -> bool:
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size > INTEGRITY_MAX_HASH_SIZE:
        return False
    return (
        path.suffix.lower() in INTEGRITY_HASHABLE_SUFFIXES
        or os.access(path, os.X_OK)
        or is_cardano_sensitive_name(path.name.lower())
    )


def sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def scan_integrity_paths(findings: list[Finding], paths: list[str], max_files: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not paths:
        return [normalize_record("integrity", {"enabled": False, "reason": "no_paths"})]
    seen: set[str] = set()
    scanned_files = 0
    for raw in paths:
        candidate = Path(raw).expanduser()
        if not candidate.exists():
            records.append(normalize_record("integrity", {"path": str(candidate), "error": "missing"}))
            continue
        if candidate.is_file():
            targets = [candidate]
        else:
            targets = []
            for root, dirnames, filenames in os.walk(candidate):
                current = Path(root)
                dirnames[:] = [name for name in dirnames if name.lower() not in INTEGRITY_SKIP_DIRS]
                for filename in sorted(filenames):
                    targets.append(current / filename)
        for path in targets:
            if scanned_files >= max_files:
                records.append(normalize_record("integrity", {"truncated": True, "max_files": max_files}))
                return records
            symlink_target: str | None = None
            if path.is_symlink():
                try:
                    symlink_target = os.readlink(path)
                except OSError as exc:
                    records.append(normalize_record("integrity", {"path": str(path), "error": str(exc)}))
                    continue
                if symlink_target == "/dev/null":
                    records.append(
                        normalize_record(
                            "integrity",
                            {"path": str(path), "masked": True, "symlink_target": symlink_target},
                        )
                    )
                    continue
            try:
                resolved = str(path.resolve())
                stat_result = path.stat()
            except OSError as exc:
                records.append(normalize_record("integrity", {"path": str(path), "error": str(exc)}))
                continue
            if resolved in seen:
                continue
            seen.add(resolved)
            scanned_files += 1
            record = {
                "path": str(path),
                "mode": file_mode_string(path),
                "size": stat_result.st_size,
                "mtime": int(stat_result.st_mtime),
                "sha256": sha256_file(path) if should_hash_integrity_file(path) else None,
                "symlink_target": symlink_target,
            }
            records.append(normalize_record("integrity", record))
            if stat_result.st_mode & stat.S_IWOTH:
                add_finding(
                    findings,
                    severity="high" if "/cardano" in resolved.lower() else "medium",
                    category="integrity",
                    title="Integrity-monitored file is world-writable",
                    details="A file selected for integrity monitoring is world-writable, which weakens trust in future baselines.",
                    path=str(path),
                    evidence={"path": str(path), "mode": file_mode_string(path)},
                )
    return records


def discover_cardano_paths() -> list[Path]:
    candidates = [
        Path("/etc/cardano"),
        Path("/var/lib/cardano"),
        Path("/var/log/cardano-node"),
        Path("/opt/cardano"),
        Path("/srv/cardano"),
        Path("/home/cardano"),
        Path("~/ops/cardano").expanduser(),
        Path("~/dev/cardano").expanduser(),
    ]
    for pattern in ("/home/*/cardano*", "/home/*/.cardano*", "/opt/*cardano*", "/srv/*cardano*"):
        candidates.extend(Path(path) for path in sorted(Path("/").glob(pattern.lstrip("/"))) if path.exists())
    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate.exists():
            continue
        key = str(candidate.resolve())
        if key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
    return unique


def is_cardano_sensitive_name(name: str) -> bool:
    return any(pattern.search(name) for pattern in _CARDANO_SENSITIVE_REGEXES)


def has_group_or_other_permissions(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return bool(mode & (stat.S_IRWXG | stat.S_IRWXO))


def scan_cardano_permissions(findings: list[Finding]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for base in discover_cardano_paths():
        for root, dirnames, filenames in os.walk(base):
            current = Path(root)
            dirnames[:] = [name for name in dirnames if name.lower() not in CARDANO_SKIP_DIRS]
            records.append(normalize_record("cardano_permissions", {"path": str(current), "type": "dir", "mode": file_mode_string(current)}))
            if is_world_writable(current):
                add_finding(
                    findings,
                    severity="high",
                    category="cardano",
                    title="World-writable Cardano directory",
                    details="A Cardano-related directory is world-writable, which raises risk around scripts, configs, or node artifacts.",
                    path=str(current),
                    evidence={"path": str(current), "mode": file_mode_string(current)},
                )
            for filename in filenames:
                path = current / filename
                mode = file_mode_string(path)
                if mode is None:
                    continue
                records.append(normalize_record("cardano_permissions", {"path": str(path), "type": "file", "mode": mode}))
                lower_name = filename.lower()
                if is_world_writable(path):
                    add_finding(
                        findings,
                        severity="high",
                        category="cardano",
                        title="World-writable Cardano file",
                        details="A Cardano-related file is world-writable. Review immediately before trusting this host for node or operator duties.",
                        path=str(path),
                        evidence={"path": str(path), "mode": mode},
                    )
                if is_cardano_sensitive_name(lower_name) and has_group_or_other_permissions(path):
                    add_finding(
                        findings,
                        severity="high",
                        category="cardano",
                        title="Sensitive Cardano key file is too permissive",
                        details="A Cardano-sensitive key file has group or other permissions. Secret material should usually be owner-only.",
                        path=str(path),
                        evidence={"path": str(path), "mode": mode},
                    )
                if path.suffix.lower() in CARDANO_CONFIG_SUFFIXES and is_world_writable(path):
                    add_finding(
                        findings,
                        severity="high",
                        category="cardano",
                        title="World-writable Cardano config or script",
                        details="A Cardano-related config, service, or script file is world-writable.",
                        path=str(path),
                        evidence={"path": str(path), "mode": mode},
                    )
    return records


def scan_launch_items(findings: list[Finding], include_system: bool = False) -> list[dict[str, Any]]:
    dirs = [
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
        Path("~/Library/LaunchAgents").expanduser(),
    ]
    if include_system:
        dirs = [Path("/System/Library/LaunchAgents"), Path("/System/Library/LaunchDaemons"), *dirs]
    items: list[dict[str, Any]] = []
    for base in dirs:
        if not base.exists():
            continue
        for plist_path in sorted(base.glob("*.plist")):
            entry: dict[str, Any] = {"plist": str(plist_path), "scope": str(base)}
            try:
                with plist_path.open("rb") as fh:
                    data = plistlib.load(fh)
            except Exception as exc:
                entry["load_error"] = str(exc)
                items.append(normalize_record("launch_items", entry))
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Unreadable launch item",
                    details="Could not parse launchd plist; malformed plists can be used to hide intent.",
                    path=str(plist_path),
                    evidence={"plist": str(plist_path), "error": str(exc)},
                )
                continue

            label = data.get("Label")
            program = data.get("Program")
            program_args = data.get("ProgramArguments")
            exec_path = expand_program_path(program, program_args)
            signed = codesign_status(exec_path) if exec_path else {"exists": False, "signed": None, "reason": None}
            xattrs = xattr_list(exec_path) if exec_path else []
            entry.update(
                {
                    "label": label,
                    "program": program,
                    "program_args": program_args,
                    "run_at_load": bool(data.get("RunAtLoad")),
                    "keep_alive": bool(data.get("KeepAlive")),
                    "executable": str(exec_path) if exec_path else None,
                    "exists": exec_path.exists() if exec_path else False,
                    "signed": signed["signed"],
                    "signature_reason": signed["reason"],
                    "xattrs": xattrs,
                    "plist_mode": file_mode_string(plist_path),
                }
            )
            items.append(normalize_record("launch_items", entry))
            evidence = {
                "plist": str(plist_path),
                "label": label,
                "executable": str(exec_path) if exec_path else None,
                "signed": signed["signed"],
                "run_at_load": entry["run_at_load"],
                "keep_alive": entry["keep_alive"],
                "xattrs": xattrs,
            }
            if exec_path and not exec_path.exists():
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Launch item points to missing executable",
                    details="Persistence entry exists but its target is missing.",
                    path=str(plist_path),
                    evidence=evidence,
                )
            if label and looks_suspicious_name(label):
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Suspicious launch label",
                    details="Launch label contains malware-adjacent keywords.",
                    path=str(plist_path),
                    evidence=evidence,
                )
            if exec_path and looks_suspicious_path(exec_path):
                add_finding(
                    findings,
                    severity="high",
                    category="launchd",
                    title="Launch item runs from a suspicious path",
                    details="Persistence points into temp, cache, or download-style paths.",
                    path=str(plist_path),
                    evidence=evidence,
                )
            if exec_path and is_world_writable(exec_path):
                add_finding(
                    findings,
                    severity="high",
                    category="launchd",
                    title="Launch target is world-writable",
                    details="A world-writable binary or script used by launchd can be replaced by another local process.",
                    path=str(exec_path),
                    evidence=evidence,
                )
            if exec_path and signed["signed"] is False and base.as_posix().startswith("/Library"):
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Unsigned non-system launch target",
                    details="Unsigned code launched persistently outside Apple system directories is worth checking.",
                    path=str(exec_path),
                    evidence=evidence,
                )
            if "com.apple.quarantine" in xattrs and entry["run_at_load"]:
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Quarantined item set to run at load",
                    details="A recently downloaded executable is configured for automatic launch.",
                    path=str(exec_path) if exec_path else str(plist_path),
                    evidence=evidence,
                )
            if label and looks_mildly_suspicious_name(label) and exec_path and signed["signed"] is False:
                add_finding(
                    findings,
                    severity="medium",
                    category="launchd",
                    title="Updater/helper-style launch label with unsigned target",
                    details="An updater/helper naming pattern is paired with an unsigned persistently launched target.",
                    path=str(plist_path),
                    evidence=evidence,
                )
    return items


def scan_tcc(findings: list[Finding]) -> list[dict[str, Any]]:
    dbs = [
        Path("~/Library/Application Support/com.apple.TCC/TCC.db").expanduser(),
        Path("/Library/Application Support/com.apple.TCC/TCC.db"),
    ]
    rows: list[dict[str, Any]] = []
    for db_path in dbs:
        if not db_path.exists():
            continue
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            cur = conn.cursor()
            cur.execute("SELECT service, client, client_type, auth_value, last_modified FROM access")
            fetched = cur.fetchall()
            conn.close()
        except Exception as exc:
            rows.append(normalize_record("tcc_permissions", {"db": str(db_path), "error": str(exc)}))
            continue
        for service, client, client_type, auth_value, last_modified in fetched:
            if service not in TCC_SERVICES_OF_INTEREST:
                continue
            entry = normalize_record(
                "tcc_permissions",
                {
                    "db": str(db_path),
                    "service": service,
                    "client": client,
                    "client_type": client_type,
                    "auth_value": auth_value,
                    "last_modified": last_modified,
                },
            )
            rows.append(entry)
            if auth_value in (1, 2, 3) and looks_suspicious_name(str(client)):
                add_finding(
                    findings,
                    severity="high",
                    category="tcc",
                    title="Sensitive TCC permission granted to suspicious client",
                    details="A suspicious-looking client has sensitive accessibility, input, or full-disk style permissions.",
                    path=str(db_path),
                    evidence=entry,
                )
    return rows


def scan_chromium_extensions(findings: list[Finding], root_map: dict[str, Path]) -> list[dict[str, Any]]:
    extensions: list[dict[str, Any]] = []
    for browser, root in root_map.items():
        if browser == "Firefox" or not root.exists():
            continue
        try:
            profiles = [p for p in root.iterdir() if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile"))]
        except OSError:
            continue
        for profile in profiles:
            ext_dir = profile / "Extensions"
            if not ext_dir.exists():
                continue
            for ext_id in ext_dir.iterdir():
                if not ext_id.is_dir():
                    continue
                versions = sorted([p for p in ext_id.iterdir() if p.is_dir()], reverse=True)
                if not versions:
                    continue
                manifest_path = versions[0] / "manifest.json"
                name = None
                permissions: list[str] = []
                if manifest_path.exists():
                    try:
                        manifest = json.loads(manifest_path.read_text(errors="ignore"))
                        name = manifest.get("name")
                        permissions = manifest.get("permissions", [])
                    except Exception:
                        pass
                entry = normalize_record(
                    "browser_extensions",
                    {
                        "browser": browser,
                        "profile": profile.name,
                        "extension_id": ext_id.name,
                        "name": name,
                        "version_path": str(versions[0]),
                        "permissions": permissions,
                    },
                )
                extensions.append(entry)
                suspicious_permissions = {
                    "clipboardRead",
                    "clipboardWrite",
                    "nativeMessaging",
                    "tabs",
                    "webRequest",
                    "debugger",
                }
                if looks_suspicious_name(name or ""):
                    add_finding(
                        findings,
                        severity="medium",
                        category="browser",
                        title="Suspicious browser extension name",
                        details="Browser extension naming looks deceptive or malware-adjacent.",
                        path=str(versions[0]),
                        evidence=entry,
                    )
                if suspicious_permissions.intersection(permissions):
                    add_finding(
                        findings,
                        severity="low",
                        category="browser",
                        title="Browser extension with powerful permissions",
                        details="Powerful extension permissions are often legitimate, but they widen attack surface.",
                        path=str(versions[0]),
                        evidence=entry,
                    )
    return extensions


def scan_firefox_extensions(findings: list[Finding], root_map: dict[str, Path]) -> list[dict[str, Any]]:
    base = root_map.get("Firefox")
    extensions: list[dict[str, Any]] = []
    if not base or not base.exists():
        return extensions
    for profile in base.iterdir():
        ext_json = profile / "extensions.json"
        if not ext_json.exists():
            continue
        try:
            data = json.loads(ext_json.read_text(errors="ignore"))
        except Exception as exc:
            extensions.append(normalize_record("browser_extensions", {"profile": profile.name, "error": str(exc)}))
            continue
        for addon in data.get("addons", []):
            user_permissions = addon.get("userPermissions") or {}
            default_locale = addon.get("defaultLocale") or {}
            entry = normalize_record(
                "browser_extensions",
                {
                    "browser": "Firefox",
                    "profile": profile.name,
                    "extension_id": addon.get("id"),
                    "name": default_locale.get("name"),
                    "path": addon.get("path"),
                    "permissions": user_permissions.get("permissions", []),
                },
            )
            extensions.append(entry)
            if looks_suspicious_name(entry.get("name") or ""):
                add_finding(
                    findings,
                    severity="medium",
                    category="browser",
                    title="Suspicious Firefox extension name",
                    details="Firefox extension naming looks deceptive or malware-adjacent.",
                    path=entry.get("path"),
                    evidence=entry,
                )
    return extensions


def scan_systemd_units(findings: list[Finding]) -> list[dict[str, Any]]:
    dirs = [
        Path("/etc/systemd/system"),
        Path("/etc/systemd/user"),
        Path("/run/systemd/system"),
        Path("/usr/lib/systemd/system"),
        Path("/usr/lib/systemd/user"),
        Path("/lib/systemd/system"),
        Path("~/.config/systemd/user").expanduser(),
        Path("~/.local/share/systemd/user").expanduser(),
    ]
    records: list[dict[str, Any]] = []
    seen_units: set[str] = set()
    plain_shell_wrapper_pattern = re.compile(r"/bin/(?:ba)?sh\s+-c", re.IGNORECASE)
    high_signal_shell_pattern = re.compile(
        r"DYLD_INSERT_LIBRARIES|LD_PRELOAD|curl\s+.*\|\s*(sh|bash|zsh)|wget\s+.*\|\s*(sh|bash|zsh)|"
        r"base64\s+-d|nohup\s+|launchctl\s+(load|bootstrap)|systemctl\s+(enable|link)|osascript",
        re.IGNORECASE,
    )
    for base in dirs:
        if not base.exists():
            continue
        for unit_path in sorted(base.glob("*.service")) + sorted(base.glob("*.timer")):
            symlink_target: str | None = None
            analysis_path = unit_path
            if unit_path.is_symlink():
                try:
                    symlink_target = os.readlink(unit_path)
                except OSError:
                    symlink_target = None
                if symlink_target == "/dev/null":
                    records.append(
                        normalize_record(
                            "systemd_units",
                            {
                                "unit_path": str(unit_path),
                                "unit_name": unit_path.name,
                                "masked": True,
                                "symlink_target": symlink_target,
                            },
                        )
                    )
                    continue
                try:
                    analysis_path = unit_path.resolve(strict=True)
                except OSError as exc:
                    records.append(
                        normalize_record(
                            "systemd_units",
                            {
                                "unit_path": str(unit_path),
                                "unit_name": unit_path.name,
                                "symlink_target": symlink_target,
                                "error": str(exc),
                            },
                        )
                    )
                    continue
            canonical_unit = str(analysis_path.resolve()) if analysis_path.exists() else str(analysis_path)
            if canonical_unit in seen_units:
                continue
            seen_units.add(canonical_unit)
            content, error = read_text(analysis_path)
            if error:
                records.append(
                    normalize_record(
                        "systemd_units",
                        {
                            "unit_path": str(analysis_path),
                            "discovered_path": str(unit_path) if analysis_path != unit_path else None,
                            "error": error,
                            "symlink_target": symlink_target,
                        },
                    )
                )
                if str(unit_path).startswith("/run/systemd/system/"):
                    continue
                add_finding(
                    findings,
                    severity="medium",
                    category="systemd",
                    title="Unreadable systemd unit",
                    details="Could not read a systemd unit file.",
                    path=str(analysis_path),
                    evidence={
                        "unit_path": str(analysis_path),
                        "discovered_path": str(unit_path) if analysis_path != unit_path else None,
                        "error": error,
                    },
                )
                continue
            parser = configparser.ConfigParser(strict=False, interpolation=None)
            parser.optionxform = str
            try:
                parser.read_string(content or "")
            except configparser.Error:
                parser = configparser.ConfigParser(strict=False, interpolation=None)
            exec_values = []
            for key in ("ExecStart", "ExecStartPre", "ExecStartPost"):
                if parser.has_option("Service", key):
                    exec_values.append(parser.get("Service", key))
            env_value = parser.get("Service", "Environment", fallback="")
            description = parser.get("Unit", "Description", fallback="")
            unit_name = analysis_path.name
            executables = [str(path) for path in [parse_execstart_value(value) for value in exec_values] if path]
            display_path = str(analysis_path)
            record = normalize_record(
                "systemd_units",
                {
                    "unit_path": display_path,
                    "discovered_path": str(unit_path) if analysis_path != unit_path else None,
                    "unit_name": unit_name,
                    "description": description,
                    "exec_values": exec_values,
                    "executables": executables,
                    "mode": file_mode_string(analysis_path),
                    "symlink_target": symlink_target,
                },
            )
            records.append(record)
            evidence = {
                "unit_path": display_path,
                "discovered_path": str(unit_path) if analysis_path != unit_path else None,
                "unit_name": unit_name,
                "description": description,
                "executables": executables,
                "exec_values": exec_values,
                "symlink_target": symlink_target,
            }
            if looks_suspicious_name(unit_name) or looks_suspicious_name(description):
                add_finding(
                    findings,
                    severity="medium",
                    category="systemd",
                    title="Suspicious systemd unit name",
                    details="The unit filename or description contains malware-adjacent keywords.",
                    path=display_path,
                    evidence=evidence,
                )
            joined_exec = " ".join(exec_values)
            standard_system_unit = display_path.startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/"))
            plain_shell_wrapper_only = bool(plain_shell_wrapper_pattern.search(joined_exec)) and not bool(
                high_signal_shell_pattern.search(joined_exec)
            )
            suspicious_shell_usage = matches_shell_pattern(joined_exec) or matches_shell_pattern(env_value)
            if suspicious_shell_usage and not (standard_system_unit and plain_shell_wrapper_only and not env_value):
                add_finding(
                    findings,
                    severity="medium",
                    category="systemd",
                    title="Systemd unit uses suspicious shell or preload pattern",
                    details="The unit uses shell-style execution or preload-style environment variables common in persistence tricks.",
                    path=display_path,
                    evidence=evidence | {"environment": env_value},
                )
            if is_world_writable(analysis_path):
                add_finding(
                    findings,
                    severity="high",
                    category="systemd",
                    title="World-writable systemd unit",
                    details="A world-writable unit file can be modified to gain persistence.",
                    path=display_path,
                    evidence=evidence | {"mode": file_mode_string(analysis_path)},
                )
            for executable in executables:
                exec_path = Path(executable)
                if not exec_path.exists():
                    severity = "low" if standard_system_unit else "medium"
                    details = (
                        "A vendor-provided unit references an optional or missing executable. This is often package drift or a conditional runtime path."
                        if standard_system_unit
                        else "The unit references an executable that no longer exists."
                    )
                    add_finding(
                        findings,
                        severity=severity,
                        category="systemd",
                        title="Systemd unit points to missing executable",
                        details=details,
                        path=display_path,
                        evidence=evidence | {"executable": executable},
                    )
                    continue
                if looks_suspicious_path(exec_path):
                    add_finding(
                        findings,
                        severity="high",
                        category="systemd",
                        title="Systemd unit executable lives in a suspicious path",
                        details="The unit points into temp, cache, or downloads-style storage.",
                        path=display_path,
                        evidence=evidence | {"executable": executable},
                    )
                if is_world_writable(exec_path):
                    add_finding(
                        findings,
                        severity="high",
                        category="systemd",
                        title="World-writable systemd target",
                        details="A world-writable executable launched by systemd can be replaced by another local process.",
                        path=executable,
                        evidence=evidence | {"executable": executable, "mode": file_mode_string(exec_path)},
                    )
    return records


def scan_init_scripts(findings: list[Finding]) -> list[dict[str, Any]]:
    paths = [Path("/etc/rc.local"), Path("/etc/init.d")]
    records: list[dict[str, Any]] = []
    for path in paths:
        if not path.exists():
            continue
        candidates = [path] if path.is_file() else [child for child in sorted(path.iterdir()) if child.is_file()]
        for candidate in candidates:
            content, error = read_text(candidate)
            records.append(
                normalize_record(
                    "init_scripts",
                    {"path": str(candidate), "mode": file_mode_string(candidate), "error": error, "content": content},
                )
            )
            if error:
                continue
            if matches_shell_pattern(content):
                add_finding(
                    findings,
                    severity="medium",
                    category="init",
                    title="Suspicious init script content",
                    details="An init script contains shell patterns commonly seen in malicious persistence.",
                    path=str(candidate),
                    evidence={"path": str(candidate), "content": (content or "")[:1000]},
                )
            if is_world_writable(candidate):
                add_finding(
                    findings,
                    severity="high",
                    category="init",
                    title="World-writable init script",
                    details="A world-writable init script can be modified for persistence.",
                    path=str(candidate),
                    evidence={"path": str(candidate), "mode": file_mode_string(candidate)},
                )
    return records


def scan_ld_preload(findings: list[Finding]) -> list[dict[str, Any]]:
    preload = Path("/etc/ld.so.preload")
    if not preload.exists():
        return []
    content, error = read_text(preload)
    record = normalize_record("ld_preload", {"path": str(preload), "content": content, "error": error})
    if content:
        libs = [line.strip() for line in content.splitlines() if line.strip()]
        severity = "high" if any(looks_suspicious_path(lib) for lib in libs) else "medium"
        add_finding(
            findings,
            severity=severity,
            category="ld_preload",
            title="LD preload configured",
            details="`/etc/ld.so.preload` injects libraries into most dynamically linked processes and deserves review.",
            path=str(preload),
            evidence={"path": str(preload), "libraries": libs},
        )
    return [record]


def flatten_inventory(report: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    inventory: dict[str, dict[str, dict[str, Any]]] = {}
    for key, value in report.items():
        if key in {"metadata", "findings", "suppressed_findings", "summary", "suppressed_summary", "allowlist"}:
            continue
        if isinstance(value, list):
            bucket = inventory.setdefault(key, {})
            for item in value:
                if isinstance(item, dict) and "_key" in item:
                    bucket[item["_key"]] = item
        elif isinstance(value, dict):
            for subkey, subvalue in value.items():
                if isinstance(subvalue, list):
                    bucket = inventory.setdefault(f"{key}.{subkey}", {})
                    for item in subvalue:
                        if isinstance(item, dict) and "_key" in item:
                            bucket[item["_key"]] = item
    return inventory


def build_diff(old_report: dict[str, Any], new_report: dict[str, Any]) -> dict[str, Any]:
    def finding_key(item: dict[str, Any]) -> str:
        return make_fingerprint(
            {
                "severity": item.get("severity"),
                "category": item.get("category"),
                "title": item.get("title"),
                "path": item.get("path"),
            }
        )

    old_findings = {finding_key(item): item for item in old_report.get("findings", [])}
    new_findings = {finding_key(item): item for item in new_report.get("findings", [])}
    old_inventory = flatten_inventory(old_report)
    new_inventory = flatten_inventory(new_report)
    inventory_changes: dict[str, dict[str, Any]] = {}
    for bucket in sorted(set(old_inventory) | set(new_inventory)):
        old_bucket = old_inventory.get(bucket, {})
        new_bucket = new_inventory.get(bucket, {})
        added_keys = sorted(set(new_bucket) - set(old_bucket))
        removed_keys = sorted(set(old_bucket) - set(new_bucket))
        if added_keys or removed_keys:
            inventory_changes[bucket] = {
                "added": [new_bucket[key] for key in added_keys[:50]],
                "removed": [old_bucket[key] for key in removed_keys[:50]],
            }
    diff = {
        "metadata": {
            "generated_at": now_iso(),
            "old_generated_at": old_report.get("metadata", {}).get("generated_at"),
            "new_generated_at": new_report.get("metadata", {}).get("generated_at"),
            "old_host": old_report.get("metadata", {}).get("hostname"),
            "new_host": new_report.get("metadata", {}).get("hostname"),
        },
        "new_findings": [new_findings[key] for key in sorted(set(new_findings) - set(old_findings))],
        "resolved_findings": [old_findings[key] for key in sorted(set(old_findings) - set(new_findings))],
        "inventory_changes": inventory_changes,
    }
    diff["summary"] = {
        "new_findings": len(diff["new_findings"]),
        "resolved_findings": len(diff["resolved_findings"]),
        "changed_buckets": len(inventory_changes),
    }
    return diff


def render_scan_report(report: dict[str, Any], report_format: str = "full") -> str:
    platform_name = "macOS" if report["metadata"]["platform"] == "darwin" else "Linux"
    title = f"{platform_name} Security Triage Report"
    if report_format == "short":
        title = f"{platform_name} Security Triage Summary"
    lines = [
        title,
        "=" * len(title),
        f"Host:            {report['metadata']['hostname']}",
        f"Preset:          {report['metadata'].get('preset', 'default')}",
        f"Profile:         {report['metadata'].get('profile', 'default')}",
        f"Generated:       {report['metadata']['generated_at']}",
        f"High findings:   {report['summary'].get('high', 0)}",
        f"Medium findings: {report['summary'].get('medium', 0)}",
        f"Low findings:    {report['summary'].get('low', 0)}",
    ]
    if report["metadata"].get("signature_engine"):
        lines.append(f"Signatures:      {report['metadata']['signature_engine']}")
    if report["metadata"].get("osquery_status"):
        lines.append(f"osquery:         {report['metadata']['osquery_status']}")
    if report["metadata"].get("integrity_status"):
        lines.append(f"integrity:       {report['metadata']['integrity_status']}")
    if report.get("baseline_diff"):
        lines.append(
            "Baseline diff:   "
            f"+{report['baseline_diff']['summary']['new_findings']} / "
            f"-{report['baseline_diff']['summary']['resolved_findings']}"
        )
    suppressed = report.get("suppressed_summary", {})
    if any(suppressed.values()):
        lines.append(
            f"Suppressed:      high={suppressed.get('high', 0)} medium={suppressed.get('medium', 0)} low={suppressed.get('low', 0)}"
        )
    lines.append("")
    findings = report.get("findings", [])
    if not findings:
        lines.append("No heuristic findings matched. That does not prove the system is clean.")
        return "\n".join(lines)
    if report_format == "short":
        status = "needs attention"
        if report["summary"].get("high", 0) == 0 and report["summary"].get("medium", 0) == 0:
            status = "review low-signal items only" if report["summary"].get("low", 0) else "no findings"
        lines.append(f"Status:          {status}")
        lines.append("")
        lines.append("Top Findings")
        lines.append("------------")
        for finding in top_findings(findings):
            location = f" ({finding['path']})" if finding.get("path") else ""
            lines.append(f"- [{finding['severity'].upper()}] {finding['title']}{location}")
            lines.append(f"  {finding['details']}")
        remaining = max(0, len(findings) - 5)
        if remaining:
            lines.append(f"")
            lines.append(f"... plus {remaining} more finding(s) in the full report/JSON.")
        return "\n".join(lines).rstrip()
    for index, finding in enumerate(findings, start=1):
        lines.append(f"{index}. [{finding['severity'].upper()}] {finding['title']}")
        lines.append(f"   Category: {finding['category']}")
        if finding.get("path"):
            lines.append(f"   Path: {finding['path']}")
        lines.append(f"   Details: {finding['details']}")
        if finding.get("evidence"):
            lines.append(f"   Evidence: {json.dumps(finding['evidence'], default=str)[:300]}")
        lines.append("")
    return "\n".join(lines).rstrip()


def render_diff_report(diff: dict[str, Any]) -> str:
    lines = [
        "Security Triage Diff",
        "=" * 20,
        f"New findings:      {diff['summary']['new_findings']}",
        f"Resolved findings: {diff['summary']['resolved_findings']}",
        f"Changed buckets:   {diff['summary']['changed_buckets']}",
        "",
    ]
    if diff["new_findings"]:
        lines.append("New Findings")
        lines.append("------------")
        for finding in diff["new_findings"][:20]:
            lines.append(f"- [{finding['severity'].upper()}] {finding['title']} ({finding.get('path') or 'no path'})")
        lines.append("")
    if diff["resolved_findings"]:
        lines.append("Resolved Findings")
        lines.append("-----------------")
        for finding in diff["resolved_findings"][:20]:
            lines.append(f"- [{finding['severity'].upper()}] {finding['title']} ({finding.get('path') or 'no path'})")
        lines.append("")
    if diff["inventory_changes"]:
        lines.append("Inventory Changes")
        lines.append("-----------------")
        for bucket, change in list(diff["inventory_changes"].items())[:20]:
            lines.append(f"- {bucket}: +{len(change['added'])} / -{len(change['removed'])}")
    return "\n".join(lines).rstrip()


def write_json(payload: dict[str, Any], path: str, pretty: bool) -> None:
    output_path = Path(path).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2 if pretty else None, default=str))


def generate_remediation_script(
    report: dict[str, Any],
    *,
    out_path: Path,
    quarantine_dir: str,
    include_low: bool,
) -> list[str]:
    lines = [
        "#!/bin/sh",
        "set -eu",
        "",
        "# Review this script before running it.",
        f"QUARANTINE_DIR={shlex.quote(quarantine_dir)}",
        'mkdir -p "$QUARANTINE_DIR"',
        "",
    ]
    seen: set[str] = set()
    for finding in report.get("findings", []):
        if finding["severity"] == "low" and not include_low:
            continue
        evidence = finding.get("evidence") or {}
        title = finding["title"]
        category = finding["category"]
        if category == "launchd" and evidence.get("plist"):
            plist = evidence["plist"]
            key = f"launchd:{plist}"
            if key in seen:
                continue
            seen.add(key)
            exec_path = evidence.get("executable")
            user_scope = plist.startswith(str(Path.home()))
            launchctl_scope = 'gui/$(id -u)' if user_scope else "system"
            prefix = "" if user_scope else "sudo "
            lines.extend(
                [
                    f"# {title}",
                    f'{prefix}launchctl bootout {launchctl_scope} {shlex.quote(plist)} || true',
                    f'{prefix}cp -p {shlex.quote(plist)} "$QUARANTINE_DIR"/ || true',
                    f'{prefix}mv {shlex.quote(plist)} "$QUARANTINE_DIR"/ || true',
                ]
            )
            if exec_path and Path(exec_path).exists():
                lines.extend(
                    [
                        f'{prefix}cp -p {shlex.quote(exec_path)} "$QUARANTINE_DIR"/ || true',
                        f'{prefix}mv {shlex.quote(exec_path)} "$QUARANTINE_DIR"/ || true',
                    ]
                )
            lines.append("")
        elif category == "systemd" and evidence.get("unit_path"):
            unit_path = evidence["unit_path"]
            unit_name = evidence.get("unit_name") or Path(unit_path).name
            key = f"systemd:{unit_path}"
            if key in seen:
                continue
            seen.add(key)
            user_scope = unit_path.startswith(str(Path.home()))
            systemctl = "systemctl --user" if user_scope else "sudo systemctl"
            lines.extend(
                [
                    f"# {title}",
                    f"{systemctl} disable --now {shlex.quote(unit_name)} || true",
                    f'{"sudo " if not user_scope else ""}cp -p {shlex.quote(unit_path)} "$QUARANTINE_DIR"/ || true',
                    f'{"sudo " if not user_scope else ""}mv {shlex.quote(unit_path)} "$QUARANTINE_DIR"/ || true',
                ]
            )
            for executable in evidence.get("executables", []):
                if Path(executable).exists():
                    prefix = "" if user_scope else "sudo "
                    lines.extend(
                        [
                            f'{prefix}cp -p {shlex.quote(executable)} "$QUARANTINE_DIR"/ || true',
                            f'{prefix}mv {shlex.quote(executable)} "$QUARANTINE_DIR"/ || true',
                        ]
                    )
            lines.append("")
        elif category in {"browser"} and finding.get("path"):
            path = finding["path"]
            key = f"browser:{path}"
            if key in seen:
                continue
            seen.add(key)
            lines.extend(
                [
                    f"# {title}",
                    f'cp -Rp {shlex.quote(path)} "$QUARANTINE_DIR"/ || true',
                    f'mv {shlex.quote(path)} "$QUARANTINE_DIR"/ || true',
                    "",
                ]
            )
        elif category in {"shell", "cron", "init"} and finding.get("path"):
            path = finding["path"]
            key = f"file:{path}"
            if key in seen:
                continue
            seen.add(key)
            prefix = "" if path.startswith(str(Path.home())) else "sudo "
            lines.extend(
                [
                    f"# {title}",
                    f'{prefix}cp -p {shlex.quote(path)} "$QUARANTINE_DIR"/ || true',
                    f'{prefix}mv {shlex.quote(path)} "$QUARANTINE_DIR"/ || true',
                    "",
                ]
            )
    if len(lines) == 7:
        lines.extend(["# No eligible remediation actions were generated from this report.", ""])
    out_path.write_text("\n".join(lines))
    out_path.chmod(0o755)
    return lines


def scan_linux(args: argparse.Namespace, findings: list[Finding]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    report["systemd_units"] = scan_systemd_units(findings)
    report["init_scripts"] = scan_init_scripts(findings)
    report["ld_preload"] = scan_ld_preload(findings)
    report["shell_profiles"] = scan_shell_profiles(findings)
    report["cron"] = scan_cron(findings)
    report["firewall"] = scan_firewall(findings)
    report["sshd_hardening"] = scan_sshd_hardening(findings)
    report["sudoers_hardening"] = scan_sudoers_hardening(findings)
    report["fail2ban"] = scan_fail2ban(findings)
    report["auth_activity"] = scan_auth_activity(findings)
    report["shell_history"] = scan_shell_history(findings)
    if args.profile in {"cardano-online", "cardano-cold-adjacent"}:
        report["cardano_permissions"] = scan_cardano_permissions(findings)
    if not args.skip_browser:
        roots = BROWSER_ROOTS["linux"]
        report["browser_extensions"] = {
            "chromium": scan_chromium_extensions(findings, roots),
            "firefox": scan_firefox_extensions(findings, roots),
        }
    if not args.skip_processes:
        report["processes"] = scan_processes(findings)
    return report


def scan_macos(args: argparse.Namespace, findings: list[Finding]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    report["launch_items"] = scan_launch_items(findings, include_system=args.include_system_launchd)
    report["shell_profiles"] = scan_shell_profiles(findings)
    report["cron"] = scan_cron(findings)
    report["tcc_permissions"] = scan_tcc(findings)
    if not args.skip_browser:
        roots = BROWSER_ROOTS["darwin"]
        report["browser_extensions"] = {
            "chromium": scan_chromium_extensions(findings, roots),
            "firefox": scan_firefox_extensions(findings, roots),
        }
    if not args.skip_processes:
        report["processes"] = scan_processes(findings)
    return report


def render_profiles_report() -> str:
    lines = ["Built-in Profiles", "=" * 17, ""]
    for name, profile in PROFILE_PRESETS.items():
        lines.append(f"- {name}: {profile['description']}")
        notes = profile.get("notes") or []
        if notes:
            lines.append(f"  note: {notes[0]}")
    lines.extend(["", "Simple Presets", "==============", ""])
    for name, preset in SECURITY_SCAN_PRESETS.items():
        platforms = ", ".join(sorted(preset["platforms"]))
        lines.append(f"- {name}: {preset['description']}")
        lines.append(
            f"  profile: {preset['profile']}, platforms: {platforms}, report: {preset['report_format']}"
        )
    return "\n".join(lines)


def build_doctor_report() -> dict[str, Any]:
    platform_name = "macOS" if sys.platform == "darwin" else "Linux" if sys.platform.startswith("linux") else sys.platform
    package_managers = detect_package_managers()
    checks = {
        "python3": shutil.which("python3"),
        "clamscan": shutil.which("clamscan"),
        "osqueryi": shutil.which("osqueryi"),
        "yr": shutil.which("yr"),
        "yara": shutil.which("yara"),
    }
    recommendations: list[dict[str, str]] = []
    if not checks["osqueryi"]:
        if sys.platform == "darwin":
            recommendations.append(
                {
                    "tool": "osquery",
                    "summary": "Install the official macOS package from osquery downloads.",
                    "command": f"open {OFFICIAL_URLS['osquery_downloads']}",
                    "source": OFFICIAL_URLS["osquery_downloads"],
                }
            )
        elif sys.platform.startswith("linux"):
            recommendations.append(
                {
                    "tool": "osquery",
                    "summary": "Install osquery from the official package repository or release packages for your distro.",
                    "command": f"xdg-open {OFFICIAL_URLS['osquery_downloads']}",
                    "source": OFFICIAL_URLS["osquery_downloads"],
                }
            )
    if not checks["yr"]:
        if "brew" in package_managers:
            recommendations.append(
                {
                    "tool": "yara-x",
                    "summary": "Install YARA-X with Homebrew.",
                    "command": "brew install yara-x",
                    "source": OFFICIAL_URLS["yarax_install"],
                }
            )
        elif "cargo" in package_managers:
            recommendations.append(
                {
                    "tool": "yara-x",
                    "summary": "Build and install YARA-X from the official repository with Cargo.",
                    "command": "git clone https://github.com/VirusTotal/yara-x && cd yara-x && cargo install --path cli",
                    "source": OFFICIAL_URLS["yarax_install"],
                }
            )
        else:
            recommendations.append(
                {
                    "tool": "yara-x",
                    "summary": "Use the official prebuilt binaries or installation guide for YARA-X.",
                    "command": f"open {OFFICIAL_URLS['yarax_install']}" if sys.platform == "darwin" else f"xdg-open {OFFICIAL_URLS['yarax_install']}",
                    "source": OFFICIAL_URLS["yarax_install"],
                }
            )
    if not checks["clamscan"]:
        if "brew" in package_managers:
            recommendations.append(
                {
                    "tool": "clamav",
                    "summary": "Optional: install ClamAV for extra signature coverage.",
                    "command": "brew install clamav",
                    "source": "https://docs.clamav.net/",
                }
            )
        elif "apt-get" in package_managers:
            recommendations.append(
                {
                    "tool": "clamav",
                    "summary": "Optional: install ClamAV for extra signature coverage.",
                    "command": "sudo apt-get install clamav",
                    "source": "https://docs.clamav.net/",
                }
            )
    return {
        "platform": platform_name,
        "package_managers": package_managers,
        "checks": checks,
        "recommendations": recommendations,
    }


def build_install_check_report() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    for name in ("python3", "osqueryi", "osqueryctl", "yr", "yara", "clamscan"):
        path = shutil.which(name)
        entry: dict[str, Any] = {"name": name, "path": path}
        if path:
            entry["resolved"] = str(Path(path).resolve())
            entry["is_symlink"] = Path(path).is_symlink()
            if name == "osqueryi":
                rc, out, err = run([path, "--json", "select 1 as ok;"], timeout=20)
                entry["smoke_test"] = rc == 0
                entry["smoke_output"] = out[:300]
                entry["smoke_error"] = err[:300]
        checks.append(entry)
    return {"generated_at": now_iso(), "checks": checks}


def render_doctor_report(report: dict[str, Any]) -> str:
    lines = [
        "Security Doctor",
        "=" * 15,
        f"Platform:         {report['platform']}",
        f"Package managers: {', '.join(report['package_managers']) if report['package_managers'] else 'none detected'}",
        "",
        "Checks",
        "------",
    ]
    for tool, path in report["checks"].items():
        status = "installed" if path else "missing"
        lines.append(f"- {tool}: {status}{f' ({path})' if path else ''}")
    if report["recommendations"]:
        lines.extend(["", "Recommended Next Steps", "----------------------"])
        for item in report["recommendations"]:
            lines.append(f"- {item['tool']}: {item['summary']}")
            lines.append(f"  command: {item['command']}")
            lines.append(f"  source: {item['source']}")
    return "\n".join(lines)


def render_install_check_report(report: dict[str, Any]) -> str:
    lines = ["Install Check", "=" * 13, f"Generated: {report['generated_at']}", "", "Checks", "------"]
    for item in report["checks"]:
        if not item.get("path"):
            lines.append(f"- {item['name']}: missing")
            continue
        extra = f" -> {item['resolved']}" if item.get("resolved") else ""
        lines.append(f"- {item['name']}: {item['path']}{extra}")
        if item["name"] == "osqueryi":
            lines.append(f"  smoke: {'ok' if item.get('smoke_test') else 'failed'}")
    return "\n".join(lines)


def do_scan(args: argparse.Namespace) -> int:
    try:
        preset = apply_scan_preset(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    profile = apply_profile_defaults(args)
    findings: list[Finding] = []
    report: dict[str, Any] = {"metadata": build_metadata()}
    report["metadata"]["preset"] = args.preset
    report["metadata"]["preset_description"] = preset.get("description")
    report["metadata"]["profile"] = args.profile
    report["metadata"]["profile_description"] = profile.get("description")
    report["metadata"]["profile_notes"] = profile.get("notes", [])
    report["metadata"]["recommended_scan_paths"] = profile.get("recommended_scan_paths", [])
    report["metadata"]["integrity_paths"] = args.integrity_path
    if sys.platform == "darwin":
        report.update(scan_macos(args, findings))
    elif sys.platform.startswith("linux"):
        report.update(scan_linux(args, findings))
    else:
        print(f"Unsupported platform: {sys.platform}", file=sys.stderr)
        return 2

    report["clamav"] = scan_optional_clamav(findings, args.scan_path)
    report["signatures"] = scan_optional_signatures(
        findings,
        args.yara_rules,
        args.scan_path,
        requested_engine=args.signature_engine,
    )
    report["osquery"] = scan_optional_osquery(
        findings,
        mode=args.osquery,
        timeout=args.osquery_timeout,
        pack_path=args.osquery_pack,
    )
    engine, _ = detect_signature_engine(args.signature_engine)
    report["metadata"]["signature_engine"] = engine or ("disabled" if args.signature_engine == "off" else None)
    report["metadata"]["osquery_status"] = (
        "enabled" if report["osquery"].get("enabled") else report["osquery"].get("reason")
    )
    if args.integrity == "off":
        report["integrity"] = {"enabled": False, "reason": "disabled_by_flag"}
    else:
        report["integrity"] = scan_integrity_paths(findings, args.integrity_path, args.integrity_max_files)
    report["metadata"]["integrity_status"] = (
        "enabled" if args.integrity != "off" and args.integrity_path else "disabled"
    )

    allowlist = load_allowlist(args.allowlist)
    active_findings, suppressed = apply_allowlist(findings, allowlist)
    report["allowlist"] = {"path": args.allowlist, "rules": allowlist}
    report["findings"] = [asdict(finding) for finding in active_findings]
    report["suppressed_findings"] = suppressed
    report["summary"] = summarize(report["findings"])
    report["suppressed_summary"] = summarize(suppressed)
    if args.baseline:
        baseline_report = json.loads(Path(args.baseline).expanduser().read_text())
        report["baseline_diff"] = build_diff(baseline_report, report)

    print(render_scan_report(report, report_format=args.report_format))
    if args.json_out:
        json_payload = report if args.json_detail == "full" else build_compact_report(report)
        write_json(json_payload, args.json_out, args.pretty_json)
        print(f"\nJSON report written to {Path(args.json_out).expanduser()} ({args.json_detail})")
    if args.baseline_out:
        write_json(report, args.baseline_out, args.pretty_json)
        print(f"Baseline/current report written to {Path(args.baseline_out).expanduser()}")

    if args.fail_on == "never":
        return 0
    if args.fail_on == "medium" and (report["summary"].get("high", 0) or report["summary"].get("medium", 0)):
        return 1
    if args.fail_on == "high" and report["summary"].get("high", 0):
        return 1
    return 0


def do_diff(args: argparse.Namespace) -> int:
    old_report = json.loads(Path(args.old_report).expanduser().read_text())
    new_report = json.loads(Path(args.new_report).expanduser().read_text())
    diff = build_diff(old_report, new_report)
    print(render_diff_report(diff))
    if args.json_out:
        write_json(diff, args.json_out, args.pretty_json)
        print(f"\nJSON diff written to {Path(args.json_out).expanduser()}")
    return 0


def do_remediation_plan(args: argparse.Namespace) -> int:
    report = json.loads(Path(args.report).expanduser().read_text())
    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    generate_remediation_script(
        report,
        out_path=out_path,
        quarantine_dir=args.quarantine_dir,
        include_low=args.include_low,
    )
    print(f"Remediation plan written to {out_path}")
    return 0


def do_profiles(_: argparse.Namespace) -> int:
    print(render_profiles_report())
    return 0


def do_doctor(_: argparse.Namespace) -> int:
    print(render_doctor_report(build_doctor_report()))
    return 0


def do_install_check(_: argparse.Namespace) -> int:
    print(render_install_check_report(build_install_check_report()))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cross-platform security triage scanner")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Run a local security triage scan")
    scan.add_argument("--json-out", help="Write a JSON report to this file")
    scan.add_argument(
        "--json-detail",
        choices=("compact", "full"),
        default=None,
        help="Choose whether --json-out writes a compact human-readable JSON or the full raw inventory",
    )
    scan.add_argument(
        "--report-format",
        choices=("full", "short"),
        default=None,
        help="Print either the full detailed report or a short at-a-glance summary",
    )
    scan.add_argument("--baseline", help="Optional prior report JSON to compare against inline")
    scan.add_argument("--baseline-out", help="Also write the current report to this path for future baseline comparison")
    scan.add_argument("--pretty-json", action="store_true", help="Pretty-print JSON output")
    scan.add_argument("--allowlist", help="Path to a JSON allowlist file")
    scan.add_argument(
        "--preset",
        choices=sorted(SECURITY_SCAN_PRESETS.keys()),
        default="default",
        help="Simple machine-oriented preset such as `mac` or `linux-live-server`",
    )
    scan.add_argument(
        "--profile",
        choices=sorted(PROFILE_PRESETS.keys()),
        default=None,
        help="Advanced: built-in scan profile tuned for a machine role",
    )
    scan.add_argument("--skip-browser", action="store_true", help="Skip browser extension inventory")
    scan.add_argument("--skip-processes", action="store_true", help="Skip process scan")
    scan.add_argument("--scan-path", action="append", default=[], help="Optional path to include in ClamAV/YARA scans")
    scan.add_argument("--yara-rules", action="append", default=[], help="YARA or YARA-X rule file to run against each --scan-path")
    scan.add_argument(
        "--signature-engine",
        choices=("auto", "yarax", "yara", "off"),
        default="auto",
        help="Preferred rule engine for --yara-rules. `auto` prefers YARA-X (`yr`) when installed.",
    )
    scan.add_argument(
        "--osquery",
        choices=("auto", "on", "off"),
        default="auto",
        help="Enable optional osquery enrichment when `osqueryi` is installed",
    )
    scan.add_argument("--osquery-pack", help="Optional JSON file mapping names to custom osquery SQL queries")
    scan.add_argument("--osquery-timeout", type=int, default=30, help="Timeout in seconds for each osquery query")
    scan.add_argument(
        "--integrity",
        choices=("auto", "on", "off"),
        default="auto",
        help="Collect file-integrity snapshots for profile-selected or explicit integrity paths",
    )
    scan.add_argument(
        "--integrity-path",
        action="append",
        default=[],
        help="File or directory to include in integrity monitoring/baselines",
    )
    scan.add_argument(
        "--integrity-max-files",
        type=int,
        default=800,
        help="Maximum number of files to include in the integrity snapshot",
    )
    scan.add_argument("--include-system-launchd", action="store_true", help="Also scan Apple system launchd directories on macOS")
    scan.add_argument(
        "--fail-on",
        choices=("never", "high", "medium"),
        default="high",
        help="Exit non-zero on the selected severity threshold",
    )
    scan.set_defaults(func=do_scan)

    diff = subparsers.add_parser("diff", help="Compare two scan JSON reports")
    diff.add_argument("old_report", help="Older report JSON")
    diff.add_argument("new_report", help="Newer report JSON")
    diff.add_argument("--json-out", help="Write JSON diff report to this file")
    diff.add_argument("--pretty-json", action="store_true", help="Pretty-print JSON output")
    diff.set_defaults(func=do_diff)

    remediation = subparsers.add_parser("remediation-plan", help="Generate a reversible shell remediation plan from a report")
    remediation.add_argument("report", help="Report JSON generated by scan")
    remediation.add_argument("--out", required=True, help="Path to write the remediation shell script")
    remediation.add_argument(
        "--quarantine-dir",
        default=str(Path("~/triage-quarantine").expanduser()),
        help="Directory where suspicious files should be moved",
    )
    remediation.add_argument("--include-low", action="store_true", help="Also generate actions for low-severity findings")
    remediation.set_defaults(func=do_remediation_plan)

    profiles = subparsers.add_parser("profiles", help="List built-in scan profiles")
    profiles.set_defaults(func=do_profiles)

    doctor = subparsers.add_parser("doctor", help="Check optional dependencies and show install hints")
    doctor.set_defaults(func=do_doctor)

    install_check = subparsers.add_parser("install-check", help="Verify helper binaries and smoke-test osquery")
    install_check.set_defaults(func=do_install_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(argv) if argv is not None else sys.argv[1:]
    if not argv:
        argv = ["scan"]
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        args = parser.parse_args(["scan", *argv])
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
