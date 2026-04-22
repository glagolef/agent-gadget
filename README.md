# Security And Hygiene Tools

This folder now has two reusable tools:

- `security_triage.py`: cross-platform security triage for macOS and Linux
- `workspace_hygiene.py`: duplicate/clutter scan, cleanup plan generation, and reversible plan apply
- `security_tools.sh`: simple shell entrypoint for the common commands

## Quick Commands

Run these from this directory:

```bash
sh security_tools.sh help
sh security_tools.sh profiles
sh security_tools.sh doctor
sh security_tools.sh install-check
sh security_tools.sh security-scan --preset mac
sh security_tools.sh security-scan --preset linux-live-server
sh security_tools.sh security-scan --preset cardano-live-server
sh security_tools.sh security-scan --report-format short
sh security_tools.sh security-scan --pretty-json --json-out ~/tmp/security-report.json
sh security_tools.sh security-scan --json-detail full --pretty-json --json-out ~/tmp/security-report-raw.json
sh security_tools.sh security-scan --profile linux-server --integrity-path /etc/ssh --integrity-path /etc/systemd/system --json-out ~/tmp/linux-security.json
sh security_tools.sh security-scan --profile mac-laptop --baseline ~/tmp/security-report.json --baseline-out ~/tmp/security-report-new.json
sh security_tools.sh security-scan --profile cardano-online --baseline ~/tmp/cardano-security.json --baseline-out ~/tmp/cardano-security-new.json
sh security_tools.sh security-diff ~/tmp/security-old.json ~/tmp/security-report.json
sh security_tools.sh remediation-plan ~/tmp/security-report.json --out ~/tmp/security-remediation.sh
sh security_tools.sh hygiene-scan . --json-out ~/tmp/workspace-hygiene-plan.json
sh security_tools.sh hygiene-scan ~/ --preset mac --json-out ~/tmp/workspace-hygiene-plan.json
sh security_tools.sh hygiene-scan /srv --preset linux-live-server --json-out ~/tmp/server-hygiene-plan.json
sh security_tools.sh hygiene-apply ~/tmp/workspace-hygiene-plan.json --dry-run
sh security_tools.sh hygiene-apply ~/tmp/workspace-hygiene-plan.json --review-dir ~/workspace-hygiene-review
```

## Security Triage

The security scanner is a heuristic local triage tool, not a full signature antivirus engine.

It helps surface things that deserve review:

- macOS `LaunchAgents` and `LaunchDaemons`
- Linux `systemd`, init, and `ld.so.preload`
- Linux SSH, sudoers, and `fail2ban` posture
- suspicious shell startup hooks
- cron persistence
- macOS TCC permissions relevant to accessibility, input monitoring, and full disk access
- browser extensions with broad permissions
- running processes from suspicious paths
- safe file-integrity snapshots for sensitive config/script paths
- optional `osqueryi` enrichment for process, network, and startup inventory
- optional ClamAV and YARA or YARA-X checks for specific scan paths
- built-in machine-role profiles for Macs, Linux servers, and Cardano-oriented hosts
- baseline diffing and reversible remediation plan generation
- small built-in allowlist tuning for obvious platform noise, plus your own allowlist on top

List built-in profiles:

```bash
sh security_tools.sh profiles
```

Check optional dependencies and install hints:

```bash
sh security_tools.sh doctor
```

Verify linked helper tools and smoke-test `osqueryi`:

```bash
sh security_tools.sh install-check
```

Run a scan:

```bash
sh security_tools.sh security-scan --pretty-json --json-out ~/tmp/security-report.json
```

Use the simple Mac preset:

```bash
sh security_tools.sh security-scan --preset mac
```

Use the simple live Linux server preset:

```bash
sh security_tools.sh security-scan --preset linux-live-server
```

Use the simple Cardano relay / block-producer preset:

```bash
sh security_tools.sh security-scan --preset cardano-live-server
```

By default, `--json-out` now writes a compact human-readable JSON summary rather than the full raw inventory.
If you want the raw inventory for deeper diffing or troubleshooting, ask for it explicitly:

```bash
sh security_tools.sh security-scan --json-detail full --pretty-json --json-out ~/tmp/security-report-raw.json
```

Run a short at-a-glance scan summary:

```bash
sh security_tools.sh security-scan --report-format short
```

Run a profiled scan with baseline compare:

```bash
sh security_tools.sh security-scan --profile cardano-online --baseline ~/tmp/security-report.json --baseline-out ~/tmp/security-report-new.json
```

Run a Linux-focused scan with explicit integrity coverage for SSH and systemd:

```bash
sh security_tools.sh security-scan --profile linux-server --integrity-path /etc/ssh --integrity-path /etc/systemd/system --json-out ~/tmp/linux-security.json
```

For Linux relay / block-producer hosts, the `cardano-online` profile now also adds:

- firewall posture checks
- SSH and sudoers hardening review
- `fail2ban` presence/status review
- auth and recent login review
- suspicious shell-history review
- read-only permission checks on likely Cardano paths
- integrity snapshots of likely config/script paths for better baseline drift detection
- an osquery pack at `query-packs/cardano_online_osquery_pack.json`

Compare reports:

```bash
sh security_tools.sh security-diff ~/tmp/security-report-old.json ~/tmp/security-report.json
```

Generate a remediation script:

```bash
sh security_tools.sh remediation-plan ~/tmp/security-report.json --out ~/tmp/security-remediation.sh
```

Example allowlist:

`allowlist.example.json`

## Workspace Hygiene

The hygiene tool scans for:

- exact duplicate files
- junk files like `.DS_Store`
- empty directories
- cluttered directories with many loose files
- messy names like `copy`, `backup`, `final-final`, or `(1)`
- stale large files based on age and size thresholds

Generate a cleanup plan:

```bash
sh security_tools.sh hygiene-scan . --json-out ~/tmp/workspace-hygiene-plan.json
```

Use the simple Mac preset:

```bash
sh security_tools.sh hygiene-scan ~/ --preset mac --json-out ~/tmp/workspace-hygiene-plan.json
```

Use the conservative live Linux server preset:

```bash
sh security_tools.sh hygiene-scan /srv --preset linux-live-server --json-out ~/tmp/server-hygiene-plan.json
```

Dry-run the plan:

```bash
sh security_tools.sh hygiene-apply ~/tmp/workspace-hygiene-plan.json --dry-run
```

Apply it reversibly by moving files into a review folder:

```bash
sh security_tools.sh hygiene-apply ~/tmp/workspace-hygiene-plan.json --review-dir ~/workspace-hygiene-review
```

## Notes

- Some macOS databases and app paths may require Full Disk Access for complete coverage.
- Heuristic findings include false positives; review before removing anything.
- The cleanup workflow is designed to be reversible first: duplicate and junk actions move files to a review folder instead of deleting them.
- Stale large files are suggestions only by default; the generated plan does not auto-move them.
- `--preset mac` lowers the stale-file threshold for workstation-style cleanup, while `--preset linux-live-server` is more conservative and skips common runtime/state directories.
