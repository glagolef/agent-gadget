#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON_BIN=${PYTHON_BIN:-python3}

usage() {
  cat <<'EOF'
Security tools

Usage:
  sh security_tools.sh help
  sh security_tools.sh security-scan [args...]
  sh security_tools.sh security-diff <old.json> <new.json> [args...]
  sh security_tools.sh remediation-plan <report.json> [args...]
  sh security_tools.sh profiles
  sh security_tools.sh doctor
  sh security_tools.sh install-check
  sh security_tools.sh hygiene-scan <path...> [args...]
  sh security_tools.sh hygiene-apply <plan.json> [args...]
  sh security_tools.sh mac-scan [args...]

Short examples:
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
  sh security_tools.sh security-scan --profile cardano-online --baseline ~/tmp/security-report.json --baseline-out ~/tmp/security-report-new.json
  sh security_tools.sh security-diff ~/tmp/security-old.json ~/tmp/security-report.json
  sh security_tools.sh remediation-plan ~/tmp/security-report.json --out ~/tmp/security-remediation.sh
  sh security_tools.sh hygiene-scan . --json-out ~/tmp/workspace-hygiene-plan.json
  sh security_tools.sh hygiene-scan ~/ --preset mac --json-out ~/tmp/workspace-hygiene-plan.json
  sh security_tools.sh hygiene-scan /srv --preset linux-live-server --json-out ~/tmp/server-hygiene-plan.json
  sh security_tools.sh hygiene-apply ~/tmp/workspace-hygiene-plan.json --dry-run
EOF
}

command_name=${1:-help}
if [ $# -gt 0 ]; then
  shift
fi

case "$command_name" in
  help|-h|--help)
    usage
    ;;
  security-scan)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" scan "$@"
    ;;
  security-diff)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" diff "$@"
    ;;
  remediation-plan)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" remediation-plan "$@"
    ;;
  profiles)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" profiles "$@"
    ;;
  doctor)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" doctor "$@"
    ;;
  install-check)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/security_triage.py" install-check "$@"
    ;;
  hygiene-scan)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/workspace_hygiene.py" scan "$@"
    ;;
  hygiene-apply)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/workspace_hygiene.py" apply "$@"
    ;;
  mac-scan)
    exec "$PYTHON_BIN" "$SCRIPT_DIR/macos_security_triage.py" "$@"
    ;;
  *)
    echo "Unknown command: $command_name" >&2
    echo >&2
    usage >&2
    exit 2
    ;;
esac
