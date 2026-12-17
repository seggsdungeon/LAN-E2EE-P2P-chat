#!/usr/bin/env bash
# Update LAN-Whisper from git and start the TUI.
# Usage: ./run.sh [name] [tui.py options]     (name defaults to the Windows/Unix user name)
# Override the branch with: BRANCH=main ./run.sh
set -euo pipefail

BRANCH="${BRANCH:-claude/charming-dijkstra-rdjii2}"
cd "$(dirname "$0")"

# python3 on Linux/macOS, python on Windows (Git Bash)
PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || { echo "Python not found in PATH" >&2; exit 1; }

echo "== Updating ($BRANCH) =="
git fetch origin "$BRANCH"
git checkout "$BRANCH"
git pull --ff-only origin "$BRANCH"

echo "== Checking dependencies =="
"$PY" -m pip install -q --disable-pip-version-check textual pynacl

NAME="${1:-${USERNAME:-${USER:-chat}}}"
[ $# -gt 0 ] && shift
echo "== Starting as $NAME =="
exec "$PY" tui.py "$NAME" "$@"
