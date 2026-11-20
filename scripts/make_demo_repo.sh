#!/usr/bin/env bash
# Create ./demo-repo with planted FAKE secrets for the LeakLens demo.
# Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
#
#   - some secrets are still in HEAD          -> must be labeled ACTIVE
#   - some were added then deleted            -> must be labeled ARCHIVED
#   - one exists only on an unmerged branch   -> ARCHIVED (found thanks to --all)
#   - template placeholders + a leaklens:ignore line -> must NOT be flagged
#
# Secrets are generated at runtime by leaklens/fakes.py (seeded RNG, split
# prefixes), so neither this script nor the package contains a literal secret
# and GitHub push protection never blocks a push of this repository.
#
# Usage: scripts/make_demo_repo.sh [DEST] (default ./demo-repo; rebuilds if present)
set -euo pipefail

DEST="${1:-./demo-repo}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v git >/dev/null 2>&1; then
  echo "error: git is required" >&2
  exit 2
fi

PY="${PYTHON:-}"
if [[ -z "$PY" ]]; then
  for candidate in "$ROOT/.venv/bin/python" "$ROOT/.venv/Scripts/python.exe" python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 || [[ -x "$candidate" ]]; then
      PY="$candidate"
      break
    fi
  done
fi
if [[ -z "$PY" ]]; then
  echo "error: Python 3.11+ not found (set PYTHON=/path/to/python)" >&2
  exit 2
fi

PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m leaklens.demo "$DEST" --force
