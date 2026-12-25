#!/usr/bin/env bash
# 60-second terminal demo: mint -> delegate -> hijack -> scrub -> kill.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="$(command -v python3)"
fi

exec "$PY" scripts/demo.py "$@"
