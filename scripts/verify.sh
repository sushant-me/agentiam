#!/usr/bin/env bash
# Full release gate for agentiam.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
  export PATH="$ROOT/.venv/bin:$PATH"
else
  PY="$(command -v python3)"
fi

echo "==> [1/8] ruff format --check"
ruff format --check src tests benchmarks scripts

echo "==> [2/8] ruff check"
ruff check src tests benchmarks scripts

echo "==> [3/8] strict mypy"
mypy src/agentiam

echo "==> [4/8] pytest unit, crypto, HTTP, audit, CLI and property tests"
pytest

echo "==> [5/8] 100,000-check deterministic stress campaign"
"$PY" scripts/stress_100k.py --checks 100000 --out benchmarks/results_stress.json

echo "==> [6/8] 25-attack / 15-benign benchmark with latency and determinism gates"
"$PY" benchmarks/run_bench.py --repeats 3 --latency-calls 1500 --out benchmarks/results.json

echo "==> [7/8] offline verify-audit roundtrip (valid accepted, tampered rejected)"
"$PY" scripts/audit_roundtrip.py

echo "==> [8/8] build wheel and sdist"
uv build --out-dir dist --clear --no-create-gitignore

echo "ALL GATES PASSED"

