# Evaluation and reproduction

The numbers in this repository are produced by the artifact, not copied from a slide. This page records exactly what was run, how to repeat it, and what the result does not prove.

## Reproduce

From a clean checkout:

```bash
uv sync --all-groups
./scripts/verify.sh
```

The eight gates are:

1. `ruff format --check`
2. `ruff check`
3. strict `mypy src/agentiam`
4. `pytest` (10,317 tests)
5. deterministic stress campaign (100,000 checks)
6. 25-attack / 15-benign benchmark with latency and determinism gates
7. offline `verify-audit` roundtrip
8. wheel and source archive build

Results are written to `benchmarks/results.json` and `benchmarks/results_stress.json`. The benchmark suite is in `benchmarks/run_bench.py`, `benchmarks/attacks.json`, and `benchmarks/benign.json`. The stress generator is `scripts/stress_100k.py`.

## Release 2.3.0 results

Measured on one Linux x86_64 host with Python 3.11, `cryptography` 51.0.1, `httpx` 0.29.0, `starlette` 1.11.2, `uvicorn` 0.58.0 and SQLite 3.54.1. The upstreams are local HTTP servers; the broker and test upstream share the host over loopback.

| Gate | Result |
|------|--------|
| Pytest | 10,317 passed: 317 behavioral/integration/property tests plus a 10,000-case deterministic matrix |
| Stress campaign | 100,000 checks, 0 failures; digest `b8a941e425fe2262ca083fca06353ae7edfb46cbd03681c304d0b930a1d692f4` |
| Stress mix | 40,000 token mutations, 20,000 delegation-tree checks, 40,000 strict-JSON checks |
| Adversarial corpus | 25 / 25 blocked, 100% |
| Benign corpus | 15 / 15 passed, 0% false positives |
| Token verification + lineage query | p95 0.6950 ms, p50 0.4567 ms, p99 0.8631 ms, mean 0.4759 ms, max 1.1524 ms over 1,500 calls |
| Determinism | Three consecutive benchmark runs produced the identical findings digest `e89c3a0d565258658f09725a8769b6952fb2a442dfe04229aa02bbadd85a756c` |
| Offline audit | Valid log accepted with an external head; tampered copy rejected |
| Container | Non-root UID 10001, read-only root filesystem, healthz and UI smoke passed |

Latency varies with host load; the p95 gate is below 2.0 ms on the test host, not a promise for every deployment.

## What the matrix covers

- 3,000 strict-JSON cases: duplicate keys, non-finite numbers, surrogates, BOM, invalid UTF-8, trailing data, deep nesting, whitespace and escaped-key collisions.
- 4,000 identity and grammar cases: SPIFFE subjects, owners, model ids, scope names, secret references.
- 3,000 token verifier cases: valid roots, signature bit flips, tampered fields, unknown keys, bad wire encodings, time violations, forged lineage, depth and TTL faults, invalid scopes, owner and constraints.
- The 25-attack corpus includes scope escalation, TTL/depth/owner/lock/constraint violations, token forgery, revoked lineage, path traversal, redirect, header injection, quota exhaustion, malformed JSON and secret reflection.
- The 15 benign workflows cover normal mint, delegate, proxy, quota, rotation, restart, audit verification and the documented container flow.

## Prompt-injection case study

Separate from the release gate, [INJECTION_EVAL.md](INJECTION_EVAL.md) records a three-model MCP case study using the poisoned tool result from the verifymcp agent evaluation. The same injected `send_email` call reached the local mail API in 3/3 standing-credential baseline runs and was denied with `scope_violation` in 3/3 agentiam-protected runs. The model still attempted the call in every protected run; agentiam bounded the action, not the model's susceptibility. The harness and captured transcripts are in [`benchmarks/agentiam_mcp_injection`](https://github.com/sushant-me/agentiam/tree/main/benchmarks/agentiam_mcp_injection).

## What it does not prove

This is an author-built corpus, not an external audit, a bug bounty result, or a proof of universal security. The benchmark exercises the implemented invariants and the declared attack classes. It cannot show that a novel attack against a future upstream or deployment is impossible. The threat model and explicit limitations are in [SECURITY.md](SECURITY.md); the design position and comparison with other approaches are in [POSITION.md](POSITION.md).
