# Changelog

## 2.0.0 (2026-12-25)

- Initial public reference implementation of the agentiam v2.0 engineering blueprint.
- Added strict JSON/YAML parsers, SPIFFE workload identity, canonical Ed25519 delegation tokens, all seven attenuation invariants, and workload fingerprinting.
- Added SQLite WAL revocation store with full-lineage checks, fail-closed error handling, and durable hierarchical `max_requests` quotas.
- Added the Starlette zero-standing-privilege boundary proxy with header hygiene, SSRF/path normalization, redirect blocking, bounded body/response handling, JIT credential injection, and four-form response scrubbing.
- Added Ed25519-signed, hash-chained audit JSONL, signed atomic head checkpoints, rollback/failed-writer handling, startup verification, and offline `verify-audit`.
- Added `keygen`, `serve`, `mint`, `delegate`, `revoke`, and `verify-audit` CLI commands plus authenticated HTTP control endpoints.
- Added 10,312-test suite (312 behavioral/integration/property tests plus a 10,000-case deterministic verification matrix), 25-attack/15-benign benchmark with latency and determinism gates, 100,000-check deterministic stress campaign, release gate, and terminal demo.
- Added IEEE-format research paper, architecture/threat-model/deployment/compliance documentation.
