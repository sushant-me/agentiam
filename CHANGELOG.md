# Changelog

## 2.3.0 (2026-12-31)

- Added runnable agent-side integrations: a shell wrapper, an Ollama tool-calling loop, and a stdio MCP bridge exposing `agentiam_call`.
- Verified a real Codex CLI 0.180.0 MCP session through the bridge: allowed call returned a scrubbed credential, denied scope returned `scope_violation` with no upstream request.
- Added a Codex-focused 27-second filter demo and screenshots to the documentation site.
- Expanded the published source archive to include the `integrations/` examples.
## 2.2.0 (2026-12-31)

- Added the browser console at `/ui`: live trust-domain, scope, key, listener and audit status; a signed audit trail; and forms for mint, delegate, boundary test, revocation and agent connection.
- Added admin-only console APIs (`/v1/ui/status`, `/v1/ui/audit`) with strict same-origin Content Security Policy. Vault secret references and values are never returned.
- Added the position paper (`docs/POSITION.md`), three long-form engineering posts, and a rendered documentation site (MkDocs Material + GitHub Pages workflow).
- Added the product demo video and setup path for OpenCode, Codex, DeepSeek Harness and Ollama.
- Bumped the test suite to 10,317 tests (317 behavioral, integration, cryptographic, CLI and property tests plus the 10,000-case matrix).

## 2.1.0 (2026-12-25)

- Added `agentiam doctor`, a read-only preflight that validates configuration, key custody, audit integrity, SQLite state, bind policy, and vault admin resolution without opening a listener. Output never contains the admin secret.
- Added a pinned, multi-stage container image with non-root UID 10001, a read-only-rootfs default, a healthcheck, and a Compose profile with dropped capabilities and `no-new-privileges`.
- Added a pinned GitHub Actions release gate, Dependabot coverage for Actions, Python dependencies and Docker, CODEOWNERS, and `.editorconfig`.
- Added a tag-driven release workflow and a CI container job that builds and smoke-tests the hardened image.
- Added `py.typed`, CONTRIBUTING, and a roadmap with explicit token/config compatibility promises and non-goals.
- Added `.env.example` and Docker Compose environment guidance; `.env` files and PEM keys are ignored by default.
- Fixed `x-gzip` upstream responses to fail closed rather than passing compressed bodies through without scrubbing.
- Expanded the test suite with token, audit and proxy regression cases.

## 2.0.0 (2026-12-25)

- Initial public reference implementation of the agentiam v2.0 engineering blueprint.
- Added strict JSON/YAML parsers, SPIFFE workload identity, canonical Ed25519 delegation tokens, all seven attenuation invariants, and workload fingerprinting.
- Added SQLite WAL revocation store with full-lineage checks, fail-closed error handling, and durable hierarchical `max_requests` quotas.
- Added the Starlette zero-standing-privilege boundary proxy with header hygiene, SSRF/path normalization, redirect blocking, bounded body/response handling, JIT credential injection, and four-form response scrubbing.
- Added Ed25519-signed, hash-chained audit JSONL, signed atomic head checkpoints, rollback/failed-writer handling, startup verification, and offline `verify-audit`.
- Added `keygen`, `serve`, `mint`, `delegate`, `revoke`, and `verify-audit` CLI commands plus authenticated HTTP control endpoints.
- Added 10,312-test suite (312 behavioral/integration/property tests plus a 10,000-case deterministic verification matrix), 25-attack/15-benign benchmark with latency and determinism gates, 100,000-check deterministic stress campaign, release gate, and terminal demo.
- Added IEEE-format research paper, architecture/threat-model/deployment/compliance documentation.
