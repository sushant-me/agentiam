# Blueprint v2.0 Compliance Matrix

Source of truth: [blueprint-v2.txt](../blueprint-v2.txt) / [blueprint-v2.pdf](../blueprint-v2.pdf). Verdicts describe the implementation in `src/agentiam`, not future work. "Stronger" means the code deliberately adds or tightens a requirement; "partial" means a stated property is not fully covered by this version.

## 1. Problem statement, threat model, guarantees

| Blueprint requirement | Verdict | Evidence / notes |
|-----------------------|---------|------------------|
| G1 zero standing privilege | implemented | `injector.py` strips client credentials, injects only at the boundary after authorization, scrubs response body/headers; `vault.py` keeps secrets out of agent-facing data. |
| G2 tamper-evident workload identity | implemented | `identity.py:compute_workload_sha256`; embedded in root tokens and recomputed for each child. |
| G3 monotonic delegation (7 invariants) | implemented | `delegation.py:delegate` and `constraints_are_narrowing`; 25-case benchmark A01–A05, A25. No lockfile re-attestation path (deliberately stricter). |
| G4 instant cascading tree revocation | implemented | Full lineage in every token (`delegation.py`); one SQLite `IN` query (`revocation.py:is_any_revoked`); CLI/HTTP revoke; benchmark A11–A12. |
| G5 fail-closed verification/parsing | implemented / stronger | `strict_json.py`; strict YAML `config.py`; canonical Base64 signature; ±5s skew; strict headers/paths/body caps; SQLite/audit errors are denials. Adds restrictions on response encodings, redirects, and query characters. |
| G6 tamper-evident attribution | implemented / stronger | `audit.py`: signed JSONL, SHA-256 chain, signed atomic head, rollback, failed-writer state, startup verification, offline CLI. Adds signed heads and `CONTROL_DENY`/`INJECT_SCRUB` event types. |
| Adversary model / out-of-scope | documented | `docs/SECURITY.md` and README match the blueprint; host root compromise and out-of-band exfiltration remain out of scope. |

## 2. Five-stage pipeline

| Stage | Verdict | Evidence |
|-------|---------|----------|
| 1. Workload attestation / mint root | implemented | `POST /v1/mint` (admin) and `agentiam mint`; TTL default 300/hard max 900; SPIFFE validation; validated auditmcp lock pin via CLI; workload hash. |
| 2. Attenuated delegation | implemented | `POST /v1/delegate` (parent token) and `agentiam delegate`; verifies parent, enforces invariants, increments depth, appends jti to lineage. |
| 3. Chain, lineage, scope verification | implemented | `delegation.py:verify` order; `injector.py` scope/method/path/repo checks; SQLite lineage query. |
| 4. JIT credential injection and scrubbing | implemented | `injector.py` + `vault.py`; secret fetched only after validation; four canonical encoding families; gzip/deflate decoded. |
| 5. Signed attribution logging | implemented | Every allow/deny is signed and chained. `INJECT_ALLOW` is written **before** opening the upstream socket. |

## 3. Cryptographic workload identity and keys

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Strict SPIFFE grammar (`spiffe://<trust_domain>/agent/<slug>`) | implemented | `identity.py:SPIFFE_RE`, `validate_spiffe_uri`; rejects wildcard, `..`, percent, uppercase, control, wrong domain. |
| Canonical workload fingerprint (5 fields) | implemented | `identity.py:compute_workload_sha256`; SHA-256 over canonical JSON. |
| Ed25519 key generation with 0600/0644 permissions | implemented / stronger | `identity.py:write_keypair`; keygen also writes a separate audit keypair. |
| Deterministic 16-hex `kid` from raw public key | implemented | `identity.py:kid_from_public_key` (`k_` + first 16 hex of SHA-256 raw key). |
| One active signing key + verify public key set for rotation | implemented / stronger | `broker.yaml` `active_signing_key`, optional `active_kid` verification, `verify_public_keys`; keyring accepts old keys; benchmark B11 verifies old and new tokens across rotation. |
| Startup integrity: private permissions, public/private match, audit chain | implemented | `identity.py` mode checks and `_verify_adjacent_public`; `audit.py:_initialize`; `runtime.py:build_broker_runtime`. |
| Lockfile pin from auditmcp `mcp-lock.json` | implemented with clarified definition | CLI validates auditmcp `tools_digest` and pins exact lockfile bytes (`identity.py:verify_mcp_lock_file`). HTTP API accepts the 64-hex pin from the authenticated admin sponsor and does not receive/re-verify lockfile bytes; the admin credential is the authority for the precomputed pin. |

## 4. Canonical delegation tokens and attenuation

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Canonical UTF-8 JSON token with detached Ed25519 signature; no JWT alg/jku attack surface | implemented | `delegation.py:TOKEN_FIELDS`, `_sign_claims`, `verify_signed_raw`; exact field set; no headers. |
| Wire schema fields | implemented | Exact fields in blueprint plus strict types; `sig` standard padded Base64; wire is unpadded base64url. `jti` is 128-bit random hex (`tok_` + 32 hex), a stronger variant of the 16-hex example. |
| Scope subset | implemented | Bench A01/A02; `delegation.py` checks non-empty and subset. |
| TTL ceiling | implemented | `C.iat >= P.iat`, `C.exp <= P.exp`, `C.exp > now`, `ttl <= max_ttl`; omitted TTL clamped; bench A03. |
| Bounded depth | implemented | `depth + 1 <= max_delegation_depth`; bench A04 and B06 (depth 5). |
| Lineage continuity | implemented | Fresh jti, parent_jti and lineage appended; semantic validation on verify; bench A10 and mutation stress. |
| Owner immutability | implemented | Optional supplied owner must equal parent; bench A05. |
| Lockfile pinning | implemented / stricter | Any child pin mismatch is `workload_mismatch`; no re-attestation override; bench A25. |
| Constraint narrowing | implemented / stronger | Parent keys preserved; `max_requests` may only decrease, `repo` must be equal; child may add known restriction keys; unknown keys rejected. Proxy enforces `repo` and durable hierarchical `max_requests` quotas (extra vs blueprint). |

## 5. Scope grammar and configuration

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Three-part scope grammar | implemented | `config.py:SCOPE_RE`, `validate_scope_name`; each segment 1–32 lowercase chars. |
| `broker.yaml` fields from §5.1 | implemented / stronger | All listed fields plus rotation, scopes file, vault file/ref, admin auth, response cap, timeout. Unknown fields rejected. Relative paths resolve from the config file's directory (documented deviation). |
| `scopes.yaml` origin/method/path/secret/injection binding | implemented / stronger | `config.py:_validate_scope_binding`; https required except loopback; userinfo/path/query/fragment rejected; anchored regex; template/header safety; no hop-by-hop injection. |
| `hashicorp_vault` config option | partial / explicit non-support | `vault_adapter: hashicorp_vault` is rejected with a clear error; `VaultAdapter` protocol is extensible, and `env`/`file` adapters ship. This is documented, not a silent fallback. |

## 6. Revocation

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| SQLite WAL + `synchronous=FULL`, schema/index | implemented / stronger | `revocation.py`; also `quotas` table; tests inspect PRAGMAs and 0600 store mode. |
| Full-lineage parameterized check in O(depth) | implemented | `is_any_revoked` one `IN` query, max 64 jtis. |
| Fail-closed store errors | implemented | Any SQLite error/closed/corrupt store raises `RevocationStoreError` → `revocation_store_error`; tests cover corrupt file and closed connection. |
| Tombstone pruning after `now > expires_at + skew` | implemented | `prune`; boundary tests; quotas pruned with the same rule. |
| Durable restart behavior | implemented | Tests reopen the store and verify revocation survives. |

## 7. ZSP boundary proxy and scrubbing

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Starlette proxy with `X-AgentIAM-Token` and route scheme | implemented | `injector.py:create_app`, `/proxy/{scope}/{upstream_path:path}`. |
| ASCII-only headers, 16 MiB body cap, strict JSON body | implemented | Header byte checks, duplicate-header rejects, streamed cap, strict JSON via `parse_json_deny`. |
| Strip hop-by-hop, Host, Authorization, Proxy-Authorization, Cookie | implemented | `_inspect_request_headers`; tests compare captured upstream headers. Also strips all `X-AgentIAM-*` and `Accept-Encoding`. |
| Path normalization: reject `%2f`, NUL, `..`, confusion | implemented / stricter | Rejects any `%` in path, `#`, backslash, controls, duplicate separators, `.`/`..`; anchored fullmatch. |
| Redirects never followed | implemented / stricter | `follow_redirects=False`; any 3xx is denied fail-closed with `scope_violation` (bench A17). |
| Four-form secret scrubbing in body & headers | implemented / stronger | Raw, URL (quote/quote_plus, both percent-hex cases), standard/URL-safe Base64 (padded/unpadded), lower/upper hex; gzip/deflate decoded first; URL-safe and unpadded variants added. |
| Scrubbing flagged in audit as `secret_reflection_scrubbed` | implemented | `INJECT_SCRUB` event with `body_scrubbed`/`headers_scrubbed`; benchmark result uses the expected code `secret_reflection_scrubbed`. |
| EnvVault, FileVault (0600), VaultAdapter protocol | implemented | `vault.py`; FileVault supports JSON/YAML, reloads per request, rejects loose permissions. |
| HashiCorp Vault adapter | absent (documented) | Extensible protocol only; config value rejected. |

## 8. Tamper-evident audit

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Canonical JSONL with seq, prev hash, lineage, owner, sub, scope, verdict, Ed25519 sig | implemented / stronger | `audit.py:EVENT_FIELDS`; adds method/target/code/detail/kid; exact field validation. |
| Events: MINT, DELEGATE, INJECT_ALLOW, INJECT_DENY, REVOKE | implemented | Plus `INJECT_SCRUB` (required for scrub flag) and `CONTROL_DENY` (control-plane denials). |
| O_APPEND + fsync + atomic head + rollback on head failure | implemented | `AuditWriter.append`; rollback tests; failed-writer state if rollback cannot complete. |
| Signed head with count/seq/head_hash | implemented / stronger | Blueprint asks for atomic fsynced head; implementation signs the head and includes `kid`, `updated_at`, `signature`. |
| Startup audit verification refusal | implemented | `AuditWriter._initialize` calls the offline verifier; refuses tampered/missing/mismatched state. |
| Offline `verify-audit` detects edit/delete/reorder/tail/rollback | implemented | `cli.py:verify-audit`; tests cover all; externally pinned `--expected-head` detects snapshot rollback. |
| Single-writer assumption | documented limitation | Not multi-process safe beyond one broker writer; deployment docs require per-replica audit dirs or central sink. |

## 9. Unified stack integration (Projects 1 + 2 + 3)

| Integration edge | Verdict | Evidence / notes |
|------------------|---------|------------------|
| auditmcp lockfile pinned into workload identity | implemented | `verify_mcp_lock_file` validates auditmcp lock shape/tools_digest; CLI pins exact bytes. |
| agentiam token verified at verifymcp Gate 1 / receipt binding | contract ready, not wired cross-repo | Token wire/schema and lineage are suitable inputs; no verifymcp code was modified in this task. |
| verifymcp lethal-trifecta webhook/CLI → `agentiam revoke <root_jti>` | implemented endpoint/CLI | `agentiam revoke` and `POST /v1/revoke` exist; external verifymcp wiring is an operator integration outside this repo. |

## 10. Repository architecture, CLI, module matrix

| Requirement | Verdict | Evidence / notes |
|-------------|---------|------------------|
| Listed modules (`strict_json`, `identity`, `delegation`, `revocation`, `vault`, `injector`, `audit`, `errors`, `config`, `cli`) | implemented | All present; `runtime.py` added for wiring. |
| CLI `serve | keygen | mint | delegate | revoke | verify-audit` | implemented | `src/agentiam/cli.py`; tests cover each command and exit behavior. |
| `benchmarks/attacks.json` (25), `benign.json` (15), `run_bench.py` | implemented | IDs A01–A25, B01–B15 exactly; gates output `benchmarks/results.json`. |
| `scripts/verify.sh`, `scripts/demo.sh` | implemented | `verify.sh` runs 8 gates incl. stress, benchmark, audit roundtrip, and build; `demo.sh` runs real broker + mock upstream. |
| `tests/` unit, crypto, HTTP, revocation, property | implemented | 10,315 tests: 315 behavioral/integration/property tests plus a 10,000-case deterministic verification matrix; pytest + Hypothesis. |
| `pydantic` in module matrix | deviated: manual strict validators | Manual dataclasses/validators give exact control over duplicate-key, type, union, and canonicalization behavior; no pydantic dependency is used. |
| 0600 keys, 0640 audit JSONL, 0644 public keys | implemented | Tests assert file modes; `keygen` enforces 0600/0644. |

## 11. Ship-gate benchmarks and verification

| Gate | Verdict | Evidence / notes |
|------|---------|------------------|
| 1. ruff format --check / ruff check | implemented | `scripts/verify.sh`; run locally on `src tests benchmarks scripts`. |
| 2. strict mypy `src/agentiam` | implemented | `pyproject.toml` strict config; mypy clean on 12 modules. |
| 3. full pytest incl. randomized property tests | implemented | 10,315 pytest tests: 315 behavioral/integration/property tests plus a 10,000-case deterministic matrix; Hypothesis property tests included. |
| 4. 100,000-check deterministic stress campaign | implemented | `scripts/stress_100k.py`: 40k token mutations + 20k delegation trees + 40k strict JSON checks; digest written to `benchmarks/results_stress.json`. Uses an in-memory audit sink to isolate core checks; audit durability covered separately. |
| 5. two-suite benchmark, 100% block, 0% FP, <2ms p95, deterministic digest | implemented | 25/25 attacks blocked, 15/15 benign pass; p95 ≈0.48 ms (machine-dependent); three-run SHA-256 findings digest identical. |
| 6. offline verify-audit validation | implemented | `scripts/audit_roundtrip.py` invokes the CLI on a valid log and on a tampered copy; optional `--expected-head`. |

## 12. Deployment checklist and limitations

| Blueprint item | Verdict | Evidence / notes |
|----------------|---------|------------------|
| Dedicated broker OS user | documented | `docs/DEPLOYMENT.md` systemd sketch with hardening. |
| Pin external audit head | documented + CLI support | `--expected-head`, deployment runbook; benchmark/tests demonstrate rollback detection. |
| TLS/mTLS externally; loopback default | implemented default + documented | `bind_host` default 127.0.0.1; non-loopback requires `--allow-public-bind`; no bundled reverse proxy. |
| Key-compromise runbook | documented | `docs/SECURITY.md` and `docs/DEPLOYMENT.md` rotation steps. |
| Honest limitations (host, scrubbing, single writer) | documented | README, `docs/SECURITY.md`, and paper limitations sections; no claim of copy-proof DRM. |

## Deliberate deviations summary

1. Config paths resolve relative to the config file's directory rather than the process CWD.
2. `mcp_lock_sha256` is the SHA-256 of the exact validated lockfile bytes, not merely `tools_digest`.
3. Separate audit signing key and signed head checkpoint (stronger than the minimum head pin).
4. Durable hierarchical `max_requests` quotas and `repo` enforcement in the proxy (stronger than metadata-only constraints).
5. `CONTROL_DENY` and `INJECT_SCRUB` audit events added to express all denial/scrub outcomes.
6. Upstream 3xx responses are denied rather than passed through.
7. Any percent-encoding in request paths is rejected, not only `%2f`/`%00`; this is tighter SSRF defense at the cost of APIs that require percent-encoded path segments.
8. `hashicorp_vault` is not bundled; the adapter protocol is exposed and the config value fails closed.
9. No lockfile re-attestation path in delegation.
10. HTTP control endpoints require an admin secret from the vault; CLI control commands rely on OS-level access to the key/config.

## Unimplemented / future work

- Live verifymcp webhook wiring and receipt-schema coupling.
- HashiCorp Vault / cloud KMS adapters (HSM/remote signer).
- Multi-replica audit sink and distributed revocation (current design is one broker writer per state directory).
- HSM-backed signing keys and kernel-level host isolation.
- External corpus evaluation beyond the author-built 25-attack/15-benign suite; formal verification of protocol invariants.
