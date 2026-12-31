# agentiam Architecture

This document describes the current implementation shipped in `src/agentiam`. The authoritative requirements are in [blueprint-v2.txt](blueprint-v2.txt); the requirement-by-requirement mapping is in [COMPLIANCE.md](COMPLIANCE.md).

## 1. Trust boundary

**Untrusted:** every agent process, prompt and tool argument, sub-agent, the `X-AgentIAM-Token` value presented to the proxy, request headers and bodies, and upstream HTTP response bodies/headers.

**Trusted:** the broker process and its keys, the vault backend, the SQLite store, the audit directory, and operator-authored `broker.yaml` / `scopes.yaml`.

**Out of scope:** root compromise of the broker host, side channels against an external vault, a malicious upstream that exfiltrates a credential out-of-band after a legitimately authorized call, and cryptographic breaks in Ed25519/SHA-256.

The broker can run as a dedicated unprivileged OS user; agents need only the loopback listener and their workload token. Admin credentials and signing keys never leave the broker's vault/key directory.

## 2. Components

| Module | Responsibility |
|--------|----------------|
| `strict_json.py` | Strict JSON parsing and deterministic canonical JSON. Rejects duplicate keys, `NaN`/`Infinity`, lone surrogates, BOM, invalid UTF-8, trailing data, nesting > 64, and non-finite numeric overflow such as `1e999`. |
| `identity.py` | Validates SPIFFE subjects and owners, computes the workload fingerprint, loads/validates Ed25519 keys with POSIX permission checks, derives deterministic `kid`s, validates/pins auditmcp lockfiles. |
| `delegation.py` | Mints canonical tokens, verifies signature before semantics, checks time and revocation, enforces all seven attenuation invariants, registers token quotas. |
| `revocation.py` | SQLite WAL store with `synchronous=FULL`; revocation tombstones, full-lineage `IN` query, durable hierarchical `max_requests` quotas, expiry pruning. Any SQLite error becomes `revocation_store_error`. |
| `vault.py` | `VaultAdapter` runtime-checkable protocol, `EnvVault`, `FileVault` (0600 JSON/YAML, reloaded per request), fail-closed errors that never echo secret values. |
| `injector.py` | Starlette ASGI app: control endpoints, strict request parsing, SSRF/path guards, header hygiene, quota consumption, audit-before-upstream, JIT injection, no redirects, bounded response read, multi-encoding scrubber. |
| `audit.py` | Signed canonical JSONL events, hash chain, signed `head.json`, rollback on head failure, failed-writer state, startup verification, offline verifier. |
| `config.py` | Strict YAML loader, schema and cross-field validation, origin/path regex/method/template safety checks, path resolution relative to the config file. |
| `runtime.py` | Wires config → scopes → keyring → audit key → audit writer → revocation store → vault → admin secret → ASGI app; enforces loopback bind unless explicitly overridden. |
| `cli.py` | `keygen`, `doctor`, `serve`, `mint`, `delegate`, `revoke`, `verify-audit`. |

## 3. Startup integrity

`build_broker_runtime()` performs, in order:

1. Load `broker.yaml` and the referenced `scopes.yaml` with strict YAML and complete schema validation. Unknown fields and ambiguous YAML are rejected.
2. Load the token signing private key and derive its public key and `kid`. Refuse if the key is not a regular Ed25519 key, is group/world-accessible, its sibling `public_key.pem` disagrees, or `active_kid` disagrees.
3. Load every `verify_public_keys` entry into the keyring; reject conflicting material for the same `kid`.
4. Load the audit signing key (a dedicated key if configured, otherwise the active token key).
5. Create `AuditWriter`, which verifies every existing event signature, the hash chain, and the signed head before accepting any new append. A missing `head.json` with an existing log, or events missing with a head present, is refused. For rotated keys, historical public keys must be listed in `verify_public_keys` so old audit events still verify.
6. Open the SQLite store in WAL mode with `synchronous=FULL`, creating the revocation/quota schema.
7. Build the vault adapter and resolve `admin_token_ref`. Missing/admin-unprintable tokens are startup failures. A non-loopback `bind_host` is refused unless `--allow-public-bind` is supplied.

## 4. Workload identity and keys

### 4.1 SPIFFE grammar

`spiffe://<trust_domain>/agent/<slug>` where:

- trust domain exactly matches `broker.yaml`'s `trust_domain` (lowercase ASCII labels);
- slug matches `[a-z0-9][a-z0-9._-]{1,62}`;
- `..`, wildcards, percent-encoding, uppercase, query/fragment characters, and control characters are rejected.

### 4.2 Workload fingerprint

```
workload_sha256 = SHA256(canonical_json({
  "model_id": ...,
  "system_prompt_sha256": <64 lowercase hex>,
  "mcp_lock_sha256": <64 lowercase hex>,
  "owner": <human sponsor email>,
  "sub": <validated SPIFFE URI>
}))
```

`canonical_json` = UTF-8, no BOM, keys sorted by Unicode code point, separators `,` and `:`, non-ASCII emitted literally, no non-finite floats. The root token contains this hash; child tokens recompute it for the child's model, prompt hash, subject, and inherited owner/lock pin.

### 4.3 auditmcp lock pin

`agentiam mint --mcp-lock PATH` strictly parses `mcp-lock.json` and validates the auditmcp schema:

- `lockfile_version == 1`, `digest_algorithm == "sha256"`;
- `tools` entries have unique non-empty names and 64-hex digests;
- `tools_digest == SHA256(canonical_json(sorted name+sha256 entries))`.

The pinned `mcp_lock_sha256` is `SHA256(exact lockfile bytes)`, so any change to the lockfile (including metadata or tool ordering) changes the pin. The HTTP mint API accepts a precomputed hash; the CLI/file path is the recommended operator workflow.

### 4.4 Keys and rotation

- Private keys are PKCS#8 PEM, 0600, regular files, mode checked at load.
- Public keys are SPKI PEM, 0644.
- `kid = "k_" + SHA256(raw Ed25519 public key)[:16]` (16 hex chars).
- `keygen` writes `signing_key.pem`, `public_key.pem`, and separate `audit_signing_key.pem`, `audit_public_key.pem`.
- Rotation: generate a new token keypair; set `active_signing_key` to the new private key; add the old public key path(s) to `verify_public_keys`; restart. In-flight tokens signed by old keys verify while their TTL remains valid; new minted/delegated tokens use the new active `kid`. Audit signatures remain stable because the audit key is separate; audit public-key history can be supplied to `verify-audit` multiple times if the audit key itself is rotated.

## 5. Tokens and verification

### 5.1 Wire schema

The token has exactly these fields (no extension fields):

```json
{
  "schema_version": 1,
  "kid": "k_7d91c4e2a0b85f11",
  "jti": "tok_...",
  "parent_jti": null,
  "lineage": ["tok_..."],
  "depth": 0,
  "sub": "spiffe://corp.local/agent/root",
  "owner": "alice@corp.local",
  "workload_sha256": "<64 hex>",
  "mcp_lock_sha256": "<64 hex>",
  "scopes": ["github:pr:read"],
  "constraints": {"repo": "octo/repo", "max_requests": 20},
  "iat": 1798000000,
  "exp": 1798000300,
  "sig": "<standard padded Base64 Ed25519 signature>"
}
```

`sig` signs `canonical_json` of every field except `sig`. The wire token is `base64url(canonical_json(full token))` with `=` padding removed. Decoding rejects padding, whitespace, non-URL-safe characters, non-canonical re-encodings, >64 KiB wire, >48 KiB JSON, and strict-JSON violations.

### 5.2 Verification order

1. Decode strict base64url and parse strict JSON → `malformed_request` / `malformed_json`.
2. Require `kid` and `sig`; look up the trusted public key; decode a canonical 64-byte signature; verify over canonical payload minus `sig`. Any failure, including unknown `kid`, is `invalid_signature` and reveals no key-oracle distinction.
3. Validate the exact field set and semantics: versions/types, `jti`/lineage shape, depth ≤ `max_delegation_depth`, lineage length = depth+1, unique entries, lineage ends at `jti`, `parent_jti == lineage[-2]` for non-root, SPIFFE/owner grammar, hashes, scopes, constraints, `0 < exp-iat ≤ max_ttl_seconds` → `malformed_token`.
4. Time check with ±`clock_skew_seconds`: `iat > now + skew` or `now > exp + skew` → `token_expired`.
5. Query every `jti` in `lineage` in one parameterized SQLite query; any match → `lineage_revoked`; store error → `revocation_store_error`.

The proxy additionally resolves the target scope binding and checks token scope membership, method allowlist, normalized path regex, `repo` constraint, and (later, before audit) quota availability.

### 5.3 Seven attenuation invariants

When minting child `C` from verified parent `P`:

1. **Scope subset**: `C.scopes` non-empty and `set(C.scopes) ⊆ set(P.scopes)`. Violations: `attenuation_violation`.
2. **TTL ceiling**: `C.iat = max(now, P.iat)`, `C.exp = C.iat + requested_ttl`, `C.exp ≤ P.exp`, `C.exp > now`; explicit `ttl > max_ttl` is `attenuation_violation`; parent with no remaining life is `token_expired`; omitted TTL clamps to `min(default_ttl, remaining)`.
3. **Bounded depth**: `C.depth == P.depth + 1 ≤ max_delegation_depth`, else `attenuation_violation`.
4. **Lineage continuity**: `C.parent_jti == P.jti`, `C.lineage == P.lineage + [C.jti]`, and `C.jti` is freshly random (128-bit hex).
5. **Owner immutability**: `C.owner == P.owner`; a different valid owner is `attenuation_violation`; an invalid owner string is `malformed_request`.
6. **Lockfile pinning**: `C.mcp_lock_sha256 == P.mcp_lock_sha256`. A supplied mismatch is `workload_mismatch`; the current design has no re-attestation path.
7. **Constraint narrowing**: every key in `P.constraints` must be present in `C.constraints` and must be equal or narrower. `max_requests` may only decrease; `repo` must remain equal. Child may add known restriction keys not present in the parent; unknown keys are rejected.

### 5.4 Constraint enforcement

- `repo` (`owner/name`, safe path segments) requires the normalized upstream path to equal `/repos/<repo>` or begin with `/repos/<repo>/`; otherwise `scope_violation`. This is designed for GitHub-style paths; tokens carrying `repo` are unusable against other path schemes.
- `max_requests` (`1..1_000_000`) creates a durable quota row `(jti, limit, used=0, expires_at=token.exp)` at mint/delegation. Before an allowed proxy request opens an upstream socket (after all scope/path checks and vault lookup), the proxy atomically charges every `jti` in the lineage that has a quota row. If any budget is exhausted, nothing is charged and the request returns `quota_exceeded`. This makes parent budgets apply across all descendants and prevents budget multiplication by spawning children.

## 6. Revocation store

```sql
CREATE TABLE revocations (
  jti TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  reason TEXT NOT NULL,
  actor TEXT NOT NULL
);
CREATE INDEX idx_revocations_exp ON revocations(expires_at);
CREATE TABLE quotas (
  jti TEXT PRIMARY KEY,
  limit_count INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);
```

- `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, bounded busy timeout.
- A single connection guarded by an `RLock`; operations fail closed on any `sqlite3.Error` or closed/corrupt database.
- Revocation is an idempotent insert (`ON CONFLICT DO NOTHING`). A CLI/API revocation without an explicit expiry stores a tombstone through `now + max_ttl + clock_skew + 1`, covering every possible descendant lifetime.
- `is_any_revoked(lineage)` issues exactly one parameterized `SELECT ... WHERE jti IN (...) LIMIT 1`; any ancestor tombstone kills the request.
- `prune(now)` removes tombstones and quotas only when `expires_at + clock_skew < now` (strictly), so nothing can be resurrected before its natural expiry window.
- Revocation is persisted, so restarting the broker cannot resurrect a revoked token.

## 7. Boundary proxy pipeline

For `/proxy/<scope>/<upstream-path>`:

1. **Raw header validation** (before token use): non-empty token header names, printable-ASCII values only (0x20–0x7E), no duplicates for `Host`, `X-AgentIAM-Token`, `Content-Length`, `Content-Type`, or `X-AgentIAM-Admin`; exactly one `X-AgentIAM-Token`.
2. **Token verification** as in §5.2 (signature, schema, time, full-lineage revocation).
3. **Scope binding/membership**: the route scope must exist in `scopes.yaml` and be present in the token; otherwise `scope_violation`.
4. **Method**: must be in the binding's exact allowed method list.
5. **Path**: raw path must start `/proxy/`, contain no `%`, `#`, backslash, non-printable/non-ASCII bytes, duplicate separators, or `.`/`..` segments. Decoded upstream path must be non-empty, ≤2048 chars, start `/`, and `fullmatch` the binding's anchored regex. Traversal/encoding ambiguity is `malformed_request`; regex mismatch is `scope_violation`.
6. **Repo constraint** enforcement.
7. **Body**: `Content-Length` must be decimal and ≤ `max_body_bytes`; streamed chunks are capped at the same limit. If media type is `application/json`, the body is parsed with strict JSON (duplicate keys/NaN/surrogates/etc. → `malformed_json`). The original bytes are forwarded unchanged.
8. **Vault lookup**: fetch the binding's secret; template substitution must yield printable ASCII (no CR/LF) before it can be placed in a header.
9. **Quota consumption** (atomic; §5.4).
10. **Audit INJECT_ALLOW**: appended, signed, fsynced, and head-checkpointed before any upstream socket is opened. If this fails, the request is denied with `audit_write_error`.
11. **Upstream request**: built with `httpx.AsyncClient(follow_redirects=False, trust_env=False)`, origin from the scope binding, exact normalized path, ASCII query string only (no `#`/control), `Accept-Encoding: identity`, and headers filtered:
    - strips hop-by-hop headers and any header named in `Connection`;
    - strips `Host`, `Authorization`, `Proxy-Authorization`, `Cookie`, `Content-Length`, `Accept-Encoding`, `Expect`, and every `X-AgentIAM-*` header;
    - drops any client-supplied header whose name equals the configured `inject_header`, then adds the single templated credential header.
12. **Upstream response**: 3xx responses are never followed and are denied fail-closed (`scope_violation`, audited as a post-injection `INJECT_DENY`). Unsupported content encodings (`br`, etc.) are denied (`upstream_encoding_unsupported`); gzip/deflate are decoded by `httpx`. The decoded body is bounded by `max_response_bytes` (`upstream_response_too_large`). Network errors become `upstream_error`.
13. **Scrub**: the secret is converted to raw, percent-encoded (`quote` and `quote_plus`, both percent-hex letter cases), standard/URL-safe Base64 (padded and unpadded), and lowercase/uppercase hex. Longer forms are replaced first with `[REDACTED_BY_AGENTIAM]` in the body and every response header value. If anything matched, an `INJECT_SCRUB` event is appended before the response is released; if that audit append fails, the response is withheld with `audit_write_error`.
14. **Response filtering**: strips hop-by-hop headers, connection-nominated headers, `Content-Length`, `Content-Encoding`, `Set-Cookie`, and `X-AgentIAM-*`; invalid header names/CR/LF/NUL values are dropped; `Content-Length` is recomputed. For `HEAD`, the body is suppressed.

`max_response_bytes` defaults to `max_body_bytes`; both are capped at 64 MiB at config load.

## 8. Audit log and attribution

Events are canonical JSONL, one per line, 0640, in `audit/events.jsonl`. The exact fields are:

`schema_version, seq, timestamp, event, owner, sub, jti, parent_jti, lineage, scope, method, target, verdict, code, detail, prev_event_hash, kid, sig`.

- `seq` starts at 1 and increases by 1.
- `prev_event_hash` is `SHA256(canonical_json(previous event without sig))`, with genesis `"0"*64`.
- `sig` is Ed25519 over `canonical_json(current event without sig)` using the audit key.
- `event` ∈ `{MINT, DELEGATE, REVOKE, INJECT_ALLOW, INJECT_DENY, INJECT_SCRUB, CONTROL_DENY}`; `verdict` ∈ `{ALLOW, DENY}`.
- `target` is `{scheme, host, port, path}` (never the query string), or null.

After fsyncing the event line, the writer atomically replaces `audit/head.json` with a signed checkpoint:

```json
{"schema_version":1,"count":N,"seq":N,"head_hash":"<64 hex>","updated_at":<epoch>,"kid":"k_...","signature":"<base64>"}
```

`head_hash` is the payload hash of the last event (genesis for zero events). If the head replacement fails, the event file is truncated to its previous size and fsynced; if truncation itself fails, the writer enters a permanently failed state and refuses further appends. Startup refuses a log that fails signature/chain/head verification.

`verify-audit events.jsonl --public-key K [--public-key K2 ...] [--expected-head H]` verifies:

- strict UTF-8/JSON per line, terminating newline, no BOM, exact field set and types;
- `seq` and `prev_event_hash` continuity, unique lineage/jti consistency;
- every event signature against a trusted key;
- `head.json` field consistency and its signature;
- optional externally pinned `--expected-head` against the computed head.

An attacker who can rewrite both the log and the head can only produce a previously signed prefix; the external pin is what detects that rollback.

## 9. Control-plane API

All control bodies are strict JSON and require `Content-Type: application/json`.

`POST /v1/mint`: admin auth; fields: `sub, owner, model_id, system_prompt_sha256, mcp_lock_sha256, scopes, constraints?, ttl_seconds?`. Returns `{token, jti, kid, parent_jti, lineage, depth, sub, owner, workload_sha256, mcp_lock_sha256, scopes, constraints, iat, exp}`.

`POST /v1/delegate`: parent token in `X-AgentIAM-Token`; fields: `sub, model_id, system_prompt_sha256, scopes, constraints?, ttl_seconds?, owner?, mcp_lock_sha256?`. Owner/Lock override fields exist so invariant attacks can be tested; defaults inherit parent.

`POST /v1/revoke`: admin auth; fields: `jti, reason?, actor?, expires_at?`; returns `{revoked, jti, expires_at, newly_inserted}`.

All responses use `Cache-Control: no-store`. Denials use `{"denied":"<code>","detail":"..."}` with status 400 (malformed), 401 (admin auth), 403 (authorization/policy), 502 (vault/upstream), or 503 (store/audit/internal).

## 10. Concurrency and performance notes

- File operations and SQLite are synchronous and intentionally small; the broker assumes one process per audit directory. Revocation and quota transactions are serialized by an in-process lock and SQLite WAL.
- The proxy is async; each request creates a short-lived `httpx.AsyncClient` and buffers the bounded upstream response for whole-body scrubbing.
- Verification is dominated by Ed25519 verification, canonical JSON, and one SQLite lineage query. The benchmark gate measures 1,500 verifications after 100 warmups and requires p95 < 2.0 ms.
