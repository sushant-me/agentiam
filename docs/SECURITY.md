# agentiam Threat Model and Security Notes

## Scope and support

This document covers `agentiam` v2.0.0. Security reports for this reference implementation can be sent to the author listed in `CITATION.cff`; there is no bug-bounty program attached to this repository. Do not include live credentials, signing keys, or production tokens in a report.

## Adversary model

The adversary controls:

- every AI agent process, its prompts, system prompt content, tool arguments, and spawned sub-agents;
- every outbound HTTP request from an agent to the broker, including token wire strings, method, path, query, headers, and body;
- upstream HTTP response bodies and headers (a compromised or naive upstream may echo the injected credential or contain indirect prompt injection);
- full knowledge of the broker source code and configuration schema.

The adversary does **not** control:

- the broker OS account, its file permissions, or the memory of the broker process;
- the Ed25519 token/audit private keys or the admin secret;
- the vault contents or the operator-authored `broker.yaml` / `scopes.yaml`;
- the SQLite revocation store or audit directory;
- the upstream service itself prior to it receiving a legitimately authorized request.

Out of scope: host root compromise, kernel or hardware side channels, cryptographic breaks in Ed25519/SHA-256, and an upstream that exfiltrates a credential out-of-band after a legitimately authorized call. `agentiam` is a userspace broker, not a hardware HSM.

## Guarantees and where they are enforced

| Guarantee | Enforcement | Primary code |
|-----------|-------------|--------------|
| G1 Zero standing privilege | Agents present only `X-AgentIAM-Token`. The proxy strips client `Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, hop-by-hop headers, `X-AgentIAM-*`, and any client header matching the injection header; it fetches the secret from the vault only after authorization and injects it into the outbound request; response headers and decoded body are scrubbed of raw, URL-encoded, Base64, and hex forms. | `injector.py` `proxy`, `_inspect_request_headers`, `_filter_response_headers`, `_secret_needles`, `scrub_bytes`; `vault.py` |
| G2 Tamper-evident workload identity | Root identity = SHA-256 over canonical `(model_id, prompt hash, lock digest, owner, SPIFFE subject)`. Delegated children recompute the fingerprint with their own model/prompt/subject and inherited owner/lock pin. | `identity.py` `compute_workload_sha256`; `delegation.py` |
| G3 Monotonic delegation | Seven invariants (scope subset, TTL ceiling, depth ceiling, lineage continuity, owner immutability, lock pinning, constraint narrowing) are checked before signing any child. | `delegation.py` `delegate` |
| G4 Cascading revocation | Every token carries its full lineage; verification runs one parameterized SQLite `IN` query across all lineage entries. Revocations persist in SQLite WAL with `synchronous=FULL`. | `revocation.py`; `delegation.py` `verify` |
| G5 Fail-closed parsing/verification | Strict JSON (duplicate keys, non-finite values, lone surrogates, BOM, invalid UTF-8, trailing data, depth >64), strict YAML, strict unpadded base64url, canonical Base64 signatures, ±5 s skew, exact header allow/deny lists, bounded bodies/responses, rejected redirects/encodings, explicit store/audit failure denials. | `strict_json.py`, `config.py`, `delegation.py`, `injector.py`, `revocation.py`, `audit.py` |
| G6 Tamper-evident attribution | Canonical JSONL events, Ed25519 signatures, SHA-256 hash chain, fsync per line, signed atomic `head.json`, rollback on failed head replacement, failed-writer state after failed rollback, startup verification. | `audit.py` |

## Trusted configuration invariants

Operator configuration is trusted, but the loader still validates it to turn typos into startup failures:

- `scopes.yaml` origins must be bare `https://` origins, or `http://` only for loopback hosts; userinfo, paths, queries, fragments, and malformed hosts are rejected.
- `allowed_path_regex` must be anchored with `^` and `$` and compile cleanly; matching uses `fullmatch`.
- `inject_header` cannot be a hop-by-hop/structural header or `X-AgentIAM-*`; `inject_template` must contain exactly one `{secret}` placeholder and printable ASCII only.
- `active_signing_key` and audit key files must be Ed25519, regular, and mode 0600 (no group/world bits); adjacent public keys must match.
- Unknown YAML fields, duplicate YAML keys, aliases, non-string keys, UTF-8 BOM, and oversize config files are rejected.
- A non-loopback bind requires `--allow-public-bind`; the admin secret must exist and be printable ASCII before the broker starts.

## Stable denial codes

`agentiam` returns machine-readable codes in `{"denied": "<code>", "detail": "..."}` and in the `code` field of audit deny events.

| Code | Meaning |
|------|---------|
| `malformed_request` | Invalid request shape/header/path/encoding/body limit, missing/duplicate token header, invalid wire base64url, or invalid admin request shape. |
| `malformed_json` | Strict JSON rejected a token, request body, or duplicate-key/surrogate/non-finite payload. |
| `malformed_token` | Signature-valid token violated the schema/semantic contract (bad lineage, depth, lifetime, scopes, constraints, owner, subject). |
| `invalid_signature` | Unknown `kid`, malformed/truncated signature, or Ed25519 verification failure. Unknown `kid` is intentionally not distinguished from a bad signature. |
| `token_expired` | `iat` beyond `now + skew` (future/clock rollback) or `now` beyond `exp + skew`. |
| `attenuation_violation` | Scope expansion/empty set, TTL beyond parent/ceiling, depth exceeded, owner change, or constraint drop/widening. |
| `lineage_revoked` | Any `jti` in the full lineage has a live tombstone. |
| `revocation_store_error` | SQLite revoked/quota operation failed or store is closed/corrupt; never treated as "not revoked". |
| `scope_violation` | Scope not bound/carried, method/path not allowed, `repo` constraint mismatch, blocked upstream redirect, or token references an unbound scope. |
| `workload_mismatch` | Child `mcp_lock_sha256` differs from parent, or a lockfile is invalid/tampered. |
| `quota_exceeded` | A `max_requests` budget on any ancestor/leaf token is exhausted. |
| `audit_write_error` | Audit append/fsync/head replacement failed; the request is denied and the writer may enter a failed state if rollback also failed. |
| `audit_integrity_error` | Existing audit log failed startup verification or head/events state is inconsistent. |
| `vault_error` | Secret missing/empty/invalid, vault file loose permissions/malformed, or secret cannot be safely injected. |
| `authentication_error` | Missing/wrong control-plane admin credential or unconfigured admin secret. |
| `upstream_error` | Upstream connection/timeout failure. |
| `upstream_response_too_large` | Decoded upstream response exceeded `max_response_bytes`; body withheld. |
| `upstream_encoding_unsupported` | Upstream response used an encoding other than identity/gzip/deflate. |
| `internal_error` | Unexpected failure; no traceback or exception text is returned to the agent. |

## Important security properties to preserve when modifying

1. **Authenticate before semantic decisions.** Signature verification happens before claims validation, scope checks, revocation, or error-oracle behavior. Strict JSON parsing necessarily happens before signature verification to obtain the object.
2. **No upstream socket before audit allow.** Vault lookup and quota consumption happen first; the `INJECT_ALLOW` event is fsynced and the head checkpoint atomically updated before `httpx` builds/sends the upstream request. If audit fails, deny.
3. **Never forward client credentials.** The request header filter removes `Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, hop-by-hop headers, connection-nominated headers, and all `X-AgentIAM-*`. The configured injected header is removed from the forwarded list and added once.
4. **Never follow redirects.** `follow_redirects=False`; any 3xx is denied fail-closed (`scope_violation`) and audited post-injection.
5. **Scrub before release.** Body and headers must be scrubbed as a complete bounded buffer, with `INJECT_SCRUB` audited before the response is returned. A scrub audit failure withholds the response.
6. **Store errors are denies.** Do not catch `RevocationStoreError` and continue; do not confuse "closed/failed DB" with "no revocation".
7. **Audit writer failure state.** After an append/head failure, roll back by truncating to the previous size. If rollback itself fails, mark the writer failed and refuse further appends until restart; startup verification will then decide whether the on-disk log is recoverable.
8. **No unpatched path/header parsing shortcuts.** The raw path must not contain `%`, `#`, backslash, controls, duplicate separators, or dot segments. Headers must be printable ASCII. Do not replace strict parsers with library defaults that accept duplicate keys or NaN.
9. **Key custody.** Never log or return private keys, vault values, admin tokens, or full bearer tokens. Private keys must remain 0600. Token signatures precede any use of token claims.

## Incident response

### Suspected token compromise (single agent)

1. Revoke its `jti` (or an ancestor `jti` for the whole subtree): `agentiam revoke --config ... <jti>`.
2. Confirm denial: a proxy request should return `403 {"denied":"lineage_revoked"}`.
3. Preserve `audit/events.jsonl` and `audit/head.json` before rotating anything; run `agentiam verify-audit ... --expected-head <pinned-hash>`.

### Suspected signing-key compromise

1. Revoke affected root/intermediate `jti`s.
2. Generate a new keypair (`agentiam keygen --out <new-dir> --overwrite` or a fresh directory) and point `active_signing_key` at the new private key.
3. Remove the compromised public key from `verify_public_keys` (if it was there) so tokens it signed stop verifying instantly; keep only uncompromised public keys for in-flight tokens.
4. Rotate upstream vault secrets and the admin secret (`admin_token_ref`) because an attacker with signing-key access may also have had broker-host access.
5. Restart the broker. It will verify the existing audit chain with the supplied historical public keys; if old audit events were signed by the compromised key, archive and pin the log but understand its integrity is suspect. Preserve all artifacts for forensics.

### Suspected audit tampering

1. Do not restart/append to a failing audit directory. `AuditWriter` refuses startup if existing events/head fail verification.
2. Copy `events.jsonl`, `head.json`, and `public_key.pem` to read-only storage.
3. Verify offline with the correct public key(s) and the last externally pinned `--expected-head`. A valid old prefix that does not match the external head indicates rollback.
4. Rotate keys/secrets and investigate host compromise; an attacker with write access to audit files also has host-level access to the broker.

## Explicit limitations and non-goals

- No claim of impossibility to copy or reverse-engineer the design once distributed. Source is MIT-licensed and the paper is intended for publication.
- Root/host compromise, malicious HSM-less side channels, and out-of-band upstream exfiltration are out of scope.
- Scrubbing covers the specified canonical encodings plus URL/Base64 padding/case variants and gzip/deflate decoding. Custom ciphers, steganography, or secrets split across multiple responses are not detected by this layer.
- Constraints are deliberately limited to `repo` and `max_requests`; arbitrary business constraints need additional operator code and tests.
- `FileVault` checks mode and reloads on every request, but does not watch for filesystem access by other processes running as the same user. Run the broker under a dedicated OS user.
- `hashicorp_vault` is not implemented in this bundle; configure `env` or `file` or embed a custom `VaultAdapter`.
- Single-writer audit directory; no distributed locking/multi-replica consensus.
- Author-built benchmark and stress suites verify the modelled invariants and attack classes; they are not a formal proof or an exhaustive real-world exploit corpus.
