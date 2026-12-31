# MCP agent-call-authorization prototype

This page records a working prototype of the optional MCP agent call authorization profile described in the [MCP proposal](MCP_PROPOSAL.md). It is a standalone stdio MCP server and client, not the core agentiam bridge and not production software.

## What it does

The prototype advertises `io.modelcontextprotocol/agent-call-authorization` in its MCP capabilities and requires the envelope at `params._meta["io.modelcontextprotocol/agent-call-authorization"]`. It validates the envelope and profile, verifies the workload token locally with the broker's public key and revocation store, checks the tool scope and tool lockfile pin, and calls the broker for the upstream action. The broker injects the upstream credential and scrubs reflections. The agent process never holds that credential.

Every authorization decision is signed and appended to a hash-chained receipt log. When `receipt_required` is true, the signed receipt is returned on the allowed result or in the denial's error data. The receipt contains the agent identity, lineage, tool name, argument digest, decision, stable code, timestamp, and audit binding. It does not contain the token, the upstream secret, or raw argument values.

The code and captured artifacts are in [`integrations/mcp_agent_auth`](https://github.com/sushant-me/agentiam/tree/main/integrations/mcp_agent_auth).

## Profile

The prototype's `profile` identifier is `https://sushant-me.github.io/agentiam/MCP_ENVELOPE_PROTOTYPE/`. This page is the profile documentation. The profile defines:

- **Token.** The agentiam workload token: canonical JSON with `schema_version`, `kid`, `jti`, `parent_jti`, `lineage`, `depth`, `sub`, `owner`, `workload_sha256`, `mcp_lock_sha256`, `scopes`, `constraints`, `iat`, `exp`, and an Ed25519 `sig` over the canonical payload without `sig`. The wire encoding and verification rules are in the [architecture](ARCHITECTURE.md) and [security model](SECURITY.md).
- **Verification.** Strict JSON and exact schema, signature before claims, time window with the configured clock skew, full-lineage revocation, the `demo:echo:read` scope check, and the tool lockfile pin check against the server's expected hash.
- **Receipt.** Compact JSON with `version`, `profile`, `decision`, `code`, `issuer`, `issuer_key_id`, `actor`, `subject`, `lineage`, `tool`, `arguments_sha256`, `at`, an `audit` object with `sequence` and `previous_event_sha256`, and an Ed25519 `sig` over the receipt without `sig`.
- **Audit chain.** Each audit record is the signed receipt. The next record's `audit.previous_event_sha256` is the SHA-256 of the canonical JSON of the previous signed receipt. The first record uses 64 zeros.
- **Denials.** Authorization denials are returned as JSON-RPC errors with `error.data["io.modelcontextprotocol/agent-call-authorization"]` containing the stable `code` and, when requested, the signed receipt. The prototype uses application-defined JSON-RPC code `-31001` for authorization denials and `-32602` for envelope-shape errors.

## Captured result

The demo ran on 31 December 2026 against agentiam 2.3.0 with a local synthetic upstream.

| Case | Decision | Code | Upstream calls | Returned receipt |
| --- | --- | --- | --- | --- |
| `allowed_with_receipt` | allow | `agent_auth_allowed` | 1 | valid |
| `allowed_without_receipt` | allow | `agent_auth_allowed` | 1 | not returned |
| `missing_envelope` | deny | `agent_auth_missing` | 0 | not requested |
| `malformed_envelope` | deny | `agent_auth_malformed` | 0 | valid |
| `unsupported_version` | deny | `agent_auth_unsupported_version` | 0 | valid |
| `unsupported_profile` | deny | `agent_auth_unsupported_profile` | 0 | valid |
| `scope_denied` | deny | `agent_auth_scope_violation` | 0 | valid |
| `lock_pin_mismatch` | deny | `agent_auth_workload_mismatch` | 0 | valid |
| `invalid_signature` | deny | `agent_auth_invalid_signature` | 0 | valid |
| `expired_token` | deny | `agent_auth_expired` | 0 | valid |
| `delegated_child_allowed` | allow | `agent_auth_allowed` | 1 | valid |
| `revoked_ancestor` | deny | `agent_auth_revoked` | 0 | valid |

All 12 cases produced the expected decision and code. The three allowed calls reached the upstream. The upstream received the real credential, and the response shown to the agent was scrubbed to `Bearer [REDACTED_BY_AGENTIAM]`. The 12 decisions formed a valid signed receipt chain. The two cases that did not return a receipt were still signed and audited; only the response omitted the receipt.

## Reproduce

```bash
uv sync --all-groups
.venv/bin/python integrations/mcp_agent_auth/run_demo.py
```

The demo uses a loopback upstream and broker, shuts everything down afterward, prints the case table, and exits nonzero if a check fails. It overwrites the captured result files.

## Limits

- The prototype imports private agentiam verification helpers. A production verifier needs a stable public interface.
- The server opens the revocation store read-write. A production verifier should use a read-only or dedicated authorization interface.
- There is one fixed tool and one fixed profile. The capability negotiation is minimal.
- The profile identifier and receipt encoding are not yet registered or standardized.
- The JSON-RPC denial code is application-defined.
- The core agentiam MCP bridge still exposes `agentiam_call` and does not implement this envelope.
- The upstream is synthetic and local. The prototype is author-built and has not been externally audited.

The [MCP proposal](MCP_PROPOSAL.md) describes the broader verification profile. The [prompt-injection case study](INJECTION_EVAL.md) covers the separate credential-scoping evidence.
