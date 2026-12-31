# MCP agent-call-authorization prototype

This directory is a standalone reference prototype of the optional agent call authorization profile described in [docs/MCP_PROPOSAL.md](../../docs/MCP_PROPOSAL.md). It demonstrates the envelope, capability advertisement, local token verification, scope and tool-lock enforcement, stable denial codes, and signed decision receipts.

It is a prototype, not production software and not a stable public API. The core agentiam MCP bridge still exposes the single `agentiam_call` tool. This adapter is separate.

## What it does

- `server.py` is a stdio MCP server with one tool, `echo`. It advertises `io.modelcontextprotocol/agent-call-authorization` in its `extensions` capability with a profile list and receipt support.
- `client.py` is a minimal stdio MCP client for the demo.
- `verify.py` verifies the workload token locally with the broker's public key and revocation store. It reuses agentiam's token, schema, lifetime, and full-lineage revocation checks.
- The server requires `params._meta["io.modelcontextprotocol/agent-call-authorization"]`, validates the envelope and profile, verifies the token, checks the token's tool scope and tool lockfile pin, then calls the broker proxy. The broker injects the upstream credential and scrubs reflections. The tool process never holds the upstream secret.
- Every authorization decision is signed and appended to a hash-chained receipt log. The signed receipt is returned to the client when `receipt_required` is true. The receipt does not contain the token, the upstream secret, or raw argument values; it contains an argument digest, the lineage, and the audit binding.
- The prototype uses an application-defined JSON-RPC error code, `-31001`, for authorization denials. Envelope-shape errors use `-32602`. The SEP draft leaves the JSON-RPC code mapping to future standardization.

The profile identifier is `https://sushant-me.github.io/agentiam/MCP_ENVELOPE_PROTOTYPE/`. The [public prototype page](https://sushant-me.github.io/agentiam/MCP_ENVELOPE_PROTOTYPE/) documents the token and receipt encodings for this prototype.

## Captured run

The demo was captured on 31 December 2026 against agentiam 2.3.0 with a local synthetic upstream. It exercised 12 cases.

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

All 12 cases produced the expected decision and code. The three allowed calls reached the upstream, the upstream received the real credential, and the response shown to the agent was scrubbed to `Bearer [REDACTED_BY_AGENTIAM]`. The 12 decisions formed a valid signed receipt chain. For the two cases that did not request a receipt, the decision was still signed and audited; only the response omitted it.

The captured artifacts are:

- `results.json`: the case summary and audit-chain result.
- `results.audit.jsonl`: the 12 signed audit records.
- `results.receipt_public_key.txt`: the receipt verification key for this captured run.

The receipt key is generated per run, so a new run will overwrite these files with a new key and new signed records.

## Reproduce

No external network or third-party service is used. The demo starts a loopback upstream, a local broker, and the stdio MCP server, then shuts them down.

```bash
uv sync --all-groups
.venv/bin/python integrations/mcp_agent_auth/run_demo.py
```

The command prints the case table and exits nonzero if any check fails. It overwrites the captured result files in this directory.

## Limits

- This is a prototype. It imports private agentiam verification helpers and expects the broker's public key and revocation store to be available.
- The server opens the revocation store read-write. A production verifier should use a read-only or dedicated authorization interface.
- There is one fixed tool and one fixed profile. The capability negotiation is minimal.
- `profile` is a URI that identifies the token and receipt profile. The profile and receipt encoding are not yet registered or standardized.
- The prototype uses an application-defined JSON-RPC error code and does not implement the complete SEP testing plan.
- The receipt uses a compact JSON profile with Ed25519 signatures and a hash chain. It is not a finalized interoperability format.
- The core agentiam MCP bridge does not implement this envelope.
- This is an author-built prototype with a synthetic local upstream, not an external audit.

The draft proposal and its limits are in [docs/MCP_PROPOSAL.md](../../docs/MCP_PROPOSAL.md) and [docs/INJECTION_EVAL.md](../../docs/INJECTION_EVAL.md).
