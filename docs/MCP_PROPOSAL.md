# Proposal: deterministic call authorization for MCP

Status: **draft for discussion**, not an accepted MCP specification change.

Note: the envelope key follows the MCP `_meta` prefix rules. Earlier discussion comments referred to `params._meta.agent_auth`; this draft now uses the prefixed extension identifier as the key and adds a `profile` field that names the verification profile.

Related discussions:

- [#2404 Agent Identity and Delegation for MCP Tool Calls](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/2404)
- [#2498 Permission Specification for MCP Tool Calls](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/2498)
- [#804 Gateway-Based Authorization Model](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/804)

## Problem

MCP has a useful authorization story for the human-to-server relationship. It does not yet standardize what happens when Agent A delegates work to Agent B, when Agent B calls `tools/call`, and when the server or a local gateway must decide whether the call is allowed.

Three properties are missing from an ad hoc API-key or OAuth-header approach:

1. **Workload attribution.** A server can see a token that belongs to a human or client, but not which model, prompt, tool bundle, and sub-agent produced this specific call.
2. **Monotone delegation.** A sub-agent should be able to receive a smaller capability, not a copy of its parent's credential.
3. **Immediate lineage revocation and a verifiable decision.** Revoking a parent should deny every descendant on the next call, and the decision should be independently checkable later.

[#2404](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/2404) already proposes self-contained delegation proofs in `params._meta`. This proposal is narrower and complementary: define a **fail-closed verification profile** for a call authorization envelope, including revocation and decision receipts, without requiring one token implementation.

## Proposed optional envelope

Add an optional, transport-agnostic `params._meta["io.modelcontextprotocol/agent-call-authorization"]` object. Servers and gateways may ignore it, accept it, or require it. A server that requires it must reject a call when the envelope is missing, malformed, expired, or revoked.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "search_notes",
    "arguments": {"query": "Q4 sales"},
    "_meta": {
      "io.modelcontextprotocol/agent-call-authorization": {
        "version": 1,
        "profile": "https://example.org/agent-auth/ed25519-v1",
        "token": "<opaque, implementation-defined workload token>",
        "receipt_required": true
      }
    }
  }
}
```

The `profile` value names the verification profile that defines the token and receipt formats. The token itself stays opaque to MCP, and a server that does not support the named profile must reject the call rather than guess.

The token format is deliberately out of scope. A profile defines how a verifier checks it. For a candidate profile:

- **Canonical encoding.** The signed payload is canonical JSON. Duplicate keys, non-finite numbers, lone surrogates, BOM, invalid UTF-8, trailing data, and excessive nesting are rejected before signature verification.
- **Exact schema.** The profile names the fields that are signed. Unknown fields fail closed. An implementation may add fields only through a version bump.
- **Signature before semantics.** Verify the signature and trusted key id before evaluating scope, time, or revocation. Never use an unverified claim to select a key or a policy.
- **Bound workload identity.** At minimum: agent subject, human or service owner, model id, system prompt hash, tool manifest or lockfile hash, and the issuer's signing identity.
- **Monotone delegation.** A child's scope set is a subset of its parent's, its expiry is no later, its depth and full lineage are explicit, its owner and tool pin are unchanged, and obligations can only narrow.
- **Time window and skew.** Reject calls outside `iat` and `exp`, with a small documented skew.
- **Lineage revocation.** The verifier checks every `jti` in the token lineage against a durable revocation source in one query. A store error denies the call.
- **Call target.** The verifier binds the token to the requested server, tool name, and arguments according to an operator-owned policy. Identity alone is not authorization.
- **Secret isolation.** The verifier never returns a long-lived upstream credential to the caller. A gateway may inject a secret into one outbound request after the decision, and must scrub reflections from the result.
- **Decision receipt.** When `receipt_required` is true, the verifier returns a signed, hash-chained record of the decision (actor, subject, lineage, tool, arguments hash, verdict, code). A receipt must not contain a secret.

## Verification order

The order is part of the profile because it prevents confused-deputy and signing-oracle mistakes:

1. Reject malformed JSON and non-canonical encoding.
2. Resolve the trusted key from the envelope's key id.
3. Verify the signature over the canonical signed payload.
4. Validate the exact schema, types, time window, scopes, constraints, and lineage.
5. Check full-lineage revocation.
6. Check the tool name, server, and arguments against the local policy.
7. Apply the call or deny it.
8. Append a signed decision receipt before the caller receives a result.

If any step fails, the call must not execute. The error response can include a stable reason code without exposing policy internals or secrets.

## What this is not

- It is not a replacement for the MCP OAuth authorization specification. OAuth says which human or client authorized a server; this envelope describes how a particular agent call is authorized by an agent-aware boundary.
- It does not mandate Ed25519, DID, JWT, or a particular storage engine. An implementation profile can use any signature suite and revocation store that satisfies the rules.
- It is not a proof that a model will resist prompt injection. It limits what a successful injection can do and makes the decision auditable.
- It does not require a central registry. Self-contained lineages work for local and federated deployments; an organization can pin its own trust roots.

## Working implementation and evidence

This proposal is distilled from an agentiam implementation, a related MCP verification proxy, and a local attack lab:

- [agentiam](https://github.com/sushant-me/agentiam): deterministic Ed25519 workload tokens, seven delegation invariants, SQLite WAL full-lineage revocation, a boundary proxy with just-in-time secret injection and response scrubbing, and a signed hash-chained audit log. The [architecture](ARCHITECTURE.md) and [security model](SECURITY.md) document the exact rules. It is not on PyPI yet; install from the [v2.3.0 release](https://github.com/sushant-me/agentiam/releases/tag/v2.3.0).
- [verifymcp](https://github.com/sushant-me/verifymcp): an MCP tool-call boundary that checks strict JSON, taint, rules, and signed receipts.
- [`integrations/mcp_agent_auth`](https://github.com/sushant-me/agentiam/tree/main/integrations/mcp_agent_auth): a stdio MCP server and client prototype that accepts the `_meta` envelope, verifies the workload token locally, enforces the tool scope and lock pin, calls the broker, and returns signed decision receipts.

In a local, synthetic lab (no third-party production MCP server was contacted), a poisoned tool description was denied in OpenCode and DeepSeek Harness, and the MCP receipt chain verified offline. A three-model prompt-injection case study is published with the harness and captured transcripts: the same injected `send_email` call wrote the local mail log in 3/3 standing-credential baseline runs and was denied with `scope_violation` in 3/3 agentiam-protected runs. The models still attempted the call in every protected run; the boundary limited the action, not the model. See [`benchmarks/agentiam_mcp_injection`](https://github.com/sushant-me/agentiam/tree/main/benchmarks/agentiam_mcp_injection) and the [case study](https://sushant-me.github.io/agentiam/INJECTION_EVAL/).

The evaluation is local and author-built. The agentiam gate runs 10,317 tests, 100,000 stress checks, 25 adversarial cases, and 15 benign workflows; current numbers and limitations are in [POSITION.md](POSITION.md) and [SECURITY.md](SECURITY.md). No third-party production MCP server was contacted.

The envelope prototype's captured run exercised 12 cases: allowed with and without a receipt, missing and malformed envelopes, unsupported version and profile, scope denial, lock-pin mismatch, invalid signature, expired token, an allowed delegated child, and a revoked ancestor. All 12 returned the expected decision and code, the three allowed calls reached the upstream with the real credential while the agent response was scrubbed, and the 12 decisions formed a valid signed receipt chain. The code, reproduced results, and limits are in the [MCP envelope prototype](MCP_ENVELOPE_PROTOTYPE.md) page. It is a prototype, not an official-SDK implementation or a full conformance suite.

## Questions for the MCP community

1. Should the call-authorization envelope live in `params._meta`, in an HTTP header, or in both for different transports?
2. Should a decision receipt have a standard minimal schema, or should each implementation define one?
3. What is the right normative requirement for a server that receives a token whose revocation store is unreachable: deny, or accept with a bounded grace window?
4. Should tool-level scopes and argument constraints be part of the token or resolved by the server from a policy document? The working implementation uses operator-owned bindings in the second style.

Feedback on the shape, naming, and failure semantics is welcome. The goal is a small interoperable core that lets multiple implementations prove compatible behavior, not a single vendor's token format.
