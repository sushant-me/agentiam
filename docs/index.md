# agentiam

**The deterministic authorization layer for autonomous AI agents.**

`agentiam` gives each agent a short-lived Ed25519 workload token bound to its model, system prompt, audited tool lockfile, human owner, and SPIFFE subject. It enforces monotone delegation and injects upstream secrets only at the network boundary.

The goal is not to make an agent immune to prompt injection. It is to make sure a compromised agent does not inherit a long-lived credential with unlimited scope.

## Start here

1. [Position and comparison](POSITION.md): how it differs from static keys, SPIFFE/SPIRE, macaroons/Biscuit, and guardrails.
2. [Architecture](ARCHITECTURE.md): token schema, verification order, seven delegation invariants, quotas, and audit.
3. [Browser console](DASHBOARD.md): open the local dashboard, mint, delegate, test the boundary, and read the audit trail.
4. [Threat model and security](SECURITY.md): what is enforced, stable denial codes, and the honest limits.
5. [Deployment](DEPLOYMENT.md): hardening, key rotation, containers, backups, and incident response.
6. [Roadmap](ROADMAP.md): compatibility promises and planned HSM/KMS, mTLS, and evaluation work.
7. [Prompt-injection case study](INJECTION_EVAL.md): the same injected MCP tool call, standing credential vs agentiam.

## Quick verify

From a clone of the repository:

```bash
uv sync --all-groups
./scripts/verify.sh
```

The gate runs formatting, lint, strict mypy, 10,317 tests, 100,000 stress checks, 25 attack cases, 15 benign workflows, an audit roundtrip, and package builds.

## What is enforced

| Property | Mechanism |
|----------|-----------|
| Workload identity | Model, prompt, lockfile, owner, and SPIFFE subject are bound into one fingerprint |
| Monotone delegation | Seven invariants: scope subset, TTL ceiling, depth, lineage, owner, lockfile pin, constraints |
| Instant tree revocation | Every token carries its lineage; one SQLite WAL query checks every ancestor |
| Zero standing privilege | The agent never receives the upstream secret; the proxy injects it after verification |
| Response hygiene | Raw, URL, Base64, URL-safe, hex, gzip, and deflate reflections are scrubbed |
| Attribution | Every event is signed, hash-chained, and anchored by a signed head checkpoint |

## Honest limits

The broker trusts its host, signing key, vault, and configuration. It is not an HSM or a kernel boundary. The security tests are author-built, not a proof of universal security. The full statement is in [SECURITY.md](SECURITY.md), and the design choices are in [POSITION.md](POSITION.md).

## Writing

- [Standing privilege is the bug, not the model](posts/standing-privilege-for-agents.md)
- [Monotone delegation in seven small rules](posts/monotone-delegation.md)
- [Secrets at the boundary: inject, then scrub](posts/boundary-proxy-secret-scrubbing.md)

Source: [github.com/sushant-me/agentiam](https://github.com/sushant-me/agentiam). License: MIT.
