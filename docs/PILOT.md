# Fixed-scope security pilot

For teams deploying coding agents or internal tool-using agents with real API credentials.

## The problem we scope

Agents usually hold either a long-lived API key or a human OAuth token. We propose a two-week pilot to move one production workflow behind a deterministic authorization boundary:

- the agent receives a short-lived workload token;
- the token is bound to the model, prompt, tool manifest, human owner, and workload subject;
- the agent can delegate only narrowed tokens;
- the broker injects the upstream secret after authorization and scrubs reflected secrets;
- every allow, deny, mint, delegation, scrub, and revocation is signed and hash-chained.

This is not a compliance audit or a penetration test of your whole environment. It is a controlled implementation of one boundary, with evidence you can inspect.

## Two-week shape

| Day | Work | Output |
|-----|------|--------|
| 1 | Architecture call and threat model | One workflow selected, threat model agreed, secrets and trust boundaries documented |
| 2-4 | Install and configure | Hardened broker on a dedicated host or container, one scope binding, key custody, vault adapter, audit pin |
| 5-7 | Integrate the agent tool layer | The agent or its shell/HTTP tool calls `/proxy/<scope>/<path>` with a workload token; upstream key removed from the agent |
| 8-9 | Attack rehearsal | Run the supplied adversarial cases plus your workflow-specific cases; record denial codes and receipts |
| 10 | Review and handover | Signed audit verification, runbook, key rotation and revocation drill, prioritized gaps |

## Deliverables

- A working deployment for one workflow, with the secret removed from the agent process.
- A policy file mapping one or more scopes to exact origins, methods, paths, and vault references.
- A tested delegation chain and a root-revocation drill.
- A signed audit log verified with an externally pinned head.
- A short written report with what the boundary caught, what it did not, and operational risks.

## What you need to provide

- A named security or platform owner for the pilot.
- One workflow with a non-production credential and an upstream API you are authorized to test.
- A broker host or container with a persistent volume, and a secret store or vault for the upstream credential.
- A scheduled integration owner for the agent or tool layer.

We do not need production credentials or broad network access for the pilot. Use a dedicated least-privilege upstream token and revoke it at the end.

## Success criteria

1. The agent can complete the selected workflow without access to the upstream secret.
2. A child token cannot widen scope, extend TTL, change owner or lock pin, or escape its lineage.
3. Revoking the root denies the live child on the next call.
4. A reflected secret is scrubbed, and the scrub is visible in the audit trail.
5. An independent reviewer can verify the signed log and reproduce the main attacks.

## Honest boundaries

- `agentiam` is a userspace broker. Host root, the signing key, the vault, and operator configuration remain trusted.
- Response scrubbing is defense in depth, not a guarantee against an out-of-band exfiltration channel.
- The current reference uses Ed25519 and a single audit writer. HSM/KMS signing and an mTLS reference deployment are roadmap items, not hidden features.
- The evaluation corpus is author-built. The pilot is intended to produce real deployment feedback, not a security certification.

## Contact

Open an issue at [github.com/sushant-me/agentiam/issues](https://github.com/sushant-me/agentiam/issues) with the subject "pilot" and the workflow shape. Do not include credentials or production data in the issue.
