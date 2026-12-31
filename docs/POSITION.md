# Position: The Agent Authorization Layer

Autonomous agents need a different authorization story from human users. A human who clicks "approve" has a browser session, a phishing-resistant login, and a recognizable intent. An agent has a system prompt, a tool list, and a model that can be persuaded by data it reads. Giving that agent a long-lived API key, or passing through a human OAuth token, collapses the distinction between "who is acting", "what may this agent do", and "what did a human once consent to".

`agentiam` is a deterministic authorization broker for that boundary. It answers three questions before an upstream request is made:

1. **Who is acting?** A workload identity bound to the model, system prompt, audited tool lockfile, human owner, and SPIFFE subject.
2. **What may it do?** A short-lived, Ed25519-signed token carrying explicit scopes, constraints, an expiry, and a full delegation lineage.
3. **What actually happened?** A signed, hash-chained audit event for every mint, delegation, allow, denial, scrub, and revocation.

The broker is a userspace security boundary. It is not an HSM, a kernel module, or a promise that a compromised host cannot do harm. Within its trust boundary, the rules are deterministic: the same token, policy, clock, and revocation state produce the same verdict.

## Where it sits among existing approaches

| Approach | Attribution | Standing privilege | Delegation | Deterministic authorization | Notes |
|----------|-------------|--------------------|------------|-----------------------------|-------|
| Static API keys / inherited OAuth | Human or service key only | Yes, for the credential lifetime | Copied wholesale | Not applicable | Simple, but a leaked key is a long-lived insider |
| SPIFFE/SPIRE | Workload identity from the platform | Partial; depends on the issued credential | Infrastructure certificates, not agent scopes | Yes | Mature, operationally heavy, no agent-specific delegation model |
| Macaroons / Biscuit | Bearer capability | Attenuable, but the agent holds the bearer | Manual attenuation chains | Yes | Strong primitives, no agent semantics, policy, or credential injection by default |
| LLM guardrails / prompt filters | None at the credential layer | The underlying credential still stands | None | No, probabilistic | Useful defense in depth; not an authorization boundary |
| **agentiam** | Model, prompt, lockfile, owner, and SPIFFE subject | Zero: the agent never receives the upstream secret | Monotone, seven invariants, full-lineage revocation | Yes | A broker between agents and APIs; needs a protected host and a real vault |

The comparison is about the layer each tool operates at, not a claim that the others are useless. A production deployment should combine several: platform workload identity for the broker host, a secrets manager or HSM for the real secret, mTLS at the edge, and this broker for agent-scoped authorization.

## Why the boundary is different

A prompt-injected agent already controls its own process. Any credential that process can read is available to the attacker. That is why `agentiam` does not try to make the agent trustworthy:

- **No long-lived upstream credential enters the agent process.** The proxy reads the secret from its vault after verification, injects it into one outbound request, and removes reflections from the response.
- **Delegation is monotone.** A child token cannot gain a scope, extend an expiry, change the owner, change the lockfile pin, skip a lineage entry, or loosen a constraint.
- **Revocation is upward-closing.** Revoking any `jti` in a lineage denies every descendant on the next request.
- **The boundary fails closed.** Ambiguous JSON, YAML, paths, headers, encodings, store errors, and audit errors deny rather than guess.
- **Every decision is attributable.** The audit chain records the acting workload, owner, lineage, and outcome without recording the secret.

What this does not solve is stated plainly in the [security documentation](SECURITY.md) and the [roadmap](ROADMAP.md): root on the broker host, a stolen signing key, a malicious vault, or an upstream that leaks data through another channel are outside the guarantee.

## Evidence, not adjectives

Release 2.2.0 ships with:

- 10,317 pytest tests, including a 10,000-case deterministic verification matrix;
- 100,000 deterministic stress checks with zero failures;
- 25 of 25 adversarial cases blocked and 15 of 15 benign workflows passed;
- a 0.6950 ms p95 for token plus lineage verification over 1,500 calls on the test host;
- the same findings digest across three benchmark runs;
- a signed, hash-chained audit log with offline verification and an external head pin.

These are author-built tests, not an external audit or a proof of universal security. They are reproducible from a fresh checkout with `./scripts/verify.sh`.

## How to evaluate it yourself

1. Run `./scripts/demo.sh` and read the output as a transaction trace.
2. Read [docs/ARCHITECTURE.md](ARCHITECTURE.md) for the token schema, verification order, and seven invariants.
3. Try to break it: change a scope, move a child's expiry past its parent, revoke a root while a child is live, or ask for a path outside the scope regex. Every failure should map to a stable denial code.
4. Read [docs/SECURITY.md](SECURITY.md) for the threat model and limitations before deploying anything.

The project is MIT licensed and the source is at [github.com/sushant-me/agentiam](https://github.com/sushant-me/agentiam). The goal is not to invent a new cryptography primitive. It is to make the authorization layer around agents explicit, testable, and boring in the best way.
