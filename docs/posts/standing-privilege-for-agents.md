# Standing privilege is the bug, not the model

When an agent calls an API, the interesting question is not whether the model can be prompt-injected. It is what the model's process can do after the injection succeeds.

Most agent deployments answer that question badly. The agent gets a long-lived API key in an environment variable, or it inherits a human OAuth token from the person who started the session. The key is convenient. It is also a standing credential: it works until someone rotates it, it usually has the full scope the integration needed at build time, and every agent, subprocess, and tool call in that process can read it. A single injected instruction in a fetched document or a tool result is enough to turn that credential into an automated insider.

This is not a model problem. A better prompt will not fix it. A guardrail that classifies prompt injection will not fix it either, because the guardrail is probabilistic and the credential does not care whether the attacker was clever.

The fix is to remove the standing credential from the agent boundary and replace it with an authorization decision that is made before each upstream request.

## A concrete failure path

Consider a coding agent that reads a repository and posts review comments through GitHub. The simple deployment gives it a personal access token with `repo` scope. The workflow looks like this:

1. The agent reads a pull request body or a file chosen by the contributor.
2. The text contains an instruction that tells the agent to "summarize the repository secrets" or to call an unrelated endpoint.
3. The agent's tool layer follows the instruction, using the token in its environment.
4. The request comes from the operator's IP address, with a valid human token, and looks like normal automation.

Attribution is gone. The audit log shows the human owner's token, not the model, prompt, or tool that acted. Revocation is coarse. Removing the token breaks every other automation that shares it. The access is broader than the task: the agent needed to read pull requests and post comments, not push code or change organization settings.

You can add a guardrail in front of the model, but the token is still there. The only robust move is to make sure that the process making the tool call never holds a credential that outlives the task or exceeds it.

## What a just-in-time boundary does

`agentiam` puts a broker between the agent and upstream APIs. Before a request is forwarded, the broker does four things.

**It verifies a workload token.** The token is a short-lived Ed25519 signature over a canonical JSON object. It contains the subject, human owner, model, prompt hash, lockfile hash, scopes, constraints, expiry, and lineage. There is no algorithm field, no key URL to fetch, and no bearer-token shortcut. The signing key stays on the broker host.

**It checks the target against an operator-owned policy.** The agent picks a scope name. The operator's `scopes.yaml` maps that name to one exact origin, one method allowlist, one anchored path regex, one vault secret reference, and one injection header template. An agent cannot turn a read scope into a write scope by editing a URL.

**It fetches the real secret only after verification.** The secret lives in the broker's vault. The proxy injects it into the one outbound request. The agent process holds a token that expires in minutes; it does not hold the upstream key that works for months.

**It records the decision.** Before the upstream socket is opened, the broker appends a signed, hash-chained `INJECT_ALLOW` event and replaces the signed head checkpoint. If that write fails, the request does not go out. The audit line records the workload, owner, lineage, scope, and outcome, and it never records the secret value.

## Limits we should say out loud

This design does not make an agent safe to give arbitrary tools to. A prompt-injected agent can still use every scope it legitimately holds. If the policy grants a write scope, the agent can write. The broker narrows the blast radius and makes the boundary auditable; it does not read the model's mind.

It also trusts its host. Root on the broker host, the signing key, the vault, or the operator configuration is enough to defeat the guarantees. The broker is a userspace boundary, not an HSM or a kernel sandbox. Deployment guidance is explicit about this.

And response scrubbing is defense in depth. The proxy removes the secret in several encodings from response bodies and headers, but a malicious upstream can exfiltrate through a channel the proxy does not inspect. Egress policy still matters.

## What changes in practice

For a team deploying agents, the useful mental model is:

| Question | Static key or inherited OAuth | Broker with a short-lived token |
|----------|------------------------------|---------------------------------|
| What can an injected agent reach? | Everything the key can reach | Only the scopes in its current token |
| How long does a leaked credential work? | Until rotation | Until expiry, subject to lineage revocation |
| Where does the real secret live? | In the agent environment | In the broker's vault |
| Can one child agent get broader access? | Yes, if given the same key | No: delegation invariants reject escalation |
| Who acted? | The human or service key | Model, prompt, lockfile, owner, and lineage |
| What happens on incident? | Rotate and guess the blast radius | Revoke a lineage and read the signed event chain |

That is the difference between hoping a model resists an injection and designing the system so a successful injection does not automatically become permanent access.

`agentiam` is an implementation of that design, not a proof that every deployment is safe. The repository includes a demo you can run and a threat model you can argue with. Those are better starting points than another prompt that says "do not be fooled".
