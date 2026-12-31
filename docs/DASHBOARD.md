# Browser console

`agentiam serve` exposes a local console at:

```text
http://127.0.0.1:8443/ui
```

Use the admin secret from the broker's vault to connect. The console is served from the same origin as the control API. The secret stays in the page's JavaScript memory, is sent only in the `X-AgentIAM-Admin` header to this origin, and is not written to local storage or rendered in the page.

## What you can do

- **Overview:** trust domain, listener, active key id, scope count, audit event count, and the current head hash.
- **Scopes:** read the operator-owned origin, method list, and anchored path rule for every scope.
- **Mint token:** issue a short-lived root token with a workload subject, owner, model, prompt hash, lockfile hash, scopes, constraints, and TTL.
- **Delegate:** issue a child token from a parent. The console deliberately lets you request a scope the parent does not have so you can see the guard reject it with `attenuation_violation`.
- **Try boundary:** send a request through `/proxy/<scope>/<path>` with the selected workload token. Allowed responses are scrubbed; a path outside the scope regex returns `scope_violation`.
- **Revoke:** revoke a token lineage from the console. The next child request returns `lineage_revoked`.
- **Audit trail:** read the last signed events by sequence, time, event, verdict, actor, scope, and code.
- **Connect agents:** copy the one-call pattern for OpenCode, Codex, DeepSeek Harness, Ollama, or any agent that can invoke a shell or HTTP tool.

![Dashboard overview](images/dashboard.png)

<video controls width="100%" src="../video/codex_agentiam_filter_demo.mp4"></video>

The 27-second Codex demo uses captured `codex exec --json` events: Codex calls `mcp__agentiam.agentiam_call` for an allowed scope and receives a scrubbed response, then asks for a scope its workload token does not carry and receives `scope_violation` with no upstream request. The [full 60-second console walkthrough](video/agentiam_product_demo.mp4) shows terminal setup, the live console, a rejected scope escalation, a rejected path, root revocation, the child being denied with `lineage_revoked`, the audit trail, and the agent connection patterns.

Runnable adapters are in [integrations](https://github.com/sushant-me/agentiam/tree/main/integrations): a shell wrapper, an Ollama tool loop, and a stdio MCP bridge exposing `agentiam_call` to MCP clients such as OpenCode, Codex and DeepSeek Harness.

## What it does not expose

The status and audit endpoints are admin-only. The scope view does not include the vault secret reference or secret value. The token wire is held in page memory so the console can make the next request; it is not written into the DOM. The audit endpoint returns metadata only, and every event is already the signed record written by the broker.

The static assets are served with a strict Content Security Policy: scripts and styles are same-origin, connections are same-origin, framing is disabled, and there is no `unsafe-eval`. The broker does not load external fonts or analytics.

The console is a convenience for the operator. It is not a replacement for a reverse proxy, mTLS, or a real identity provider in front of the broker.
