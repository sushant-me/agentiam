# Agent integrations

The broker is intentionally small enough to sit behind any agent that can make a shell or HTTP tool call. These examples are real patterns, not claims of native plugins inside each product.

## One command for any shell-capable agent

```bash
export AGENTIAM_BROKER_URL="http://127.0.0.1:8443"
export AGENTIAM_TOKEN="<short-lived token from Mint>"
scripts/agentiam_call.sh --scope demo:echo:read --path /echo
```

The wrapper reads the token from `AGENTIAM_TOKEN` or a 0600 `AGENTIAM_TOKEN_FILE`, sends it only in `X-AgentIAM-Token`, and prints the broker response. The upstream secret is never passed to the wrapper.

### OpenCode, Codex, DeepSeek Harness

Give the agent a shell tool whose command is the wrapper above. Keep `AGENTIAM_TOKEN` in the tool environment, not in the prompt. Use a fresh token for each task and revoke its lineage when the task ends. Do not give the agent the broker's admin secret or the upstream credential.

The broker rejects:

- a scope the token does not carry (`scope_violation`);
- a path outside the operator's anchored regex (`scope_violation`);
- a child scope outside its parent (`attenuation_violation`);
- any request after an ancestor is revoked (`lineage_revoked`);
- a quota overrun (`quota_exceeded`).

### Ollama tool calling

`integrations/ollama_agentiam.py` is a minimal standard-library example. The model proposes the `agentiam_call` tool; the Python handler performs the broker request. The model context never contains the upstream secret.

```bash
export AGENTIAM_TOKEN="<token>"
export AGENTIAM_BROKER_URL="http://127.0.0.1:8443"
export OLLAMA_MODEL="llama3.1:8b"
python integrations/ollama_agentiam.py \
  "Use the broker tool to GET /echo with scope demo:echo:read and summarize the result."
```

The example needs a running Ollama server and a broker scope that maps to a reachable upstream. It is intentionally small so the tool-handler boundary is easy to audit.

### MCP stdio bridge for OpenCode, Codex, DeepSeek Harness

`integrations/agentiam_mcp_bridge.py` is a small JSON-RPC stdio server exposing one MCP tool, `agentiam_call`. Add it as a local server in any MCP client. The exact config field names differ by client; the required values are the same:

```json
{
  "mcpServers": {
    "agentiam": {
      "command": "python",
      "args": ["/path/to/agentiam/integrations/agentiam_mcp_bridge.py"],
      "env": {
        "AGENTIAM_BROKER_URL": "http://127.0.0.1:8443",
        "AGENTIAM_TOKEN_FILE": "/run/user/1000/agentiam-workload-token"
      }
    }
  }
}
```

The bridge supports `initialize`, `ping`, `tools/list`, and `tools/call`. It reads the workload token from `AGENTIAM_TOKEN` or a 0600 `AGENTIAM_TOKEN_FILE`; it never reads the admin secret or a vault secret. A broker denial is returned to the model with `isError: true` and the stable denial code in the text. The bridge is a transport adapter, not a policy engine: the broker still checks the signature, lineage, revocation, scope, path, quota and injection rules.

For clients that use a different config shape, the mapping is: local stdio server, command `python`, one argument pointing at `agentiam_mcp_bridge.py`, and the two environment variables above. Do not put the token in the model prompt.

### LangChain tool

`integrations/langchain_agentiam.py` builds a `StructuredTool` named `agentiam_call` with the same broker call and token handling. Install `langchain-core` in the agent environment, then add the tool to the agent's tool list:

```bash
uv add langchain-core
```

```python
from integrations.langchain_agentiam import build_agentiam_tool

tool = build_agentiam_tool()
result = tool.invoke(
    {"scope": "demo:echo:read", "method": "GET", "path": "/echo"}
)
```

Set `AGENTIAM_BROKER_URL` and either `AGENTIAM_TOKEN` or a 0600 `AGENTIAM_TOKEN_FILE` in the tool process. Broker denials raise `ToolException`; because `handle_tool_error=True`, LangChain returns the denial text to the model as the tool observation instead of treating it as an upstream response. The adapter supports GET and POST, matching the MCP bridge.

Smoke-tested on 31 December 2026 with `langchain-core` 1.9.8 against a real broker. The allowed call returned `{"ok": true, "auth": "Bearer [REDACTED_BY_AGENTIAM]"}`; `stripe:invoice:list` returned `agentiam denied the call: HTTP 403 {"denied":"scope_violation","detail":"token does not carry the requested scope"}`; the local upstream saw exactly one request.

### Verified Codex CLI run

On 31 December 2026, Codex CLI 0.180.0 ran with the local `qwen3.5:0.8b` model and the agentiam bridge registered as its only MCP server. The captured `codex exec --json` events showed:

- `mcp__agentiam.agentiam_call` with `demo:echo:read`, `GET /echo` completed and returned `{"ok": true, "auth": "Bearer [REDACTED_BY_AGENTIAM]"}`.
- `mcp__agentiam.agentiam_call` with `stripe:invoice:list`, `GET /v1/invoices` failed with `{"denied":"scope_violation","detail":"token does not carry the requested scope"}`.

The 27-second [Codex filter demo](https://sushant-me.github.io/agentiam/DASHBOARD/) is rendered from those captured events. The local model was sometimes unreliable after the tool result, so the demo shows the real tool-call/result events rather than claiming a polished final model answer. No upstream credential was present in the Codex process or the model context.

### MCP agent-call-authorization prototype

`integrations/mcp_agent_auth/` is a standalone stdio MCP server and client that implements the `_meta["io.modelcontextprotocol/agent-call-authorization"]` envelope, local token verification, scope and tool-lock checks, and signed decision receipts. Its 12-case captured run and reproduction command are in the [prototype README](mcp_agent_auth/README.md). It is a prototype and is separate from the core `agentiam_call` MCP bridge.

## What this does not do

The wrapper does not mint tokens or store a vault secret. Mint and revoke remain sponsor operations with admin or OS-level authority. The examples do not make a compromised agent safe; they keep the real upstream credential out of the agent process and put a deterministic policy decision between the agent and the API.
