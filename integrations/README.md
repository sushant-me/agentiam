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

## What this does not do

The wrapper does not mint tokens or store a vault secret. Mint and revoke remain sponsor operations with admin or OS-level authority. The examples do not make a compromised agent safe; they keep the real upstream credential out of the agent process and put a deterministic policy decision between the agent and the API.
