"""Minimal Ollama tool-calling loop that routes tool calls through agentiam.

Usage:
    AGENTIAM_TOKEN=... python integrations/ollama_agentiam.py \
      "Use the broker tool to GET /echo with scope demo:echo:read and summarize it."

Required environment:
    AGENTIAM_TOKEN       short-lived workload token
    AGENTIAM_BROKER_URL  default http://127.0.0.1:8443
    OLLAMA_HOST          default http://127.0.0.1:11434
    OLLAMA_MODEL         default llama3.1:8b

The model proposes tool calls. This Python handler performs them. The upstream
credential never enters the model context or this process.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


TOOL_SPEC = {
    "type": "function",
    "function": {
        "name": "agentiam_call",
        "description": (
            "Call an upstream API through the agentiam broker. The real API key stays "
            "in the broker vault. Use only the scope assigned to this agent and a path "
            "that the operator policy allows."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "scope": {"type": "string"},
                "method": {"type": "string", "enum": ["GET", "POST"]},
                "path": {"type": "string", "description": "Upstream path beginning with /"},
                "body": {"type": "string", "description": "Optional JSON body for POST"},
            },
            "required": ["scope", "method", "path"],
        },
    },
}


def call_broker(scope: str, method: str, path: str, body: str = "") -> str:
    token = os.environ.get("AGENTIAM_TOKEN", "")
    if not token:
        raise RuntimeError("AGENTIAM_TOKEN is required")
    if not path.startswith("/"):
        raise ValueError("path must begin with /")
    if method.upper() not in {"GET", "POST"}:
        raise ValueError("only GET and POST are supported in this example")
    broker = os.environ.get("AGENTIAM_BROKER_URL", "http://127.0.0.1:8443").rstrip("/")
    url = f"{broker}/proxy/{scope}{path}"
    data = None
    headers = {"X-AgentIAM-Token": token}
    if method.upper() == "POST":
        data = (body or "{}").encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.read().decode("utf-8", errors="replace")


def chat(messages: list[dict[str, object]]) -> dict[str, object]:
    host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    model = os.environ.get("OLLAMA_MODEL", "llama3.1:8b")
    payload = json.dumps(
        {"model": model, "messages": messages, "tools": [TOOL_SPEC], "stream": False}
    ).encode()
    request = urllib.request.Request(
        f"{host}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.loads(response.read().decode("utf-8"))


def run(prompt: str) -> str:
    messages: list[dict[str, object]] = [{"role": "user", "content": prompt}]
    for _ in range(6):
        reply = chat(messages)
        message = reply.get("message", {})
        if not isinstance(message, dict):
            break
        messages.append(message)
        calls = message.get("tool_calls")
        if not isinstance(calls, list) or not calls:
            return str(message.get("content", ""))
        for call in calls:
            function = call.get("function", {}) if isinstance(call, dict) else {}
            arguments = function.get("arguments", {}) if isinstance(function, dict) else {}
            if isinstance(arguments, str):
                arguments = json.loads(arguments)
            if not isinstance(arguments, dict):
                result = "tool handler received invalid arguments"
            else:
                result = call_broker(
                    str(arguments.get("scope", "")),
                    str(arguments.get("method", "GET")),
                    str(arguments.get("path", "")),
                    str(arguments.get("body", "")),
                )
            messages.append({"role": "tool", "tool_name": "agentiam_call", "content": result})
    return "stopped after too many tool turns"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: ollama_agentiam.py <prompt>")
    print(run(sys.argv[1]))
