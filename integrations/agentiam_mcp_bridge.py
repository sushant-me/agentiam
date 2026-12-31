"""Small stdio MCP bridge that exposes agentiam as one tool.

Configure any MCP client to launch this file as a stdio server:

    python integrations/agentiam_mcp_bridge.py

Required environment:
    AGENTIAM_TOKEN       short-lived workload token
    AGENTIAM_BROKER_URL  default http://127.0.0.1:8443
    AGENTIAM_TOKEN_FILE  optional 0600 file used when AGENTIAM_TOKEN is absent

The bridge holds no upstream secret and no admin secret. Every call is still
verified by the broker's scope, path, lineage and revocation checks.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

SERVER_INFO = {"name": "agentiam-bridge", "version": "0.1.0"}
SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
TOOL = {
    "name": "agentiam_call",
    "description": (
        "Call an upstream API through the agentiam boundary. The real API credential "
        "stays in the broker vault. Use only the scope assigned to this agent and a "
        "path allowed by the operator policy."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "scope": {"type": "string"},
            "method": {"type": "string", "enum": ["GET", "POST"]},
            "path": {"type": "string", "description": "Upstream path beginning with /"},
            "body": {"type": "string", "description": "Optional JSON body for POST"},
        },
        "required": ["scope", "method", "path"],
    },
}


def _token() -> str | None:
    value = os.environ.get("AGENTIAM_TOKEN", "").strip()
    if value:
        return value
    path = os.environ.get("AGENTIAM_TOKEN_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            return None
    return None


def _call(arguments: dict[str, object]) -> tuple[str, bool]:
    token = _token()
    if not token:
        return "AGENTIAM_TOKEN or AGENTIAM_TOKEN_FILE is required", True
    scope = str(arguments.get("scope", ""))
    method = str(arguments.get("method", "GET")).upper()
    path = str(arguments.get("path", ""))
    if not path.startswith("/"):
        return "path must begin with /", True
    if method not in {"GET", "POST"}:
        return "only GET and POST are supported by this bridge", True
    broker = os.environ.get("AGENTIAM_BROKER_URL", "http://127.0.0.1:8443").rstrip("/")
    url = f"{broker}/proxy/{scope}{path}"
    headers = {"X-AgentIAM-Token": token}
    data = None
    if method == "POST":
        body = str(arguments.get("body", "") or "{}")
        data = body.encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", errors="replace"), False
    except urllib.error.HTTPError as exc:
        return exc.read().decode("utf-8", errors="replace"), True
    except urllib.error.URLError as exc:
        return f"broker connection failed: {exc.reason}", True


def handle(message: dict[str, object]) -> dict[str, object] | None:
    request_id = message.get("id")
    method = message.get("method")
    params = message.get("params", {})
    if not isinstance(params, dict):
        params = {}

    def result(value: object) -> dict[str, object]:
        return {"jsonrpc": "2.0", "id": request_id, "result": value}

    if request_id is None:
        return None
    if method == "initialize":
        requested = str(params.get("protocolVersion", ""))
        version = requested if requested in SUPPORTED_VERSIONS else "2026-07-28"
        return result(
            {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }
        )
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": [TOOL]})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if name != TOOL["name"]:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "unknown tool"},
            }
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "arguments must be an object"},
            }
        text, is_error = _call(arguments)
        return result({"content": [{"type": "text", "text": text}], "isError": is_error})
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32601, "message": "method not found"},
    }


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error"},
            }
        else:
            if not isinstance(message, dict):
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "invalid request"},
                }
            else:
                response = handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
