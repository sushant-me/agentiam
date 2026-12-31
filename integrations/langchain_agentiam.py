"""LangChain tool adapter for the agentiam broker.

From the repository root:

    from integrations.langchain_agentiam import build_agentiam_tool

    tool = build_agentiam_tool()
    result = tool.invoke(
        {
            "scope": "demo:echo:read",
            "method": "GET",
            "path": "/echo",
        }
    )

Environment:
    AGENTIAM_TOKEN       short-lived workload token
    AGENTIAM_BROKER_URL  default http://127.0.0.1:8443
    AGENTIAM_TOKEN_FILE  optional 0600 file used when AGENTIAM_TOKEN is absent

The model proposes the tool call. This handler calls the broker, which still
checks the workload token, lineage, revocation, scope, method, path, quota and
injection rules. The upstream credential is injected only at the broker.

Requires ``langchain-core`` (for example ``uv add langchain-core`` or
``pip install "langchain-core>=1.0"``). The broker itself does not depend on
LangChain.
"""

from __future__ import annotations

import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Literal

from langchain_core.tools import StructuredTool, ToolException
from pydantic import BaseModel, Field

DESCRIPTION = (
    "Call an upstream API through the agentiam boundary. The real API credential "
    "stays in the broker vault. Use only the scope assigned to this agent and a "
    "path allowed by the operator policy."
)


class AgentIAMCallInput(BaseModel):
    """Arguments for one brokered upstream request."""

    scope: str = Field(description="agentiam scope, for example demo:echo:read")
    method: Literal["GET", "POST"] = Field(description="HTTP method allowed by the scope")
    path: str = Field(description="Upstream path beginning with /")
    body: str = Field(default="", description="Optional JSON body for POST")


def _token() -> str:
    token = os.environ.get("AGENTIAM_TOKEN", "").strip()
    if token:
        return token
    token_file = os.environ.get("AGENTIAM_TOKEN_FILE", "").strip()
    if not token_file:
        raise RuntimeError("AGENTIAM_TOKEN or AGENTIAM_TOKEN_FILE is required")
    try:
        return Path(token_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"cannot read AGENTIAM_TOKEN_FILE: {exc}") from exc


def call_broker(scope: str, method: str, path: str, body: str = "") -> str:
    """Make one brokered request and return the upstream response text.

    Broker denials are raised as ``ToolException``. LangChain converts that into
    an observation when ``handle_tool_error`` is enabled, so the model can report
    the denial instead of treating it as an upstream response.
    """
    method = method.upper()
    if method not in {"GET", "POST"}:
        raise ValueError("only GET and POST are supported by this adapter")
    if not path.startswith("/"):
        raise ValueError("path must begin with /")
    token = _token()
    broker = os.environ.get("AGENTIAM_BROKER_URL", "http://127.0.0.1:8443").rstrip("/")
    url = f"{broker}/proxy/{scope}{path}"
    headers = {"X-AgentIAM-Token": token}
    data = None
    if method == "POST":
        data = (body or "{}").encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise ToolException(f"agentiam denied the call: HTTP {exc.code} {detail}") from exc
    except urllib.error.URLError as exc:
        raise ToolException(f"broker connection failed: {exc.reason}") from exc


def build_agentiam_tool(name: str = "agentiam_call") -> StructuredTool:
    """Return a LangChain tool that routes calls through agentiam."""
    return StructuredTool.from_function(
        func=call_broker,
        name=name,
        description=DESCRIPTION,
        args_schema=AgentIAMCallInput,
        handle_tool_error=True,
    )
