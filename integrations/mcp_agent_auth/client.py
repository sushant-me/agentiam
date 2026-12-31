"""Minimal stdio MCP client for the agent-call-authorization prototype."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, TextIO

from constants import EXTENSION_KEY

SERVER = Path(__file__).with_name("server.py")


class McpStdioClient:
    """One-request-at-a-time MCP client over stdio."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        stderr: TextIO | int | None = subprocess.DEVNULL,
    ) -> None:
        self.process = subprocess.Popen(
            [sys.executable, str(SERVER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            text=True,
            bufsize=1,
            cwd=str(SERVER.parent),
            env=dict(os.environ if env is None else env),
        )
        self._next_id = 0

    def _write(self, message: Mapping[str, Any]) -> None:
        if self.process.stdin is None:
            raise RuntimeError("client stdin is closed")
        self.process.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
        self.process.stdin.flush()

    def _read(self, timeout: float = 30.0) -> dict[str, Any]:
        if self.process.stdout is None:
            raise RuntimeError("client stdout is closed")
        ready, _, _ = select.select([self.process.stdout], [], [], timeout)
        if not ready:
            raise TimeoutError("timed out waiting for the MCP server")
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("MCP server closed stdout")
        return json.loads(line)

    def request(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        self._write(
            {
                "jsonrpc": "2.0",
                "id": self._next_id,
                "method": method,
                "params": params,
            }
        )
        response = self._read()
        if response.get("id") != self._next_id:
            raise RuntimeError(f"response id mismatch: {response!r}")
        return response

    def notify(self, method: str, params: Mapping[str, Any]) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params})

    def initialize(self) -> dict[str, Any]:
        response = self.request(
            "initialize",
            {
                "protocolVersion": "2026-07-28",
                "capabilities": {"extensions": {EXTENSION_KEY: {}}},
                "clientInfo": {"name": "agentiam-mcp-envelope-demo", "version": "0.1.0"},
            },
        )
        self.notify("notifications/initialized", {})
        return response

    def list_tools(self) -> dict[str, Any]:
        return self.request("tools/list", {})

    def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        envelope: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": dict(arguments)}
        if envelope is not None:
            params["_meta"] = {EXTENSION_KEY: dict(envelope)}
        return self.request("tools/call", params)

    def close(self) -> None:
        if self.process.stdin is not None:
            with suppress(OSError):
                self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)
