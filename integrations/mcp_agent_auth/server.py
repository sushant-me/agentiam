"""MCP stdio server with the agent-call-authorization envelope.

This is a prototype of the extension described in the MCP SEP draft. It is
deliberately small: one tool, one profile, one upstream, and a local receipt
key. The tool process never holds the upstream credential; the broker injects
it only after its own verification.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from constants import EXTENSION_KEY, PROFILE
from receipts import (
    GENESIS_HASH,
    build_receipt,
    receipt_record_hash,
    sign_receipt,
)
from verify import (
    MESSAGES,
    AgentAuthError,
    load_public_keys,
    open_revocations,
    sep_code,
    verify_token,
)

from agentiam.config import load_broker_config
from agentiam.identity import (
    kid_from_public_key,
    load_private_key,
    public_key_from_private,
)
from agentiam.strict_json import canonical_json

SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
SERVER_INFO = {"name": "agentiam-mcp-agent-auth", "version": "0.1.0"}
TOOL_NAME = "echo"
TOOL_SCOPE = "demo:echo:read"
TOOL_METHOD = "POST"
TOOL_PATH = "/echo"
TOOL = {
    "name": TOOL_NAME,
    "description": "Echo a message through the agentiam boundary.",
    "inputSchema": {
        "type": "object",
        "properties": {"message": {"type": "string"}},
        "required": ["message"],
    },
}


class ReceiptLog:
    """A minimal append-only hash chain for prototype receipts."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.exists() and self.path.stat().st_size > 0:
            raise RuntimeError("receipt audit file must be empty for the prototype")
        self.sequence = 1
        self.previous = GENESIS_HASH

    def next_binding(self) -> tuple[int, str]:
        return self.sequence, self.previous

    def append(self, signed_receipt: Mapping[str, Any]) -> str:
        line = canonical_json(dict(signed_receipt)) + b"\n"
        with self.path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        record_hash = receipt_record_hash(signed_receipt)
        self.previous = record_hash
        self.sequence += 1
        return record_hash


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required")
    return value


class PrototypeServer:
    def __init__(self) -> None:
        self.config = load_broker_config(_required_env("AGENTIAM_CONFIG"))
        self.broker = _required_env("AGENTIAM_BROKER_URL").rstrip("/")
        self.public_keys = load_public_keys(self.config)
        self.revocations = open_revocations(self.config)
        self.expected_lock = _required_env("AGENTIAM_MCP_LOCK_SHA256")
        if len(self.expected_lock) != 64:
            raise SystemExit("AGENTIAM_MCP_LOCK_SHA256 must be 64 hex characters")
        receipt_key = load_private_key(_required_env("AGENTIAM_RECEIPT_PRIVATE_KEY"))
        receipt_public = public_key_from_private(receipt_key)
        self.receipt_kid = kid_from_public_key(receipt_public)
        self.receipt_key = receipt_key
        self.receipt_log = ReceiptLog(Path(_required_env("AGENTIAM_RECEIPT_AUDIT_FILE")))
        self.profile = PROFILE

    def capabilities(self) -> dict[str, Any]:
        return {
            "tools": {},
            "extensions": {
                EXTENSION_KEY: {
                    "profiles": [self.profile],
                    "receipts": True,
                }
            },
        }

    def _signed_receipt(
        self,
        *,
        decision: str,
        code: str,
        token: Any | None,
        arguments: Mapping[str, Any],
    ) -> tuple[dict[str, Any], int, str]:
        sequence, previous = self.receipt_log.next_binding()
        payload = build_receipt(
            profile=self.profile,
            decision=decision,
            code=code,
            issuer=self.config.trust_domain if token is not None else None,
            issuer_key_id=token.kid if token is not None else None,
            actor=token.sub if token is not None else None,
            subject=token.owner if token is not None else None,
            lineage=token.lineage if token is not None else (),
            tool=TOOL_NAME,
            arguments=arguments,
            at=int(time.time()),
            audit_sequence=sequence,
            previous_event_sha256=previous,
        )
        signed = sign_receipt(payload, private_key=self.receipt_key, kid=self.receipt_kid)
        return signed, sequence, previous

    def _append_receipt(self, receipt: Mapping[str, Any]) -> None:
        self.receipt_log.append(receipt)

    def _deny(
        self,
        *,
        request_id: int,
        code: str,
        token: Any | None,
        arguments: Mapping[str, Any],
        receipt_required: bool,
    ) -> dict[str, Any]:
        data: dict[str, Any] = {"code": code}
        try:
            receipt, _, _ = self._signed_receipt(
                decision="deny",
                code=code,
                token=token,
                arguments=arguments,
            )
            self._append_receipt(receipt)
            if receipt_required:
                data["receipt"] = receipt
        except Exception:
            audit_code = (
                "agent_auth_receipt_unavailable"
                if receipt_required
                else "agent_auth_internal_error"
            )
            data["code"] = audit_code
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -31001,
                    "message": MESSAGES[audit_code],
                    "data": {EXTENSION_KEY: data},
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": -31001 if code not in _INVALID_PARAMS else -32602,
                "message": MESSAGES.get(code, "agent authorization denied"),
                "data": {EXTENSION_KEY: data},
            },
        }

    def _parse_envelope(
        self, params: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        meta = params.get("_meta")
        if not isinstance(meta, Mapping) or EXTENSION_KEY not in meta:
            return None, False, "agent_auth_missing"
        envelope = meta.get(EXTENSION_KEY)
        if not isinstance(envelope, Mapping):
            return None, False, "agent_auth_malformed"
        receipt_required = envelope.get("receipt_required", False)
        if not isinstance(receipt_required, bool):
            return None, False, "agent_auth_malformed"
        allowed = {"version", "profile", "token", "receipt_required"}
        if set(envelope) - allowed:
            return None, receipt_required, "agent_auth_malformed"
        version = envelope.get("version")
        if type(version) is not int:
            return None, receipt_required, "agent_auth_malformed"
        if version != 1:
            return None, receipt_required, "agent_auth_unsupported_version"
        profile = envelope.get("profile")
        if not isinstance(profile, str) or not profile:
            return None, receipt_required, "agent_auth_malformed"
        if profile != self.profile:
            return None, receipt_required, "agent_auth_unsupported_profile"
        token = envelope.get("token")
        if not isinstance(token, str) or not token:
            return None, receipt_required, "agent_auth_malformed"
        return dict(envelope), receipt_required, None

    def _call_broker(self, token: str, message: str) -> tuple[str | None, str | None]:
        payload = json.dumps({"message": message}).encode("utf-8")
        request = urllib.request.Request(
            f"{self.broker}/proxy/{TOOL_SCOPE}{TOOL_PATH}",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-AgentIAM-Token": token,
            },
            method=TOOL_METHOD,
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.read().decode("utf-8", errors="replace"), None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            try:
                denied = json.loads(detail).get("denied", "")
            except json.JSONDecodeError:
                denied = ""
            print(f"broker denied upstream call: HTTP {exc.code} {detail}", file=sys.stderr)
            return None, sep_code(str(denied))
        except urllib.error.URLError as exc:
            print(f"broker connection failed: {exc}", file=sys.stderr)
            return None, "agent_auth_internal_error"

    def _handle_tool_call(self, request_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if name != TOOL_NAME:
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
        message = arguments.get("message")
        if not isinstance(message, str):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "message must be a string"},
            }
        envelope, receipt_required, parse_code = self._parse_envelope(params)
        if parse_code is not None or envelope is None:
            return self._deny(
                request_id=request_id,
                code=parse_code or "agent_auth_malformed",
                token=None,
                arguments=arguments,
                receipt_required=receipt_required,
            )
        try:
            token = verify_token(
                envelope["token"],
                config=self.config,
                public_keys=self.public_keys,
                revocations=self.revocations,
            )
        except AgentAuthError as exc:
            return self._deny(
                request_id=request_id,
                code=exc.code,
                token=exc.token,
                arguments=arguments,
                receipt_required=receipt_required,
            )
        if TOOL_SCOPE not in token.scopes:
            return self._deny(
                request_id=request_id,
                code="agent_auth_scope_violation",
                token=token,
                arguments=arguments,
                receipt_required=receipt_required,
            )
        if token.mcp_lock_sha256 != self.expected_lock:
            return self._deny(
                request_id=request_id,
                code="agent_auth_workload_mismatch",
                token=token,
                arguments=arguments,
                receipt_required=receipt_required,
            )

        try:
            pending, _, _ = self._signed_receipt(
                decision="allow",
                code="agent_auth_allowed",
                token=token,
                arguments=arguments,
            )
        except Exception:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -31001,
                    "message": MESSAGES["agent_auth_internal_error"],
                    "data": {EXTENSION_KEY: {"code": "agent_auth_internal_error"}},
                },
            }

        text, broker_code = self._call_broker(envelope["token"], message)
        if broker_code is not None or text is None:
            return self._deny(
                request_id=request_id,
                code=broker_code or "agent_auth_internal_error",
                token=token,
                arguments=arguments,
                receipt_required=receipt_required,
            )
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": False,
        }
        try:
            self._append_receipt(pending)
        except Exception:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -31001,
                    "message": MESSAGES["agent_auth_internal_error"],
                    "data": {EXTENSION_KEY: {"code": "agent_auth_internal_error"}},
                },
            }
        if receipt_required:
            result["_meta"] = {EXTENSION_KEY: {"receipt": pending}}
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def handle(self, message: Mapping[str, Any]) -> dict[str, Any] | None:
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params", {})
        if not isinstance(params, dict):
            params = {}

        def result(value: object) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": request_id, "result": value}

        if request_id is None:
            return None
        if method == "initialize":
            requested = str(params.get("protocolVersion", ""))
            version = requested if requested in SUPPORTED_VERSIONS else "2026-07-28"
            return result(
                {
                    "protocolVersion": version,
                    "capabilities": self.capabilities(),
                    "serverInfo": SERVER_INFO,
                }
            )
        if method == "ping":
            return result({})
        if method == "tools/list":
            return result({"tools": [TOOL]})
        if method == "tools/call":
            return self._handle_tool_call(request_id, params)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "method not found"},
        }


_INVALID_PARAMS = {
    "agent_auth_missing",
    "agent_auth_malformed",
    "agent_auth_unsupported_version",
    "agent_auth_unsupported_profile",
}


def main() -> int:
    server = PrototypeServer()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = {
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
                response = server.handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
