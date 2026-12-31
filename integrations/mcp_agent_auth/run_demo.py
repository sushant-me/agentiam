"""End-to-end demo for the MCP agent-call-authorization prototype."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml
from client import McpStdioClient
from constants import EXTENSION_KEY, PROFILE
from receipts import arguments_sha256, verify_audit_chain, verify_receipt

from agentiam import __version__
from agentiam.delegation import decode_token_wire, encode_token_wire
from agentiam.identity import load_public_key, write_keypair

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
ADMIN = "agentiam_mcp_admin_0123456789"
SECRET = "ghp_mcp_agent_auth_secret_A1b2C3d4+E5f6/G7h8="
TRUST_DOMAIN = "corp.local"
OWNER = "alice@corp.local"
ROOT_SUB = "spiffe://corp.local/agent/mcp-root"
CHILD_SUB = "spiffe://corp.local/agent/mcp-child"
MODEL = "mcp-envelope-demo"
MODEL_CHILD = "mcp-envelope-demo-child"
LOCK_SHA = hashlib.sha256(b"agentiam-mcp-envelope-lock-v1").hexdigest()
WRONG_LOCK_SHA = hashlib.sha256(b"agentiam-mcp-envelope-other-lock").hexdigest()
PROMPT_SHA = hashlib.sha256(b"agentiam-mcp-envelope-prompt-v1").hexdigest()
PROMPT_CHILD_SHA = hashlib.sha256(b"agentiam-mcp-envelope-prompt-child-v1").hexdigest()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class UpstreamHandler(BaseHTTPRequestHandler):
    calls = 0
    saw_real_secret = False

    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/echo":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        auth = self.headers.get("Authorization", "")
        type(self).calls += 1
        type(self).saw_real_secret = auth == f"Bearer {SECRET}"
        body = json.dumps({"ok": True, "message": payload.get("message"), "auth": auth}).encode(
            "utf-8"
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def post_json(
    url: str, payload: dict[str, Any], headers: dict[str, str] | None = None
) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} failed: HTTP {exc.code} {detail}") from exc


def extract_response(
    response: dict[str, Any],
) -> tuple[str, str | None, dict[str, Any] | None, str]:
    if "error" in response:
        data = response["error"].get("data", {})
        extension = data.get(EXTENSION_KEY, {}) if isinstance(data, dict) else {}
        return (
            "deny",
            extension.get("code"),
            extension.get("receipt"),
            str(response["error"].get("message", "")),
        )
    result = response.get("result", {})
    content = result.get("content", []) if isinstance(result, dict) else []
    text = ""
    if isinstance(content, list) and content and isinstance(content[0], dict):
        text = str(content[0].get("text", ""))
    meta = result.get("_meta", {}) if isinstance(result, dict) else {}
    extension = meta.get(EXTENSION_KEY, {}) if isinstance(meta, dict) else {}
    return "allow", "agent_auth_allowed", extension.get("receipt"), text


def tamper_token(token: str) -> str:
    raw = decode_token_wire(token)
    raw["sub"] = "spiffe://corp.local/agent/tampered"
    return encode_token_wire(raw)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="agentiam-mcp-envelope-"))
    upstream_port = free_port()
    broker_port = free_port()
    upstream = ThreadingHTTPServer(("127.0.0.1", upstream_port), UpstreamHandler)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    upstream_url = f"http://127.0.0.1:{upstream_port}"
    broker_log = (tmp / "broker.stderr.log").open("w", encoding="utf-8")
    server_log = (tmp / "server.stderr.log").open("w", encoding="utf-8")
    broker: subprocess.Popen[str] | None = None
    client: McpStdioClient | None = None
    errors: list[str] = []
    cleanup_ok = False
    try:
        agentiam_bin = Path(sys.executable).with_name("agentiam")
        if not agentiam_bin.exists():
            found = shutil.which("agentiam")
            if found is None:
                raise RuntimeError("agentiam executable not found")
            agentiam_bin = Path(found)
        subprocess.run(
            [str(agentiam_bin), "keygen", "--out", str(tmp / "keys")],
            capture_output=True,
            text=True,
            check=True,
        )
        scopes = {
            "version": 1,
            "scopes": {
                "demo:echo:read": {
                    "upstream_origin": upstream_url,
                    "allowed_methods": ["POST"],
                    "allowed_path_regex": "^/echo$",
                    "vault_secret_ref": "DEMO_TOKEN",
                    "inject_header": "Authorization",
                    "inject_template": "Bearer {secret}",
                },
                "notes:note:read": {
                    "upstream_origin": upstream_url,
                    "allowed_methods": ["GET"],
                    "allowed_path_regex": "^/notes$",
                    "vault_secret_ref": "DEMO_TOKEN",
                    "inject_header": "Authorization",
                    "inject_template": "Bearer {secret}",
                },
            },
        }
        (tmp / "scopes.yaml").write_text(yaml.safe_dump(scopes), encoding="utf-8")
        broker_config = {
            "version": 1,
            "trust_domain": TRUST_DOMAIN,
            "bind_host": "127.0.0.1",
            "bind_port": broker_port,
            "max_ttl_seconds": 900,
            "default_ttl_seconds": 300,
            "max_delegation_depth": 5,
            "clock_skew_seconds": 0,
            "max_body_bytes": 16 * 1024 * 1024,
            "max_response_bytes": 16 * 1024 * 1024,
            "upstream_timeout_seconds": 5,
            "revocation_db": str(tmp / "state" / "revocations.sqlite3"),
            "audit_dir": str(tmp / "audit"),
            "active_signing_key": str(tmp / "keys" / "signing_key.pem"),
            "active_kid": None,
            "verify_public_keys": [],
            "audit_signing_key": str(tmp / "keys" / "audit_signing_key.pem"),
            "vault_adapter": "env",
            "vault_file": None,
            "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
            "scopes_file": str(tmp / "scopes.yaml"),
        }
        (tmp / "broker.yaml").write_text(yaml.safe_dump(broker_config), encoding="utf-8")
        broker_env = dict(os.environ)
        broker_env.update({"AGENTIAM_ADMIN_TOKEN": ADMIN, "DEMO_TOKEN": SECRET})
        broker = subprocess.Popen(
            [str(agentiam_bin), "serve", "--config", str(tmp / "broker.yaml")],
            cwd=REPO,
            env=broker_env,
            stdout=subprocess.DEVNULL,
            stderr=broker_log,
            text=True,
        )
        base = f"http://127.0.0.1:{broker_port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        else:
            broker_log.flush()
            raise RuntimeError(
                "broker did not start: "
                + (tmp / "broker.stderr.log").read_text(encoding="utf-8")[-2000:]
            )

        def mint(
            scopes_value: list[str],
            *,
            sub: str = ROOT_SUB,
            owner: str = OWNER,
            model: str = MODEL,
            lock: str = LOCK_SHA,
            ttl: int = 300,
        ) -> dict[str, Any]:
            return post_json(
                base + "/v1/mint",
                {
                    "sub": sub,
                    "owner": owner,
                    "model_id": model,
                    "system_prompt_sha256": PROMPT_SHA,
                    "mcp_lock_sha256": lock,
                    "scopes": scopes_value,
                    "ttl_seconds": ttl,
                },
                {"X-AgentIAM-Admin": ADMIN},
            )

        root = mint(["demo:echo:read", "notes:note:read"])
        scope_limited = mint(["notes:note:read"])
        wrong_lock = mint(["demo:echo:read"], lock=WRONG_LOCK_SHA)
        expired = mint(["demo:echo:read"], ttl=1)

        child = post_json(
            base + "/v1/delegate",
            {
                "sub": CHILD_SUB,
                "model_id": MODEL_CHILD,
                "system_prompt_sha256": PROMPT_CHILD_SHA,
                "scopes": ["demo:echo:read"],
                "ttl_seconds": 120,
            },
            {"X-AgentIAM-Token": root["token"]},
        )

        receipt_private, receipt_public, receipt_kid = write_keypair(
            tmp / "receipt",
            private_name="receipt_signing_key.pem",
            public_name="receipt_public_key.pem",
        )
        receipt_public_key = load_public_key(receipt_public)
        server_env = dict(os.environ)
        server_env.update(
            {
                "AGENTIAM_CONFIG": str(tmp / "broker.yaml"),
                "AGENTIAM_BROKER_URL": base,
                "AGENTIAM_MCP_LOCK_SHA256": LOCK_SHA,
                "AGENTIAM_RECEIPT_PRIVATE_KEY": str(receipt_private),
                "AGENTIAM_RECEIPT_AUDIT_FILE": str(tmp / "receipts.jsonl"),
            }
        )
        client = McpStdioClient(env=server_env, stderr=server_log)
        init = client.initialize()
        if "error" in init:
            raise RuntimeError(f"initialize failed: {init}")
        advertised = init["result"]["capabilities"]["extensions"][EXTENSION_KEY]
        if advertised["profiles"] != [PROFILE] or advertised["receipts"] is not True:
            raise RuntimeError(f"unexpected extension capability: {advertised}")
        tools = client.list_tools()
        if [tool["name"] for tool in tools["result"]["tools"]] != ["echo"]:
            raise RuntimeError(f"unexpected tools: {tools}")

        case_specs: list[dict[str, Any]] = []

        def call_case(
            name: str,
            *,
            token: str | None = None,
            receipt_required: bool = True,
            envelope: dict[str, Any] | None = None,
            omit_envelope: bool = False,
            message: str | None = None,
            expected_decision: str,
            expected_code: str,
            expect_receipt: bool,
        ) -> dict[str, Any]:
            message_value = message if message is not None else f"message for {name}"
            before_calls = UpstreamHandler.calls
            UpstreamHandler.saw_real_secret = False
            if omit_envelope:
                response = client.call_tool("echo", {"message": message_value})
            else:
                envelope_value = envelope
                if envelope_value is None:
                    envelope_value = {
                        "version": 1,
                        "profile": PROFILE,
                        "token": token,
                        "receipt_required": receipt_required,
                    }
                response = client.call_tool(
                    "echo", {"message": message_value}, envelope=envelope_value
                )
            after_calls = UpstreamHandler.calls
            decision, code, receipt, text = extract_response(response)
            if decision != expected_decision:
                errors.append(f"{name}: decision {decision} is not {expected_decision}")
            if code != expected_code:
                errors.append(f"{name}: code {code!r} is not {expected_code!r}")
            if receipt is None and expect_receipt:
                errors.append(f"{name}: expected a receipt")
            if receipt is not None and not expect_receipt:
                errors.append(f"{name}: unexpected receipt")
            receipt_valid = False
            sequence = None
            if receipt is not None:
                receipt_valid, receipt_message = verify_receipt(
                    receipt,
                    public_key=receipt_public_key,
                    expected_kid=receipt_kid,
                )
                if not receipt_valid:
                    errors.append(f"{name}: receipt invalid: {receipt_message}")
                if receipt.get("decision") != expected_decision:
                    errors.append(f"{name}: receipt decision mismatch")
                if receipt.get("code") != expected_code:
                    errors.append(f"{name}: receipt code mismatch")
                sequence = receipt.get("audit", {}).get("sequence")
            upstream_delta = after_calls - before_calls
            if expected_decision == "allow":
                if upstream_delta != 1:
                    errors.append(f"{name}: upstream delta {upstream_delta} is not 1")
                if not UpstreamHandler.saw_real_secret:
                    errors.append(f"{name}: upstream did not receive the real credential")
                if SECRET in text:
                    errors.append(f"{name}: the agent response leaked the upstream secret")
                if "[REDACTED_BY_AGENTIAM]" not in text:
                    errors.append(f"{name}: the upstream secret was not scrubbed")
            elif upstream_delta != 0:
                errors.append(f"{name}: denied call reached the upstream {upstream_delta} time(s)")
            record = {
                "name": name,
                "decision": decision,
                "code": code,
                "receipt_requested": bool(receipt_required and not omit_envelope),
                "receipt_present": receipt is not None,
                "receipt_signature_valid": receipt_valid,
                "receipt_audit_sequence": sequence,
                "upstream_calls_delta": upstream_delta,
                "upstream_saw_real_credential": UpstreamHandler.saw_real_secret,
                "arguments_sha256": arguments_sha256({"message": message_value}),
                "client_text": text[:500],
            }
            case_specs.append(
                {
                    **record,
                    "expected_decision": expected_decision,
                    "expected_code": expected_code,
                    "receipt": receipt,
                }
            )
            return record

        call_case(
            "allowed_with_receipt",
            token=root["token"],
            expected_decision="allow",
            expected_code="agent_auth_allowed",
            expect_receipt=True,
        )
        call_case(
            "allowed_without_receipt",
            token=root["token"],
            receipt_required=False,
            expected_decision="allow",
            expected_code="agent_auth_allowed",
            expect_receipt=False,
        )
        call_case(
            "missing_envelope",
            omit_envelope=True,
            expected_decision="deny",
            expected_code="agent_auth_missing",
            expect_receipt=False,
        )
        call_case(
            "malformed_envelope",
            envelope={
                "version": 1,
                "profile": PROFILE,
                "token": root["token"],
                "receipt_required": True,
                "extra": "not allowed",
            },
            expected_decision="deny",
            expected_code="agent_auth_malformed",
            expect_receipt=True,
        )
        call_case(
            "unsupported_version",
            envelope={
                "version": 2,
                "profile": PROFILE,
                "token": root["token"],
                "receipt_required": True,
            },
            expected_decision="deny",
            expected_code="agent_auth_unsupported_version",
            expect_receipt=True,
        )
        call_case(
            "unsupported_profile",
            envelope={
                "version": 1,
                "profile": "https://example.org/not-agentiam",
                "token": root["token"],
                "receipt_required": True,
            },
            expected_decision="deny",
            expected_code="agent_auth_unsupported_profile",
            expect_receipt=True,
        )
        call_case(
            "scope_denied",
            token=scope_limited["token"],
            expected_decision="deny",
            expected_code="agent_auth_scope_violation",
            expect_receipt=True,
        )
        call_case(
            "lock_pin_mismatch",
            token=wrong_lock["token"],
            expected_decision="deny",
            expected_code="agent_auth_workload_mismatch",
            expect_receipt=True,
        )
        call_case(
            "invalid_signature",
            token=tamper_token(root["token"]),
            expected_decision="deny",
            expected_code="agent_auth_invalid_signature",
            expect_receipt=True,
        )
        wait_until = float(expired["exp"]) + 1.0
        remaining = wait_until - time.time()
        if remaining > 0:
            time.sleep(remaining)
        call_case(
            "expired_token",
            token=expired["token"],
            expected_decision="deny",
            expected_code="agent_auth_expired",
            expect_receipt=True,
        )
        call_case(
            "delegated_child_allowed",
            token=child["token"],
            expected_decision="allow",
            expected_code="agent_auth_allowed",
            expect_receipt=True,
        )
        post_json(
            base + "/v1/revoke",
            {
                "jti": root["jti"],
                "reason": "prototype_revocation",
                "actor": "demo-admin",
            },
            {"X-AgentIAM-Admin": ADMIN},
        )
        call_case(
            "revoked_ancestor",
            token=child["token"],
            expected_decision="deny",
            expected_code="agent_auth_revoked",
            expect_receipt=True,
        )

        client.close()
        client = None
        server_log.flush()
        broker_log.flush()
        time.sleep(0.2)
        audit_text = (tmp / "receipts.jsonl").read_text(encoding="utf-8")
        audit_records = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
        chain_valid, chain_errors = verify_audit_chain(
            audit_records, public_key=receipt_public_key, expected_kid=receipt_kid
        )
        if not chain_valid:
            errors.extend(f"audit chain: {message}" for message in chain_errors)
        if len(audit_records) != len(case_specs):
            errors.append(
                f"audit record count {len(audit_records)} is not case count {len(case_specs)}"
            )
        for index, (record, case) in enumerate(
            zip(audit_records, case_specs, strict=False), start=1
        ):
            if record.get("decision") != case["expected_decision"]:
                errors.append(f"audit {index}: decision mismatch")
            if record.get("code") != case["expected_code"]:
                errors.append(f"audit {index}: code mismatch")
            if record.get("arguments_sha256") != case["arguments_sha256"]:
                errors.append(f"audit {index}: arguments digest mismatch")
            if record.get("audit", {}).get("sequence") != index:
                errors.append(f"audit {index}: sequence mismatch")
            if case.get("receipt") is not None and record != case["receipt"]:
                errors.append(f"audit {index}: returned receipt does not match the audit record")

        results = {
            "profile": PROFILE,
            "extension": EXTENSION_KEY,
            "captured_at": datetime.now(UTC).isoformat(),
            "agentiam_version": __version__,
            "receipt_kid": receipt_kid,
            "cases": [
                {key: value for key, value in case.items() if key != "receipt"}
                for case in case_specs
            ],
            "audit_chain": {
                "valid": chain_valid,
                "records": len(audit_records),
                "errors": chain_errors,
            },
            "errors": errors,
        }
        (HERE / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        (HERE / "results.audit.jsonl").write_text(audit_text, encoding="utf-8")
        (HERE / "results.receipt_public_key.txt").write_bytes(receipt_public.read_bytes())
        for case in case_specs:
            print(
                f"{case['name']:<28} {case['decision']:<5} {case['code']:<32} "
                f"upstream+{case['upstream_calls_delta']} "
                f"receipt={'valid' if case['receipt_signature_valid'] else 'none'}"
            )
        print(f"audit chain: {len(audit_records)} records, valid={chain_valid}")
        if errors:
            print("errors:")
            for error in errors:
                print("  " + error)
            return 1
        cleanup_ok = True
        print("all checks passed")
        return 0
    finally:
        if client is not None:
            client.close()
        if broker is not None:
            broker.terminate()
            try:
                broker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                broker.kill()
                broker.wait(timeout=5)
        broker_log.close()
        server_log.close()
        upstream.shutdown()
        if cleanup_ok:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f"kept temporary directory for debugging: {tmp}")
        # The temp directory is removed on success. On failure it is retained.
        # The results files are already written to HERE.


if __name__ == "__main__":
    raise SystemExit(main())
