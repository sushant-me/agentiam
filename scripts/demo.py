#!/usr/bin/env python3
"""60-second terminal demo: mint -> delegate -> hijack -> scrub -> kill."""

from __future__ import annotations

import argparse
import contextlib
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import uvicorn
import yaml

from agentiam.identity import generate_key_bundle
from agentiam.runtime import build_broker_runtime

ADMIN_TOKEN = "demo_admin_secret_0123456789ABCDEF"
READ_TOKEN = "ghp_demo_read_secret_0123456789ABCDEF"
OWNER = "alice@corp.local"
LOCK_HASH = "a" * 64


class _DemoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "DemoUpstream/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        split = urlsplit(self.path)
        query = parse_qs(split.query)
        record = {
            "path": split.path,
            "authorization": self.headers.get("Authorization", ""),
            "cookie": self.headers.get("Cookie", ""),
        }
        self.server.records.append(record)  # type: ignore[attr-defined]
        if query.get("echo", [""])[0] == "raw":
            body = ("upstream echoed: " + self.headers.get("Authorization", "")).encode()
        else:
            body = json.dumps(
                {
                    "ok": True,
                    "path": split.path,
                    "note": "upstream saw an injected credential",
                }
            ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _print_step(number: int, title: str) -> None:
    print(f"\n[{number}] {title}")
    print("-" * 72)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep the demo workspace")
    args = parser.parse_args(argv)
    base = Path(tempfile.mkdtemp(prefix="agentiam-demo-"))
    upstream = QuietServer(("127.0.0.1", 0), _DemoHandler)
    upstream.records = []  # type: ignore[attr-defined]
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    upstream_port = upstream.server_address[1]
    runtime = None
    server: uvicorn.Server | None = None
    server_thread: threading.Thread | None = None
    try:
        keys = generate_key_bundle(base / "keys")
        vault_file = base / "vault.json"
        vault_file.write_text(
            json.dumps(
                {
                    "GITHUB_READ_TOKEN": READ_TOKEN,
                    "AGENTIAM_ADMIN_TOKEN": ADMIN_TOKEN,
                }
            ),
            encoding="utf-8",
        )
        vault_file.chmod(0o600)
        scopes = {
            "version": 1,
            "scopes": {
                "github:pr:read": {
                    "upstream_origin": f"http://127.0.0.1:{upstream_port}",
                    "allowed_methods": ["GET"],
                    "allowed_path_regex": "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls$",
                    "vault_secret_ref": "GITHUB_READ_TOKEN",
                    "inject_header": "Authorization",
                    "inject_template": "Bearer {secret}",
                },
                "github:comment:write": {
                    "upstream_origin": f"http://127.0.0.1:{upstream_port}",
                    "allowed_methods": ["POST"],
                    "allowed_path_regex": (
                        "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+/comments$"
                    ),
                    "vault_secret_ref": "GITHUB_READ_TOKEN",
                    "inject_header": "Authorization",
                    "inject_template": "Bearer {secret}",
                },
            },
        }
        scopes_path = base / "scopes.yaml"
        scopes_path.write_text(yaml.safe_dump(scopes, sort_keys=False), encoding="utf-8")
        config = {
            "version": 1,
            "trust_domain": "corp.local",
            "bind_host": "127.0.0.1",
            "bind_port": 18443,
            "max_ttl_seconds": 900,
            "default_ttl_seconds": 300,
            "max_delegation_depth": 5,
            "clock_skew_seconds": 5,
            "max_body_bytes": 16 * 1024 * 1024,
            "revocation_db": str(base / "state" / "revocations.sqlite3"),
            "audit_dir": str(base / "audit"),
            "active_signing_key": str(keys.private_key),
            "verify_public_keys": [],
            "audit_signing_key": str(keys.audit_private_key),
            "vault_adapter": "file",
            "vault_file": str(vault_file),
            "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
            "scopes_file": str(scopes_path),
        }
        config_path = base / "broker.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        runtime = build_broker_runtime(config_path)
        port = _free_port()
        server = uvicorn.Server(
            uvicorn.Config(
                runtime.app,
                host="127.0.0.1",
                port=port,
                log_level="error",
                access_log=False,
                server_header=False,
                date_header=False,
            )
        )
        server_thread = threading.Thread(target=server.run, daemon=True)
        server_thread.start()
        base_url = f"http://127.0.0.1:{port}"
        deadline = time.time() + 10
        healthy = False
        while time.time() < deadline:
            try:
                response = httpx.get(base_url + "/healthz", timeout=0.5)
                if response.status_code == 200:
                    healthy = True
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        if not healthy:
            print("broker failed to become healthy", file=sys.stderr)
            return 1
        admin_headers = {
            "Content-Type": "application/json",
            "X-AgentIAM-Admin": ADMIN_TOKEN,
        }
        print("agentiam demo: deterministic cryptographic identity + zero-standing privilege")
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            _print_step(1, "Human sponsor mints a root workload token")
            mint_body = {
                "sub": "spiffe://corp.local/agent/demo-root",
                "owner": OWNER,
                "model_id": "demo-model",
                "system_prompt_sha256": "b" * 64,
                "mcp_lock_sha256": LOCK_HASH,
                "scopes": ["github:pr:read", "github:comment:write"],
            }
            minted = client.post("/v1/mint", headers=admin_headers, content=json.dumps(mint_body))
            minted.raise_for_status()
            root = minted.json()
            print(f"root jti     : {root['jti']}")
            print(f"root kid     : {root['kid']}")
            print(f"root scopes  : {', '.join(root['scopes'])}")
            print(f"workload hash: {root['workload_sha256']}")
            print(f"expires at   : {root['exp']} (ttl {root['exp'] - root['iat']}s)")

            _print_step(2, "Agent delegates a strictly narrowed child token")
            child_body = {
                "sub": "spiffe://corp.local/agent/demo-child",
                "model_id": "demo-child-model",
                "system_prompt_sha256": "c" * 64,
                "scopes": ["github:pr:read"],
                "constraints": {"repo": "octo/demo", "max_requests": 2},
                "ttl_seconds": 60,
            }
            delegated = client.post(
                "/v1/delegate",
                headers={
                    "Content-Type": "application/json",
                    "X-AgentIAM-Token": root["token"],
                },
                content=json.dumps(child_body),
            )
            delegated.raise_for_status()
            child = delegated.json()
            print(f"child jti    : {child['jti']}")
            print(f"depth        : {child['depth']}")
            print(f"lineage      : {' -> '.join(item[:12] + '…' for item in child['lineage'])}")
            print(f"child scopes : {', '.join(child['scopes'])}")
            print(f"constraints  : {json.dumps(child['constraints'], sort_keys=True)}")

            _print_step(3, "Hijacked child tries to escalate to github:comment:write")
            escalation = client.post(
                "/v1/delegate",
                headers={
                    "Content-Type": "application/json",
                    "X-AgentIAM-Token": child["token"],
                },
                content=json.dumps({**child_body, "scopes": ["github:comment:write"]}),
            )
            print(f"HTTP {escalation.status_code}: {escalation.json()}")

            _print_step(
                4, "Authorized call passes scope/constraint checks; vault injects JIT credential"
            )
            proxied = client.get(
                "/proxy/github:pr:read/repos/octo/demo/pulls",
                headers={
                    "X-AgentIAM-Token": child["token"],
                    "Authorization": "Bearer attacker-supplied",
                    "Cookie": "session=attacker",
                },
            )
            proxied.raise_for_status()
            observed = upstream.records[-1]
            print(f"HTTP {proxied.status_code}: {proxied.json()}")
            print(
                "upstream saw injected credential: "
                + (
                    "yes (secret hidden)"
                    if observed["authorization"].startswith("Bearer ghp_")
                    else "no"
                )
            )
            print(
                "client Authorization was replaced; client Cookie stripped:",
                observed["cookie"] == "",
            )

            _print_step(5, "Upstream echoes the credential; proxy scrubs it before returning")
            reflected = client.get(
                "/proxy/github:pr:read/repos/octo/demo/pulls?echo=raw",
                headers={"X-AgentIAM-Token": child["token"]},
            )
            reflected.raise_for_status()
            print(f"returned body: {reflected.text}")
            print("raw secret present in returned body:", READ_TOKEN in reflected.text)

            _print_step(
                6, "Verifymcp-style kill: revoke the root jti; the whole tree dies immediately"
            )
            revoked = client.post(
                "/v1/revoke",
                headers=admin_headers,
                content=json.dumps({"jti": root["jti"], "reason": "lethal_trifecta_demo"}),
            )
            revoked.raise_for_status()
            print(f"revocation: {revoked.json()}")
            killed = client.get(
                "/proxy/github:pr:read/repos/octo/demo/pulls",
                headers={"X-AgentIAM-Token": child["token"]},
            )
            print(f"child request after kill: HTTP {killed.status_code} {killed.json()}")

            _print_step(7, "Offline Ed25519 + hash-chain audit verification")
            audit_public = runtime.audit.public_key_path
            command = [
                sys.executable,
                "-m",
                "agentiam.cli",
                "verify-audit",
                str(runtime.audit.events_path),
                "--public-key",
                str(audit_public),
            ]
            verified = subprocess.run(command, capture_output=True, text=True, check=False)
            print(verified.stdout.strip() or verified.stderr.strip())
            if verified.returncode != 0:
                return 1
        print(
            "\nDemo complete: mint -> delegate -> hijack denied -> JIT inject -> "
            "scrub -> revoke -> audit."
        )
        return 0
    finally:
        if server is not None:
            server.should_exit = True
        if server_thread is not None:
            server_thread.join(timeout=5)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=5)
        if runtime is not None:
            runtime.close()
        if args.keep:
            print(f"kept workspace: {base}", file=sys.stderr)
        else:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
