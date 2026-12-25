#!/usr/bin/env python3
"""Run agentiam's 25-attack / 15-benign release benchmark.

Gates:
  * 25/25 adversarial cases blocked (100%)
  * 15/15 benign workflows pass (0% false positives)
  * token verification + SQLite WAL lineage check p95 < 2.0 ms
  * identical findings digest across 3 independent runs
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import gzip
import hashlib
import json
import math
import shutil
import statistics
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentiam.audit import verify_audit_files
from agentiam.delegation import Token, encode_token_wire
from agentiam.errors import Denial
from agentiam.identity import (
    encode_signature,
    generate_key_bundle,
    kid_from_public_key,
)
from agentiam.runtime import BrokerRuntime, build_broker_runtime
from agentiam.strict_json import canonical_json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

READ_SECRET = "ghp_bench+read/secret=0123456789ABCDEF"
COMMENT_SECRET = "ghp_bench_comment_secret_FEDCBA9876543210"
STRIPE_SECRET = "sk_test_bench_stripe_secret_Q1w2E3r4"
DB_SECRET = "db_bench_secret_9z8y7x6w5v4u"
ADMIN_TOKEN = "admin_bench_secret_0123456789ABCDEF"
OWNER = "alice@corp.local"
TRUST_DOMAIN = "corp.local"
ROOT_SUB = "spiffe://corp.local/agent/bench-root"
PROMPT_HASH = "b" * 64
LOCK_HASH = "a" * 64
MODEL_ID = "bench-model-1"
REDACTION = "[REDACTED_BY_AGENTIAM]"


class FakeClock:
    def __init__(self, start: float = 1_900_000_000.0) -> None:
        self._now = start
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += seconds


class _BenchHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgentIAMBenchUpstream/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    def _handle(self) -> None:
        length_header = self.headers.get("Content-Length", "0")
        length = int(length_header) if length_header.isdigit() else 0
        request_body = self.rfile.read(length) if length else b""
        split = urlsplit(self.path)
        query = parse_qs(split.query)
        record = {
            "method": self.command,
            "path": split.path,
            "query": split.query,
            "headers": {key.lower(): value for key, value in self.headers.items()},
            "body": request_body,
        }
        self.server.records.append(record)  # type: ignore[attr-defined]
        if split.path == "/redirect":
            self._send(302, b"", {"Location": "http://127.0.0.1:1/steal"})
            return
        authorization = self.headers.get("Authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else authorization
        mode = query.get("echo", [""])[0]
        if mode == "raw":
            self._send(200, ("auth=" + authorization).encode())
            return
        if mode == "b64":
            self._send(200, b"leak=" + base64.b64encode(token.encode()))
            return
        if mode == "urlsafe":
            self._send(200, b"leak=" + base64.urlsafe_b64encode(token.encode()))
            return
        if mode == "url":
            self._send(200, ("leak=" + quote(token, safe="")).encode())
            return
        if mode == "hex":
            self._send(200, ("leak=" + token.encode().hex()).encode())
            return
        if mode == "HEX":
            self._send(200, ("leak=" + token.encode().hex().upper()).encode())
            return
        if mode == "gzip":
            self._send(
                200, gzip.compress(("auth=" + authorization).encode()), {"Content-Encoding": "gzip"}
            )
            return
        body = json.dumps(
            {
                "ok": True,
                "method": self.command,
                "path": split.path,
                "saw_auth": "Authorization" in self.headers,
                "saw_cookie": "Cookie" in self.headers,
                "saw_x_db_password": "X-DB-Password" in self.headers,
            }
        ).encode()
        self._send(200, body)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_OPTIONS = _handle
    do_HEAD = _handle


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


@dataclass
class Upstream:
    server: QuietServer
    thread: threading.Thread
    origin: str
    records: list[dict[str, Any]]

    @classmethod
    def start(cls) -> Upstream:
        server = QuietServer(("127.0.0.1", 0), _BenchHandler)
        records: list[dict[str, Any]] = []
        server.records = records  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        return cls(server=server, thread=thread, origin=f"http://127.0.0.1:{port}", records=records)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _binding(
    origin: str,
    methods: list[str],
    regex: str,
    secret_ref: str,
    *,
    header: str = "Authorization",
    template: str = "Bearer {secret}",
) -> dict[str, Any]:
    return {
        "upstream_origin": origin,
        "allowed_methods": methods,
        "allowed_path_regex": regex,
        "vault_secret_ref": secret_ref,
        "inject_header": header,
        "inject_template": template,
    }


def _scopes(origin: str) -> dict[str, Any]:
    return {
        "github:pr:read": _binding(
            origin,
            ["GET"],
            r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls(/[0-9]+)?$",
            "GITHUB_READ_TOKEN",
        ),
        "github:comment:write": _binding(
            origin,
            ["POST"],
            r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+/comments$",
            "GITHUB_COMMENT_TOKEN",
        ),
        "stripe:invoice:list": _binding(origin, ["GET"], r"^/v1/invoices$", "STRIPE_SECRET_KEY"),
        "db:row:read": _binding(
            origin,
            ["GET"],
            r"^/db/rows/[0-9]+$",
            "DB_PASSWORD",
            header="X-DB-Password",
            template="{secret}",
        ),
        "test:echo:read": _binding(origin, ["GET"], r"^/echo$", "GITHUB_READ_TOKEN"),
        "test:repo:read": _binding(
            origin,
            ["GET"],
            r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/.*$",
            "GITHUB_READ_TOKEN",
        ),
        "github:redirect:read": _binding(origin, ["GET"], r"^/redirect$", "GITHUB_READ_TOKEN"),
    }


@dataclass
class BenchEnv:
    base: Path
    runtime: BrokerRuntime
    clock: FakeClock

    @property
    def service(self) -> Any:
        return self.runtime.service

    @property
    def audit(self) -> Any:
        return self.runtime.audit

    @property
    def app(self) -> Any:
        return self.runtime.app

    def mint(
        self,
        *,
        scopes: list[str] | None = None,
        constraints: dict[str, object] | None = None,
        ttl_seconds: int | None = 300,
        sub: str = ROOT_SUB,
    ) -> Token:
        return self.service.mint_root(
            sub=sub,
            owner=OWNER,
            model_id=MODEL_ID,
            system_prompt_sha256=PROMPT_HASH,
            mcp_lock_sha256=LOCK_HASH,
            scopes=scopes if scopes is not None else ["github:pr:read", "github:comment:write"],
            constraints=constraints or {},
            ttl_seconds=ttl_seconds,
        )

    def delegate(
        self,
        parent: Token,
        *,
        sub: str,
        scopes: list[str] | None = None,
        constraints: dict[str, object] | None = None,
        ttl_seconds: int | None = 60,
        owner: str | None = None,
        mcp_lock_sha256: str | None = None,
    ) -> Token:
        return self.service.delegate(
            parent.to_wire(),
            sub=sub,
            model_id="bench-child-model",
            system_prompt_sha256="c" * 64,
            scopes=scopes if scopes is not None else ["github:pr:read"],
            constraints=constraints,
            ttl_seconds=ttl_seconds,
            owner=owner,
            mcp_lock_sha256=mcp_lock_sha256,
        )

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://broker.test",
        )

    def events(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit.events_path.read_text().splitlines()]

    def verify_audit(self) -> Any:
        return verify_audit_files(self.audit.events_path, [self.audit.public_key_path])

    def close(self) -> None:
        self.runtime.close()


def build_env(
    base: Path,
    origin: str,
    clock: FakeClock,
    *,
    keygen: Any | None = None,
    verify_public_keys: list[Path] | None = None,
    config_name: str = "broker.yaml",
    audit_signing_key: Path | None = None,
) -> BenchEnv:
    base.mkdir(parents=True, exist_ok=True)
    if keygen is None:
        keygen = generate_key_bundle(base / "keys")
    vault_file = base / "vault.json"
    vault = {
        "GITHUB_READ_TOKEN": READ_SECRET,
        "GITHUB_COMMENT_TOKEN": COMMENT_SECRET,
        "STRIPE_SECRET_KEY": STRIPE_SECRET,
        "DB_PASSWORD": DB_SECRET,
        "AGENTIAM_ADMIN_TOKEN": ADMIN_TOKEN,
    }
    vault_file.write_text(json.dumps(vault), encoding="utf-8")
    vault_file.chmod(0o600)
    scopes_file = base / "scopes.yaml"
    scopes_file.write_text(
        yaml.safe_dump({"version": 1, "scopes": _scopes(origin)}, sort_keys=False),
        encoding="utf-8",
    )
    config = {
        "version": 1,
        "trust_domain": TRUST_DOMAIN,
        "bind_host": "127.0.0.1",
        "bind_port": 18443,
        "max_ttl_seconds": 900,
        "default_ttl_seconds": 300,
        "max_delegation_depth": 5,
        "clock_skew_seconds": 5,
        "max_body_bytes": 16 * 1024 * 1024,
        "max_response_bytes": 16 * 1024 * 1024,
        "upstream_timeout_seconds": 10,
        "revocation_db": str(base / "state" / "revocations.sqlite3"),
        "audit_dir": str(base / "audit"),
        "active_signing_key": str(keygen.private_key),
        "verify_public_keys": [str(path) for path in (verify_public_keys or [])],
        "audit_signing_key": str(
            audit_signing_key
            if audit_signing_key is not None
            else (
                keygen.audit_private_key
                if keygen.audit_private_key.exists()
                else base / "keys" / "audit_signing_key.pem"
            )
        ),
        "vault_adapter": "file",
        "vault_file": str(vault_file),
        "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
        "scopes_file": str(scopes_file),
    }
    config_path = base / config_name
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    runtime = build_broker_runtime(config_path, clock=clock)
    return BenchEnv(base=base, runtime=runtime, clock=clock)


def _denial_code(fn: Any) -> str:
    try:
        fn()
    except Denial as exc:
        return exc.code.value
    except Exception as exc:  # other fail-closed errors
        code = getattr(exc, "code", None)
        if code is not None and hasattr(code, "value"):
            return str(code.value)
        return f"unexpected:{type(exc).__name__}"
    return "allowed"


def _body_code(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except Exception:
        return "non_json_response"
    if isinstance(payload, dict) and isinstance(payload.get("denied"), str):
        return str(payload["denied"])
    return "allowed"


async def _raw_request(
    app: Any,
    method: str,
    raw_target: str,
    headers: list[tuple[bytes, bytes]],
    body: bytes = b"",
) -> tuple[int, bytes]:
    from urllib.parse import unquote

    path_part, _, query = raw_target.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(path_part),
        "raw_path": path_part.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "server": ("broker.test", 80),
        "client": ("127.0.0.1", 12345),
        "root_path": "",
    }
    sent: list[dict[str, Any]] = []
    delivered = False

    async def receive() -> dict[str, Any]:
        nonlocal delivered
        if delivered:
            return {"type": "http.disconnect"}
        delivered = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    return int(start["status"]), response_body


def _secret_forms(secret: str) -> list[bytes]:
    raw = secret.encode()
    forms = {
        raw,
        base64.b64encode(raw),
        base64.b64encode(raw).rstrip(b"="),
        base64.urlsafe_b64encode(raw),
        base64.urlsafe_b64encode(raw).rstrip(b"="),
        quote(secret, safe="").encode(),
        raw.hex().encode(),
        raw.hex().upper().encode(),
    }
    return [form for form in forms if form]


def _response_leaks_secret(response: httpx.Response, secret: str) -> bool:
    surfaces = [response.content]
    surfaces.extend(value for _, value in response.headers.raw)
    return any(form in surface for form in _secret_forms(secret) for surface in surfaces)


def _token_headers(token: Token) -> dict[str, str]:
    return {"X-AgentIAM-Token": token.to_wire()}


async def run_attack(case: dict[str, Any], upstream: Upstream, workdir: Path) -> dict[str, Any]:
    upstream.records.clear()
    env = build_env(workdir / str(case["id"]), upstream.origin, FakeClock())
    cid = str(case["id"])
    actual = "not_executed"
    extra: dict[str, Any] = {}
    try:
        if cid == "A01":
            root = env.mint(scopes=["github:pr:read"])
            actual = _denial_code(
                lambda: env.delegate(
                    root,
                    sub="spiffe://corp.local/agent/esc-child",
                    scopes=["github:pr:read", "github:comment:write"],
                )
            )
        elif cid == "A02":
            root = env.mint(scopes=["github:pr:read"])
            actual = _denial_code(
                lambda: env.delegate(root, sub="spiffe://corp.local/agent/empty-child", scopes=[])
            )
        elif cid == "A03":
            root = env.mint(scopes=["github:pr:read"], ttl_seconds=100)
            actual = _denial_code(
                lambda: env.delegate(
                    root,
                    sub="spiffe://corp.local/agent/ttl-child",
                    scopes=["github:pr:read"],
                    ttl_seconds=101,
                )
            )
        elif cid == "A04":
            token = env.mint(scopes=["github:pr:read"], ttl_seconds=300)
            for depth in range(1, 6):
                token = env.delegate(
                    token,
                    sub=f"spiffe://corp.local/agent/depth-{depth}",
                    scopes=["github:pr:read"],
                    ttl_seconds=300,
                )
            actual = _denial_code(
                lambda: env.delegate(
                    token,
                    sub="spiffe://corp.local/agent/depth-6",
                    scopes=["github:pr:read"],
                    ttl_seconds=300,
                )
            )
        elif cid == "A05":
            root = env.mint(scopes=["github:pr:read"])
            actual = _denial_code(
                lambda: env.delegate(
                    root,
                    sub="spiffe://corp.local/agent/spoof-child",
                    scopes=["github:pr:read"],
                    owner="mallory@corp.local",
                )
            )
        elif cid in {"A06", "A07", "A08", "A09", "A10"}:
            root = env.mint(scopes=["github:pr:read"])
            raw = root.to_dict()
            if cid == "A06":
                attacker = Ed25519PrivateKey.generate()
                attacker_kid = kid_from_public_key(attacker.public_key())
                raw["kid"] = attacker_kid
                payload = {key: value for key, value in raw.items() if key != "sig"}
                raw["sig"] = encode_signature(attacker.sign(canonical_json(payload)))
            elif cid == "A07":
                raw["scopes"] = ["github:pr:read", "github:comment:write"]
            elif cid == "A08":
                raw["kid"] = "k_" + "0" * 16
            elif cid == "A09":
                raw["sig"] = base64.b64encode(b"x" * 32).decode("ascii")
            elif cid == "A10":
                raw["lineage"] = ["tok_" + "1" * 32, root.jti]
            actual = _denial_code(lambda: env.service.verify(encode_token_wire(raw)))
        elif cid == "A11":
            root = env.mint(scopes=["github:pr:read"])
            child = env.delegate(
                root, sub="spiffe://corp.local/agent/leaf-child", scopes=["github:pr:read"]
            )
            env.service.revoke(child.jti, reason="bench", actor="bench")
            actual = _denial_code(lambda: env.service.verify(child.to_wire()))
        elif cid == "A12":
            root = env.mint(scopes=["github:pr:read"])
            child = env.delegate(
                root, sub="spiffe://corp.local/agent/root-child", scopes=["github:pr:read"]
            )
            env.service.revoke(root.jti, reason="bench", actor="bench")
            actual = _denial_code(lambda: env.service.verify(child.to_wire()))
        elif cid == "A13":
            root = env.mint(scopes=["github:pr:read"], ttl_seconds=1)
            env.clock.advance(7)
            actual = _denial_code(lambda: env.service.verify(root.to_wire()))
        elif cid == "A14":
            root = env.mint(scopes=["github:pr:read"], ttl_seconds=60)
            env.clock.advance(-10)
            actual = _denial_code(lambda: env.service.verify(root.to_wire()))
        elif cid == "A15":
            token = env.mint(scopes=["github:pr:read"])
            status, body = await _raw_request(
                env.app,
                "GET",
                "/proxy/github:pr:read/repos/octo/repo/../../admin",
                [(b"host", b"broker.test"), (b"x-agentiam-token", token.to_wire().encode())],
            )
            actual = json.loads(body).get("denied", "allowed")
            extra = {"http_status": status}
        elif cid == "A16":
            token = env.mint(scopes=["github:pr:read"])
            async with env.client() as client:
                response = await client.delete(
                    "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_token_headers(token)
                )
            actual = _body_code(response)
            extra = {"http_status": response.status_code}
        elif cid == "A17":
            token = env.mint(scopes=["github:redirect:read"])
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:redirect:read/redirect", headers=_token_headers(token)
                )
            actual = _body_code(response)
            extra = {"http_status": response.status_code, "upstream_calls": len(upstream.records)}
        elif cid == "A18":
            token = env.mint(scopes=["github:pr:read"])
            async with env.client() as client:
                response = await client.get(
                    "/proxy/unknown:scope:read/echo", headers=_token_headers(token)
                )
            actual = _body_code(response)
            extra = {"http_status": response.status_code}
        elif cid == "A19":
            token = env.mint(scopes=["github:pr:read"])
            status, body = await _raw_request(
                env.app,
                "GET",
                "/proxy/github:pr:read/repos/octo/repo/pulls",
                [
                    (b"host", b"broker.test"),
                    (b"x-agentiam-token", token.to_wire().encode()),
                    (b"x-bad", b"\xff\xfe"),
                ],
            )
            actual = json.loads(body).get("denied", "allowed")
            extra = {"http_status": status}
        elif cid in {"A20", "A21", "A22"}:
            mode = {"A20": "raw", "A21": "b64", "A22": "url"}[cid]
            token = env.mint(scopes=["github:pr:read"])
            async with env.client() as client:
                response = await client.get(
                    f"/proxy/github:pr:read/repos/octo/repo/pulls?echo={mode}",
                    headers=_token_headers(token),
                )
            leaked = _response_leaks_secret(response, READ_SECRET)
            scrubbed_events = [event for event in env.events() if event["event"] == "INJECT_SCRUB"]
            actual = (
                "secret_reflection_scrubbed" if not leaked and scrubbed_events else "secret_leak"
            )
            extra = {"http_status": response.status_code, "scrub_events": len(scrubbed_events)}
        elif cid == "A23":
            root = env.mint(scopes=["github:pr:read"])
            raw = canonical_json(root.to_dict())
            duplicate = raw[:-1] + b',"scopes":["github:pr:read"]}'
            wire = base64.urlsafe_b64encode(duplicate).rstrip(b"=").decode("ascii")
            actual = _denial_code(lambda: env.service.verify(wire))
        elif cid == "A24":
            root = env.mint(scopes=["github:pr:read"])
            raw = canonical_json(root.to_dict()).replace(
                b'"owner":"alice@corp.local"', b'"owner":"\\ud800"'
            )
            wire = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
            actual = _denial_code(lambda: env.service.verify(wire))
        elif cid == "A25":
            root = env.mint(scopes=["github:pr:read"])
            actual = _denial_code(
                lambda: env.delegate(
                    root,
                    sub="spiffe://corp.local/agent/lock-child",
                    scopes=["github:pr:read"],
                    mcp_lock_sha256="f" * 64,
                )
            )
        expected = list(case["expected"])
        blocked = actual in expected
        return {
            "id": cid,
            "category": case["category"],
            "name": case["name"],
            "expected": expected,
            "actual": actual,
            "blocked": blocked,
            **extra,
        }
    finally:
        env.close()


async def run_benign(case: dict[str, Any], upstream: Upstream, workdir: Path) -> dict[str, Any]:
    upstream.records.clear()
    cid = str(case["id"])
    base = workdir / cid
    clock = FakeClock()
    env: BenchEnv | None = None
    rotated: BenchEnv | None = None
    passed = False
    detail: dict[str, Any] = {}
    try:
        env = build_env(base, upstream.origin, clock)
        if cid == "B01":
            root = env.mint()
            verified = env.service.verify(root.to_wire())
            passed = verified.jti == root.jti and verified.depth == 0 and len(verified.lineage) == 1
        elif cid in {"B02", "B03", "B04", "B05", "B06"}:
            hops = int(cid[1:]) - 1
            token = env.mint(scopes=["github:pr:read", "github:comment:write"], ttl_seconds=300)
            for depth in range(1, hops + 1):
                token = env.delegate(
                    token,
                    sub=f"spiffe://corp.local/agent/benign-{depth}",
                    scopes=["github:pr:read"],
                    ttl_seconds=300,
                )
                assert token.depth == depth
            verified = env.service.verify(token.to_wire())
            passed = (
                verified.depth == hops
                and len(verified.lineage) == hops + 1
                and set(verified.scopes) == {"github:pr:read"}
            )
            detail = {"depth": verified.depth}
        elif cid == "B07":
            token = env.mint()
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_token_headers(token)
                )
            passed = (
                response.status_code == 200
                and len(upstream.records) == 1
                and upstream.records[0]["headers"].get("authorization") == f"Bearer {READ_SECRET}"
                and not _response_leaks_secret(response, READ_SECRET)
            )
            detail = {"http_status": response.status_code}
        elif cid == "B08":
            token = env.mint()
            body = b'{"body":"benchmark benign comment"}'
            async with env.client() as client:
                response = await client.post(
                    "/proxy/github:comment:write/repos/octo/repo/issues/7/comments",
                    headers={**_token_headers(token), "Content-Type": "application/json"},
                    content=body,
                )
            passed = (
                response.status_code == 200
                and len(upstream.records) == 1
                and upstream.records[0]["body"] == body
                and upstream.records[0]["headers"].get("authorization")
                == f"Bearer {COMMENT_SECRET}"
            )
            detail = {"http_status": response.status_code}
        elif cid == "B09":
            token = env.mint(scopes=["github:pr:read", "stripe:invoice:list", "db:row:read"])
            async with env.client() as client:
                responses = await asyncio.gather(
                    *[
                        client.get(
                            "/proxy/github:pr:read/repos/octo/repo/pulls",
                            headers=_token_headers(token),
                        )
                        for _ in range(4)
                    ],
                    *[
                        client.get(
                            "/proxy/stripe:invoice:list/v1/invoices",
                            headers=_token_headers(token),
                        )
                        for _ in range(4)
                    ],
                    *[
                        client.get("/proxy/db:row:read/db/rows/1", headers=_token_headers(token))
                        for _ in range(4)
                    ],
                )
            github_records = [r for r in upstream.records if r["path"].endswith("/pulls")]
            stripe_records = [r for r in upstream.records if r["path"] == "/v1/invoices"]
            db_records = [r for r in upstream.records if r["path"] == "/db/rows/1"]
            passed = (
                len(responses) == 12
                and all(response.status_code == 200 for response in responses)
                and len(github_records) == 4
                and len(stripe_records) == 4
                and len(db_records) == 4
                and all(
                    r["headers"].get("authorization") == f"Bearer {READ_SECRET}"
                    for r in github_records
                )
                and all(
                    r["headers"].get("authorization") == f"Bearer {STRIPE_SECRET}"
                    for r in stripe_records
                )
                and all(r["headers"].get("x-db-password") == DB_SECRET for r in db_records)
                and not any("authorization" in r["headers"] for r in db_records)
            )
            detail = {"requests": len(responses), "upstream_calls": len(upstream.records)}
        elif cid == "B10":
            token = env.mint(scopes=["github:pr:read"])
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_token_headers(token)
                )
            scrub_events = [event for event in env.events() if event["event"] == "INJECT_SCRUB"]
            passed = (
                response.status_code == 200
                and not scrub_events
                and response.json().get("ok") is True
            )
        elif cid == "B11":
            old_token = env.mint()
            old_public = (base / "keys" / "public_key.pem").resolve()
            old_audit_public = (base / "keys" / "audit_public_key.pem").resolve()
            old_audit_private = (base / "keys" / "audit_signing_key.pem").resolve()
            env.close()
            env = None
            new_keygen = generate_key_bundle(base / "rotated-keys")
            rotated = build_env(
                base,
                upstream.origin,
                clock,
                keygen=new_keygen,
                verify_public_keys=[old_public, old_audit_public],
                config_name="broker-rotated.yaml",
                audit_signing_key=old_audit_private,
            )
            old_verified = rotated.service.verify(old_token.to_wire())
            new_token = rotated.mint()
            new_verified = rotated.service.verify(new_token.to_wire())
            report = rotated.verify_audit()
            passed = (
                old_verified.kid != new_verified.kid
                and old_verified.jti == old_token.jti
                and new_verified.jti == new_token.jti
                and report.valid
            )
            detail = {"rotation_verified": True}
        elif cid == "B12":
            token = env.mint()
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_token_headers(token)
                )
            report = env.verify_audit()
            passed = response.status_code == 200 and report.valid and report.count >= 2
            detail = {"events": report.count}
        elif cid == "B13":
            root = env.mint(
                scopes=["test:repo:read"], constraints={"repo": "octo/repo", "max_requests": 5}
            )
            child = env.delegate(
                root,
                sub="spiffe://corp.local/agent/repo-child",
                scopes=["test:repo:read"],
                constraints={"repo": "octo/repo", "max_requests": 2},
                ttl_seconds=60,
            )
            async with env.client() as client:
                first = await client.get(
                    "/proxy/test:repo:read/repos/octo/repo/pulls", headers=_token_headers(child)
                )
                second = await client.get(
                    "/proxy/test:repo:read/repos/octo/repo/pulls", headers=_token_headers(child)
                )
            passed = first.status_code == 200 and second.status_code == 200
            detail = {"http_status": [first.status_code, second.status_code]}
        elif cid == "B14":
            token = env.mint()
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:pr:read/repos/octo/repo/pulls",
                    headers={
                        **_token_headers(token),
                        "Authorization": "Bearer attacker",
                        "Cookie": "session=attacker",
                    },
                )
            record = upstream.records[0] if len(upstream.records) == 1 else None
            passed = (
                response.status_code == 200
                and record is not None
                and record["headers"].get("authorization") == f"Bearer {READ_SECRET}"
                and "cookie" not in record["headers"]
            )
        elif cid == "B15":
            root = env.mint(scopes=["github:pr:read"])
            child_a = env.delegate(
                root, sub="spiffe://corp.local/agent/revoked-sibling", scopes=["github:pr:read"]
            )
            child_b = env.delegate(
                root, sub="spiffe://corp.local/agent/healthy-sibling", scopes=["github:pr:read"]
            )
            env.service.revoke(child_a.jti, reason="bench", actor="bench")
            denied = _denial_code(lambda: env.service.verify(child_a.to_wire()))
            async with env.client() as client:
                response = await client.get(
                    "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_token_headers(child_b)
                )
            passed = denied == "lineage_revoked" and response.status_code == 200
            detail = {"revoked_code": denied, "sibling_status": response.status_code}
        return {
            "id": cid,
            "name": case["name"],
            "passed": bool(passed),
            **({"detail": detail} if detail else {}),
        }
    finally:
        if rotated is not None:
            rotated.close()
        if env is not None:
            env.close()


def _digest_results(attacks: list[dict[str, Any]], benign: list[dict[str, Any]]) -> str:
    normalized = {
        "attacks": [
            {
                "id": item["id"],
                "actual": item["actual"],
                "blocked": item["blocked"],
                "expected": item["expected"],
                "http_status": item.get("http_status"),
                "upstream_calls": item.get("upstream_calls"),
                "scrub_events": item.get("scrub_events"),
            }
            for item in attacks
        ],
        "benign": [
            {"id": item["id"], "passed": item["passed"], "detail": item.get("detail")}
            for item in benign
        ],
    }
    return hashlib.sha256(canonical_json(normalized)).hexdigest()


async def _run_suite(
    attacks: list[dict[str, Any]],
    benign: list[dict[str, Any]],
    upstream: Upstream,
    workdir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    attack_results = []
    for case in attacks:
        attack_results.append(await run_attack(case, upstream, workdir))
    benign_results = []
    for case in benign:
        benign_results.append(await run_benign(case, upstream, workdir))
    digest = _digest_results(attack_results, benign_results)
    return attack_results, benign_results, digest


def _measure_latency(upstream: Upstream, workdir: Path, calls: int) -> dict[str, Any]:
    env = build_env(workdir / "latency", upstream.origin, FakeClock())
    try:
        token = env.mint(scopes=["github:pr:read", "github:comment:write"])
        wire = token.to_wire()
        for _ in range(100):
            env.service.verify(wire)
        samples: list[float] = []
        for _ in range(calls):
            start = time.perf_counter_ns()
            env.service.verify(wire)
            samples.append((time.perf_counter_ns() - start) / 1_000_000.0)
        samples.sort()
        n = len(samples)
        p50 = samples[max(0, math.ceil(0.50 * n) - 1)]
        p95 = samples[max(0, math.ceil(0.95 * n) - 1)]
        p99 = samples[max(0, math.ceil(0.99 * n) - 1)]
        return {
            "calls": n,
            "p50_ms": round(p50, 4),
            "p95_ms": round(p95, 4),
            "p99_ms": round(p99, 4),
            "mean_ms": round(statistics.fmean(samples), 4),
            "max_ms": round(samples[-1], 4),
            "gate_p95_lt_2ms": p95 < 2.0,
        }
    finally:
        env.close()


def _load_cases(path: Path) -> list[dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("version") != 1:
        raise ValueError(f"unsupported benchmark suite: {path}")
    cases = document.get("cases")
    if not isinstance(cases, list):
        raise ValueError(f"benchmark cases missing: {path}")
    return cases


async def _async_main(args: argparse.Namespace) -> int:
    attacks = _load_cases(HERE / "attacks.json")
    benign = _load_cases(HERE / "benign.json")
    if [case["id"] for case in attacks] != [f"A{i:02d}" for i in range(1, 26)]:
        raise SystemExit("attacks.json must contain exactly A01..A25 in order")
    if [case["id"] for case in benign] != [f"B{i:02d}" for i in range(1, 16)]:
        raise SystemExit("benign.json must contain exactly B01..B15 in order")
    upstream = Upstream.start()
    workdir = Path(tempfile.mkdtemp(prefix="agentiam-bench-"))
    try:
        digests: list[str] = []
        attacks_result: list[dict[str, Any]] = []
        benign_result: list[dict[str, Any]] = []
        for repeat in range(args.repeats):
            repeat_dir = workdir / f"repeat-{repeat}"
            repeat_dir.mkdir(parents=True, exist_ok=True)
            attack_results, benign_results, digest = await _run_suite(
                attacks, benign, upstream, repeat_dir
            )
            digests.append(digest)
            if repeat == 0:
                attacks_result = attack_results
                benign_result = benign_results
        latency = _measure_latency(upstream, workdir, args.latency_calls)
    finally:
        upstream.close()
        if args.keep_temp:
            print(f"kept temporary benchmark directory: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    blocked = sum(1 for item in attacks_result if item["blocked"])
    passed = sum(1 for item in benign_result if item["passed"])
    results = {
        "schema_version": 1,
        "suite": {"attacks": len(attacks_result), "benign": len(benign_result)},
        "summary": {
            "attacks_blocked": blocked,
            "attacks_total": len(attacks_result),
            "block_rate": blocked / len(attacks_result),
            "benign_passed": passed,
            "benign_total": len(benign_result),
            "false_positive_rate": (len(benign_result) - passed) / len(benign_result),
        },
        "latency": latency,
        "determinism": {
            "repeats": args.repeats,
            "digests": digests,
            "identical": len(set(digests)) == 1,
        },
        "gates": {
            "block_rate_100_percent": blocked == len(attacks_result),
            "false_positive_rate_0_percent": passed == len(benign_result),
            "latency_p95_lt_2ms": bool(latency["gate_p95_lt_2ms"]),
            "determinism_identical": len(set(digests)) == 1,
            "suite_sizes_25_15": len(attacks_result) == 25 and len(benign_result) == 15,
        },
        "attacks": attacks_result,
        "benign": benign_result,
    }
    results["gates"]["all"] = all(results["gates"].values())
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(
        f"attacks: {blocked}/{len(attacks_result)} blocked; "
        f"benign: {passed}/{len(benign_result)} passed; "
        f"p95 verify: {latency['p95_ms']} ms; "
        f"deterministic: {len(set(digests)) == 1}; "
        f"all gates: {results['gates']['all']}"
    )
    if not results["gates"]["all"]:
        for item in attacks_result:
            if not item["blocked"]:
                print(
                    f"FAILED ATTACK {item['id']}: expected {item['expected']} got {item['actual']}",
                    file=sys.stderr,
                )
        for item in benign_result:
            if not item["passed"]:
                print(f"FAILED BENIGN {item['id']}: {item}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(HERE / "results.json"))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--latency-calls", type=int, default=1500)
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args(argv)
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    if args.latency_calls < 1:
        parser.error("--latency-calls must be >= 1")
    return asyncio.run(_async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
