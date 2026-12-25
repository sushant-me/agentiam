from __future__ import annotations

import base64
import contextlib
import gzip
import json
import re
import threading
import time
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import pytest
import yaml

from agentiam.audit import verify_audit_files
from agentiam.delegation import Token
from agentiam.identity import (
    compute_workload_sha256,
    generate_key_bundle,
)
from agentiam.runtime import BrokerRuntime, build_broker_runtime

READ_SECRET = "ghp_test+read/secret=A1b2C3d4E5f6G7h8"
COMMENT_SECRET = "ghp_test+comment/secret=Z9y8X7w6V5u4T3s2"
STRIPE_SECRET = "sk_test_stripe_secret_Q1w2E3r4T5y6"
ADMIN_TOKEN = "admin_test_secret_0123456789ABCDEF"
PROMPT_HASH = "b" * 64
PROMPT_HASH_CHILD = "c" * 64
LOCK_HASH = "a" * 64
OWNER = "alice@corp.local"
TRUST_DOMAIN = "corp.local"
ROOT_SUB = "spiffe://corp.local/agent/root-agent"
CHILD_SUB = "spiffe://corp.local/agent/child-agent"
MODEL_ID = "test-model-1"


class FakeClock:
    def __init__(self, start: float | None = None) -> None:
        self._now = float(int(time.time())) if start is None else start
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += seconds


@dataclass
class Upstream:
    server: ThreadingHTTPServer
    thread: threading.Thread
    origin: str
    records: list[dict[str, Any]] = field(default_factory=list)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class _MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgentIAMTestUpstream/1.0"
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
            "raw_headers": [(key.lower(), value) for key, value in self.headers.items()],
            "body": request_body,
        }
        self.server.records.append(record)  # type: ignore[attr-defined]
        if split.path == "/redirect":
            self._send(302, b"", {"Location": "http://127.0.0.1:1/steal"})
            return
        if split.path == "/large":
            self._send(200, b"x" * (1024 * 1024))
            return
        authorization = self.headers.get("Authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else authorization
        mode = query.get("echo", [""])[0]
        if mode == "raw":
            body = ("auth=" + authorization).encode()
        elif mode == "b64":
            body = b"leak=" + base64.b64encode(token.encode())
        elif mode == "urlsafe":
            body = b"leak=" + base64.urlsafe_b64encode(token.encode())
        elif mode == "b64nopad":
            body = b"leak=" + base64.b64encode(token.encode()).rstrip(b"=")
        elif mode == "urlsafe_nopad":
            body = b"leak=" + base64.urlsafe_b64encode(token.encode()).rstrip(b"=")
        elif mode == "url":
            body = ("leak=" + quote(token, safe="")).encode()
        elif mode == "url_lower":
            encoded = quote(token, safe="")
            lowered = re.sub(r"%[0-9A-F]{2}", lambda match: match.group(0).lower(), encoded)
            body = ("leak=" + lowered).encode()
        elif mode == "hex":
            body = ("leak=" + token.encode().hex()).encode()
        elif mode == "HEX":
            body = ("leak=" + token.encode().hex().upper()).encode()
        elif mode == "header":
            self._send(200, b'{"ok":true}', {"X-Echo-Auth": authorization})
            return
        elif mode == "headerb64":
            self._send(
                200,
                b'{"ok":true}',
                {"X-Echo-Auth": base64.b64encode(token.encode()).decode("ascii")},
            )
            return
        elif mode == "gzip":
            raw = ("auth=" + authorization).encode()
            self._send(200, gzip.compress(raw), {"Content-Encoding": "gzip"})
            return
        elif mode == "deflate":
            raw = ("auth=" + authorization).encode()
            self._send(200, zlib.compress(raw), {"Content-Encoding": "deflate"})
            return
        elif mode == "x-gzip":
            raw = ("auth=" + authorization).encode()
            self._send(200, gzip.compress(raw), {"Content-Encoding": "x-gzip"})
            return
        elif mode == "br":
            self._send(200, b"not-really-brotli", {"Content-Encoding": "br"})
            return
        elif mode == "cookie":
            self._send(200, b'{"ok":true}', {"Set-Cookie": "session=upstream-cookie; HttpOnly"})
            return
        else:
            body = json.dumps(
                {
                    "ok": True,
                    "method": self.command,
                    "path": split.path,
                    "query": split.query,
                    "body_len": len(request_body),
                    "saw_auth": "Authorization" in self.headers,
                    "saw_cookie": "Cookie" in self.headers,
                    "saw_client_auth_hint": self.headers.get("X-Client-Secret", ""),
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


@pytest.fixture
def upstream() -> Iterator[Upstream]:
    class QuietServer(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    server = QuietServer(("127.0.0.1", 0), _MockHandler)
    server.daemon_threads = True
    records: list[dict[str, Any]] = []
    server.records = records  # type: ignore[attr-defined]
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    obj = Upstream(server=server, thread=thread, origin=f"http://127.0.0.1:{port}", records=records)
    try:
        yield obj
    finally:
        obj.close()


def _scope_binding(
    origin: str,
    methods: list[str],
    regex: str,
    secret_ref: str,
) -> dict[str, Any]:
    return {
        "upstream_origin": origin,
        "allowed_methods": methods,
        "allowed_path_regex": regex,
        "vault_secret_ref": secret_ref,
        "inject_header": "Authorization",
        "inject_template": "Bearer {secret}",
    }


def default_scopes(origin: str) -> dict[str, Any]:
    return {
        "github:pr:read": _scope_binding(
            origin,
            ["GET"],
            r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls(/[0-9]+)?$",
            "GITHUB_READ_TOKEN",
        ),
        "github:comment:write": _scope_binding(
            origin,
            ["POST"],
            r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+/comments$",
            "GITHUB_COMMENT_TOKEN",
        ),
        "stripe:invoice:list": _scope_binding(
            origin, ["GET"], r"^/v1/invoices$", "STRIPE_SECRET_KEY"
        ),
        "test:echo:read": _scope_binding(origin, ["GET"], r"^/echo$", "GITHUB_READ_TOKEN"),
        "test:echo:write": _scope_binding(origin, ["POST"], r"^/echo$", "GITHUB_READ_TOKEN"),
        "test:redirect:read": _scope_binding(origin, ["GET"], r"^/redirect$", "GITHUB_READ_TOKEN"),
        "test:large:read": _scope_binding(origin, ["GET"], r"^/large$", "GITHUB_READ_TOKEN"),
        "test:repo:read": _scope_binding(
            origin, ["GET"], r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/.*$", "GITHUB_READ_TOKEN"
        ),
    }


@dataclass
class TestEnv:
    runtime: BrokerRuntime
    clock: FakeClock
    admin_token: str
    config_path: Path
    root_sub: str = ROOT_SUB
    owner: str = OWNER
    model_id: str = MODEL_ID
    prompt_hash: str = PROMPT_HASH
    lock_hash: str = LOCK_HASH

    @property
    def config(self) -> Any:
        return self.runtime.config

    @property
    def service(self) -> Any:
        return self.runtime.service

    @property
    def audit(self) -> Any:
        return self.runtime.audit

    @property
    def revocations(self) -> Any:
        return self.runtime.revocations

    @property
    def app(self) -> Any:
        return self.runtime.app

    @property
    def scopes(self) -> Any:
        return self.runtime.scopes

    def mint(
        self,
        *,
        sub: str | None = None,
        owner: str | None = None,
        model_id: str | None = None,
        prompt_hash: str | None = None,
        mcp_lock_sha256: str | None = None,
        scopes: list[str] | None = None,
        constraints: dict[str, object] | None = None,
        ttl_seconds: int | None = 300,
    ) -> Token:
        return self.service.mint_root(
            sub=sub or self.root_sub,
            owner=owner or self.owner,
            model_id=model_id or self.model_id,
            system_prompt_sha256=prompt_hash or self.prompt_hash,
            mcp_lock_sha256=mcp_lock_sha256 or self.lock_hash,
            scopes=scopes if scopes is not None else ["github:pr:read", "github:comment:write"],
            constraints=constraints or {},
            ttl_seconds=ttl_seconds,
        )

    def delegate(
        self,
        parent: Token | str,
        *,
        sub: str = CHILD_SUB,
        model_id: str = "test-model-2",
        prompt_hash: str = PROMPT_HASH_CHILD,
        scopes: list[str] | None = None,
        constraints: dict[str, object] | None = None,
        ttl_seconds: int | None = 60,
        owner: str | None = None,
        mcp_lock_sha256: str | None = None,
    ) -> Token:
        wire = parent.to_wire() if isinstance(parent, Token) else parent
        return self.service.delegate(
            wire,
            sub=sub,
            model_id=model_id,
            system_prompt_sha256=prompt_hash,
            scopes=scopes if scopes is not None else ["github:pr:read"],
            constraints=constraints,
            ttl_seconds=ttl_seconds,
            owner=owner,
            mcp_lock_sha256=mcp_lock_sha256,
        )

    def verify_audit(self) -> Any:
        return verify_audit_files(
            self.audit.events_path,
            [self.audit.public_key_path],
        )

    def asgi_client(self) -> Any:
        import httpx

        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://broker.test",
        )


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    clock: FakeClock,
    upstream: Upstream,
) -> Iterator[Callable[..., TestEnv]]:
    runtimes: list[BrokerRuntime] = []
    counter = 0

    def factory(**kwargs: Any) -> TestEnv:
        nonlocal counter
        counter += 1
        base = tmp_path / f"env{counter}"
        base.mkdir(parents=True, exist_ok=True)
        keys = base / "keys"
        keygen = generate_key_bundle(keys)
        origin = kwargs.pop("upstream_origin", upstream.origin)
        scopes = kwargs.pop("scopes", None)
        if scopes is None:
            scopes = default_scopes(origin)
        scopes_path = base / "scopes.yaml"
        scopes_path.write_text(yaml.safe_dump({"version": 1, "scopes": scopes}), encoding="utf-8")
        admin_token = kwargs.pop("admin_token", ADMIN_TOKEN)
        vault_adapter = kwargs.pop("vault_adapter", "env")
        vault_file: Path | None = None
        secrets = {
            "GITHUB_READ_TOKEN": READ_SECRET,
            "GITHUB_COMMENT_TOKEN": COMMENT_SECRET,
            "STRIPE_SECRET_KEY": STRIPE_SECRET,
            "AGENTIAM_ADMIN_TOKEN": admin_token,
        }
        secrets.update(kwargs.pop("vault_secrets", {}))
        if vault_adapter == "file":
            vault_file = base / "vault.json"
            vault_file.write_text(json.dumps(secrets), encoding="utf-8")
            vault_file.chmod(0o600)
        else:
            for name, value in secrets.items():
                monkeypatch.setenv(name, value)
        config: dict[str, Any] = {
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
            "verify_public_keys": [],
            "audit_signing_key": str(keygen.audit_private_key),
            "vault_adapter": vault_adapter,
            "vault_file": str(vault_file) if vault_file is not None else None,
            "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
            "scopes_file": str(scopes_path),
        }
        config.update(kwargs)
        config_path = base / "broker.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        runtime = build_broker_runtime(
            config_path,
            allow_public_bind=False,
            clock=clock,
        )
        runtimes.append(runtime)
        env = TestEnv(
            runtime=runtime,
            clock=clock,
            admin_token=admin_token,
            config_path=config_path,
        )
        return env

    try:
        yield factory
    finally:
        for runtime in runtimes:
            runtime.close()
        while runtimes:
            runtimes.pop()


@pytest.fixture
def env(make_env: Callable[..., TestEnv]) -> TestEnv:
    return make_env()


def make_mcp_lock(path: Path, *, tool_name: str = "read_file") -> Path:
    """Write a valid auditmcp mcp-lock.json for mint integration tests."""

    from agentiam.strict_json import canonical_sha256

    entries = [{"name": tool_name, "sha256": "d" * 64}]
    document = {
        "lockfile_version": 1,
        "digest_algorithm": "sha256",
        "canonicalization": "sort_keys=True,ensure_ascii=False,separators=(',',':'),utf-8",
        "tools": entries,
        "tools_digest": canonical_sha256(entries),
    }
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


def workload_hash(
    *,
    model_id: str = MODEL_ID,
    prompt_hash: str = PROMPT_HASH,
    lock_hash: str = LOCK_HASH,
    owner: str = OWNER,
    sub: str = ROOT_SUB,
) -> str:
    return compute_workload_sha256(
        model_id=model_id,
        system_prompt_sha256=prompt_hash,
        mcp_lock_sha256=lock_hash,
        owner=owner,
        sub=sub,
        trust_domain=TRUST_DOMAIN,
    )
