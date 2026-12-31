"""Fail-closed ZSP boundary proxy, SSRF guard, and multi-encoding scrubber."""

from __future__ import annotations

import base64
import hmac
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import resources
from typing import Any
from urllib.parse import quote, quote_plus

import httpx
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .config import ScopeBinding, ScopesConfig
from .delegation import MAX_TOKEN_WIRE_CHARS, Token, TokenService
from .errors import AgentIAMError, DenialCode, deny
from .strict_json import StrictJSONError, parse_json_deny, parse_json_strict
from .vault import VaultAdapter, VaultError

REDACTION = b"[REDACTED_BY_AGENTIAM]"
REDACTION_TEXT = "[REDACTED_BY_AGENTIAM]"
MAX_PATH_CHARS = 2048
_HOP_BY_HOP: frozenset[bytes] = frozenset(
    {
        b"connection",
        b"keep-alive",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"trailers",
        b"transfer-encoding",
        b"upgrade",
    }
)
_STRIPPED_REQUEST_HEADERS = _HOP_BY_HOP | frozenset(
    {
        b"host",
        b"authorization",
        b"cookie",
        b"content-length",
        b"accept-encoding",
        b"expect",
        b"x-agentiam-token",
        b"x-agentiam-admin",
    }
)
_STRIPPED_RESPONSE_HEADERS = _HOP_BY_HOP | frozenset(
    {
        b"content-length",
        b"content-encoding",
        b"set-cookie",
        b"x-agentiam-token",
        b"x-agentiam-admin",
    }
)
_ALLOWED_CONTENT_ENCODINGS = frozenset({"", "identity", "gzip", "deflate"})
_ASCII_LOWER_HEX_RE = re.compile(rb"%[0-9A-F]{2}")
_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


@dataclass(frozen=True)
class _HeaderInspection:
    token_wire: str | None
    forward: list[tuple[bytes, bytes]]
    content_type: str | None
    content_length: str | None
    admin_header: str | None
    authorization: str | None


def _header_raw_values(raw_headers: Sequence[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    return [value for key, value in raw_headers if key.lower() == name]


def _inspect_request_headers(
    raw_headers: Sequence[tuple[bytes, bytes]], *, require_token: bool
) -> _HeaderInspection:
    """Validate ASCII-only headers and produce the upstream-safe header list."""

    parsed: list[tuple[bytes, bytes]] = []
    for name, value in raw_headers:
        if not name or any(byte < 0x21 or byte > 0x7E or byte == 0x3A for byte in name):
            raise deny(DenialCode.MALFORMED_REQUEST, "request contains an invalid header name")
        if any(byte < 0x20 or byte > 0x7E for byte in value):
            raise deny(DenialCode.MALFORMED_REQUEST, "request headers must be printable ASCII")
        parsed.append((bytes(name), bytes(value)))

    for name in (
        b"x-agentiam-token",
        b"content-length",
        b"content-type",
        b"host",
        b"x-agentiam-admin",
    ):
        if len(_header_raw_values(parsed, name)) > 1:
            raise deny(
                DenialCode.MALFORMED_REQUEST, f"duplicate {name.decode()} header is not allowed"
            )

    token_values = _header_raw_values(parsed, b"x-agentiam-token")
    token_wire: str | None = None
    if require_token:
        if len(token_values) != 1:
            raise deny(
                DenialCode.MALFORMED_REQUEST, "exactly one X-AgentIAM-Token header is required"
            )
        try:
            token_wire = token_values[0].decode("ascii")
        except UnicodeDecodeError as exc:  # pragma: no cover - ASCII check above
            raise deny(DenialCode.MALFORMED_REQUEST, "token header must be ASCII") from exc
        if not token_wire or len(token_wire) > MAX_TOKEN_WIRE_CHARS:
            raise deny(DenialCode.MALFORMED_REQUEST, "token header is empty or too large")

    connection_tokens: set[bytes] = set()
    for value in _header_raw_values(parsed, b"connection"):
        for item in value.split(b","):
            token = item.strip().lower()
            if token:
                connection_tokens.add(token)

    forward: list[tuple[bytes, bytes]] = []
    for name, value in parsed:
        lowered = name.lower()
        if lowered in _STRIPPED_REQUEST_HEADERS or lowered in connection_tokens:
            continue
        if lowered.startswith(b"x-agentiam-"):
            continue
        forward.append((name, value))

    content_type_values = _header_raw_values(parsed, b"content-type")
    content_length_values = _header_raw_values(parsed, b"content-length")
    admin_values = _header_raw_values(parsed, b"x-agentiam-admin")
    authorization_values = _header_raw_values(parsed, b"authorization")
    return _HeaderInspection(
        token_wire=token_wire,
        forward=forward,
        content_type=content_type_values[0].decode("ascii") if content_type_values else None,
        content_length=content_length_values[0].decode("ascii") if content_length_values else None,
        admin_header=admin_values[0].decode("ascii") if admin_values else None,
        authorization=authorization_values[0].decode("ascii") if authorization_values else None,
    )


async def _read_body(request: Request, max_bytes: int, content_length: str | None) -> bytes:
    if content_length is not None:
        if not content_length.isdigit():
            raise deny(DenialCode.MALFORMED_REQUEST, "Content-Length must be decimal digits")
        if int(content_length) > max_bytes:
            raise deny(DenialCode.MALFORMED_REQUEST, "request body exceeds max_body_bytes")
    body = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(body) + len(chunk) > max_bytes:
            raise deny(DenialCode.MALFORMED_REQUEST, "request body exceeds max_body_bytes")
        body.extend(chunk)
    return bytes(body)


def _media_type(content_type: str | None) -> str:
    if content_type is None:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _normalize_upstream_path(request: Request, upstream_path: str) -> str:
    raw_path = request.scope.get("raw_path")
    if raw_path is None:
        try:
            raw_path = request.scope.get("path", "").encode("ascii")
        except UnicodeEncodeError as exc:
            raise deny(DenialCode.MALFORMED_REQUEST, "request path must be ASCII") from exc
    raw_only = bytes(raw_path).split(b"?", 1)[0]
    if not raw_only.startswith(b"/proxy/"):
        raise deny(DenialCode.MALFORMED_REQUEST, "request path is outside the proxy namespace")
    if b"%" in raw_only:
        raise deny(
            DenialCode.MALFORMED_REQUEST, "percent-encoding in the request path is forbidden"
        )
    if b"#" in raw_only:
        raise deny(DenialCode.MALFORMED_REQUEST, "path fragments are forbidden")
    if b"\\" in raw_only or any(byte < 0x21 or byte > 0x7E for byte in raw_only):
        raise deny(DenialCode.MALFORMED_REQUEST, "request path contains forbidden bytes")
    if any(byte < 0x20 or byte == 0x7F for byte in upstream_path.encode("utf-8", errors="replace")):
        raise deny(DenialCode.MALFORMED_REQUEST, "upstream path contains control characters")
    if "\\" in upstream_path:
        raise deny(DenialCode.MALFORMED_REQUEST, "upstream path contains a backslash")
    path = "/" + upstream_path
    if path == "/" or len(path) > MAX_PATH_CHARS:
        raise deny(DenialCode.MALFORMED_REQUEST, "upstream path is empty or too long")
    if "//" in path:
        raise deny(DenialCode.MALFORMED_REQUEST, "duplicate path separators are forbidden")
    if any(segment in (".", "..") for segment in path.split("/")):
        raise deny(DenialCode.MALFORMED_REQUEST, "dot path segments are forbidden")
    return path


def _secret_needles(secret: str) -> list[bytes]:
    raw = secret.encode("utf-8")
    forms: set[bytes] = {raw}
    quoted = quote(secret, safe="")
    quoted_plus = quote_plus(secret, safe="")
    forms.add(quoted.encode("ascii"))
    forms.add(quoted_plus.encode("ascii"))
    forms.add(_ASCII_LOWER_HEX_RE.sub(lambda m: m.group(0).lower(), quoted.encode("ascii")))
    forms.add(_ASCII_LOWER_HEX_RE.sub(lambda m: m.group(0).lower(), quoted_plus.encode("ascii")))
    b64 = base64.b64encode(raw)
    b64url = base64.urlsafe_b64encode(raw)
    forms.update({b64, b64.rstrip(b"="), b64url, b64url.rstrip(b"=")})
    hex_lower = raw.hex().encode("ascii")
    forms.add(hex_lower)
    forms.add(hex_lower.upper())
    return sorted((form for form in forms if form), key=len, reverse=True)


def scrub_bytes(data: bytes, needles: Sequence[bytes]) -> tuple[bytes, bool]:
    """Replace every secret encoding in ``data``; return scrubbed data and a flag."""

    changed = False
    for needle in needles:
        if needle and needle in data:
            data = data.replace(needle, REDACTION)
            changed = True
    return data, changed


def scrub_text(text: str, secret: str) -> tuple[str, bool]:
    needles = _secret_needles(secret)
    changed = False
    for needle in needles:
        try:
            needle_text = needle.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if needle_text and needle_text in text:
            text = text.replace(needle_text, REDACTION_TEXT)
            changed = True
    return text, changed


def _status_for_code(code: DenialCode) -> int:
    if code in (
        DenialCode.MALFORMED_REQUEST,
        DenialCode.MALFORMED_JSON,
        DenialCode.MALFORMED_TOKEN,
    ):
        return 400
    if code == DenialCode.AUTHENTICATION_ERROR:
        return 401
    if code in (
        DenialCode.INVALID_SIGNATURE,
        DenialCode.TOKEN_EXPIRED,
        DenialCode.ATTENUATION_VIOLATION,
        DenialCode.LINEAGE_REVOKED,
        DenialCode.SCOPE_VIOLATION,
        DenialCode.WORKLOAD_MISMATCH,
        DenialCode.QUOTA_EXCEEDED,
    ):
        return 403
    if code in (
        DenialCode.REVOCATION_STORE_ERROR,
        DenialCode.AUDIT_WRITE_ERROR,
        DenialCode.INTERNAL_ERROR,
    ):
        return 503
    return 502


def _denial_response(code: DenialCode, message: str) -> JSONResponse:
    return JSONResponse(
        {"denied": code.value, "detail": message},
        status_code=_status_for_code(code),
        headers={"Cache-Control": "no-store"},
    )


def _target_of(scope_binding: ScopeBinding, path: str) -> dict[str, Any]:
    return {
        "scheme": scope_binding.scheme,
        "host": scope_binding.host,
        "port": scope_binding.port,
        "path": path,
    }


def _enforce_repo_constraint(token: Token, path: str) -> None:
    repo = token.constraints.get("repo")
    if repo is None:
        return
    prefix = f"/repos/{repo}"
    if path != prefix and not path.startswith(prefix + "/"):
        raise deny(DenialCode.SCOPE_VIOLATION, "request path violates the repo constraint")


def _filter_response_headers(
    raw_headers: Sequence[tuple[bytes, bytes]], needles: Sequence[bytes]
) -> tuple[list[tuple[bytes, bytes]], bool]:
    connection_tokens: set[bytes] = set()
    for name, value in raw_headers:
        if name.lower() == b"connection":
            for item in value.split(b","):
                token = item.strip().lower()
                if token:
                    connection_tokens.add(token)
    output: list[tuple[bytes, bytes]] = []
    changed = False
    for name, value in raw_headers:
        lowered = name.lower()
        if lowered in _STRIPPED_RESPONSE_HEADERS or lowered in connection_tokens:
            continue
        if lowered.startswith(b"x-agentiam-"):
            continue
        if not name or any(byte < 0x21 or byte > 0x7E or byte == 0x3A for byte in name):
            continue
        if b"\r" in value or b"\n" in value or b"\x00" in value:
            continue
        scrubbed, header_changed = scrub_bytes(value, needles)
        changed = changed or header_changed
        output.append((bytes(name), scrubbed))
    return output, changed


def _build_proxy_response(
    status_code: int,
    body: bytes,
    headers: list[tuple[bytes, bytes]],
    *,
    method: str,
) -> Response:
    if method == "HEAD":
        body = b""
    response = Response(content=body, status_code=status_code)
    response.raw_headers = [
        (b"content-length", str(len(body)).encode("ascii")),
        *headers,
    ]
    return response


def _check_admin(admin_token: str | None, inspection: _HeaderInspection) -> None:
    if not admin_token:
        raise deny(
            DenialCode.AUTHENTICATION_ERROR, "control plane admin credential is not configured"
        )
    provided: str | None = inspection.admin_header
    if provided is None and inspection.authorization is not None:
        prefix = "Bearer "
        if inspection.authorization.startswith(prefix):
            provided = inspection.authorization[len(prefix) :]
    if not provided:
        raise deny(DenialCode.AUTHENTICATION_ERROR, "admin authentication is required")
    if not hmac.compare_digest(provided.encode("utf-8"), admin_token.encode("utf-8")):
        raise deny(DenialCode.AUTHENTICATION_ERROR, "admin authentication failed")


def _token_response(token: Token) -> JSONResponse:
    return JSONResponse(
        {
            "token": token.to_wire(),
            "jti": token.jti,
            "kid": token.kid,
            "parent_jti": token.parent_jti,
            "lineage": list(token.lineage),
            "depth": token.depth,
            "sub": token.sub,
            "owner": token.owner,
            "workload_sha256": token.workload_sha256,
            "mcp_lock_sha256": token.mcp_lock_sha256,
            "scopes": list(token.scopes),
            "constraints": dict(token.constraints),
            "iat": token.iat,
            "exp": token.exp,
        },
        headers={"Cache-Control": "no-store"},
    )


def create_app(
    service: TokenService,
    scopes: ScopesConfig,
    vault: VaultAdapter,
    *,
    admin_token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], float] | None = None,
) -> Starlette:
    """Build the ZSP broker ASGI application."""

    config = service.config
    clock_fn: Callable[[], float] = clock if clock is not None else time.time
    admin_secret = admin_token if admin_token else None

    def current_time() -> int:
        return int(clock_fn())

    def control_deny(
        *,
        code: DenialCode,
        message: str,
        endpoint: str,
        method: str,
    ) -> JSONResponse:
        try:
            service.audit.append(
                event="CONTROL_DENY",
                verdict="DENY",
                method=method,
                code=code.value,
                detail={"endpoint": endpoint, "stage": "control"},
            )
        except AgentIAMError as exc:
            return _denial_response(exc.code, str(exc))
        return _denial_response(code, message)

    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    def _ui_headers(content_type: str) -> dict[str, str]:
        return {
            "Content-Type": content_type,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                "form-action 'none'; frame-ancestors 'none'"
            ),
        }

    def ui_asset(name: str) -> Response:
        asset = resources.files("agentiam").joinpath("ui").joinpath(name)
        media_type = {
            "index.html": "text/html; charset=utf-8",
            "app.css": "text/css; charset=utf-8",
            "app.js": "text/javascript; charset=utf-8",
        }.get(name, "application/octet-stream")
        try:
            data = asset.read_bytes()
        except OSError:
            return JSONResponse(
                {"denied": DenialCode.MALFORMED_REQUEST.value, "detail": "UI asset not found"},
                status_code=404,
                headers=_ui_headers("application/json"),
            )
        return Response(content=data, headers=_ui_headers(media_type))

    async def ui_index(request: Request) -> Response:
        return ui_asset("index.html")

    async def ui_status(request: Request) -> JSONResponse:
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=False
            )
            _check_admin(admin_secret, inspection)
            head = service.audit.snapshot_head()
            return JSONResponse(
                {
                    "status": "ok",
                    "trust_domain": config.trust_domain,
                    "bind": f"{config.bind_host}:{config.bind_port}",
                    "active_kid": service.keyring.active_kid,
                    "audit_kid": head.get("kid"),
                    "audit_events": head["count"],
                    "audit_head": head["head_hash"],
                    "audit_dir": str(config.audit_dir),
                    "revocation_db": str(config.revocation_db),
                    "scopes": [
                        {
                            "name": name,
                            "origin": binding.upstream_origin,
                            "methods": list(binding.allowed_methods),
                            "path_regex": binding.allowed_path_pattern.pattern,
                        }
                        for name, binding in sorted(scopes.scopes.items())
                    ],
                },
                headers=_ui_headers("application/json"),
            )
        except AgentIAMError as exc:
            return control_deny(
                code=exc.code, message=exc.message, endpoint="ui_status", method=request.method
            )

    async def ui_audit(request: Request) -> JSONResponse:
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=False
            )
            _check_admin(admin_secret, inspection)
            raw_limit = request.query_params.get("limit", "50")
            if not raw_limit.isdigit():
                raise deny(DenialCode.MALFORMED_REQUEST, "limit must be a positive integer")
            limit = int(raw_limit)
            if not 1 <= limit <= 200:
                raise deny(DenialCode.MALFORMED_REQUEST, "limit must be between 1 and 200")
            path = service.audit.events_path
            events: list[dict[str, Any]] = []
            size = 0
            try:
                size = path.stat().st_size
                with path.open("rb") as handle:
                    if size > 2_000_000:
                        handle.seek(size - 2_000_000)
                    raw = handle.read()
            except FileNotFoundError:
                raw = b""
            lines = raw.splitlines()
            if size > 2_000_000 and lines:
                lines = lines[1:]
            for line in lines[-limit:]:
                if not line:
                    continue
                try:
                    event = parse_json_strict(line)
                except StrictJSONError as exc:
                    raise deny(
                        DenialCode.AUDIT_INTEGRITY_ERROR, "audit event is not valid JSON"
                    ) from exc
                if not isinstance(event, dict):
                    raise deny(DenialCode.AUDIT_INTEGRITY_ERROR, "audit event must be an object")
                events.append(event)
            head = service.audit.snapshot_head()
            return JSONResponse(
                {"events": events, "count": head["count"], "head": head["head_hash"]},
                headers=_ui_headers("application/json"),
            )
        except AgentIAMError as exc:
            return control_deny(
                code=exc.code, message=exc.message, endpoint="ui_audit", method=request.method
            )

    async def proxy(request: Request) -> Response:
        scope = str(request.path_params.get("scope", ""))
        upstream_path = str(request.path_params.get("upstream_path", ""))
        token: Token | None = None
        binding = None
        path: str | None = None
        method = request.method
        allow_audited = False
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=True
            )
            token = service.verify(inspection.token_wire)
            if scope not in scopes.scopes:
                raise deny(DenialCode.SCOPE_VIOLATION, "scope has no upstream binding")
            if scope not in token.scopes:
                raise deny(DenialCode.SCOPE_VIOLATION, "token does not carry the requested scope")
            binding = scopes.scopes[scope]
            if method not in binding.allowed_methods:
                raise deny(DenialCode.SCOPE_VIOLATION, "HTTP method is not allowed for this scope")
            path = _normalize_upstream_path(request, upstream_path)
            if binding.allowed_path_pattern.fullmatch(path) is None:
                raise deny(
                    DenialCode.SCOPE_VIOLATION, "upstream path is not allowed by the scope rule"
                )
            _enforce_repo_constraint(token, path)
            body = await _read_body(request, config.max_body_bytes, inspection.content_length)
            if _media_type(inspection.content_type) == "application/json":
                parse_json_deny(body, max_bytes=config.max_body_bytes, max_depth=64)
            secret = vault.get_secret(binding.vault_secret_ref)
            inject_value = binding.inject_template.replace("{secret}", secret)
            if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in inject_value):
                raise VaultError("secret cannot be safely injected as an HTTP header")
            if not service.revocations.consume_quota(token.lineage):
                raise deny(DenialCode.QUOTA_EXCEEDED, "token request quota exhausted")
            target = _target_of(binding, path)
            service.audit.append(
                event="INJECT_ALLOW",
                verdict="ALLOW",
                owner=token.owner,
                sub=token.sub,
                jti=token.jti,
                parent_jti=token.parent_jti,
                lineage=token.lineage,
                scope=scope,
                method=method,
                target=target,
                detail={"depth": token.depth, "constraints": token.constraints},
            )
            allow_audited = True

            forward_headers: list[tuple[str, str]] = []
            inject_lower = binding.inject_header.lower().encode("ascii")
            for name, value in inspection.forward:
                if name.lower() == inject_lower:
                    continue
                forward_headers.append((name.decode("ascii"), value.decode("ascii")))
            forward_headers.append((binding.inject_header, inject_value))
            forward_headers.append(("Accept-Encoding", "identity"))

            query_bytes = request.scope.get("query_string", b"")
            try:
                query = bytes(query_bytes).decode("ascii")
            except UnicodeDecodeError as exc:
                raise deny(DenialCode.MALFORMED_REQUEST, "query string must be ASCII") from exc
            if "#" in query or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in query):
                raise deny(
                    DenialCode.MALFORMED_REQUEST,
                    "query string contains forbidden characters",
                )
            url = binding.upstream_origin + path + (f"?{query}" if query else "")
            timeout = httpx.Timeout(
                float(config.upstream_timeout_seconds),
                connect=min(5.0, float(config.upstream_timeout_seconds)),
            )
            client_kwargs: dict[str, Any] = {
                "follow_redirects": False,
                "trust_env": False,
                "timeout": timeout,
            }
            if transport is not None:
                client_kwargs["transport"] = transport
            try:
                async with httpx.AsyncClient(**client_kwargs) as client:
                    upstream_request = client.build_request(
                        method, url, headers=forward_headers, content=body if body else None
                    )
                    upstream_response = await client.send(upstream_request, stream=True)
                    try:
                        if 300 <= upstream_response.status_code < 400:
                            raise deny(DenialCode.SCOPE_VIOLATION, "upstream redirects are blocked")
                        content_encoding = (
                            upstream_response.headers.get("content-encoding", "").strip().lower()
                        )
                        if content_encoding not in _ALLOWED_CONTENT_ENCODINGS:
                            raise deny(
                                DenialCode.UPSTREAM_ENCODING_UNSUPPORTED,
                                "upstream response uses an unsupported content encoding",
                            )
                        response_body = bytearray()
                        async for chunk in upstream_response.aiter_bytes():
                            response_body.extend(chunk)
                            if len(response_body) > config.max_response_bytes:
                                raise deny(
                                    DenialCode.UPSTREAM_RESPONSE_TOO_LARGE,
                                    "upstream response exceeds max_response_bytes",
                                )
                        status_code = upstream_response.status_code
                        upstream_headers = list(upstream_response.headers.raw)
                    finally:
                        await upstream_response.aclose()
            except httpx.HTTPError as exc:
                raise deny(DenialCode.UPSTREAM_ERROR, "upstream request failed") from exc

            needles = _secret_needles(secret)
            scrubbed_body, body_scrubbed = scrub_bytes(bytes(response_body), needles)
            safe_headers, headers_scrubbed = _filter_response_headers(upstream_headers, needles)
            if body_scrubbed or headers_scrubbed:
                service.audit.append(
                    event="INJECT_SCRUB",
                    verdict="ALLOW",
                    owner=token.owner,
                    sub=token.sub,
                    jti=token.jti,
                    parent_jti=token.parent_jti,
                    lineage=token.lineage,
                    scope=scope,
                    method=method,
                    target=target,
                    detail={"body_scrubbed": body_scrubbed, "headers_scrubbed": headers_scrubbed},
                )
            return _build_proxy_response(status_code, scrubbed_body, safe_headers, method=method)
        except AgentIAMError as exc:
            code = exc.code
            message = exc.message
            if code == DenialCode.AUDIT_WRITE_ERROR:
                return _denial_response(code, message)
            deny_target: dict[str, Any] | None = (
                _target_of(binding, path) if binding is not None and path is not None else None
            )
            try:
                service.audit.append(
                    event="INJECT_DENY",
                    verdict="DENY",
                    owner=token.owner if token is not None else None,
                    sub=token.sub if token is not None else None,
                    jti=token.jti if token is not None else None,
                    parent_jti=token.parent_jti if token is not None else None,
                    lineage=token.lineage if token is not None else (),
                    scope=scope,
                    method=method,
                    target=deny_target,
                    code=code.value,
                    detail={"stage": "post_injection" if allow_audited else "pre_injection"},
                )
            except AgentIAMError as audit_exc:
                return _denial_response(audit_exc.code, str(audit_exc))
            return _denial_response(code, message)
        except Exception:
            # Never leak a traceback or secret-bearing exception text to the agent.
            return _denial_response(DenialCode.INTERNAL_ERROR, "internal broker error")

    async def proxy_missing_path(request: Request) -> JSONResponse:
        return control_deny(
            code=DenialCode.MALFORMED_REQUEST,
            message="upstream path is required",
            endpoint="proxy_missing_path",
            method=request.method,
        )

    async def control_mint(request: Request) -> JSONResponse:
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=False
            )
            _check_admin(admin_secret, inspection)
            if _media_type(inspection.content_type) != "application/json":
                raise deny(DenialCode.MALFORMED_REQUEST, "Content-Type must be application/json")
            body = await _read_body(request, config.max_body_bytes, inspection.content_length)
            data = parse_json_deny(body, max_bytes=config.max_body_bytes, max_depth=16)
            if not isinstance(data, dict):
                raise deny(DenialCode.MALFORMED_REQUEST, "JSON body must be an object")
            allowed = {
                "sub",
                "owner",
                "model_id",
                "system_prompt_sha256",
                "mcp_lock_sha256",
                "scopes",
                "constraints",
                "ttl_seconds",
            }
            unknown = sorted(set(data) - allowed)
            if unknown:
                raise deny(
                    DenialCode.MALFORMED_REQUEST, f"unknown request field(s): {', '.join(unknown)}"
                )
            for required in (
                "sub",
                "owner",
                "model_id",
                "system_prompt_sha256",
                "mcp_lock_sha256",
                "scopes",
            ):
                if required not in data:
                    raise deny(DenialCode.MALFORMED_REQUEST, f"missing required field {required!r}")
            scopes_value = data["scopes"]
            if not isinstance(scopes_value, list) or any(
                not isinstance(item, str) for item in scopes_value
            ):
                raise deny(DenialCode.MALFORMED_REQUEST, "scopes must be a list of strings")
            constraints_value = data.get("constraints")
            if constraints_value is not None and not isinstance(constraints_value, dict):
                raise deny(DenialCode.MALFORMED_REQUEST, "constraints must be an object")
            ttl_value = data.get("ttl_seconds")
            if ttl_value is not None and type(ttl_value) is not int:
                raise deny(DenialCode.MALFORMED_REQUEST, "ttl_seconds must be an integer")
            token = service.mint_root(
                sub=str(data["sub"]),
                owner=str(data["owner"]),
                model_id=str(data["model_id"]),
                system_prompt_sha256=str(data["system_prompt_sha256"]),
                mcp_lock_sha256=str(data["mcp_lock_sha256"]),
                scopes=scopes_value,
                constraints=constraints_value,
                ttl_seconds=ttl_value,
            )
            return _token_response(token)
        except AgentIAMError as exc:
            if exc.code == DenialCode.AUDIT_WRITE_ERROR:
                return _denial_response(exc.code, exc.message)
            return control_deny(
                code=exc.code, message=exc.message, endpoint="mint", method=request.method
            )
        except Exception:
            return _denial_response(DenialCode.INTERNAL_ERROR, "internal broker error")

    async def control_delegate(request: Request) -> JSONResponse:
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=True
            )
            if _media_type(inspection.content_type) != "application/json":
                raise deny(DenialCode.MALFORMED_REQUEST, "Content-Type must be application/json")
            body = await _read_body(request, config.max_body_bytes, inspection.content_length)
            data = parse_json_deny(body, max_bytes=config.max_body_bytes, max_depth=16)
            if not isinstance(data, dict):
                raise deny(DenialCode.MALFORMED_REQUEST, "JSON body must be an object")
            allowed = {
                "sub",
                "model_id",
                "system_prompt_sha256",
                "scopes",
                "constraints",
                "ttl_seconds",
                "owner",
                "mcp_lock_sha256",
            }
            unknown = sorted(set(data) - allowed)
            if unknown:
                raise deny(
                    DenialCode.MALFORMED_REQUEST, f"unknown request field(s): {', '.join(unknown)}"
                )
            for required in ("sub", "model_id", "system_prompt_sha256", "scopes"):
                if required not in data:
                    raise deny(DenialCode.MALFORMED_REQUEST, f"missing required field {required!r}")
            scopes_value = data["scopes"]
            if not isinstance(scopes_value, list) or any(
                not isinstance(item, str) for item in scopes_value
            ):
                raise deny(DenialCode.MALFORMED_REQUEST, "scopes must be a list of strings")
            constraints_value = data.get("constraints")
            if constraints_value is not None and not isinstance(constraints_value, dict):
                raise deny(DenialCode.MALFORMED_REQUEST, "constraints must be an object")
            ttl_value = data.get("ttl_seconds")
            if ttl_value is not None and type(ttl_value) is not int:
                raise deny(DenialCode.MALFORMED_REQUEST, "ttl_seconds must be an integer")
            owner_value = data.get("owner")
            if owner_value is not None and not isinstance(owner_value, str):
                raise deny(DenialCode.MALFORMED_REQUEST, "owner must be a string")
            mcp_lock_value = data.get("mcp_lock_sha256")
            if mcp_lock_value is not None and not isinstance(mcp_lock_value, str):
                raise deny(DenialCode.MALFORMED_REQUEST, "mcp_lock_sha256 must be a string")
            token = service.delegate(
                inspection.token_wire,
                sub=str(data["sub"]),
                model_id=str(data["model_id"]),
                system_prompt_sha256=str(data["system_prompt_sha256"]),
                scopes=scopes_value,
                constraints=constraints_value,
                ttl_seconds=ttl_value,
                owner=owner_value,
                mcp_lock_sha256=mcp_lock_value,
            )
            return _token_response(token)
        except AgentIAMError as exc:
            if exc.code == DenialCode.AUDIT_WRITE_ERROR:
                return _denial_response(exc.code, exc.message)
            return control_deny(
                code=exc.code, message=exc.message, endpoint="delegate", method=request.method
            )
        except Exception:
            return _denial_response(DenialCode.INTERNAL_ERROR, "internal broker error")

    async def control_revoke(request: Request) -> JSONResponse:
        try:
            inspection = _inspect_request_headers(
                list(request.scope.get("headers", [])), require_token=False
            )
            _check_admin(admin_secret, inspection)
            if _media_type(inspection.content_type) != "application/json":
                raise deny(DenialCode.MALFORMED_REQUEST, "Content-Type must be application/json")
            body = await _read_body(request, config.max_body_bytes, inspection.content_length)
            data = parse_json_deny(body, max_bytes=config.max_body_bytes, max_depth=16)
            if not isinstance(data, dict):
                raise deny(DenialCode.MALFORMED_REQUEST, "JSON body must be an object")
            allowed = {"jti", "reason", "actor", "expires_at"}
            unknown = sorted(set(data) - allowed)
            if unknown:
                raise deny(
                    DenialCode.MALFORMED_REQUEST, f"unknown request field(s): {', '.join(unknown)}"
                )
            jti = data.get("jti")
            if not isinstance(jti, str):
                raise deny(DenialCode.MALFORMED_REQUEST, "jti is required")
            reason = data.get("reason", "operator_revoked")
            actor = data.get("actor", "admin")
            expires_at = data.get("expires_at")
            if not isinstance(reason, str) or not isinstance(actor, str):
                raise deny(DenialCode.MALFORMED_REQUEST, "reason and actor must be strings")
            if expires_at is not None and type(expires_at) is not int:
                raise deny(DenialCode.MALFORMED_REQUEST, "expires_at must be an integer")
            result = service.revoke(jti, reason=reason, actor=actor, expires_at=expires_at)
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except AgentIAMError as exc:
            if exc.code == DenialCode.AUDIT_WRITE_ERROR:
                return _denial_response(exc.code, exc.message)
            return control_deny(
                code=exc.code, message=exc.message, endpoint="revoke", method=request.method
            )
        except Exception:
            return _denial_response(DenialCode.INTERNAL_ERROR, "internal broker error")

    async def http_error(request: Request, exc: Exception) -> JSONResponse:
        status_code = exc.status_code if isinstance(exc, HTTPException) else 500
        return JSONResponse(
            {
                "denied": DenialCode.MALFORMED_REQUEST.value,
                "detail": "route not found or method not allowed",
            },
            status_code=status_code,
            headers={"Cache-Control": "no-store"},
        )

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/ui", ui_index, methods=["GET"]),
        Route("/ui/", ui_index, methods=["GET"]),
        Route("/ui/app.css", lambda request: ui_asset("app.css"), methods=["GET"]),
        Route("/ui/app.js", lambda request: ui_asset("app.js"), methods=["GET"]),
        Route("/v1/ui/status", ui_status, methods=["GET"]),
        Route("/v1/ui/audit", ui_audit, methods=["GET"]),
        Route("/proxy/{scope}", proxy_missing_path, methods=_HTTP_METHODS),
        Route("/proxy/{scope}/{upstream_path:path}", proxy, methods=_HTTP_METHODS),
        Route("/v1/mint", control_mint, methods=["POST"]),
        Route("/v1/delegate", control_delegate, methods=["POST"]),
        Route("/v1/revoke", control_revoke, methods=["POST"]),
    ]
    return Starlette(
        routes=routes,
        exception_handlers={HTTPException: http_error},
    )
