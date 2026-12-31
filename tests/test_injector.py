from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

import pytest

from tests.conftest import (
    ADMIN_TOKEN,
    COMMENT_SECRET,
    LOCK_HASH,
    OWNER,
    PROMPT_HASH,
    READ_SECRET,
    ROOT_SUB,
)


def _headers(token: Any, extra: dict[str, str] | None = None) -> dict[str, str]:
    result = {"X-AgentIAM-Token": token.to_wire()}
    if extra:
        result.update(extra)
    return result


def _events(env) -> list[dict[str, Any]]:
    lines = env.audit.events_path.read_text().splitlines()
    return [json.loads(line) for line in lines]


async def _raw_asgi(
    app: Any,
    method: str,
    raw_target: str,
    headers: list[tuple[bytes, bytes]],
    body: bytes = b"",
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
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
    return int(start["status"]), list(start["headers"]), response_body


def _token_header(token: Any) -> tuple[bytes, bytes]:
    return (b"x-agentiam-token", token.to_wire().encode("ascii"))


async def test_healthz_and_404(env) -> None:
    async with env.asgi_client() as client:
        response = await client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        missing = await client.get("/nope")
        assert missing.status_code == 404
        assert missing.json()["denied"] == "malformed_request"
        wrong_method = await client.get("/proxy/github:pr:read")
        assert wrong_method.status_code == 400
        assert wrong_method.json()["denied"] == "malformed_request"


async def test_console_assets_and_status_require_admin(env) -> None:
    async with env.asgi_client() as client:
        page = await client.get("/ui")
        assert page.status_code == 200
        assert "agentiam" in page.text and "/ui/app.js" in page.text
        assert "default-src 'none'" in page.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        css = await client.get("/ui/app.css")
        assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
        js = await client.get("/ui/app.js")
        assert js.status_code == 200 and "text/javascript" in js.headers["content-type"]
        unauth = await client.get("/v1/ui/status")
        assert unauth.status_code == 401
        assert unauth.json()["denied"] == "authentication_error"
        status = await client.get("/v1/ui/status", headers={"X-AgentIAM-Admin": ADMIN_TOKEN})
        assert status.status_code == 200, status.text
        payload = status.json()
        assert payload["status"] == "ok"
        assert payload["trust_domain"] == "corp.local"
        assert payload["scopes"]
        assert all("secret_ref" not in scope for scope in payload["scopes"])
        assert ADMIN_TOKEN not in status.text
        audit = await client.get("/v1/ui/audit?limit=5", headers={"X-AgentIAM-Admin": ADMIN_TOKEN})
        assert audit.status_code == 200
        events = audit.json()["events"]
        assert events and events[-1]["event"] == "CONTROL_DENY"
        assert events[-1]["detail"]["endpoint"] == "ui_status"
        bad_limit = await client.get(
            "/v1/ui/audit?limit=0", headers={"X-AgentIAM-Admin": ADMIN_TOKEN}
        )
        assert bad_limit.status_code == 400
        assert bad_limit.json()["denied"] == "malformed_request"


async def test_console_audit_lists_signed_events(env) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        audit = await client.get("/v1/ui/audit?limit=10", headers={"X-AgentIAM-Admin": ADMIN_TOKEN})
        assert audit.status_code == 200
        events = audit.json()["events"]
        assert events and events[-1]["event"] == "MINT"
        assert events[-1]["jti"] == token.jti
        assert ADMIN_TOKEN not in audit.text


async def test_read_injection_and_header_hygiene(env, upstream) -> None:
    token = env.mint()
    async with env.asgi_client() as client:
        response = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/pulls",
            headers=_headers(
                token,
                {
                    "Authorization": "Bearer attacker-supplied",
                    "Cookie": "session=attacker",
                    "Proxy-Authorization": "Basic attacker",
                    "X-Client-Hint": "kept",
                    "Connection": "x-removed",
                    "X-Removed": "should-not-reach-upstream",
                },
            ),
        )
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True
    assert len(upstream.records) == 1
    record = upstream.records[0]
    assert record["method"] == "GET"
    assert record["path"] == "/repos/octo/repo/pulls"
    assert record["headers"]["authorization"] == f"Bearer {READ_SECRET}"
    assert "cookie" not in record["headers"]
    assert "proxy-authorization" not in record["headers"]
    assert record["headers"].get("x-client-hint") == "kept"
    assert "x-removed" not in record["headers"]
    assert "x-agentiam-token" not in record["headers"]
    assert record["headers"]["accept-encoding"] == "identity"
    assert READ_SECRET not in response.text
    events = _events(env)
    assert events[-1]["event"] == "INJECT_ALLOW"
    assert events[-1]["scope"] == "github:pr:read"
    assert events[-1]["target"]["path"] == "/repos/octo/repo/pulls"
    assert "query" not in events[-1]["target"]
    assert env.verify_audit().valid


async def test_post_json_injection_preserves_body(env, upstream) -> None:
    token = env.mint()
    body = b'{"body":"hello from agent"}'
    async with env.asgi_client() as client:
        response = await client.post(
            "/proxy/github:comment:write/repos/octo/repo/issues/12/comments",
            headers=_headers(token, {"Content-Type": "application/json; charset=utf-8"}),
            content=body,
        )
    assert response.status_code == 200, response.text
    record = upstream.records[0]
    assert record["method"] == "POST"
    assert record["body"] == body
    assert record["headers"]["authorization"] == f"Bearer {COMMENT_SECRET}"
    assert record["headers"]["content-type"] == "application/json; charset=utf-8"
    assert json.loads(record["body"]) == {"body": "hello from agent"}


async def test_query_string_is_forwarded_and_not_audited(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get("/proxy/test:echo:read/echo?x=1&y=two", headers=_headers(token))
    assert response.status_code == 200
    assert upstream.records[0]["query"] == "x=1&y=two"
    target = _events(env)[-1]["target"]
    assert "x=1" not in json.dumps(target)


async def test_query_fragment_and_control_rejected(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    for raw_target in [
        "/proxy/test:echo:read/echo?x=1#frag",
        "/proxy/test:echo:read/echo?x=1\n2",
    ]:
        status, _, body = await _raw_asgi(
            env.app,
            "GET",
            raw_target,
            [(b"host", b"broker.test"), _token_header(token)],
        )
        assert status == 400, (raw_target, body)
        assert json.loads(body)["denied"] in ("malformed_request", "malformed_json")
    assert upstream.records == []


async def test_scope_and_method_enforcement(env, upstream) -> None:
    read_token = env.mint(scopes=["github:pr:read"])
    async with env.asgi_client() as client:
        wrong_scope = await client.get(
            "/proxy/github:comment:write/repos/octo/repo/issues/1/comments",
            headers=_headers(read_token),
        )
        unknown_scope = await client.get(
            "/proxy/unknown:scope:read/echo", headers=_headers(read_token)
        )
        wrong_method = await client.delete(
            "/proxy/github:pr:read/repos/octo/repo/pulls", headers=_headers(read_token)
        )
        bad_path = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/admin", headers=_headers(read_token)
        )
        bad_path_number = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/pulls/abc", headers=_headers(read_token)
        )
    for response in (wrong_scope, unknown_scope, wrong_method, bad_path, bad_path_number):
        assert response.status_code == 403, response.text
        assert response.json()["denied"] == "scope_violation"
    assert upstream.records == []
    deny_events = [event for event in _events(env) if event["event"] == "INJECT_DENY"]
    assert len(deny_events) == 5
    assert all(event["code"] == "scope_violation" for event in deny_events)
    assert env.verify_audit().valid


async def test_missing_duplicate_and_malformed_token_headers(env, upstream) -> None:
    token = env.mint()
    async with env.asgi_client() as client:
        missing = await client.get("/proxy/github:pr:read/repos/octo/repo/pulls")
        duplicate = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/pulls",
            headers=[
                ("X-AgentIAM-Token", token.to_wire()),
                ("X-AgentIAM-Token", token.to_wire()),
            ],
        )
        bad_wire = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/pulls",
            headers={"X-AgentIAM-Token": "not!valid!"},
        )
    assert missing.status_code == 400 and missing.json()["denied"] == "malformed_request"
    assert duplicate.status_code == 400 and duplicate.json()["denied"] == "malformed_request"
    assert bad_wire.status_code == 400 and bad_wire.json()["denied"] == "malformed_request"
    assert upstream.records == []


async def test_non_ascii_header_and_duplicate_content_type_rejected(env, upstream) -> None:
    token = env.mint()
    status, _, body = await _raw_asgi(
        env.app,
        "GET",
        "/proxy/github:pr:read/repos/octo/repo/pulls",
        [
            (b"host", b"broker.test"),
            _token_header(token),
            (b"x-bad", b"\xff\xfe"),
        ],
    )
    assert status == 400
    assert json.loads(body)["denied"] == "malformed_request"
    status, _, body = await _raw_asgi(
        env.app,
        "GET",
        "/proxy/github:pr:read/repos/octo/repo/pulls",
        [
            (b"host", b"broker.test"),
            _token_header(token),
            (b"content-type", b"application/json"),
            (b"content-type", b"application/json"),
        ],
    )
    assert status == 400
    assert json.loads(body)["denied"] == "malformed_request"
    assert upstream.records == []


async def test_duplicate_host_rejected(env) -> None:
    token = env.mint()
    status, _, body = await _raw_asgi(
        env.app,
        "GET",
        "/proxy/github:pr:read/repos/octo/repo/pulls",
        [(b"host", b"a"), (b"host", b"b"), _token_header(token)],
    )
    assert status == 400
    assert json.loads(body)["denied"] == "malformed_request"


@pytest.mark.parametrize(
    "raw_target",
    [
        "/proxy/github:pr:read/repos/octo/repo/%2e%2e/%2e%2e/admin",
        "/proxy/github:pr:read/repos/octo/repo%2f..%2fadmin",
        "/proxy/github:pr:read/repos/octo/repo/%00",
        "/proxy/github:pr:read/repos/octo/repo\\..\\admin",
        "/proxy/github:pr:read/repos/octo//repo/pulls",
        "/proxy/github:pr:read/repos/octo/repo/./pulls",
        "/proxy/github:pr:read/repos/octo/repo/pulls#frag",
    ],
)
async def test_path_traversal_and_encoding_rejected(env, upstream, raw_target: str) -> None:
    token = env.mint()
    status, _, body = await _raw_asgi(
        env.app,
        "GET",
        raw_target,
        [(b"host", b"broker.test"), _token_header(token)],
    )
    assert status in (400, 403), body
    assert json.loads(body)["denied"] in ("malformed_request", "scope_violation")
    assert upstream.records == []


async def test_raw_path_traversal_literal_dots(env, upstream) -> None:
    token = env.mint()
    status, _, body = await _raw_asgi(
        env.app,
        "GET",
        "/proxy/github:pr:read/repos/octo/repo/../../admin",
        [(b"host", b"broker.test"), _token_header(token)],
    )
    assert status == 400
    assert json.loads(body)["denied"] == "malformed_request"
    assert upstream.records == []


async def test_json_body_strict_rejection(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:write"])
    for body in [
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":"\\ud800"}',
        b"{",
        b"",
    ]:
        async with env.asgi_client() as client:
            response = await client.post(
                "/proxy/test:echo:write/echo",
                headers=_headers(token, {"Content-Type": "application/json"}),
                content=body,
            )
        assert response.status_code == 400, (body, response.text)
        assert response.json()["denied"] == "malformed_json"
    assert upstream.records == []


async def test_non_json_body_is_forwarded_unparsed(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:write"])
    body = b"not json at all {{{"
    async with env.asgi_client() as client:
        response = await client.post(
            "/proxy/test:echo:write/echo",
            headers=_headers(token, {"Content-Type": "text/plain"}),
            content=body,
        )
    assert response.status_code == 200
    assert upstream.records[0]["body"] == body


async def test_body_size_cap(env, upstream, make_env) -> None:
    small = make_env(max_body_bytes=64)
    token = small.mint(scopes=["test:echo:write"])
    async with small.asgi_client() as client:
        response = await client.post(
            "/proxy/test:echo:write/echo",
            headers=_headers(token, {"Content-Type": "text/plain"}),
            content=b"x" * 100,
        )
    assert response.status_code == 400
    assert response.json()["denied"] == "malformed_request"
    assert upstream.records == []


@pytest.mark.parametrize(
    "mode",
    [
        "raw",
        "b64",
        "b64nopad",
        "urlsafe",
        "urlsafe_nopad",
        "url",
        "url_lower",
        "hex",
        "HEX",
    ],
)
async def test_secret_reflection_scrubbing_body(env, upstream, mode: str) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get(
            f"/proxy/test:echo:read/echo?echo={mode}", headers=_headers(token)
        )
    assert response.status_code == 200
    assert READ_SECRET not in response.text
    assert "ghp_test" not in response.text
    assert "[REDACTED_BY_AGENTIAM]" in response.text
    events = _events(env)
    assert events[-1]["event"] == "INJECT_SCRUB"
    assert events[-1]["detail"] == {"body_scrubbed": True, "headers_scrubbed": False}
    assert env.verify_audit().valid


async def test_secret_reflection_scrubbing_header(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get(
            "/proxy/test:echo:read/echo?echo=header", headers=_headers(token)
        )
    assert response.status_code == 200
    assert READ_SECRET not in response.headers.get("x-echo-auth", "")
    assert response.headers.get("x-echo-auth") == "Bearer [REDACTED_BY_AGENTIAM]"
    assert _events(env)[-1]["detail"] == {"body_scrubbed": False, "headers_scrubbed": True}


async def test_base64_secret_reflection_in_header_scrubbed(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get(
            "/proxy/test:echo:read/echo?echo=headerb64", headers=_headers(token)
        )
    assert response.status_code == 200
    assert response.headers.get("x-echo-auth") == "[REDACTED_BY_AGENTIAM]"
    assert _events(env)[-1]["detail"] == {"body_scrubbed": False, "headers_scrubbed": True}


async def test_gzip_reflection_scrubbing(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get("/proxy/test:echo:read/echo?echo=gzip", headers=_headers(token))
    assert response.status_code == 200
    assert READ_SECRET not in response.text
    assert "[REDACTED_BY_AGENTIAM]" in response.text
    assert "content-encoding" not in response.headers


async def test_deflate_reflection_scrubbing(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get(
            "/proxy/test:echo:read/echo?echo=deflate", headers=_headers(token)
        )
    assert response.status_code == 200
    assert READ_SECRET not in response.text
    assert "[REDACTED_BY_AGENTIAM]" in response.text
    assert "content-encoding" not in response.headers


async def test_clean_response_passes_and_cookie_is_stripped(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        clean = await client.get("/proxy/test:echo:read/echo", headers=_headers(token))
        cookie = await client.get("/proxy/test:echo:read/echo?echo=cookie", headers=_headers(token))
    assert clean.status_code == 200
    assert clean.json()["ok"] is True
    assert "set-cookie" not in cookie.headers
    assert cookie.status_code == 200
    events = [event for event in _events(env) if event["event"] == "INJECT_SCRUB"]
    assert events == []


async def test_redirect_is_blocked_and_not_followed(env, upstream) -> None:
    token = env.mint(scopes=["test:redirect:read"])
    async with env.asgi_client() as client:
        response = await client.get("/proxy/test:redirect:read/redirect", headers=_headers(token))
    assert response.status_code == 403
    assert response.json()["denied"] == "scope_violation"
    assert len(upstream.records) == 1
    assert upstream.records[0]["path"] == "/redirect"
    events = _events(env)
    assert [event["event"] for event in events[-2:]] == ["INJECT_ALLOW", "INJECT_DENY"]
    assert events[-1]["detail"]["stage"] == "post_injection"
    assert env.verify_audit().valid


async def test_upstream_response_too_large(env, upstream, make_env) -> None:
    small = make_env(max_response_bytes=1024)
    token = small.mint(scopes=["test:large:read"])
    async with small.asgi_client() as client:
        response = await client.get("/proxy/test:large:read/large", headers=_headers(token))
    assert response.status_code == 502
    assert response.json()["denied"] == "upstream_response_too_large"
    events = _events(small)
    assert [event["event"] for event in events[-2:]] == ["INJECT_ALLOW", "INJECT_DENY"]
    assert small.verify_audit().valid


async def test_unsupported_upstream_encoding(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get("/proxy/test:echo:read/echo?echo=br", headers=_headers(token))
    assert response.status_code == 502
    assert response.json()["denied"] == "upstream_encoding_unsupported"


async def test_x_gzip_is_rejected_fail_closed(env, upstream) -> None:
    token = env.mint(scopes=["test:echo:read"])
    async with env.asgi_client() as client:
        response = await client.get(
            "/proxy/test:echo:read/echo?echo=x-gzip", headers=_headers(token)
        )
    assert response.status_code == 502
    assert response.json()["denied"] == "upstream_encoding_unsupported"
    assert READ_SECRET not in response.text


async def test_vault_error_fails_closed_before_upstream(env, upstream, monkeypatch) -> None:
    token = env.mint(scopes=["test:echo:read"])
    monkeypatch.delenv("GITHUB_READ_TOKEN", raising=False)
    async with env.asgi_client() as client:
        response = await client.get("/proxy/test:echo:read/echo", headers=_headers(token))
    assert response.status_code == 502
    assert response.json()["denied"] == "vault_error"
    assert upstream.records == []
    assert _events(env)[-1]["code"] == "vault_error"


async def test_repo_constraint_enforced(env, upstream) -> None:
    token = env.mint(scopes=["test:repo:read"], constraints={"repo": "octo/repo"})
    async with env.asgi_client() as client:
        allowed = await client.get(
            "/proxy/test:repo:read/repos/octo/repo/pulls", headers=_headers(token)
        )
        denied = await client.get(
            "/proxy/test:repo:read/repos/other/repo/pulls", headers=_headers(token)
        )
    assert allowed.status_code == 200
    assert denied.status_code == 403
    assert denied.json()["denied"] == "scope_violation"
    assert len(upstream.records) == 1


async def test_request_quota_is_durable_across_descendants(env, upstream) -> None:
    root = env.mint(scopes=["test:echo:read"], constraints={"max_requests": 3})
    child = env.delegate(
        root,
        sub="spiffe://corp.local/agent/quota-child-agent",
        scopes=["test:echo:read"],
        constraints={"max_requests": 1},
        ttl_seconds=60,
    )
    async with env.asgi_client() as client:
        first = await client.get("/proxy/test:echo:read/echo", headers=_headers(child))
        second = await client.get("/proxy/test:echo:read/echo", headers=_headers(child))
        root_first = await client.get("/proxy/test:echo:read/echo", headers=_headers(root))
        root_second = await client.get("/proxy/test:echo:read/echo", headers=_headers(root))
        root_third = await client.get("/proxy/test:echo:read/echo", headers=_headers(root))
    assert first.status_code == 200
    assert second.status_code == 403 and second.json()["denied"] == "quota_exceeded"
    assert root_first.status_code == 200
    assert root_second.status_code == 200
    assert root_third.status_code == 403 and root_third.json()["denied"] == "quota_exceeded"
    assert len(upstream.records) == 3


async def test_upstream_connection_failure(env, make_env) -> None:
    from tests.conftest import default_scopes

    scopes = default_scopes("http://127.0.0.1:1")
    bad = make_env(scopes=scopes)
    token = bad.mint(scopes=["test:echo:read"])
    async with bad.asgi_client() as client:
        response = await client.get("/proxy/test:echo:read/echo", headers=_headers(token))
    assert response.status_code == 502
    assert response.json()["denied"] == "upstream_error"
    assert bad.verify_audit().valid


async def test_control_mint_delegate_revoke_and_auth(env, upstream) -> None:
    async with env.asgi_client() as client:
        missing_admin = await client.post(
            "/v1/mint",
            headers={"Content-Type": "application/json"},
            content=json.dumps({"sub": ROOT_SUB}).encode(),
        )
        assert missing_admin.status_code == 401
        assert missing_admin.json()["denied"] == "authentication_error"
        wrong_admin = await client.post(
            "/v1/mint",
            headers={
                "Content-Type": "application/json",
                "X-AgentIAM-Admin": "wrong-token",
            },
            content=b"{}",
        )
        assert wrong_admin.status_code == 401
        mint_body = {
            "sub": ROOT_SUB,
            "owner": OWNER,
            "model_id": "control-model",
            "system_prompt_sha256": PROMPT_HASH,
            "mcp_lock_sha256": LOCK_HASH,
            "scopes": ["github:pr:read"],
        }
        minted = await client.post(
            "/v1/mint",
            headers={"Content-Type": "application/json", "X-AgentIAM-Admin": ADMIN_TOKEN},
            content=json.dumps(mint_body).encode(),
        )
        assert minted.status_code == 200, minted.text
        token_payload = minted.json()
        parent_wire = token_payload["token"]
        delegate_body = {
            "sub": "spiffe://corp.local/agent/control-child-agent",
            "model_id": "control-child-model",
            "system_prompt_sha256": "c" * 64,
            "scopes": ["github:pr:read"],
        }
        delegated = await client.post(
            "/v1/delegate",
            headers={
                "Content-Type": "application/json",
                "X-AgentIAM-Token": parent_wire,
            },
            content=json.dumps(delegate_body).encode(),
        )
        assert delegated.status_code == 200, delegated.text
        child = delegated.json()
        assert child["depth"] == 1 and child["scopes"] == ["github:pr:read"]
        escalation = await client.post(
            "/v1/delegate",
            headers={
                "Content-Type": "application/json",
                "X-AgentIAM-Token": parent_wire,
            },
            content=json.dumps({**delegate_body, "scopes": ["github:comment:write"]}).encode(),
        )
        assert escalation.status_code == 403
        assert escalation.json()["denied"] == "attenuation_violation"
        revoked = await client.post(
            "/v1/revoke",
            headers={"Content-Type": "application/json", "X-AgentIAM-Admin": ADMIN_TOKEN},
            content=json.dumps({"jti": token_payload["jti"], "reason": "control"}).encode(),
        )
        assert revoked.status_code == 200
        assert revoked.json()["revoked"] is True
        denied_proxy = await client.get(
            "/proxy/github:pr:read/repos/octo/repo/pulls",
            headers={"X-AgentIAM-Token": child["token"]},
        )
        assert denied_proxy.status_code == 403
        assert denied_proxy.json()["denied"] == "lineage_revoked"
    assert env.verify_audit().valid
    control_denies = [event for event in _events(env) if event["event"] == "CONTROL_DENY"]
    assert len(control_denies) >= 2


async def test_control_admin_bearer_authorization(env) -> None:
    body = {
        "sub": ROOT_SUB,
        "owner": OWNER,
        "model_id": "control-model",
        "system_prompt_sha256": PROMPT_HASH,
        "mcp_lock_sha256": LOCK_HASH,
        "scopes": ["github:pr:read"],
    }
    async with env.asgi_client() as client:
        response = await client.post(
            "/v1/mint",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {ADMIN_TOKEN}",
            },
            content=json.dumps(body).encode(),
        )
    assert response.status_code == 200, response.text


async def test_control_strict_json_and_unknown_fields(env) -> None:
    async with env.asgi_client() as client:
        duplicate = await client.post(
            "/v1/mint",
            headers={"Content-Type": "application/json", "X-AgentIAM-Admin": ADMIN_TOKEN},
            content=b'{"sub":"a","sub":"b"}',
        )
        assert duplicate.status_code == 400
        assert duplicate.json()["denied"] == "malformed_json"
        unknown = await client.post(
            "/v1/mint",
            headers={"Content-Type": "application/json", "X-AgentIAM-Admin": ADMIN_TOKEN},
            content=json.dumps({"unknown": 1}).encode(),
        )
        assert unknown.status_code == 400
        assert unknown.json()["denied"] == "malformed_request"
        wrong_ct = await client.post(
            "/v1/mint",
            headers={"Content-Type": "text/plain", "X-AgentIAM-Admin": ADMIN_TOKEN},
            content=b"{}",
        )
        assert wrong_ct.status_code == 400
        assert wrong_ct.json()["denied"] == "malformed_request"
