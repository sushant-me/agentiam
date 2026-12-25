from __future__ import annotations

import base64
from typing import Any

import pytest

from agentiam.delegation import (
    TOKEN_FIELDS,
    decode_token_wire,
    encode_token_wire,
    verify_signed_raw,
)
from agentiam.errors import Denial, DenialCode
from agentiam.identity import encode_signature
from agentiam.strict_json import canonical_json
from tests.conftest import (
    CHILD_SUB,
    LOCK_HASH,
    MODEL_ID,
    OWNER,
    PROMPT_HASH,
    PROMPT_HASH_CHILD,
    ROOT_SUB,
)


def _raw_wire(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _resign(env, claims: dict[str, Any]) -> str:
    payload = {key: value for key, value in claims.items() if key != "sig"}
    signature = env.runtime.keyring.sign(canonical_json(payload))
    return encode_token_wire({**payload, "sig": encode_signature(signature)})


def _assert_denied(callable_obj: Any, code: DenialCode) -> Denial:
    with pytest.raises(Denial) as exc:
        callable_obj()
    assert exc.value.code == code
    return exc.value


def test_mint_root_schema_roundtrip(env) -> None:
    token = env.mint(
        scopes=["github:pr:read", "github:comment:write"],
        constraints={"repo": "octo/repo", "max_requests": 7},
        ttl_seconds=120,
    )
    raw = decode_token_wire(token.to_wire())
    assert set(raw) == TOKEN_FIELDS
    assert raw["schema_version"] == 1
    assert raw["depth"] == 0
    assert raw["parent_jti"] is None
    assert raw["lineage"] == [token.jti]
    assert raw["scopes"] == ["github:comment:write", "github:pr:read"]
    assert raw["constraints"] == {"max_requests": 7, "repo": "octo/repo"}
    assert raw["kid"] == env.runtime.keyring.active_kid
    assert raw["owner"] == OWNER
    assert raw["sub"] == ROOT_SUB
    assert raw["exp"] - raw["iat"] == 120
    assert len(raw["sig"]) == 88
    assert token.to_wire() == encode_token_wire(token.to_dict())
    verified = env.service.verify(token.to_wire())
    assert verified == token
    assert verified.to_dict() == raw
    assert len(token.token_sha256()) == 64
    assert token.jti.startswith("tok_") and len(token.jti) == 36


def test_mint_default_and_explicit_ttl_bounds(env) -> None:
    root = env.service.mint_root(
        sub=ROOT_SUB,
        owner=OWNER,
        model_id=MODEL_ID,
        system_prompt_sha256=PROMPT_HASH,
        mcp_lock_sha256=LOCK_HASH,
        scopes=["github:pr:read"],
        ttl_seconds=None,
    )
    assert root.exp - root.iat == 300
    for ttl in [0, -1, 901, True, "60"]:
        _assert_denied(
            lambda ttl=ttl: env.service.mint_root(
                sub=ROOT_SUB,
                owner=OWNER,
                model_id=MODEL_ID,
                system_prompt_sha256=PROMPT_HASH,
                mcp_lock_sha256=LOCK_HASH,
                scopes=["github:pr:read"],
                ttl_seconds=ttl,  # type: ignore[arg-type]
            ),
            DenialCode.MALFORMED_REQUEST,
        )


def test_mint_validation_failures(env) -> None:
    base = {
        "sub": ROOT_SUB,
        "owner": OWNER,
        "model_id": MODEL_ID,
        "system_prompt_sha256": PROMPT_HASH,
        "mcp_lock_sha256": LOCK_HASH,
        "scopes": ["github:pr:read"],
    }
    cases = [
        ({**base, "sub": "spiffe://evil.local/agent/x"}, DenialCode.MALFORMED_REQUEST),
        ({**base, "owner": "not-an-owner"}, DenialCode.MALFORMED_REQUEST),
        ({**base, "scopes": []}, DenialCode.MALFORMED_REQUEST),
        ({**base, "scopes": ["github:pr:read", "github:pr:read"]}, DenialCode.MALFORMED_REQUEST),
        ({**base, "scopes": ["github:pr:read", "github:pr:write"]}, DenialCode.SCOPE_VIOLATION),
        ({**base, "scopes": "github:pr:read"}, DenialCode.MALFORMED_REQUEST),
        ({**base, "constraints": {"repo": "../evil"}}, DenialCode.MALFORMED_REQUEST),
        ({**base, "constraints": {"max_requests": 0}}, DenialCode.MALFORMED_REQUEST),
        ({**base, "constraints": {"unknown": "x"}}, DenialCode.MALFORMED_REQUEST),
        ({**base, "constraints": {1: "x"}}, DenialCode.MALFORMED_REQUEST),
        ({**base, "system_prompt_sha256": "Z" * 64}, DenialCode.MALFORMED_REQUEST),
    ]
    for kwargs, code in cases:
        _assert_denied(lambda kwargs=kwargs: env.service.mint_root(**kwargs), code)


def test_token_wire_rejects_malformed_encodings(env) -> None:
    token = env.mint()
    wire = token.to_wire()
    for bad in ["", wire + "=", " " + wire, wire[:-1], "!!!!", "é" * 10, "A", wire + "\n"]:
        _assert_denied(lambda bad=bad: env.service.verify(bad), DenialCode.MALFORMED_REQUEST)


def test_token_json_strictness(env) -> None:
    token = env.mint()
    raw_bytes = canonical_json(token.to_dict())
    # Duplicate key at the top level.
    duplicate = raw_bytes[:-1] + b',"scopes":["github:pr:read"]}'
    _assert_denied(lambda: env.service.verify(_raw_wire(duplicate)), DenialCode.MALFORMED_JSON)
    # Duplicate key nested in constraints.
    nested = raw_bytes.replace(b'"constraints":{}', b'"constraints":{"repo":"a/b","repo":"a/b"}')
    _assert_denied(lambda: env.service.verify(_raw_wire(nested)), DenialCode.MALFORMED_JSON)
    # Lone surrogate escape in an ignored-by-signature? strict parse must fail first.
    surrogate = raw_bytes.replace(b'"owner":"alice@corp.local"', b'"owner":"\\ud800"')
    _assert_denied(lambda: env.service.verify(_raw_wire(surrogate)), DenialCode.MALFORMED_JSON)
    # UTF-8 BOM.
    _assert_denied(
        lambda: env.service.verify(_raw_wire(b"\xef\xbb\xbf" + raw_bytes)),
        DenialCode.MALFORMED_JSON,
    )
    # NaN.
    nan = raw_bytes.replace(b'"depth":0', b'"depth":NaN')
    _assert_denied(lambda: env.service.verify(_raw_wire(nan)), DenialCode.MALFORMED_JSON)


def test_tampered_signature_and_fields(env) -> None:
    token = env.mint()
    raw = token.to_dict()
    raw["scopes"] = ["github:comment:write"]
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    sig = bytearray(base64.b64decode(raw["sig"]))
    sig[0] ^= 0x01
    raw["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    raw["sig"] = base64.b64encode(b"short").decode("ascii")
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    raw["kid"] = "k_" + "0" * 16
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    del raw["sig"]
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    del raw["kid"]
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)


def test_signature_verified_before_semantic_failures(env) -> None:
    token = env.mint()
    raw = token.to_dict()
    raw["depth"] = 99  # semantically invalid, signature is now invalid too
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)
    raw = token.to_dict()
    raw["extra"] = "field"
    _assert_denied(lambda: env.service.verify(encode_token_wire(raw)), DenialCode.INVALID_SIGNATURE)


def test_resigned_malformed_claims_rejected(env) -> None:
    token = env.mint()
    base = token.to_dict()
    mutations = [
        {**base, "extra": 1},
        {**base, "schema_version": 2},
        {**base, "jti": "bad", "lineage": ["bad"]},
        {**base, "lineage": [token.jti, token.jti]},
        {**base, "lineage": [token.jti], "depth": 1},
        {**base, "parent_jti": token.jti},
        {**base, "depth": 6},
        {**base, "sub": "spiffe://corp.local/agent/../x"},
        {**base, "workload_sha256": "A" * 64},
        {**base, "mcp_lock_sha256": "A" * 64},
        {**base, "scopes": []},
        {**base, "scopes": ["github:pr:read", "github:pr:read"]},
        {**base, "scopes": ["BAD"]},
        {**base, "constraints": {"bogus": 1}},
        {**base, "constraints": []},
        {**base, "iat": base["exp"], "exp": base["exp"]},
        {**base, "exp": base["iat"] + 901},
        {**base, "iat": "now"},
        {**base, "scopes": "not-a-list"},
    ]
    for claims in mutations:
        _assert_denied(
            lambda claims=claims: env.service.verify(_resign(env, claims)),
            DenialCode.MALFORMED_TOKEN,
        )


def test_future_iat_and_expiry_skew(env) -> None:
    token = env.mint(ttl_seconds=10)
    assert env.service.verify(token.to_wire()).jti == token.jti
    # Advance to exactly exp + skew: still accepted (strict > comparison).
    env.clock.advance(15)
    assert env.service.verify(token.to_wire()).jti == token.jti
    env.clock.advance(1)
    _assert_denied(lambda: env.service.verify(token.to_wire()), DenialCode.TOKEN_EXPIRED)

    claims = env.mint(ttl_seconds=60).to_dict()
    now = env.service.now()
    future = {**claims, "iat": now + 6, "exp": now + 66}
    _assert_denied(lambda: env.service.verify(_resign(env, future)), DenialCode.TOKEN_EXPIRED)
    edge = {**claims, "iat": now + 5, "exp": now + 65}
    assert env.service.verify(_resign(env, edge)).jti == claims["jti"]


def test_revocation_leaf_parent_and_root(env) -> None:
    root = env.mint()
    child = env.delegate(root)
    grandchild = env.delegate(
        child,
        sub="spiffe://corp.local/agent/grandchild-agent",
        scopes=["github:pr:read"],
        ttl_seconds=30,
    )
    env.service.revoke(child.jti, reason="leaf", actor="tester")
    _assert_denied(lambda: env.service.verify(grandchild.to_wire()), DenialCode.LINEAGE_REVOKED)
    assert env.service.verify(root.to_wire()).jti == root.jti
    env.service.revoke(root.jti, reason="root", actor="tester")
    _assert_denied(lambda: env.service.verify(child.to_wire()), DenialCode.LINEAGE_REVOKED)
    # A fresh root is unaffected.
    fresh = env.mint()
    assert env.service.verify(fresh.to_wire()).jti == fresh.jti


def test_revocation_survives_service_restart(env, make_env) -> None:
    token = env.mint()
    env.service.revoke(token.jti, reason="persist", actor="tester")
    env.runtime.close()
    from agentiam.runtime import build_control_runtime

    restarted = build_control_runtime(env.config_path, clock=env.clock)
    try:
        _assert_denied(
            lambda: restarted.service.verify(token.to_wire()), DenialCode.LINEAGE_REVOKED
        )
    finally:
        restarted.close()


def test_scope_expansion_and_empty_scope_rejected(env) -> None:
    root = env.mint(scopes=["github:pr:read"])
    _assert_denied(
        lambda: env.delegate(root, scopes=["github:pr:read", "github:comment:write"]),
        DenialCode.ATTENUATION_VIOLATION,
    )
    _assert_denied(lambda: env.delegate(root, scopes=[]), DenialCode.ATTENUATION_VIOLATION)
    _assert_denied(
        lambda: env.delegate(root, scopes=["github:pr:read", "github:pr:read"]),
        DenialCode.ATTENUATION_VIOLATION,
    )
    _assert_denied(lambda: env.delegate(root, scopes=["bad"]), DenialCode.ATTENUATION_VIOLATION)


def test_ttl_beyond_parent_and_ceiling_rejected(env) -> None:
    root = env.mint(ttl_seconds=100)
    _assert_denied(lambda: env.delegate(root, ttl_seconds=101), DenialCode.ATTENUATION_VIOLATION)
    _assert_denied(lambda: env.delegate(root, ttl_seconds=901), DenialCode.ATTENUATION_VIOLATION)
    _assert_denied(lambda: env.delegate(root, ttl_seconds=0), DenialCode.ATTENUATION_VIOLATION)
    _assert_denied(lambda: env.delegate(root, ttl_seconds=-5), DenialCode.ATTENUATION_VIOLATION)
    child = env.delegate(root, ttl_seconds=100)
    assert child.exp == root.exp
    assert child.iat >= root.iat
    child2 = env.delegate(root, ttl_seconds=60)
    assert child2.exp <= root.exp and child2.exp > env.service.now()


def test_default_child_ttl_is_clamped_to_parent(env) -> None:
    root = env.mint(ttl_seconds=30)
    child = env.delegate(root, ttl_seconds=None)
    assert child.exp == root.exp
    assert child.exp - child.iat == 30


def test_parent_expiring_within_skew_cannot_delegate(env) -> None:
    root = env.mint(ttl_seconds=2)
    env.clock.advance(7)
    # Parent is still inside the +5s skew but has no lifetime for a child.
    assert env.service.verify(root.to_wire()).jti == root.jti
    _assert_denied(lambda: env.delegate(root), DenialCode.TOKEN_EXPIRED)


def test_depth_ceiling(env) -> None:
    token = env.mint(ttl_seconds=300)
    for depth in range(1, 6):
        token = env.delegate(
            token,
            sub=f"spiffe://corp.local/agent/depth-{depth}-agent",
            scopes=["github:pr:read"],
            ttl_seconds=60,
        )
        assert token.depth == depth
        assert len(token.lineage) == depth + 1
    _assert_denied(lambda: env.delegate(token), DenialCode.ATTENUATION_VIOLATION)
    assert env.service.verify(token.to_wire()).depth == 5


def test_owner_spoofing_rejected_but_inherited(env) -> None:
    root = env.mint()
    _assert_denied(
        lambda: env.delegate(root, owner="mallory@corp.local"),
        DenialCode.ATTENUATION_VIOLATION,
    )
    child = env.delegate(root)
    assert child.owner == root.owner
    _assert_denied(lambda: env.delegate(root, owner="bad"), DenialCode.MALFORMED_REQUEST)


def test_mcp_lock_mismatch_rejected(env) -> None:
    root = env.mint()
    _assert_denied(
        lambda: env.delegate(root, mcp_lock_sha256="f" * 64), DenialCode.WORKLOAD_MISMATCH
    )
    child = env.delegate(root, mcp_lock_sha256=LOCK_HASH)
    assert child.mcp_lock_sha256 == root.mcp_lock_sha256 == LOCK_HASH
    _assert_denied(
        lambda: env.delegate(root, mcp_lock_sha256="not-hex"), DenialCode.MALFORMED_REQUEST
    )


def test_constraints_narrowing_and_inheritance(env) -> None:
    root = env.mint(constraints={"repo": "octo/repo", "max_requests": 10})
    inherited = env.delegate(root, constraints=None)
    assert inherited.constraints == root.constraints
    narrowed = env.delegate(root, constraints={"repo": "octo/repo", "max_requests": 3})
    assert narrowed.constraints == {"repo": "octo/repo", "max_requests": 3}
    _assert_denied(
        lambda: env.delegate(root, constraints={"max_requests": 3}),
        DenialCode.ATTENUATION_VIOLATION,
    )
    _assert_denied(
        lambda: env.delegate(root, constraints={"repo": "octo/repo", "max_requests": 11}),
        DenialCode.ATTENUATION_VIOLATION,
    )
    _assert_denied(
        lambda: env.delegate(root, constraints={"repo": "other/repo", "max_requests": 3}),
        DenialCode.ATTENUATION_VIOLATION,
    )
    # A parent with no constraints may add new known restrictions.
    free = env.mint(constraints={})
    added = env.delegate(free, constraints={"repo": "octo/repo", "max_requests": 2})
    assert added.constraints == {"repo": "octo/repo", "max_requests": 2}
    _assert_denied(
        lambda: env.delegate(free, constraints={"unknown": "x"}),
        DenialCode.MALFORMED_REQUEST,
    )


def test_child_workload_and_lineage_fields(env) -> None:
    root = env.mint()
    child = env.delegate(root, owner=OWNER, prompt_hash=PROMPT_HASH_CHILD)
    assert child.owner == root.owner
    assert child.parent_jti == root.jti
    assert child.lineage == (root.jti, child.jti)
    assert child.depth == 1
    assert child.sub == CHILD_SUB
    assert child.workload_sha256 != root.workload_sha256
    assert len(child.workload_sha256) == 64
    assert child.iat >= root.iat
    assert child.exp <= root.exp
    assert set(child.scopes) <= set(root.scopes)
    raw = decode_token_wire(child.to_wire())
    assert raw["parent_jti"] == root.jti
    assert raw["lineage"] == [root.jti, child.jti]
    assert raw["depth"] == 1
    assert raw["mcp_lock_sha256"] == root.mcp_lock_sha256


def test_delegation_requires_valid_parent(env) -> None:
    root = env.mint(ttl_seconds=1)
    env.clock.advance(7)
    _assert_denied(lambda: env.delegate(root), DenialCode.TOKEN_EXPIRED)
    root2 = env.mint()
    env.service.revoke(root2.jti)
    _assert_denied(lambda: env.delegate(root2), DenialCode.LINEAGE_REVOKED)


def test_max_depth_zero_allows_no_children(make_env) -> None:
    env0 = make_env(max_delegation_depth=0)
    root = env0.mint(ttl_seconds=300)
    _assert_denied(lambda: env0.delegate(root), DenialCode.ATTENUATION_VIOLATION)
    # Tokens issued with depth > 0 are rejected after the ceiling is lowered.
    raw = root.to_dict()
    raw["depth"] = 1
    raw["parent_jti"] = "tok_" + "1" * 16
    raw["lineage"] = [raw["parent_jti"], root.jti]
    _assert_denied(lambda: env0.service.verify(_resign(env0, raw)), DenialCode.MALFORMED_TOKEN)


def test_jti_uniqueness_and_rotation(env) -> None:
    tokens = [env.mint() for _ in range(20)]
    assert len({token.jti for token in tokens}) == 20
    assert len({token.lineage for token in tokens}) == 20


def test_verify_signed_raw_rejects_unknown_kid(env) -> None:
    raw = env.mint().to_dict()
    raw["kid"] = "k_" + "1" * 16
    _assert_denied(
        lambda: verify_signed_raw(raw, env.runtime.keyring), DenialCode.INVALID_SIGNATURE
    )
