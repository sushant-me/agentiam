"""10,000-case deterministic verification matrix.

Three thousand strict-JSON cases, four thousand identity/grammar cases, and
three thousand token verifier cases.  The matrix complements the 312
integration/property tests and the 100,000-check stress campaign; every case
has a distinct deterministic input derived from its index.
"""

from __future__ import annotations

import base64
import hashlib
import random
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentiam.config import (
    load_broker_config,
    load_scopes,
    validate_scope_name,
    validate_secret_ref,
)
from agentiam.delegation import Token, TokenService, encode_token_wire
from agentiam.errors import ConfigError, Denial, DenialCode
from agentiam.identity import (
    encode_signature,
    generate_key_bundle,
    keyring_from_config,
    validate_model_id,
    validate_owner,
    validate_spiffe_uri,
)
from agentiam.revocation import RevocationStore
from agentiam.strict_json import (
    StrictJSONError,
    canonical_json,
    canonical_sha256,
    parse_json_strict,
)


class _NullAudit:
    def append(self, **kwargs: Any) -> dict[str, Any]:
        return {}


class _Clock:
    def __init__(self, value: int = 1_900_000_000) -> None:
        self.value = value

    def __call__(self) -> float:
        return float(self.value)


ASCII_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.:/@+=,"


@pytest.mark.parametrize("index", range(3000))
def test_strict_json_matrix(index: int) -> None:
    rng = random.Random(0x51C7 + index)
    kind = index % 15
    if kind in (0, 1, 2):
        value: Any = {
            f"k{index}": [
                rng.randint(-(10**6), 10**6),
                "".join(rng.choice(ASCII_ALPHABET) for _ in range(rng.randint(0, 12))),
                None,
                bool(index % 2),
                {"z": index % 97, "a": f"v{index}"},
            ]
        }
        encoded = canonical_json(value)
        assert parse_json_strict(encoded) == value
        assert canonical_json(parse_json_strict(encoded)) == encoded
        assert canonical_sha256(value) == hashlib.sha256(encoded).hexdigest()
        return
    if kind == 3:
        raw = f'{{"a{index}":1,"a{index}":2}}'.encode()
    elif kind == 4:
        raw = f'{{"outer":{{"x{index}":1,"x{index}":2}}}}'.encode()
    elif kind == 5:
        raw = f'{{"x":{["NaN", "Infinity", "-Infinity", "1e999"][index % 4]}}}'.encode()
    elif kind == 6:
        raw = f'{{"x":"\\ud8{index % 256:02x}"}}'.encode()
    elif kind == 7:
        raw = b"\xef\xbb\xbf" + f'{{"x":{index}}}'.encode()
    elif kind == 8:
        raw = f'{{"x":"{index}'.encode() + b"\xff" + b'"}'
    elif kind == 9:
        depth = 65 + (index % 12)
        raw = b"[" * depth + str(index).encode() + b"]" * depth
    elif kind == 10:
        raw = f'{{"x":{index}}} trailing'.encode()
    elif kind == 11:
        raw = f'{{"x":{index},}}'.encode()
    elif kind == 12:
        raw = f'{{"\\u0061{index}":1,"a{index}":2}}'.encode()
    elif kind == 13:
        raw = b'{"x":' + str(index).encode() + b"} "
        # trailing whitespace is valid JSON; exercise acceptance
        assert parse_json_strict(raw) == {"x": index}
        return
    else:
        raw = f'{{"a":1,"\\u0061":{index}}}'.encode()
    with pytest.raises(StrictJSONError):
        parse_json_strict(raw)


@pytest.mark.parametrize("index", range(4000))
def test_identity_grammar_matrix(index: int) -> None:
    if index < 1500:
        rng = random.Random(0x1D3 + index)
        slug = f"agent{index}"
        if index % 4 == 0:
            assert validate_spiffe_uri(f"spiffe://corp.local/agent/{slug}", "corp.local") == slug
            return
        bad_uris = [
            f"spiffe://other.local/agent/{slug}",
            f"spiffe://corp.local/agent/{slug}%2f",
            f"spiffe://corp.local/agent/{slug.upper()}",
            f"spiffe://corp.local/agent/../{slug}",
            f"spiffe://corp.local/agent/{slug}*",
            f"https://corp.local/agent/{slug}",
            f"spiffe://corp.local/worker/{slug}",
            f"spiffe://corp.local/agent/{slug}\x00",
            f"spiffe://corp.local/agent/{slug}?x={rng.randint(0, 9)}",
            f"spiffe://corp.local/agent/{slug}#frag",
        ]
        with pytest.raises(Denial):
            validate_spiffe_uri(bad_uris[index % len(bad_uris)], "corp.local")
        return
    if index < 2000:
        email = f"user{index}@corp.local"
        if index % 2 == 0:
            assert validate_owner(email) == email
        else:
            with pytest.raises(Denial):
                validate_owner(f"user{index}@")
        return
    if index < 2500:
        model = f"model-{index % 50}"
        if index % 2 == 0:
            assert validate_model_id(model) == model
        else:
            with pytest.raises(Denial):
                validate_model_id(f"bad\nmodel{index}")
        return
    if index < 3250:
        scope = f"provider{index % 7}:resource{index % 11}:action{index % 13}"
        if index % 2 == 0:
            assert validate_scope_name(scope) == scope
        else:
            with pytest.raises(ConfigError):
                validate_scope_name(f"Provider{index % 7}:resource:action")
        return
    ref = f"secret_{index % 100}"
    if index % 2 == 0:
        assert validate_secret_ref(ref) == ref
    else:
        with pytest.raises(ConfigError):
            validate_secret_ref(f"../secret_{index}")


@dataclass(frozen=True)
class _VerifierState:
    service: TokenService
    keyring: Any
    roots: tuple[Token, ...]
    now: int
    revocations: RevocationStore


@pytest.fixture(scope="module")
def verifier_state(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_VerifierState]:
    base: Path = tmp_path_factory.mktemp("matrix-verifier")
    keys = generate_key_bundle(base / "keys")
    scopes = {
        "version": 1,
        "scopes": {
            "github:pr:read": {
                "upstream_origin": "https://api.github.com",
                "allowed_methods": ["GET"],
                "allowed_path_regex": "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls$",
                "vault_secret_ref": "GITHUB_READ_TOKEN",
                "inject_header": "Authorization",
                "inject_template": "Bearer {secret}",
            },
            "github:comment:write": {
                "upstream_origin": "https://api.github.com",
                "allowed_methods": ["POST"],
                "allowed_path_regex": (
                    "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+/comments$"
                ),
                "vault_secret_ref": "GITHUB_COMMENT_TOKEN",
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
        "audit_signing_key": str(keys.audit_private_key),
        "vault_adapter": "env",
        "scopes_file": str(scopes_path),
    }
    config_path = base / "broker.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    loaded = load_broker_config(config_path)
    loaded_scopes = load_scopes(loaded.scopes_file)
    keyring = keyring_from_config(loaded)
    revocations = RevocationStore(loaded.revocation_db, clock_skew_seconds=5)
    clock = _Clock()
    service = TokenService(
        config=loaded,
        scopes=loaded_scopes,
        keyring=keyring,
        revocations=revocations,
        audit=_NullAudit(),  # type: ignore[arg-type]
        clock=clock,
    )
    roots = tuple(
        service.mint_root(
            sub=f"spiffe://corp.local/agent/matrix-root-{index}",
            owner="matrix@corp.local",
            model_id="matrix-model",
            system_prompt_sha256=hashlib.sha256(f"prompt-{index}".encode()).hexdigest(),
            mcp_lock_sha256="a" * 64,
            scopes=["github:pr:read", "github:comment:write"],
            constraints={},
            ttl_seconds=300,
        )
        for index in range(24)
    )
    try:
        yield _VerifierState(
            service=service,
            keyring=keyring,
            roots=roots,
            now=service.now(),
            revocations=revocations,
        )
    finally:
        revocations.close()


def _raw_wire(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signed_wire(state: _VerifierState, claims: dict[str, Any]) -> str:
    payload = {key: value for key, value in claims.items() if key != "sig"}
    signature = state.keyring.sign(canonical_json(payload))
    return encode_token_wire({**payload, "sig": encode_signature(signature)})


@pytest.mark.parametrize("index", range(3000))
def test_token_verifier_matrix(verifier_state: _VerifierState, index: int) -> None:
    rng = random.Random(0x70C3E + index)
    base = verifier_state.roots[index % len(verifier_state.roots)]
    raw = base.to_dict()
    kind = index % 18
    expected = "valid"
    if kind == 0:
        wire = base.to_wire()
        expected = "valid"
    elif kind == 1:
        sig = bytearray(base64.b64decode(raw["sig"]))
        sig[rng.randrange(len(sig))] ^= 1 << rng.randrange(8)
        raw["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
        wire = encode_token_wire(raw)
        expected = DenialCode.INVALID_SIGNATURE.value
    elif kind == 2:
        raw["scopes"] = ["github:pr:read"]
        wire = encode_token_wire(raw)
        expected = DenialCode.INVALID_SIGNATURE.value
    elif kind == 3:
        raw["kid"] = "k_" + "0" * 16
        wire = encode_token_wire(raw)
        expected = DenialCode.INVALID_SIGNATURE.value
    elif kind == 4:
        raw["sig"] = base64.b64encode(b"x" * 32).decode("ascii")
        wire = encode_token_wire(raw)
        expected = DenialCode.INVALID_SIGNATURE.value
    elif kind == 5:
        encoded = canonical_json(base.to_dict())
        wire = _raw_wire(encoded[:-1] + b',"jti":"' + base.jti.encode() + b'"}')
        expected = DenialCode.MALFORMED_JSON.value
    elif kind == 6:
        encoded = canonical_json(base.to_dict()).replace(
            b'"owner":"matrix@corp.local"', b'"owner":"\\ud800"'
        )
        wire = _raw_wire(encoded)
        expected = DenialCode.MALFORMED_JSON.value
    elif kind == 7:
        wire = _raw_wire(b"\xef\xbb\xbf" + canonical_json(base.to_dict()))
        expected = DenialCode.MALFORMED_JSON.value
    elif kind == 8:
        wire = ["A", "!!!!", base.to_wire() + "=", base.to_wire() + " "][index % 4]
        expected = DenialCode.MALFORMED_REQUEST.value
    elif kind == 9:
        wire = _signed_wire(
            verifier_state,
            {**raw, "iat": verifier_state.now + 6, "exp": verifier_state.now + 66},
        )
        expected = DenialCode.TOKEN_EXPIRED.value
    elif kind == 10:
        wire = _signed_wire(
            verifier_state,
            {**raw, "iat": verifier_state.now - 60, "exp": verifier_state.now - 10},
        )
        expected = DenialCode.TOKEN_EXPIRED.value
    elif kind == 11:
        wire = _signed_wire(
            verifier_state,
            {**raw, "lineage": ["tok_" + "1" * 32, base.jti]},
        )
        expected = DenialCode.MALFORMED_TOKEN.value
    elif kind == 12:
        lineage = [base.jti] + [f"tok_{i:032x}" for i in range(1, 7)]
        wire = _signed_wire(
            verifier_state,
            {**raw, "depth": 6, "lineage": lineage, "parent_jti": lineage[-2]},
        )
        expected = DenialCode.MALFORMED_TOKEN.value
    elif kind == 13:
        wire = _signed_wire(verifier_state, {**raw, "scopes": []})
        expected = DenialCode.MALFORMED_TOKEN.value
    elif kind == 14:
        wire = _signed_wire(verifier_state, {**raw, "owner": "not-an-owner"})
        expected = DenialCode.MALFORMED_TOKEN.value
    elif kind == 15:
        wire = _signed_wire(verifier_state, {**raw, "constraints": {"unknown": "x"}})
        expected = DenialCode.MALFORMED_TOKEN.value
    elif kind == 16:
        wire = _signed_wire(verifier_state, {**raw, "exp": raw["iat"] + 901})
        expected = DenialCode.MALFORMED_TOKEN.value
    else:
        wire = _signed_wire(
            verifier_state,
            {**raw, "iat": verifier_state.now + 5, "exp": verifier_state.now + 65},
        )
        expected = "valid"
    if expected == "valid":
        assert verifier_state.service.verify(wire).jti == base.jti
    else:
        with pytest.raises(Denial) as exc:
            verifier_state.service.verify(wire)
        assert exc.value.code.value == expected
