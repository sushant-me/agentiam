from __future__ import annotations

import base64
import random
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentiam.delegation import encode_token_wire
from agentiam.errors import Denial, DenialCode
from agentiam.strict_json import (
    StrictJSONError,
    canonical_json,
    canonical_sha256,
    parse_json_strict,
)

ASCII_TEXT = st.text(alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E), max_size=24)
JSON_SCALARS = (
    st.none() | st.booleans() | st.integers(min_value=-(10**9), max_value=10**9) | ASCII_TEXT
)
JSON_VALUES = st.recursive(
    JSON_SCALARS,
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(ASCII_TEXT, children, max_size=4)
    ),
    max_leaves=24,
)


@given(JSON_VALUES)
@settings(max_examples=60, deadline=None)
def test_canonical_json_roundtrip(value: Any) -> None:
    encoded = canonical_json(value)
    assert canonical_json(parse_json_strict(encoded)) == encoded
    assert parse_json_strict(encoded) == value
    assert canonical_sha256(value) == canonical_sha256(parse_json_strict(encoded))


@given(st.dictionaries(ASCII_TEXT, JSON_VALUES, max_size=5))
@settings(max_examples=40, deadline=None)
def test_canonical_json_key_order_independent(value: dict[str, Any]) -> None:
    reversed_mapping = dict(reversed(list(value.items())))
    assert canonical_json(value) == canonical_json(reversed_mapping)


@given(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=8),
    st.sampled_from([1, 2, 10]),
)
@settings(max_examples=30, deadline=None)
def test_duplicate_key_reported_for_any_key(key: str, repeats: int) -> None:
    raw = "{" + ",".join([f'"{key}":1'] * repeats) + "}"
    if repeats > 1:
        with pytest.raises(StrictJSONError, match="duplicate"):
            parse_json_strict(raw)
    else:
        assert parse_json_strict(raw) == {key: 1}


@given(st.text(alphabet=st.characters(min_codepoint=0x80, max_codepoint=0x2FFF), max_size=10))
@settings(max_examples=30, deadline=None)
def test_unicode_roundtrip(text: str) -> None:
    encoded = canonical_json({"t": text})
    assert parse_json_strict(encoded) == {"t": text}
    assert b"\\u" not in encoded


def test_ttl_bounds_property(env) -> None:
    rng = random.Random(0xA6E17)
    for _ in range(40):
        ttl = rng.randint(1, 1200)
        if ttl <= 900:
            token = env.mint(ttl_seconds=ttl)
            assert token.exp - token.iat == ttl
        else:
            with pytest.raises(Denial) as exc:
                env.mint(ttl_seconds=ttl)
            assert exc.value.code == DenialCode.MALFORMED_REQUEST


def test_single_signature_bit_flip_always_denied(env) -> None:
    token = env.mint()
    raw_template = token.to_dict()
    original_sig = base64.b64decode(raw_template["sig"])
    for index in range(64):
        for bit in range(8):
            sig = bytearray(original_sig)
            sig[index] ^= 1 << bit
            raw = dict(raw_template)
            raw["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
            with pytest.raises(Denial) as exc:
                env.service.verify(encode_token_wire(raw))
            assert exc.value.code == DenialCode.INVALID_SIGNATURE


def test_scope_subset_property(env) -> None:
    root = env.mint(scopes=["github:pr:read", "github:comment:write"])
    child = env.delegate(root, scopes=["github:pr:read"], ttl_seconds=60)
    assert set(child.scopes) <= set(root.scopes)
    assert child.depth == root.depth + 1
    narrow_root = env.mint(scopes=["github:pr:read"])
    with pytest.raises(Denial) as exc:
        env.delegate(narrow_root, scopes=["github:pr:read", "github:comment:write"])
    assert exc.value.code == DenialCode.ATTENUATION_VIOLATION


def test_constraint_narrowing_property(env) -> None:
    rng = random.Random(0xC0DE)
    for _ in range(40):
        parent_limit = rng.randint(1, 20)
        child_limit = rng.randint(1, 20)
        root = env.mint(scopes=["github:pr:read"], constraints={"max_requests": parent_limit})
        if child_limit <= parent_limit:
            child = env.delegate(
                root,
                scopes=["github:pr:read"],
                constraints={"max_requests": child_limit},
                ttl_seconds=60,
            )
            assert child.constraints["max_requests"] == child_limit
            assert child.constraints["max_requests"] <= root.constraints["max_requests"]
        else:
            with pytest.raises(Denial) as exc:
                env.delegate(
                    root,
                    scopes=["github:pr:read"],
                    constraints={"max_requests": child_limit},
                    ttl_seconds=60,
                )
            assert exc.value.code == DenialCode.ATTENUATION_VIOLATION


def test_ttl_attenuation_property(env) -> None:
    rng = random.Random(0x717)
    for _ in range(40):
        parent_ttl = rng.randint(10, 200)
        child_ttl = rng.randint(1, 250)
        root = env.mint(ttl_seconds=parent_ttl)
        if child_ttl <= parent_ttl:
            child = env.delegate(root, scopes=["github:pr:read"], ttl_seconds=child_ttl)
            assert child.exp <= root.exp
            assert child.exp > env.service.now()
        else:
            with pytest.raises(Denial) as exc:
                env.delegate(root, scopes=["github:pr:read"], ttl_seconds=child_ttl)
            assert exc.value.code == DenialCode.ATTENUATION_VIOLATION
