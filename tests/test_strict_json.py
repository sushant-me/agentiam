from __future__ import annotations

import pytest

from agentiam.errors import Denial, DenialCode
from agentiam.strict_json import (
    StrictJSONError,
    canonical_json,
    canonical_sha256,
    parse_json_deny,
    parse_json_strict,
)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": 1, "a": 2}',
        b'{"outer": {"x": 1, "x": 2}}',
        b'[{"a": 1, "a": 2}]',
        b'{"a": 1, "\\u0061": 2}',
    ],
)
def test_duplicate_keys_are_rejected(raw: bytes) -> None:
    with pytest.raises(StrictJSONError, match="duplicate"):
        parse_json_strict(raw)


@pytest.mark.parametrize("token", [b"NaN", b"Infinity", b"-Infinity", b'{"x": NaN}', b"1e999"])
def test_non_finite_numbers_are_rejected(token: bytes) -> None:
    with pytest.raises(StrictJSONError):
        parse_json_strict(token)


def test_bom_is_rejected() -> None:
    with pytest.raises(StrictJSONError, match="BOM"):
        parse_json_strict(b"\xef\xbb\xbf{}")
    with pytest.raises(StrictJSONError, match="BOM"):
        parse_json_strict("\ufeff{}")


def test_invalid_utf8_is_rejected() -> None:
    with pytest.raises(StrictJSONError, match="UTF-8"):
        parse_json_strict(b'{"x":"\xff"}')


@pytest.mark.parametrize("raw", [b'{"x":"\\ud800"}', b'{"x":"\\udfff"}', '{"x":"\ud800"}'])
def test_lone_surrogates_are_rejected(raw: bytes | str) -> None:
    with pytest.raises(StrictJSONError, match="surrogate"):
        parse_json_strict(raw)


def test_valid_surrogate_pair_is_accepted() -> None:
    assert parse_json_strict(b'{"x":"\\ud83d\\ude00"}') == {"x": "😀"}


def test_trailing_data_is_rejected() -> None:
    with pytest.raises(StrictJSONError):
        parse_json_strict(b"{} {}")
    with pytest.raises(StrictJSONError):
        parse_json_strict(b"[] trailing")


def test_nesting_boundary() -> None:
    allowed = b"[" * 64 + b"0" + b"]" * 64
    assert parse_json_strict(allowed) is not None
    rejected = b"[" * 65 + b"0" + b"]" * 65
    with pytest.raises(StrictJSONError, match="depth"):
        parse_json_strict(rejected)
    with pytest.raises(StrictJSONError, match="depth"):
        parse_json_strict(b"[[0]]", max_depth=1)


def test_size_limit() -> None:
    with pytest.raises(StrictJSONError, match="byte limit"):
        parse_json_strict(b'{"x":"' + b"a" * 100 + b'"}', max_bytes=32)


def test_top_level_scalars_are_json_values() -> None:
    assert parse_json_strict(b"true") is True
    assert parse_json_strict(b"null") is None
    assert parse_json_strict(b"42") == 42
    assert parse_json_strict(b'"hello"') == "hello"


def test_control_bytes_and_invalid_tokens_rejected() -> None:
    for raw in [b"{", b"", b"{'a':1}", b'{"a":1,}', b"\x00"]:
        with pytest.raises(StrictJSONError):
            parse_json_strict(raw)


def test_canonical_json_is_deterministic_and_utf8() -> None:
    value = {"z": 1, "a": ["é", {"b": True, "a": None}], "n": 1.5}
    first = canonical_json(value)
    second = canonical_json({"n": 1.5, "a": ["é", {"a": None, "b": True}], "z": 1})
    assert first == second
    assert first == '{"a":["é",{"a":null,"b":true}],"n":1.5,"z":1}'.encode()
    assert b" " not in first


def test_canonical_rejects_non_finite_and_surrogates() -> None:
    with pytest.raises(StrictJSONError):
        canonical_json({"x": float("nan")})
    with pytest.raises(StrictJSONError):
        canonical_json({"x": float("inf")})
    with pytest.raises(StrictJSONError):
        canonical_json({"x": "\ud800"})
    with pytest.raises(StrictJSONError):
        canonical_json({"x": {1, 2}})


def test_canonical_rejects_unsupported_key_types() -> None:
    with pytest.raises(StrictJSONError):
        canonical_json({1: "a"})
    with pytest.raises(StrictJSONError):
        canonical_json({"\ud800": "a"})


def test_canonical_sha256_known_vector() -> None:
    assert canonical_sha256({"b": 2, "a": 1}) == canonical_sha256({"a": 1, "b": 2})
    assert len(canonical_sha256([])) == 64


def test_parse_json_deny_uses_stable_code() -> None:
    with pytest.raises(Denial) as exc:
        parse_json_deny(b'{"a":1,"a":2}')
    assert exc.value.code == DenialCode.MALFORMED_JSON


def test_duplicate_unicode_escape_key() -> None:
    with pytest.raises(StrictJSONError):
        parse_json_strict(b'{"\\u0061":1,"a":2}')


def test_deep_object_mixed_containers() -> None:
    raw = (b'{"a":[' * 33) + b"0" + (b"]}" * 33)
    with pytest.raises(StrictJSONError, match="depth"):
        parse_json_strict(raw)


def test_bytes_and_bytearray_equivalent() -> None:
    assert parse_json_strict(bytearray(b'{"a":1}')) == {"a": 1}


def test_non_bytes_input_rejected() -> None:
    with pytest.raises(StrictJSONError):
        parse_json_strict(123)  # type: ignore[arg-type]
