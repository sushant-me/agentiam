"""Strict, ambiguity-rejecting JSON parsing and canonical encoding.

The parser rejects every construct that can make two correct JSON parsers
disagree: duplicate keys, NaN/Infinity, lone surrogates, a UTF-8 BOM, invalid
UTF-8, trailing data, and nesting deeper than the configured limit.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from .errors import DenialCode, deny

DEFAULT_MAX_DEPTH = 64
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
_SURROGATE_RE = re.compile("[\ud800-\udfff]")

JsonScalar = str | int | float | bool | None
JsonValue = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


class StrictJSONError(ValueError):
    """Raised by the parser; callers translate it to a stable denial code."""


def _reject_constant(token: str) -> Any:
    raise StrictJSONError(f"non-finite JSON constant is forbidden: {token}")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJSONError(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _check_strings(value: Any, *, depth: int = 0) -> None:
    if depth > DEFAULT_MAX_DEPTH:
        raise StrictJSONError("nesting depth exceeds limit")
    if isinstance(value, str):
        if _SURROGATE_RE.search(value):
            raise StrictJSONError("lone surrogate code point is forbidden")
        return
    if isinstance(value, float) and not math.isfinite(value):
        raise StrictJSONError("non-finite numeric value is forbidden")
    if isinstance(value, list):
        for item in value:
            _check_strings(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):  # pragma: no cover - json guarantees this
                raise StrictJSONError("object keys must be strings")
            _check_strings(key, depth=depth + 1)
            _check_strings(item, depth=depth + 1)


def _depth(value: Any) -> int:
    if isinstance(value, list):
        return 1 + max((_depth(item) for item in value), default=0)
    if isinstance(value, dict):
        return 1 + max((_depth(item) for item in value.values()), default=0)
    return 0


def parse_json_strict(
    data: bytes | bytearray | str,
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Any:
    """Parse one strict JSON document.

    ``data`` must be UTF-8 without a BOM and must contain exactly one JSON
    value with no trailing non-whitespace content.
    """

    if max_bytes <= 0 or max_depth <= 0:
        raise StrictJSONError("max_bytes and max_depth must be positive")
    if isinstance(data, str):
        text = data
        raw_len = len(data.encode("utf-8", errors="surrogatepass"))
        if raw_len > max_bytes:
            raise StrictJSONError("JSON document exceeds byte limit")
        if text.startswith("\ufeff"):
            raise StrictJSONError("UTF-8 BOM is forbidden")
        if _SURROGATE_RE.search(text):
            # Raw lone surrogates cannot occur in valid UTF-8; reject them even
            # when Python string input is supplied directly.
            raise StrictJSONError("lone surrogate code point is forbidden")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        if len(raw) > max_bytes:
            raise StrictJSONError("JSON document exceeds byte limit")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise StrictJSONError("UTF-8 BOM is forbidden")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("invalid UTF-8") from exc
    else:
        raise StrictJSONError("JSON input must be bytes or str")

    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise StrictJSONError(f"invalid JSON: {exc}") from exc

    _check_strings(value)
    if _depth(value) > max_depth:
        raise StrictJSONError("nesting depth exceeds limit")
    return value


def parse_json_deny(
    data: bytes | bytearray | str,
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Any:
    """Parse strict JSON or raise a stable ``malformed_json`` denial."""

    try:
        return parse_json_strict(data, max_bytes=max_bytes, max_depth=max_depth)
    except StrictJSONError as exc:
        raise deny(DenialCode.MALFORMED_JSON, str(exc)) from exc


def _validate_json_value(value: Any, *, depth: int = 0) -> None:
    if depth > DEFAULT_MAX_DEPTH:
        raise StrictJSONError("nesting depth exceeds limit")
    if value is None or isinstance(value, (str, int, bool)):
        if isinstance(value, str) and _SURROGATE_RE.search(value):
            raise StrictJSONError("lone surrogate code point is forbidden")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise StrictJSONError("non-finite floats are forbidden")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or _SURROGATE_RE.search(key):
                raise StrictJSONError("object keys must be surrogate-free strings")
            _validate_json_value(item, depth=depth + 1)
        return
    raise StrictJSONError(f"unsupported JSON value type: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Return deterministic UTF-8 canonical JSON.

    Canonical form: UTF-8, no BOM, object keys sorted by Unicode code point,
    compact separators, non-ASCII characters emitted literally, and all
    non-finite floats rejected.
    """

    _validate_json_value(value)
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise StrictJSONError(f"cannot canonicalize value: {exc}") from exc
    # Round-trip validation makes hidden lone surrogates impossible even when a
    # custom sequence type slipped through the recursive check.
    parse_json_strict(encoded, max_bytes=max(len(encoded), 1))
    return encoded


def canonical_sha256(value: Any) -> str:
    """SHA-256 over a canonical JSON value."""

    import hashlib

    return hashlib.sha256(canonical_json(value)).hexdigest()
