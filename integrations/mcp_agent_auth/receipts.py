"""Signed decision receipts for the MCP agent-call-authorization prototype."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable, Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agentiam.strict_json import canonical_json

GENESIS_HASH = "0" * 64


def arguments_sha256(arguments: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(arguments)).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def build_receipt(
    *,
    profile: str,
    decision: str,
    code: str,
    issuer: str | None,
    issuer_key_id: str | None,
    actor: str | None,
    subject: str | None,
    lineage: Iterable[str],
    tool: str | None,
    arguments: Mapping[str, Any] | None,
    at: int,
    audit_sequence: int,
    previous_event_sha256: str,
) -> dict[str, Any]:
    return {
        "version": 1,
        "profile": profile,
        "decision": decision,
        "code": code,
        "issuer": issuer,
        "issuer_key_id": issuer_key_id,
        "actor": actor,
        "subject": subject,
        "lineage": list(lineage),
        "tool": tool,
        "arguments_sha256": arguments_sha256(arguments) if arguments is not None else None,
        "at": int(at),
        "audit": {
            "sequence": audit_sequence,
            "previous_event_sha256": previous_event_sha256,
        },
    }


def sign_receipt(
    payload: Mapping[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    kid: str,
) -> dict[str, Any]:
    body = {key: value for key, value in payload.items() if key != "sig"}
    signature = private_key.sign(canonical_json(body))
    return {**body, "sig": {"alg": "Ed25519", "kid": kid, "value": _b64(signature)}}


def verify_receipt(
    receipt: Mapping[str, Any],
    *,
    public_key: Ed25519PublicKey,
    expected_kid: str | None = None,
) -> tuple[bool, str]:
    sig = receipt.get("sig")
    if not isinstance(sig, Mapping):
        return False, "receipt has no signature object"
    if sig.get("alg") != "Ed25519":
        return False, "receipt signature algorithm is not Ed25519"
    kid = sig.get("kid")
    if not isinstance(kid, str):
        return False, "receipt signature has no key id"
    if expected_kid is not None and kid != expected_kid:
        return False, "receipt signature key id is not the expected verifier key"
    value = sig.get("value")
    if not isinstance(value, str) or not value:
        return False, "receipt signature value is missing"
    body = {key: val for key, val in receipt.items() if key != "sig"}
    try:
        nonce = _unb64(value)
        public_key.verify(nonce, canonical_json(body))
    except (InvalidSignature, ValueError) as exc:
        return False, f"receipt signature invalid: {exc}"
    return True, "ok"


def receipt_record_hash(receipt: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(receipt))).hexdigest()


def verify_audit_chain(
    receipts: Iterable[Mapping[str, Any]],
    *,
    public_key: Ed25519PublicKey,
    expected_kid: str | None = None,
    genesis: str = GENESIS_HASH,
) -> tuple[bool, list[str]]:
    """Verify signatures, sequence numbers, and previous-hash links."""

    errors: list[str] = []
    previous = genesis
    expected_seq = 1
    for count, receipt in enumerate(receipts, start=1):
        ok, message = verify_receipt(receipt, public_key=public_key, expected_kid=expected_kid)
        if not ok:
            errors.append(f"receipt {count}: {message}")
        audit = receipt.get("audit")
        if not isinstance(audit, Mapping):
            errors.append(f"receipt {count}: missing audit binding")
        else:
            if audit.get("sequence") != expected_seq:
                errors.append(
                    f"receipt {count}: audit sequence {audit.get('sequence')!r} "
                    f"is not {expected_seq}"
                )
            if audit.get("previous_event_sha256") != previous:
                errors.append(f"receipt {count}: previous audit hash does not match")
        previous = receipt_record_hash(receipt)
        expected_seq += 1
    return not errors, errors
