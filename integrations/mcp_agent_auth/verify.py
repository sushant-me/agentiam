"""Local token verification for the MCP agent-call-authorization prototype.

This module intentionally reuses agentiam's verification primitives. It is a
prototype, not a stable public API. A production gateway should expose a
supported verification interface instead of importing private helpers.
"""

from __future__ import annotations

import time
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agentiam.config import BrokerConfig
from agentiam.delegation import (
    Token,
    _time_valid,
    _validate_claims,
    decode_token_wire,
    verify_signed_raw,
)
from agentiam.errors import AgentIAMError
from agentiam.identity import (
    PUBLIC_KEY_FILENAME,
    kid_from_public_key,
    load_public_key,
)
from agentiam.revocation import RevocationStore

_SEP_CODES = {
    "malformed_token": "agent_auth_malformed",
    "malformed_json": "agent_auth_malformed",
    "malformed_request": "agent_auth_malformed",
    "invalid_signature": "agent_auth_invalid_signature",
    "token_expired": "agent_auth_expired",
    "attenuation_violation": "agent_auth_delegation_violation",
    "lineage_revoked": "agent_auth_revoked",
    "revocation_store_error": "agent_auth_revocation_unavailable",
    "scope_violation": "agent_auth_scope_violation",
    "workload_mismatch": "agent_auth_workload_mismatch",
    "quota_exceeded": "agent_auth_policy_violation",
    "audit_write_error": "agent_auth_internal_error",
    "internal_error": "agent_auth_internal_error",
    "upstream_error": "agent_auth_internal_error",
    "upstream_response_too_large": "agent_auth_policy_violation",
    "upstream_encoding_unsupported": "agent_auth_policy_violation",
    "vault_error": "agent_auth_internal_error",
    "config_error": "agent_auth_internal_error",
    "authentication_error": "agent_auth_policy_violation",
}

MESSAGES = {
    "agent_auth_allowed": "authorized",
    "agent_auth_missing": "the agent call authorization envelope is required",
    "agent_auth_malformed": "the agent call authorization envelope is malformed",
    "agent_auth_unsupported_version": "the agent call authorization version is not supported",
    "agent_auth_unsupported_profile": "the agent call authorization profile is not supported",
    "agent_auth_not_yet_valid": "the workload token is not yet valid",
    "agent_auth_expired": "the workload token has expired",
    "agent_auth_audience_mismatch": "the workload token is not bound to this server",
    "agent_auth_invalid_signature": "the workload token signature is invalid",
    "agent_auth_scope_violation": "the workload token does not carry the required scope",
    "agent_auth_delegation_violation": "the workload token delegation invariants failed",
    "agent_auth_workload_mismatch": "the workload identity does not match this server",
    "agent_auth_policy_violation": "the call is outside the operator policy",
    "agent_auth_revoked": "a token in the lineage is revoked",
    "agent_auth_revocation_unavailable": "the revocation source is unavailable",
    "agent_auth_receipt_unavailable": "a required decision receipt could not be produced",
    "agent_auth_internal_error": "the verifier could not complete the authorization decision",
}


class AgentAuthError(Exception):
    """A stable SEP reason code, optionally with the verified token."""

    def __init__(self, code: str, message: str, *, token: Token | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.token = token


class PublicKeyRing:
    """Minimal public-only key lookup used by verify_signed_raw."""

    def __init__(self, keys: Mapping[str, Ed25519PublicKey]) -> None:
        self._keys = dict(keys)

    def public_key_for(self, kid: str) -> Ed25519PublicKey | None:
        if not isinstance(kid, str):
            return None
        return self._keys.get(kid)


def sep_code(agentiam_code: str) -> str:
    return _SEP_CODES.get(agentiam_code, "agent_auth_internal_error")


def load_public_keys(config: BrokerConfig) -> dict[str, Ed25519PublicKey]:
    """Load the active verification key and any extra trusted public keys."""

    active_public = config.active_signing_key.with_name(PUBLIC_KEY_FILENAME)
    keys: dict[str, Ed25519PublicKey] = {}
    paths = [active_public, *config.verify_public_keys]
    for path in paths:
        public_key = load_public_key(path)
        kid = kid_from_public_key(public_key)
        existing = keys.get(kid)
        if existing is not None:
            same = existing.public_bytes_raw() == public_key.public_bytes_raw()
            if not same:
                raise AgentAuthError("agent_auth_internal_error", "conflicting trusted public keys")
            continue
        keys[kid] = public_key
    if not keys:
        raise AgentAuthError("agent_auth_internal_error", "no trusted verification keys loaded")
    return keys


def open_revocations(config: BrokerConfig) -> RevocationStore:
    """Open the durable revocation store read-write for the prototype."""

    try:
        return RevocationStore(
            config.revocation_db,
            clock_skew_seconds=config.clock_skew_seconds,
            busy_timeout_ms=1_000,
        )
    except AgentIAMError as exc:
        raise AgentAuthError(
            "agent_auth_revocation_unavailable", MESSAGES["agent_auth_revocation_unavailable"]
        ) from exc


def verify_token(
    wire: object,
    *,
    config: BrokerConfig,
    public_keys: Mapping[str, Ed25519PublicKey],
    revocations: RevocationStore,
    now: int | None = None,
) -> Token:
    """Verify signature, schema, time, and full-lineage revocation locally."""

    try:
        raw = decode_token_wire(wire)
        verify_signed_raw(raw, PublicKeyRing(public_keys))  # type: ignore[arg-type]
        token = _validate_claims(raw, config)
    except AgentIAMError as exc:
        raise AgentAuthError(sep_code(exc.code.value), exc.message) from exc

    now_value = int(time.time()) if now is None else now
    skew = config.clock_skew_seconds
    if token.iat > now_value + skew:
        raise AgentAuthError(
            "agent_auth_not_yet_valid", MESSAGES["agent_auth_not_yet_valid"], token=token
        )
    try:
        _time_valid(token, now_value, skew)
    except AgentIAMError as exc:
        raise AgentAuthError(
            "agent_auth_expired", MESSAGES["agent_auth_expired"], token=token
        ) from exc
    try:
        revoked = revocations.is_any_revoked(token.lineage)
    except AgentIAMError as exc:
        raise AgentAuthError(
            "agent_auth_revocation_unavailable",
            MESSAGES["agent_auth_revocation_unavailable"],
            token=token,
        ) from exc
    if revoked:
        raise AgentAuthError("agent_auth_revoked", MESSAGES["agent_auth_revoked"], token=token)
    return token
