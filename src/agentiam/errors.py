"""Typed fail-closed exceptions and stable denial codes."""

from __future__ import annotations

from enum import StrEnum


class DenialCode(StrEnum):
    """Stable codes returned on every deny path.

    Values are part of the wire contract and the benchmark contract.  New codes
    may be added, but existing values must not be renamed.
    """

    MALFORMED_REQUEST = "malformed_request"
    MALFORMED_JSON = "malformed_json"
    MALFORMED_TOKEN = "malformed_token"
    INVALID_SIGNATURE = "invalid_signature"
    TOKEN_EXPIRED = "token_expired"
    ATTENUATION_VIOLATION = "attenuation_violation"
    LINEAGE_REVOKED = "lineage_revoked"
    REVOCATION_STORE_ERROR = "revocation_store_error"
    SCOPE_VIOLATION = "scope_violation"
    WORKLOAD_MISMATCH = "workload_mismatch"
    AUDIT_WRITE_ERROR = "audit_write_error"
    AUDIT_INTEGRITY_ERROR = "audit_integrity_error"
    VAULT_ERROR = "vault_error"
    CONFIG_ERROR = "config_error"
    UPSTREAM_ERROR = "upstream_error"
    UPSTREAM_RESPONSE_TOO_LARGE = "upstream_response_too_large"
    UPSTREAM_ENCODING_UNSUPPORTED = "upstream_encoding_unsupported"
    QUOTA_EXCEEDED = "quota_exceeded"
    AUTHENTICATION_ERROR = "authentication_error"
    INTERNAL_ERROR = "internal_error"


class AgentIAMError(Exception):
    """Base exception carrying a stable denial code."""

    def __init__(self, code: DenialCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"{self.code.value}: {self.message}"


class ConfigError(AgentIAMError):
    def __init__(self, message: str) -> None:
        super().__init__(DenialCode.CONFIG_ERROR, message)


class Denial(AgentIAMError):
    """A deterministic authorization or request-validation denial."""


def deny(code: DenialCode, message: str) -> Denial:
    """Construct a denial with a stable code."""

    return Denial(code, message)
