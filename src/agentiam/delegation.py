"""Canonical delegation tokens, verification, and monotonic attenuation."""

from __future__ import annotations

import base64
import binascii
import re
import secrets
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from cryptography.exceptions import InvalidSignature

from .audit import AuditWriter
from .config import SCOPE_RE, BrokerConfig, ScopesConfig, validate_scope_name
from .errors import AgentIAMError, Denial, DenialCode, deny
from .identity import (
    HEX64_RE,
    KID_RE,
    KeyRing,
    compute_workload_sha256,
    decode_signature_strict,
    encode_signature,
    validate_model_id,
    validate_owner,
    validate_spiffe_uri,
)
from .revocation import RevocationStore
from .strict_json import StrictJSONError, canonical_json, parse_json_strict

TOKEN_SCHEMA_VERSION = 1
MAX_TOKEN_WIRE_CHARS = 64 * 1024
MAX_TOKEN_JSON_BYTES = 48 * 1024
JTI_RE = re.compile(r"^tok_[0-9a-f]{16,64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
MAX_REQUESTS_CEILING = 1_000_000
TOKEN_FIELDS = frozenset(
    {
        "schema_version",
        "kid",
        "jti",
        "parent_jti",
        "lineage",
        "depth",
        "sub",
        "owner",
        "workload_sha256",
        "mcp_lock_sha256",
        "scopes",
        "constraints",
        "iat",
        "exp",
        "sig",
    }
)


@dataclass(frozen=True)
class Token:
    schema_version: int
    kid: str
    jti: str
    parent_jti: str | None
    lineage: tuple[str, ...]
    depth: int
    sub: str
    owner: str
    workload_sha256: str
    mcp_lock_sha256: str
    scopes: tuple[str, ...]
    constraints: dict[str, str | int]
    iat: int
    exp: int
    sig: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kid": self.kid,
            "jti": self.jti,
            "parent_jti": self.parent_jti,
            "lineage": list(self.lineage),
            "depth": self.depth,
            "sub": self.sub,
            "owner": self.owner,
            "workload_sha256": self.workload_sha256,
            "mcp_lock_sha256": self.mcp_lock_sha256,
            "scopes": list(self.scopes),
            "constraints": dict(self.constraints),
            "iat": self.iat,
            "exp": self.exp,
            "sig": self.sig,
        }

    def to_wire(self) -> str:
        return encode_token_wire(self.to_dict())

    def signed_payload(self) -> dict[str, Any]:
        data = self.to_dict()
        data.pop("sig")
        return data

    def token_sha256(self) -> str:
        import hashlib

        return hashlib.sha256(canonical_json(self.to_dict())).hexdigest()


def encode_token_wire(token: Mapping[str, Any]) -> str:
    raw = canonical_json(dict(token))
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_token_wire(wire: object) -> dict[str, Any]:
    """Decode the strict unpadded base64url wire form and strict JSON body."""

    if not isinstance(wire, str) or not wire or len(wire) > MAX_TOKEN_WIRE_CHARS:
        raise deny(
            DenialCode.MALFORMED_REQUEST, "token header must be a non-empty base64url string"
        )
    if not wire.isascii() or "=" in wire or any(not (ch.isalnum() or ch in "-_") for ch in wire):
        raise deny(DenialCode.MALFORMED_REQUEST, "token wire form must be unpadded base64url")
    if len(wire) % 4 == 1:
        raise deny(DenialCode.MALFORMED_REQUEST, "token wire form has invalid base64url length")
    padded = wire + "=" * ((4 - len(wire) % 4) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise deny(DenialCode.MALFORMED_REQUEST, "token is not valid base64url") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != wire:
        raise deny(DenialCode.MALFORMED_REQUEST, "token wire form is not canonical")
    if len(raw) > MAX_TOKEN_JSON_BYTES:
        raise deny(DenialCode.MALFORMED_JSON, "token JSON exceeds size limit")
    try:
        parsed = parse_json_strict(raw, max_bytes=MAX_TOKEN_JSON_BYTES, max_depth=16)
    except StrictJSONError as exc:
        raise deny(DenialCode.MALFORMED_JSON, f"token is not strict JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise deny(DenialCode.MALFORMED_JSON, "token must be a JSON object")
    return parsed


def validate_constraints_input(value: object) -> dict[str, str | int]:
    """Validate the supported constraint vocabulary and narrow values."""

    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("constraints must be an object")
    if any(not isinstance(key, str) for key in value):
        raise ValueError("constraint keys must be strings")
    unknown = sorted(set(value) - {"repo", "max_requests"})
    if unknown:
        raise ValueError(f"unsupported constraint key(s): {', '.join(unknown)}")
    result: dict[str, str | int] = {}
    if "repo" in value:
        repo = value["repo"]
        if (
            not isinstance(repo, str)
            or len(repo) > 201
            or not REPO_RE.fullmatch(repo)
            or any(segment in (".", "..") for segment in repo.split("/"))
        ):
            raise ValueError("constraint repo must be 'owner/name' with safe path segments")
        result["repo"] = repo
    if "max_requests" in value:
        maximum = value["max_requests"]
        if type(maximum) is not int or not 1 <= maximum <= MAX_REQUESTS_CEILING:
            raise ValueError(
                f"constraint max_requests must be an integer in 1..{MAX_REQUESTS_CEILING}"
            )
        result["max_requests"] = maximum
    return dict(sorted(result.items()))


def constraints_are_narrowing(
    parent: Mapping[str, str | int], child: Mapping[str, str | int]
) -> bool:
    """Return True iff child preserves every parent constraint and narrows each."""

    for key, parent_value in parent.items():
        if key not in child:
            return False
        child_value = child[key]
        if key == "max_requests":
            if type(parent_value) is not int or type(child_value) is not int:
                return False
            if child_value > parent_value:
                return False
        else:
            if child_value != parent_value:
                return False
    return True


def _valid_scope_list(value: object, *, error_code: DenialCode) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= 128:
        raise deny(error_code, "scopes must be a non-empty list of at most 128 scopes")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not SCOPE_RE.fullmatch(item):
            raise deny(error_code, "scope has invalid grammar")
        if item in seen:
            raise deny(error_code, "duplicate scope is not allowed")
        seen.add(item)
    return tuple(value)


def _validated_scopes(
    scopes: Sequence[str], *, error_code: DenialCode = DenialCode.MALFORMED_REQUEST
) -> tuple[str, ...]:
    if isinstance(scopes, (str, bytes)) or not 1 <= len(scopes) <= 128:
        raise deny(error_code, "at least one scope is required (max 128)")
    result: list[str] = []
    seen: set[str] = set()
    for item in scopes:
        if not isinstance(item, str):
            raise deny(error_code, "scope must be a string")
        try:
            validate_scope_name(item)
        except AgentIAMError as exc:
            raise deny(error_code, str(exc)) from exc
        if item in seen:
            raise deny(error_code, "duplicate scope is not allowed")
        seen.add(item)
        result.append(item)
    return tuple(sorted(result))


def _token_signature_payload(raw: Mapping[str, Any]) -> bytes:
    payload = {key: value for key, value in raw.items() if key != "sig"}
    try:
        return canonical_json(payload)
    except StrictJSONError as exc:
        raise deny(DenialCode.MALFORMED_JSON, f"token is not canonicalizable: {exc}") from exc


def verify_signed_raw(raw: Mapping[str, Any], keyring: KeyRing) -> None:
    """Authenticate the detached Ed25519 signature before semantic checks."""

    if "kid" not in raw or "sig" not in raw:
        raise deny(DenialCode.INVALID_SIGNATURE, "token is missing kid or sig")
    kid = raw.get("kid")
    sig = raw.get("sig")
    if not isinstance(kid, str) or not isinstance(sig, str):
        raise deny(DenialCode.INVALID_SIGNATURE, "token signature envelope is malformed")
    public_key = keyring.public_key_for(kid)
    if public_key is None:
        raise deny(DenialCode.INVALID_SIGNATURE, "token signing key is not trusted")
    try:
        sig_bytes = decode_signature_strict(sig)
    except ValueError as exc:
        raise deny(DenialCode.INVALID_SIGNATURE, "token signature is malformed") from exc
    try:
        public_key.verify(sig_bytes, _token_signature_payload(raw))
    except InvalidSignature as exc:
        raise deny(DenialCode.INVALID_SIGNATURE, "token signature verification failed") from exc


def _validate_claims(
    raw: Mapping[str, Any],
    config: BrokerConfig,
) -> Token:
    if set(raw) != TOKEN_FIELDS:
        raise deny(DenialCode.MALFORMED_TOKEN, "token fields do not match schema_version 1")
    if type(raw["schema_version"]) is not int or raw["schema_version"] != TOKEN_SCHEMA_VERSION:
        raise deny(DenialCode.MALFORMED_TOKEN, "unsupported token schema_version")
    kid = raw["kid"]
    jti = raw["jti"]
    parent_jti = raw["parent_jti"]
    if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
        raise deny(DenialCode.MALFORMED_TOKEN, "token kid is malformed")
    if not isinstance(jti, str) or not JTI_RE.fullmatch(jti):
        raise deny(DenialCode.MALFORMED_TOKEN, "token jti is malformed")
    if parent_jti is not None and (
        not isinstance(parent_jti, str) or not JTI_RE.fullmatch(parent_jti)
    ):
        raise deny(DenialCode.MALFORMED_TOKEN, "token parent_jti is malformed")
    lineage_raw = raw["lineage"]
    if not isinstance(lineage_raw, list):
        raise deny(DenialCode.MALFORMED_TOKEN, "token lineage must be a list")
    depth = raw["depth"]
    if type(depth) is not int or not 0 <= depth <= config.max_delegation_depth:
        raise deny(DenialCode.MALFORMED_TOKEN, "token depth is invalid")
    if len(lineage_raw) != depth + 1 or len(lineage_raw) > 65:
        raise deny(DenialCode.MALFORMED_TOKEN, "token lineage length does not match depth")
    lineage: list[str] = []
    for item in lineage_raw:
        if not isinstance(item, str) or not JTI_RE.fullmatch(item):
            raise deny(DenialCode.MALFORMED_TOKEN, "token lineage contains a malformed jti")
        if item in lineage:
            raise deny(DenialCode.MALFORMED_TOKEN, "token lineage contains a duplicate jti")
        lineage.append(item)
    if lineage[-1] != jti:
        raise deny(DenialCode.MALFORMED_TOKEN, "token lineage does not end at jti")
    if depth == 0:
        if parent_jti is not None or len(lineage) != 1:
            raise deny(
                DenialCode.MALFORMED_TOKEN, "root token must have no parent and one lineage entry"
            )
    else:
        if parent_jti != lineage[-2]:
            raise deny(DenialCode.MALFORMED_TOKEN, "parent_jti does not match lineage")
    sub = raw["sub"]
    owner = raw["owner"]
    if not isinstance(sub, str) or not isinstance(owner, str):
        raise deny(DenialCode.MALFORMED_TOKEN, "token sub and owner must be strings")
    try:
        validate_spiffe_uri(sub, config.trust_domain)
        validate_owner(owner)
    except Denial as exc:
        raise deny(
            DenialCode.MALFORMED_TOKEN, f"token workload identity is invalid: {exc.message}"
        ) from exc
    workload_sha = raw["workload_sha256"]
    mcp_lock_sha = raw["mcp_lock_sha256"]
    if not isinstance(workload_sha, str) or not HEX64_RE.fullmatch(workload_sha):
        raise deny(DenialCode.MALFORMED_TOKEN, "token workload_sha256 is malformed")
    if not isinstance(mcp_lock_sha, str) or not HEX64_RE.fullmatch(mcp_lock_sha):
        raise deny(DenialCode.MALFORMED_TOKEN, "token mcp_lock_sha256 is malformed")
    scopes = _valid_scope_list(raw["scopes"], error_code=DenialCode.MALFORMED_TOKEN)
    try:
        constraints = validate_constraints_input(raw["constraints"])
    except ValueError as exc:
        raise deny(DenialCode.MALFORMED_TOKEN, f"token constraints are invalid: {exc}") from exc
    if not isinstance(raw["constraints"], dict):
        raise deny(DenialCode.MALFORMED_TOKEN, "token constraints must be an object")
    iat = raw["iat"]
    exp = raw["exp"]
    if type(iat) is not int or type(exp) is not int:
        raise deny(DenialCode.MALFORMED_TOKEN, "token iat and exp must be integers")
    if iat < 0 or exp <= iat:
        raise deny(DenialCode.MALFORMED_TOKEN, "token lifetime is invalid")
    if exp - iat > config.max_ttl_seconds:
        raise deny(DenialCode.MALFORMED_TOKEN, "token lifetime exceeds broker ceiling")
    sig = raw["sig"]
    if not isinstance(sig, str):
        raise deny(DenialCode.INVALID_SIGNATURE, "token sig must be a string")
    return Token(
        schema_version=raw["schema_version"],
        kid=kid,
        jti=jti,
        parent_jti=parent_jti,
        lineage=tuple(lineage),
        depth=depth,
        sub=sub,
        owner=owner,
        workload_sha256=workload_sha,
        mcp_lock_sha256=mcp_lock_sha,
        scopes=tuple(scopes),
        constraints=constraints,
        iat=iat,
        exp=exp,
        sig=sig,
    )


def _time_valid(token: Token, now: int, skew: int) -> None:
    if token.iat > now + skew:
        raise deny(DenialCode.TOKEN_EXPIRED, "token iat is beyond the clock-skew window")
    if now > token.exp + skew:
        raise deny(DenialCode.TOKEN_EXPIRED, "token has expired")


def _new_jti(excluded: Sequence[str]) -> str:
    existing = set(excluded)
    for _ in range(8):
        jti = "tok_" + secrets.token_hex(16)
        if jti not in existing:
            return jti
    raise deny(DenialCode.INTERNAL_ERROR, "unable to allocate a unique jti")


def _sign_claims(claims: dict[str, Any], keyring: KeyRing) -> Token:
    payload = canonical_json(claims)
    signature = keyring.sign(payload)
    full = dict(claims)
    full["sig"] = encode_signature(signature)
    raw = cast(
        dict[str, Any],
        parse_json_strict(canonical_json(full), max_bytes=MAX_TOKEN_JSON_BYTES, max_depth=16),
    )
    return _claims_to_token(raw)


def _claims_to_token(raw: Mapping[str, Any]) -> Token:
    constraints_raw = raw["constraints"]
    return Token(
        schema_version=int(raw["schema_version"]),
        kid=str(raw["kid"]),
        jti=str(raw["jti"]),
        parent_jti=None if raw["parent_jti"] is None else str(raw["parent_jti"]),
        lineage=tuple(str(item) for item in raw["lineage"]),
        depth=int(raw["depth"]),
        sub=str(raw["sub"]),
        owner=str(raw["owner"]),
        workload_sha256=str(raw["workload_sha256"]),
        mcp_lock_sha256=str(raw["mcp_lock_sha256"]),
        scopes=tuple(str(item) for item in raw["scopes"]),
        constraints=dict(constraints_raw) if isinstance(constraints_raw, dict) else {},
        iat=int(raw["iat"]),
        exp=int(raw["exp"]),
        sig=str(raw["sig"]),
    )


class TokenService:
    """Deterministic mint / delegate / verify / revoke control plane."""

    def __init__(
        self,
        config: BrokerConfig,
        scopes: ScopesConfig,
        keyring: KeyRing,
        revocations: RevocationStore,
        audit: AuditWriter,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self.scopes = scopes
        self.keyring = keyring
        self.revocations = revocations
        self.audit = audit
        self._clock: Callable[[], float] = clock if clock is not None else time.time

    def now(self) -> int:
        return int(self._clock())

    def _require_bound_scopes(self, scopes: Sequence[str], *, code: DenialCode) -> None:
        for scope in scopes:
            if scope not in self.scopes.scopes:
                raise deny(code, f"scope {scope!r} has no upstream binding")

    def mint_root(
        self,
        *,
        sub: str,
        owner: str,
        model_id: str,
        system_prompt_sha256: str,
        mcp_lock_sha256: str,
        scopes: Sequence[str],
        constraints: Mapping[str, object] | None = None,
        ttl_seconds: int | None = None,
    ) -> Token:
        validate_spiffe_uri(sub, self.config.trust_domain)
        validate_owner(owner)
        validate_model_id(model_id)
        clean_scopes = _validated_scopes(scopes)
        self._require_bound_scopes(clean_scopes, code=DenialCode.SCOPE_VIOLATION)
        try:
            clean_constraints = validate_constraints_input(
                dict(constraints) if constraints is not None else {}
            )
        except ValueError as exc:
            raise deny(DenialCode.MALFORMED_REQUEST, f"invalid constraints: {exc}") from exc
        workload = compute_workload_sha256(
            model_id=model_id,
            system_prompt_sha256=system_prompt_sha256,
            mcp_lock_sha256=mcp_lock_sha256,
            owner=owner,
            sub=sub,
            trust_domain=self.config.trust_domain,
        )
        ttl = self._root_ttl(ttl_seconds)
        now = self.now()
        jti = _new_jti(())
        claims: dict[str, Any] = {
            "schema_version": TOKEN_SCHEMA_VERSION,
            "kid": self.keyring.active_kid,
            "jti": jti,
            "parent_jti": None,
            "lineage": [jti],
            "depth": 0,
            "sub": sub,
            "owner": owner,
            "workload_sha256": workload,
            "mcp_lock_sha256": mcp_lock_sha256,
            "scopes": list(clean_scopes),
            "constraints": clean_constraints,
            "iat": now,
            "exp": now + ttl,
        }
        token = _sign_claims(claims, self.keyring)
        self._register_quota(token)
        self.audit.append(
            event="MINT",
            verdict="ALLOW",
            owner=owner,
            sub=sub,
            jti=token.jti,
            parent_jti=None,
            lineage=token.lineage,
            detail={
                "scopes": list(token.scopes),
                "constraints": token.constraints,
                "iat": token.iat,
                "exp": token.exp,
                "workload_sha256": token.workload_sha256,
                "mcp_lock_sha256": token.mcp_lock_sha256,
                "model_id": model_id,
            },
        )
        return token

    def _root_ttl(self, ttl_seconds: int | None) -> int:
        if ttl_seconds is None:
            return self.config.default_ttl_seconds
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self.config.max_ttl_seconds:
            raise deny(
                DenialCode.MALFORMED_REQUEST,
                f"ttl_seconds must be an integer in 1..{self.config.max_ttl_seconds}",
            )
        return ttl_seconds

    def verify(self, wire: object) -> Token:
        """Verify signature, schema, lifetime, and full-lineage revocation."""

        raw = decode_token_wire(wire)
        verify_signed_raw(raw, self.keyring)
        token = _validate_claims(raw, self.config)
        now = self.now()
        _time_valid(token, now, self.config.clock_skew_seconds)
        if self.revocations.is_any_revoked(token.lineage):
            raise deny(DenialCode.LINEAGE_REVOKED, "a token in the lineage has been revoked")
        return token

    def delegate(
        self,
        parent_wire: object,
        *,
        sub: str,
        model_id: str,
        system_prompt_sha256: str,
        scopes: Sequence[str],
        constraints: Mapping[str, object] | None = None,
        ttl_seconds: int | None = None,
        owner: str | None = None,
        mcp_lock_sha256: str | None = None,
    ) -> Token:
        parent = self.verify(parent_wire)
        if owner is not None:
            if not isinstance(owner, str):
                raise deny(DenialCode.MALFORMED_REQUEST, "owner must be a string")
            validate_owner(owner)
            if owner != parent.owner:
                raise deny(DenialCode.ATTENUATION_VIOLATION, "child owner must equal parent owner")
        child_owner = parent.owner
        if mcp_lock_sha256 is not None:
            if not isinstance(mcp_lock_sha256, str) or not HEX64_RE.fullmatch(mcp_lock_sha256):
                raise deny(DenialCode.MALFORMED_REQUEST, "mcp_lock_sha256 must be 64 lowercase hex")
            if mcp_lock_sha256 != parent.mcp_lock_sha256:
                raise deny(
                    DenialCode.WORKLOAD_MISMATCH,
                    "child mcp_lock_sha256 does not match the parent pin",
                )
        child_lock = parent.mcp_lock_sha256
        child_depth = parent.depth + 1
        if child_depth > self.config.max_delegation_depth:
            raise deny(DenialCode.ATTENUATION_VIOLATION, "delegation depth ceiling exceeded")
        validate_spiffe_uri(sub, self.config.trust_domain)
        validate_model_id(model_id)
        if isinstance(scopes, (str, bytes)) or len(scopes) == 0:
            raise deny(DenialCode.ATTENUATION_VIOLATION, "child must carry at least one scope")
        clean_scopes = _validated_scopes(scopes, error_code=DenialCode.ATTENUATION_VIOLATION)
        parent_scopes = set(parent.scopes)
        if not set(clean_scopes).issubset(parent_scopes):
            raise deny(
                DenialCode.ATTENUATION_VIOLATION, "child scopes are not a subset of parent scopes"
            )
        self._require_bound_scopes(clean_scopes, code=DenialCode.SCOPE_VIOLATION)
        if constraints is None:
            clean_constraints = dict(parent.constraints)
        else:
            try:
                clean_constraints = validate_constraints_input(dict(constraints))
            except ValueError as exc:
                raise deny(DenialCode.MALFORMED_REQUEST, f"invalid constraints: {exc}") from exc
        if not constraints_are_narrowing(parent.constraints, clean_constraints):
            raise deny(
                DenialCode.ATTENUATION_VIOLATION,
                "child constraints must preserve and narrow all parent constraints",
            )
        workload = compute_workload_sha256(
            model_id=model_id,
            system_prompt_sha256=system_prompt_sha256,
            mcp_lock_sha256=child_lock,
            owner=child_owner,
            sub=sub,
            trust_domain=self.config.trust_domain,
        )
        now = self.now()
        child_iat = max(now, parent.iat)
        remaining = parent.exp - child_iat
        if remaining <= 0:
            raise deny(DenialCode.TOKEN_EXPIRED, "parent has no remaining lifetime for delegation")
        if ttl_seconds is None:
            child_ttl = min(self.config.default_ttl_seconds, remaining)
        else:
            if type(ttl_seconds) is not int or ttl_seconds <= 0:
                raise deny(DenialCode.ATTENUATION_VIOLATION, "child ttl must be a positive integer")
            if ttl_seconds > self.config.max_ttl_seconds:
                raise deny(DenialCode.ATTENUATION_VIOLATION, "child ttl exceeds broker ceiling")
            child_ttl = ttl_seconds
        child_exp = child_iat + child_ttl
        if child_exp > parent.exp:
            raise deny(DenialCode.ATTENUATION_VIOLATION, "child expiry exceeds parent expiry")
        if child_exp <= now:
            raise deny(DenialCode.TOKEN_EXPIRED, "child token would already be expired")
        jti = _new_jti(parent.lineage)
        claims: dict[str, Any] = {
            "schema_version": TOKEN_SCHEMA_VERSION,
            "kid": self.keyring.active_kid,
            "jti": jti,
            "parent_jti": parent.jti,
            "lineage": [*parent.lineage, jti],
            "depth": child_depth,
            "sub": sub,
            "owner": child_owner,
            "workload_sha256": workload,
            "mcp_lock_sha256": child_lock,
            "scopes": list(clean_scopes),
            "constraints": clean_constraints,
            "iat": child_iat,
            "exp": child_exp,
        }
        token = _sign_claims(claims, self.keyring)
        self._register_quota(token)
        self.audit.append(
            event="DELEGATE",
            verdict="ALLOW",
            owner=token.owner,
            sub=token.sub,
            jti=token.jti,
            parent_jti=token.parent_jti,
            lineage=token.lineage,
            detail={
                "scopes": list(token.scopes),
                "constraints": token.constraints,
                "iat": token.iat,
                "exp": token.exp,
                "depth": token.depth,
                "workload_sha256": token.workload_sha256,
                "mcp_lock_sha256": token.mcp_lock_sha256,
                "model_id": model_id,
            },
        )
        return token

    def _register_quota(self, token: Token) -> None:
        maximum = token.constraints.get("max_requests")
        if isinstance(maximum, int):
            self.revocations.set_quota(token.jti, limit_count=maximum, expires_at=token.exp)

    def revoke(
        self,
        jti: str,
        *,
        reason: str = "operator_revoked",
        actor: str = "operator",
        expires_at: int | None = None,
    ) -> dict[str, object]:
        if not isinstance(jti, str) or not JTI_RE.fullmatch(jti):
            raise deny(DenialCode.MALFORMED_REQUEST, "jti must be a token identifier")
        if not isinstance(reason, str) or not 1 <= len(reason) <= 256:
            raise deny(DenialCode.MALFORMED_REQUEST, "reason must be 1-256 characters")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in reason):
            raise deny(DenialCode.MALFORMED_REQUEST, "reason contains control characters")
        if not isinstance(actor, str) or not 1 <= len(actor) <= 128:
            raise deny(DenialCode.MALFORMED_REQUEST, "actor must be 1-128 characters")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in actor):
            raise deny(DenialCode.MALFORMED_REQUEST, "actor contains control characters")
        now = self.now()
        tombstone_expiry = (
            now + self.config.max_ttl_seconds + self.config.clock_skew_seconds + 1
            if expires_at is None
            else expires_at
        )
        if type(tombstone_expiry) is not int:
            raise deny(DenialCode.MALFORMED_REQUEST, "expires_at must be an integer")
        inserted = self.revocations.revoke(
            jti,
            revoked_at=now,
            expires_at=tombstone_expiry,
            reason=reason,
            actor=actor,
        )
        self.audit.append(
            event="REVOKE",
            verdict="ALLOW",
            jti=jti,
            parent_jti=None,
            lineage=[jti],
            detail={
                "reason": reason,
                "actor": actor,
                "expires_at": tombstone_expiry,
                "newly_inserted": inserted,
            },
        )
        return {
            "revoked": True,
            "jti": jti,
            "expires_at": tombstone_expiry,
            "newly_inserted": inserted,
        }
