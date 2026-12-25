"""SPIFFE workload identity, composite fingerprints, and Ed25519 key custody."""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .config import BrokerConfig, load_broker_config, validate_trust_domain
from .errors import ConfigError, DenialCode, deny
from .strict_json import (
    StrictJSONError,
    canonical_json,
    canonical_sha256,
    parse_json_strict,
)

PRIVATE_KEY_FILENAME = "signing_key.pem"
PUBLIC_KEY_FILENAME = "public_key.pem"
AUDIT_PRIVATE_KEY_FILENAME = "audit_signing_key.pem"
AUDIT_PUBLIC_KEY_FILENAME = "audit_public_key.pem"
MAX_KEY_BYTES = 64 * 1024
MAX_PROMPT_BYTES = 16 * 1024 * 1024
MAX_LOCKFILE_BYTES = 16 * 1024 * 1024

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KID_RE = re.compile(r"^k_[0-9a-f]{16}$")
SPIFFE_RE = re.compile(
    r"^spiffe://([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)/agent/([a-z0-9][a-z0-9._-]{1,62})$"
)
OWNER_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of bytes."""

    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, *, max_bytes: int = MAX_PROMPT_BYTES) -> str:
    """Hash a regular file without reading more than ``max_bytes``."""

    file_path = Path(path)
    try:
        st = file_path.stat()
    except OSError as exc:
        raise ConfigError(f"cannot stat file {file_path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"not a regular file: {file_path}")
    if st.st_size > max_bytes:
        raise ConfigError(f"file exceeds {max_bytes} byte limit: {file_path}")
    digest = hashlib.sha256()
    total = 0
    try:
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ConfigError(f"file exceeds {max_bytes} byte limit: {file_path}")
                digest.update(chunk)
    except OSError as exc:
        raise ConfigError(f"cannot read file {file_path}: {exc}") from exc
    return digest.hexdigest()


def validate_sha256_hex(value: str, *, name: str = "digest") -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise ConfigError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def validate_spiffe_uri(uri: str, trust_domain: str) -> str:
    """Validate a SPIFFE subject and return its agent slug.

    The trust domain must be exactly the broker's configured domain. Wildcards,
    percent-encoding, uppercase letters, control characters, and ``..`` are
    rejected by the strict grammar.
    """

    validate_trust_domain(trust_domain)
    if not isinstance(uri, str) or len(uri) > 512:
        raise deny(DenialCode.MALFORMED_REQUEST, "subject must be a SPIFFE URI string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in uri):
        raise deny(DenialCode.MALFORMED_REQUEST, "subject contains control characters")
    if "%" in uri or "?" in uri or "#" in uri or "@" in uri:
        raise deny(DenialCode.MALFORMED_REQUEST, "subject contains forbidden URI characters")
    match = SPIFFE_RE.fullmatch(uri)
    if match is None:
        raise deny(
            DenialCode.MALFORMED_REQUEST,
            "subject must match spiffe://<trust_domain>/agent/<slug>",
        )
    domain, slug = match.group(1), match.group(2)
    if domain != trust_domain:
        raise deny(DenialCode.MALFORMED_REQUEST, "subject trust domain does not match broker")
    if ".." in slug:
        raise deny(DenialCode.MALFORMED_REQUEST, "subject slug may not contain '..'")
    return slug


def validate_owner(owner: str) -> str:
    if not isinstance(owner, str) or len(owner) > 254 or not OWNER_RE.fullmatch(owner):
        raise deny(DenialCode.MALFORMED_REQUEST, "owner must be a valid human email principal")
    if ".." in owner.split("@", 1)[1]:
        raise deny(DenialCode.MALFORMED_REQUEST, "owner domain may not contain '..'")
    return owner


def validate_model_id(model_id: str) -> str:
    if not isinstance(model_id, str) or not 1 <= len(model_id) <= 200:
        raise deny(DenialCode.MALFORMED_REQUEST, "model_id must be 1-200 characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in model_id):
        raise deny(DenialCode.MALFORMED_REQUEST, "model_id contains control characters")
    return model_id


def compute_workload_sha256(
    *,
    model_id: str,
    system_prompt_sha256: str,
    mcp_lock_sha256: str,
    owner: str,
    sub: str,
    trust_domain: str,
) -> str:
    """Compute the canonical composite workload fingerprint defined by G2."""

    validate_spiffe_uri(sub, trust_domain)
    validate_owner(owner)
    validate_model_id(model_id)
    if not isinstance(system_prompt_sha256, str) or not HEX64_RE.fullmatch(system_prompt_sha256):
        raise deny(DenialCode.MALFORMED_REQUEST, "system_prompt_sha256 must be 64 lowercase hex")
    if not isinstance(mcp_lock_sha256, str) or not HEX64_RE.fullmatch(mcp_lock_sha256):
        raise deny(DenialCode.MALFORMED_REQUEST, "mcp_lock_sha256 must be 64 lowercase hex")
    payload = {
        "model_id": model_id,
        "system_prompt_sha256": system_prompt_sha256,
        "mcp_lock_sha256": mcp_lock_sha256,
        "owner": owner,
        "sub": sub,
    }
    return canonical_sha256(payload)


def validate_optional_sha256(value: str, *, name: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise deny(DenialCode.MALFORMED_REQUEST, f"{name} must be 64 lowercase hex")
    return value


@dataclass(frozen=True)
class McpLockPin:
    """Verified auditmcp lockfile pin."""

    file_sha256: str
    tools_digest: str
    tool_count: int


def verify_mcp_lock_bytes(raw: bytes) -> McpLockPin:
    """Validate an auditmcp mcp-lock.json and return its exact-file pin.

    ``file_sha256`` hashes the exact lockfile bytes and is what agentiam pins.
    The internal auditmcp ``tools_digest`` is also recomputed so a corrupt or
    individually tampered lockfile is rejected before its file hash is pinned.
    """

    if len(raw) > MAX_LOCKFILE_BYTES:
        raise deny(DenialCode.MALFORMED_REQUEST, "mcp-lock.json exceeds size limit")
    try:
        document = parse_json_strict(raw)
    except StrictJSONError as exc:
        raise deny(DenialCode.WORKLOAD_MISMATCH, f"invalid mcp-lock.json: {exc}") from exc
    if not isinstance(document, dict):
        raise deny(DenialCode.WORKLOAD_MISMATCH, "mcp-lock.json must be an object")
    if type(document.get("lockfile_version")) is not int or document.get("lockfile_version") != 1:
        raise deny(DenialCode.WORKLOAD_MISMATCH, "unsupported mcp-lock.json lockfile_version")
    if document.get("digest_algorithm") != "sha256":
        raise deny(DenialCode.WORKLOAD_MISMATCH, "mcp-lock.json must use sha256")
    tools = document.get("tools")
    if not isinstance(tools, list):
        raise deny(DenialCode.WORKLOAD_MISMATCH, "mcp-lock.json tools must be a list")
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, entry in enumerate(tools):
        if not isinstance(entry, dict):
            raise deny(DenialCode.WORKLOAD_MISMATCH, f"mcp-lock.json tools[{index}] must be object")
        name = entry.get("name")
        digest = entry.get("sha256")
        if not isinstance(name, str) or not name or len(name) > 512:
            raise deny(DenialCode.WORKLOAD_MISMATCH, f"mcp-lock.json tools[{index}].name invalid")
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise deny(DenialCode.WORKLOAD_MISMATCH, f"mcp-lock.json tools[{index}].sha256 invalid")
        if name in seen:
            raise deny(DenialCode.WORKLOAD_MISMATCH, f"duplicate tool {name!r} in mcp-lock.json")
        seen.add(name)
        entries.append({"name": name, "sha256": digest})
    entries.sort(key=lambda item: item["name"])
    expected = canonical_sha256(entries)
    stated = document.get("tools_digest")
    if not isinstance(stated, str) or stated != expected:
        raise deny(
            DenialCode.WORKLOAD_MISMATCH,
            "mcp-lock.json tools_digest does not match its tool entries",
        )
    return McpLockPin(file_sha256=sha256_hex(raw), tools_digest=expected, tool_count=len(entries))


def verify_mcp_lock_file(path: str | Path) -> McpLockPin:
    lock_path = Path(path)
    try:
        st = lock_path.stat()
    except OSError as exc:
        raise deny(DenialCode.WORKLOAD_MISMATCH, f"cannot read mcp-lock.json: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise deny(DenialCode.WORKLOAD_MISMATCH, "mcp-lock.json is not a regular file")
    if st.st_size > MAX_LOCKFILE_BYTES:
        raise deny(DenialCode.WORKLOAD_MISMATCH, "mcp-lock.json exceeds size limit")
    try:
        raw = lock_path.read_bytes()
    except OSError as exc:
        raise deny(DenialCode.WORKLOAD_MISMATCH, f"cannot read mcp-lock.json: {exc}") from exc
    return verify_mcp_lock_bytes(raw)


def _private_key_from_path(path: Path) -> Ed25519PrivateKey:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        raise ConfigError(f"cannot open private key {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"private key is not a regular file: {path}")
        if st.st_size > MAX_KEY_BYTES:
            raise ConfigError(f"private key exceeds {MAX_KEY_BYTES} bytes: {path}")
        if st.st_mode & 0o077:
            raise ConfigError(
                f"private key {path} must not be group/world-accessible (mode 0600 required)"
            )
        raw = os.read(fd, MAX_KEY_BYTES + 1)
        if len(raw) > MAX_KEY_BYTES:
            raise ConfigError(f"private key exceeds {MAX_KEY_BYTES} bytes: {path}")
    finally:
        os.close(fd)
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"invalid private key PEM: {path}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError(f"private key must be Ed25519: {path}")
    return key


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key, refusing loose permissions."""

    return _private_key_from_path(Path(path))


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    key_path = Path(path)
    try:
        st = key_path.stat()
    except OSError as exc:
        raise ConfigError(f"cannot stat public key {key_path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"public key is not a regular file: {key_path}")
    if st.st_size > MAX_KEY_BYTES:
        raise ConfigError(f"public key exceeds {MAX_KEY_BYTES} bytes: {key_path}")
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read public key {key_path}: {exc}") from exc
    try:
        key = serialization.load_pem_public_key(raw)
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"invalid public key PEM: {key_path}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ConfigError(f"public key must be Ed25519: {key_path}")
    return key


def public_key_from_private(private_key: Ed25519PrivateKey) -> Ed25519PublicKey:
    return private_key.public_key()


def kid_from_public_key(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "k_" + sha256_hex(raw)[:16]


def private_key_pem(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _atomic_write_private(path: Path, data: bytes, mode: int) -> None:
    directory = path.parent
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise ConfigError(f"cannot create key directory {directory}: {exc}") from exc
    temp_path: Path | None = None
    try:
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=directory)
        temp_path = Path(name)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        temp_path = None
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise ConfigError(f"cannot write key file {path}: {exc}") from exc
    finally:
        if temp_path is not None:
            with contextlib.suppress(OSError):
                temp_path.unlink()


def write_keypair(
    out_dir: str | Path,
    *,
    private_name: str = PRIVATE_KEY_FILENAME,
    public_name: str = PUBLIC_KEY_FILENAME,
    overwrite: bool = False,
) -> tuple[Path, Path, str]:
    """Generate one Ed25519 keypair with 0600/0644 permissions."""

    directory = Path(out_dir)
    private_path = directory / private_name
    public_path = directory / public_name
    if (private_path.exists() or public_path.exists()) and not overwrite:
        raise ConfigError(
            f"key files already exist in {directory}; pass --overwrite to replace them"
        )
    key = Ed25519PrivateKey.generate()
    _atomic_write_private(private_path, private_key_pem(key), 0o600)
    _atomic_write_private(public_path, public_key_pem(key.public_key()), 0o644)
    return private_path, public_path, kid_from_public_key(key.public_key())


@dataclass(frozen=True)
class KeygenResult:
    private_key: Path
    public_key: Path
    kid: str
    audit_private_key: Path
    audit_public_key: Path
    audit_kid: str


def generate_key_bundle(out_dir: str | Path, *, overwrite: bool = False) -> KeygenResult:
    """Generate the token signing keypair and a dedicated audit keypair."""

    private_key, public_key, kid = write_keypair(
        out_dir,
        private_name=PRIVATE_KEY_FILENAME,
        public_name=PUBLIC_KEY_FILENAME,
        overwrite=overwrite,
    )
    audit_private, audit_public, audit_kid = write_keypair(
        out_dir,
        private_name=AUDIT_PRIVATE_KEY_FILENAME,
        public_name=AUDIT_PUBLIC_KEY_FILENAME,
        overwrite=overwrite,
    )
    return KeygenResult(
        private_key=private_key,
        public_key=public_key,
        kid=kid,
        audit_private_key=audit_private,
        audit_public_key=audit_public,
        audit_kid=audit_kid,
    )


def _verify_adjacent_public(private_path: Path, derived: Ed25519PublicKey, filename: str) -> None:
    sibling = private_path.parent / filename
    if not sibling.exists():
        return
    published = load_public_key(sibling)
    if published.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) != derived.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw):
        raise ConfigError(f"public key {sibling} does not match private key {private_path}")


@dataclass(frozen=True)
class KeyRing:
    """Active signing key plus every public key accepted for verification."""

    active_private: Ed25519PrivateKey
    active_public: Ed25519PublicKey
    active_kid: str
    public_keys: dict[str, Ed25519PublicKey]

    def public_key_for(self, kid: str) -> Ed25519PublicKey | None:
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            return None
        return self.public_keys.get(kid)

    def sign(self, data: bytes) -> bytes:
        return self.active_private.sign(data)

    def verify(self, kid: str, signature: bytes, data: bytes) -> bool:
        public_key = self.public_key_for(kid)
        if public_key is None:
            return False
        try:
            public_key.verify(signature, data)
        except InvalidSignature:
            return False
        return True


def keyring_from_config(config: BrokerConfig) -> KeyRing:
    """Load the active key and all verify keys, enforcing key consistency."""

    active_private = load_private_key(config.active_signing_key)
    active_public = public_key_from_private(active_private)
    active_kid = kid_from_public_key(active_public)
    if config.active_kid is not None and config.active_kid != active_kid:
        raise ConfigError(
            f"active_kid {config.active_kid} does not match signing key kid {active_kid}"
        )
    _verify_adjacent_public(config.active_signing_key, active_public, PUBLIC_KEY_FILENAME)
    public_keys: dict[str, Ed25519PublicKey] = {active_kid: active_public}
    for verify_path in config.verify_public_keys:
        public_key = load_public_key(verify_path)
        kid = kid_from_public_key(public_key)
        raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if kid in public_keys:
            existing = public_keys[kid].public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if existing != raw:
                raise ConfigError(f"conflicting public keys for kid {kid}")
            continue
        public_keys[kid] = public_key
    return KeyRing(
        active_private=active_private,
        active_public=active_public,
        active_kid=active_kid,
        public_keys=public_keys,
    )


def load_keyring(config_path: str | Path) -> KeyRing:
    return keyring_from_config(load_broker_config(config_path))


@dataclass(frozen=True)
class AuditSigningKey:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    kid: str


def audit_signing_key_from_config(config: BrokerConfig) -> AuditSigningKey:
    """Load the audit key, or reuse the active signing key when none is configured."""

    if config.audit_signing_key is None:
        private = load_private_key(config.active_signing_key)
        public = public_key_from_private(private)
        return AuditSigningKey(
            private_key=private, public_key=public, kid=kid_from_public_key(public)
        )
    private = load_private_key(config.audit_signing_key)
    public = public_key_from_private(private)
    _verify_adjacent_public(config.audit_signing_key, public, AUDIT_PUBLIC_KEY_FILENAME)
    if (
        config.active_kid is not None
        and config.audit_signing_key == config.active_signing_key
        and config.active_kid != kid_from_public_key(public)
    ):
        raise ConfigError("active_kid does not match the configured audit key")
    return AuditSigningKey(private_key=private, public_key=public, kid=kid_from_public_key(public))


def encode_signature(signature: bytes) -> str:
    return base64.b64encode(signature).decode("ascii")


def decode_signature_strict(value: object, *, expected_length: int = 64) -> bytes:
    """Decode canonical padded standard Base64 for a 64-byte Ed25519 signature."""

    if not isinstance(value, str) or not value.isascii() or len(value) > 256:
        raise ValueError("signature must be canonical Base64")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("signature is not valid Base64") from exc
    if len(raw) != expected_length:
        raise ValueError("signature has the wrong length")
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("signature is not canonical Base64")
    return raw


def write_public_key(path: str | Path, public_key: Ed25519PublicKey) -> None:
    """Atomically publish a public key with 0644 permissions."""

    _atomic_write_private(Path(path), public_key_pem(public_key), 0o644)


def canonical_workload_payload(payload: dict[str, Any]) -> bytes:
    """Expose the canonical workload payload encoding for tests and docs."""

    return canonical_json(payload)
