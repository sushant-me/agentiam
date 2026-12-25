"""Ed25519-signed, hash-chained JSONL audit log with an atomic signed head."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import AgentIAMError, ConfigError, DenialCode
from .identity import (
    AuditSigningKey,
    decode_signature_strict,
    encode_signature,
    kid_from_public_key,
    load_public_key,
    sha256_hex,
    write_public_key,
)
from .strict_json import StrictJSONError, canonical_json, parse_json_strict

GENESIS_HASH = "0" * 64
EVENTS_FILENAME = "events.jsonl"
HEAD_FILENAME = "head.json"
PUBLIC_KEY_FILENAME = "public_key.pem"
MAX_EVENT_LINE_BYTES = 64 * 1024
MAX_HEAD_BYTES = 64 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
JTI_RE = re.compile(r"^tok_[0-9a-f]{16,64}$")
KID_RE = re.compile(r"^k_[0-9a-f]{16}$")
EVENT_TYPES = frozenset(
    {
        "MINT",
        "DELEGATE",
        "REVOKE",
        "INJECT_ALLOW",
        "INJECT_DENY",
        "INJECT_SCRUB",
        "CONTROL_DENY",
    }
)
VERDICTS = frozenset({"ALLOW", "DENY"})
EVENT_FIELDS = frozenset(
    {
        "schema_version",
        "seq",
        "timestamp",
        "event",
        "owner",
        "sub",
        "jti",
        "parent_jti",
        "lineage",
        "scope",
        "method",
        "target",
        "verdict",
        "code",
        "detail",
        "prev_event_hash",
        "kid",
        "sig",
    }
)
HEAD_FIELDS = frozenset(
    {"schema_version", "count", "seq", "head_hash", "updated_at", "kid", "signature"}
)
TARGET_FIELDS = frozenset({"scheme", "host", "port", "path"})


class AuditWriteError(AgentIAMError):
    def __init__(self, message: str) -> None:
        super().__init__(DenialCode.AUDIT_WRITE_ERROR, message)


class AuditIntegrityError(AgentIAMError):
    def __init__(self, message: str) -> None:
        super().__init__(DenialCode.AUDIT_INTEGRITY_ERROR, message)


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_text_or_none(value: object, *, max_length: int = 512, allow_control: bool = False) -> bool:
    if value is None:
        return True
    if not isinstance(value, str) or len(value) > max_length:
        return False
    return allow_control or not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_target(value: object) -> bool:
    if value is None:
        return True
    if not isinstance(value, dict) or set(value) != TARGET_FIELDS:
        return False
    return (
        value["scheme"] in ("http", "https")
        and isinstance(value["host"], str)
        and 0 < len(value["host"]) <= 253
        and _is_int(value["port"])
        and 1 <= value["port"] <= 65535
        and isinstance(value["path"], str)
        and value["path"].startswith("/")
        and len(value["path"]) <= 4096
        and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value["path"])
    )


def _validate_lineage(value: object) -> bool:
    if not isinstance(value, list) or len(value) > 65:
        return False
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not JTI_RE.fullmatch(item) or item in seen:
            return False
        seen.add(item)
    return True


def _validate_event_shape(event: dict[str, Any]) -> str | None:
    if set(event) != EVENT_FIELDS:
        return "event fields do not match the schema"
    if event["schema_version"] != 1:
        return "unsupported event schema_version"
    if not _is_int(event["seq"]) or event["seq"] < 1:
        return "event seq must be a positive integer"
    if not _is_int(event["timestamp"]) or event["timestamp"] < 0:
        return "event timestamp must be a non-negative integer"
    if event["event"] not in EVENT_TYPES:
        return "unknown event type"
    if not _is_text_or_none(event["owner"], max_length=254):
        return "event owner is malformed"
    if not _is_text_or_none(event["sub"], max_length=512):
        return "event sub is malformed"
    if event["jti"] is not None and (
        not isinstance(event["jti"], str) or not JTI_RE.fullmatch(event["jti"])
    ):
        return "event jti is malformed"
    if event["parent_jti"] is not None and (
        not isinstance(event["parent_jti"], str) or not JTI_RE.fullmatch(event["parent_jti"])
    ):
        return "event parent_jti is malformed"
    if not _validate_lineage(event["lineage"]):
        return "event lineage is malformed"
    if event["jti"] is not None and event["lineage"] and event["lineage"][-1] != event["jti"]:
        return "event lineage does not end at jti"
    if (
        event["jti"] is not None
        and len(event["lineage"]) > 1
        and event["parent_jti"] != event["lineage"][-2]
    ):
        return "event parent_jti does not match lineage"
    if not _is_text_or_none(event["scope"], max_length=128):
        return "event scope is malformed"
    if not _is_text_or_none(event["method"], max_length=16):
        return "event method is malformed"
    if not _validate_target(event["target"]):
        return "event target is malformed"
    if event["verdict"] not in VERDICTS:
        return "event verdict is malformed"
    if not _is_text_or_none(event["code"], max_length=64):
        return "event code is malformed"
    if not isinstance(event["detail"], dict):
        return "event detail must be an object"
    if not isinstance(event["prev_event_hash"], str) or not HEX64_RE.fullmatch(
        event["prev_event_hash"]
    ):
        return "event prev_event_hash is malformed"
    if not isinstance(event["kid"], str) or not KID_RE.fullmatch(event["kid"]):
        return "event kid is malformed"
    if not isinstance(event["sig"], str):
        return "event sig must be a string"
    return None


@dataclass(frozen=True)
class AuditVerificationReport:
    valid: bool
    count: int
    seq: int
    head_hash: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "count": self.count,
            "seq": self.seq,
            "head_hash": self.head_hash,
            "errors": list(self.errors),
        }


def _bad_report(message: str, *, count: int = 0, seq: int = 0) -> AuditVerificationReport:
    return AuditVerificationReport(
        valid=False, count=count, seq=seq, head_hash=GENESIS_HASH, errors=(message,)
    )


def _public_key_map(
    keys: Mapping[str, Ed25519PublicKey] | Sequence[Ed25519PublicKey],
) -> dict[str, Ed25519PublicKey]:
    if isinstance(keys, Mapping):
        result = dict(keys)
    else:
        result = {}
        for key in keys:
            kid = kid_from_public_key(key)
            existing = result.get(kid)
            if existing is not None:
                from cryptography.hazmat.primitives import serialization

                if existing.public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                ) != key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw):
                    raise ConfigError(f"conflicting public keys for kid {kid}")
            result[kid] = key
    return result


def load_verification_keys(paths: Sequence[str | Path]) -> dict[str, Ed25519PublicKey]:
    keys = [load_public_key(path) for path in paths]
    return _public_key_map(keys)


def _verify_signature(
    keys: Mapping[str, Ed25519PublicKey],
    kid: object,
    sig: object,
    payload: dict[str, Any],
) -> str | None:
    if not isinstance(kid, str) or kid not in keys:
        return "signature key id is not trusted"
    try:
        raw_sig = decode_signature_strict(sig)
    except ValueError as exc:
        return f"signature is malformed: {exc}"
    try:
        keys[kid].verify(raw_sig, canonical_json(payload))
    except InvalidSignature:
        return "signature verification failed"
    return None


def _read_limited(path: Path, limit: int) -> bytes:
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise AuditIntegrityError(f"not a regular file: {path}")
    if st.st_size > limit:
        raise AuditIntegrityError(f"file exceeds size limit: {path}")
    return path.read_bytes()


def _verify_head(
    head_path: Path,
    keys: Mapping[str, Ed25519PublicKey],
    *,
    count: int,
    seq: int,
    head_hash: str,
) -> str | None:
    try:
        raw = _read_limited(head_path, MAX_HEAD_BYTES)
    except (OSError, AuditIntegrityError) as exc:
        return f"cannot read head checkpoint: {exc}"
    if raw.startswith(b"\xef\xbb\xbf"):
        return "head checkpoint has a UTF-8 BOM"
    try:
        text = raw.decode("utf-8", errors="strict")
        head = parse_json_strict(text, max_bytes=MAX_HEAD_BYTES, max_depth=8)
    except (UnicodeDecodeError, StrictJSONError) as exc:
        return f"invalid head checkpoint JSON: {exc}"
    if not isinstance(head, dict) or set(head) != HEAD_FIELDS:
        return "head checkpoint fields do not match the schema"
    if head["schema_version"] != 1:
        return "unsupported head schema_version"
    if not _is_int(head["count"]) or head["count"] != count:
        return "head checkpoint count does not match events"
    if not _is_int(head["seq"]) or head["seq"] != seq:
        return "head checkpoint seq does not match events"
    if not isinstance(head["head_hash"], str) or head["head_hash"] != head_hash:
        return "head checkpoint hash does not match events"
    if not _is_int(head["updated_at"]) or head["updated_at"] < 0:
        return "head checkpoint updated_at is malformed"
    payload = {key: value for key, value in head.items() if key != "signature"}
    error = _verify_signature(keys, head["kid"], head["signature"], payload)
    if error is not None:
        return f"head checkpoint {error}"
    return None


def verify_audit_files(
    events_path: str | Path,
    public_keys: Mapping[str, Ed25519PublicKey] | Sequence[Ed25519PublicKey] | Sequence[str | Path],
    *,
    head_path: str | Path | None = None,
    expected_head: str | None = None,
) -> AuditVerificationReport:
    """Offline verification of the event chain, signatures, and signed head.

    ``public_keys`` may be a kid->key mapping, a sequence of public-key objects,
    or a sequence of PEM paths.  An attacker who can rewrite both the log and
    the head can only roll back to a previously valid prefix; passing an
    externally pinned ``expected_head`` detects that rollback.
    """

    if expected_head is not None and (
        not isinstance(expected_head, str) or not HEX64_RE.fullmatch(expected_head)
    ):
        return _bad_report("expected head must be 64 lowercase hex characters")
    paths = Path(events_path)
    checkpoint = Path(head_path) if head_path is not None else paths.parent / HEAD_FILENAME
    try:
        if isinstance(public_keys, Mapping):
            keys = dict(public_keys)
        else:
            items = list(public_keys)
            if items and isinstance(items[0], (str, Path)):
                key_paths: list[str | Path] = [
                    item for item in items if isinstance(item, (str, Path))
                ]
                keys = load_verification_keys(key_paths)
            else:
                key_objects = [item for item in items if isinstance(item, Ed25519PublicKey)]
                keys = _public_key_map(key_objects)
    except ConfigError as exc:
        return _bad_report(f"cannot load verification keys: {exc}")
    if not keys:
        return _bad_report("no verification public keys supplied")
    try:
        st = paths.stat()
    except OSError as exc:
        return _bad_report(f"cannot stat event log: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return _bad_report("event log is not a regular file")
    expected_prev = GENESIS_HASH
    count = 0
    try:
        with paths.open("rb") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                if len(raw_line) > MAX_EVENT_LINE_BYTES:
                    return _bad_report(
                        f"line {line_number} exceeds {MAX_EVENT_LINE_BYTES} byte limit",
                        count=count,
                        seq=count,
                    )
                if not raw_line.endswith(b"\n"):
                    return _bad_report(
                        f"line {line_number} is missing its terminating newline",
                        count=count,
                        seq=count,
                    )
                if raw_line.startswith(b"\xef\xbb\xbf"):
                    return _bad_report(
                        f"line {line_number} has a UTF-8 BOM", count=count, seq=count
                    )
                try:
                    text = raw_line.decode("utf-8", errors="strict")
                    event = parse_json_strict(text, max_bytes=MAX_EVENT_LINE_BYTES, max_depth=16)
                except (UnicodeDecodeError, StrictJSONError) as exc:
                    return _bad_report(
                        f"line {line_number} is not strict JSON: {exc}", count=count, seq=count
                    )
                if not isinstance(event, dict):
                    return _bad_report(
                        f"line {line_number} is not a JSON object", count=count, seq=count
                    )
                shape_error = _validate_event_shape(event)
                if shape_error is not None:
                    return _bad_report(f"line {line_number}: {shape_error}", count=count, seq=count)
                if event["seq"] != count + 1:
                    return _bad_report(
                        f"line {line_number}: seq {event['seq']} is not {count + 1}",
                        count=count,
                        seq=count,
                    )
                if event["prev_event_hash"] != expected_prev:
                    return _bad_report(
                        f"line {line_number}: prev_event_hash does not match the chain",
                        count=count,
                        seq=count,
                    )
                payload = {key: value for key, value in event.items() if key != "sig"}
                error = _verify_signature(keys, event["kid"], event["sig"], payload)
                if error is not None:
                    return _bad_report(f"line {line_number}: {error}", count=count, seq=count)
                expected_prev = sha256_hex(canonical_json(payload))
                count += 1
    except OSError as exc:
        return _bad_report(f"cannot read event log: {exc}")
    head_error = _verify_head(checkpoint, keys, count=count, seq=count, head_hash=expected_prev)
    if head_error is not None:
        return _bad_report(head_error, count=count, seq=count)
    if expected_head is not None and expected_head != expected_prev:
        return AuditVerificationReport(
            valid=False,
            count=count,
            seq=count,
            head_hash=expected_prev,
            errors=(f"expected head {expected_head} does not match computed head {expected_prev}",),
        )
    return AuditVerificationReport(
        valid=True, count=count, seq=count, head_hash=expected_prev, errors=()
    )


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


class AuditWriter:
    """Single-writer append-only signed audit log."""

    def __init__(
        self,
        audit_dir: str | Path,
        signing_key: AuditSigningKey,
        *,
        verify_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.audit_dir = Path(audit_dir)
        self.events_path = self.audit_dir / EVENTS_FILENAME
        self.head_path = self.audit_dir / HEAD_FILENAME
        self.public_key_path = self.audit_dir / PUBLIC_KEY_FILENAME
        self._private_key: Ed25519PrivateKey = signing_key.private_key
        self._public_key: Ed25519PublicKey = signing_key.public_key
        self._kid = signing_key.kid
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._keys: dict[str, Ed25519PublicKey] = dict(verify_public_keys or {})
        existing = self._keys.get(self._kid)
        if existing is not None and not isinstance(existing, Ed25519PublicKey):
            raise ConfigError("verify_public_keys contains a non-Ed25519 object")
        self._keys[self._kid] = self._public_key
        self._lock = threading.Lock()
        self._count = 0
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self._failed = False

        try:
            self.audit_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise AuditWriteError(f"cannot create audit directory: {exc}") from exc
        self._initialize()

    def _initialize(self) -> None:
        events_exists = self.events_path.exists()
        head_exists = self.head_path.exists()
        if events_exists:
            report = verify_audit_files(self.events_path, self._keys, head_path=self.head_path)
            if not report.valid:
                raise AuditIntegrityError(
                    "existing audit log failed startup verification: " + "; ".join(report.errors)
                )
            self._count = report.count
            self._seq = report.seq
            self._head_hash = report.head_hash
        elif head_exists:
            raise AuditIntegrityError(
                "audit head exists but events.jsonl is missing; refusing to start"
            )
        else:
            try:
                fd = os.open(
                    self.events_path,
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_EXCL,
                    0o640,
                )
                try:
                    os.fchmod(fd, 0o640)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise AuditWriteError(f"cannot create events.jsonl: {exc}") from exc
            self._write_head_atomic(
                count=0, seq=0, head_hash=GENESIS_HASH, timestamp=int(self._clock())
            )
        try:
            write_public_key(self.public_key_path, self._public_key)
        except ConfigError as exc:
            raise AuditWriteError(f"cannot publish audit public key: {exc}") from exc

    def _write_head_atomic(self, *, count: int, seq: int, head_hash: str, timestamp: int) -> None:
        payload: dict[str, Any] = {
            "schema_version": 1,
            "count": count,
            "seq": seq,
            "head_hash": head_hash,
            "updated_at": timestamp,
            "kid": self._kid,
        }
        signature = self._private_key.sign(canonical_json(payload))
        head = dict(payload)
        head["signature"] = encode_signature(signature)
        data = canonical_json(head) + b"\n"
        temp_path = self.audit_dir / f".{HEAD_FILENAME}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, self.head_path)
            dir_fd = os.open(self.audit_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            with contextlib.suppress(OSError):
                temp_path.unlink(missing_ok=True)
            raise AuditWriteError(f"cannot write audit head checkpoint: {exc}") from exc

    def append(
        self,
        *,
        event: str,
        verdict: str,
        owner: str | None = None,
        sub: str | None = None,
        jti: str | None = None,
        parent_jti: str | None = None,
        lineage: Sequence[str] = (),
        scope: str | None = None,
        method: str | None = None,
        target: dict[str, Any] | None = None,
        code: str | None = None,
        detail: dict[str, Any] | None = None,
        timestamp: int | None = None,
    ) -> dict[str, Any]:
        """Append one signed event and durably replace the head.

        If the head cannot be replaced, the unacknowledged event is truncated
        away and an ``audit_write_error`` is raised before returning success.
        """

        with self._lock:
            if self._failed:
                raise AuditWriteError(
                    "audit writer is in a failed state after an unrecoverable rollback; "
                    "restart required"
                )
            ts = int(self._clock()) if timestamp is None else timestamp
            seq = self._count + 1
            body: dict[str, Any] = {
                "schema_version": 1,
                "seq": seq,
                "timestamp": ts,
                "event": event,
                "owner": owner,
                "sub": sub,
                "jti": jti,
                "parent_jti": parent_jti,
                "lineage": list(lineage),
                "scope": scope,
                "method": method,
                "target": target,
                "verdict": verdict,
                "code": code,
                "detail": detail if detail is not None else {},
                "prev_event_hash": self._head_hash,
                "kid": self._kid,
            }
            shape_error = _validate_event_shape({**body, "sig": "placeholder"})
            if shape_error is not None:
                raise AuditWriteError(f"invalid audit event: {shape_error}")
            try:
                payload_bytes = canonical_json(body)
            except StrictJSONError as exc:
                raise AuditWriteError(f"audit event is not canonicalizable: {exc}") from exc
            signature = self._private_key.sign(payload_bytes)
            event_hash = sha256_hex(payload_bytes)
            full = dict(body)
            full["sig"] = encode_signature(signature)
            line = canonical_json(full) + b"\n"
            if len(line) > MAX_EVENT_LINE_BYTES:
                raise AuditWriteError("audit event exceeds maximum line length")
            try:
                fd = os.open(self.events_path, os.O_WRONLY | os.O_APPEND)
            except OSError as exc:
                raise AuditWriteError(f"cannot open audit log for append: {exc}") from exc
            try:
                previous_size: int | None = None
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        self._failed = True
                        raise AuditWriteError("audit log is not a regular file")
                    previous_size = st.st_size
                    os.fchmod(fd, 0o640)
                    _write_all(fd, line)
                    os.fsync(fd)
                except OSError as exc:
                    if previous_size is not None and not self._rollback(fd, previous_size):
                        self._failed = True
                    raise AuditWriteError(f"cannot append audit event: {exc}") from exc
                except AuditWriteError:
                    raise
                try:
                    self._write_head_atomic(count=seq, seq=seq, head_hash=event_hash, timestamp=ts)
                except AuditWriteError:
                    if previous_size is not None and not self._rollback(fd, previous_size):
                        self._failed = True
                    raise
            finally:
                os.close(fd)
            self._count = seq
            self._seq = seq
            self._head_hash = event_hash
            return full

    @staticmethod
    def _rollback(fd: int, previous_size: int) -> bool:
        try:
            os.ftruncate(fd, previous_size)
            os.fsync(fd)
        except OSError:
            return False
        return True

    def snapshot_head(self) -> dict[str, Any]:
        with self._lock:
            return {
                "count": self._count,
                "seq": self._seq,
                "head_hash": self._head_hash,
                "kid": self._kid,
            }
