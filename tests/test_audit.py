from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from agentiam.audit import (
    GENESIS_HASH,
    AuditIntegrityError,
    AuditWriteError,
    AuditWriter,
    load_verification_keys,
    verify_audit_files,
)
from agentiam.identity import (
    AuditSigningKey,
    generate_key_bundle,
    kid_from_public_key,
    load_private_key,
    load_public_key,
    public_key_from_private,
)


def _signing_key(tmp_path: Path) -> tuple[AuditSigningKey, Path, Path]:
    generated = generate_key_bundle(tmp_path / "keys")
    private = load_private_key(generated.audit_private_key)
    public = public_key_from_private(private)
    return (
        AuditSigningKey(
            private_key=private,
            public_key=public,
            kid=kid_from_public_key(public),
        ),
        generated.audit_private_key,
        generated.audit_public_key,
    )


def _new_writer(
    tmp_path: Path, clock: Any, **kwargs: Any
) -> tuple[AuditWriter, Path, AuditSigningKey]:
    key, _, public_path = _signing_key(tmp_path)
    writer = AuditWriter(tmp_path / "audit", key, clock=clock, **kwargs)
    return writer, public_path, key


def _append_mint(writer: AuditWriter, index: int = 1) -> dict[str, Any]:
    jti = f"tok_{index:032x}"
    return writer.append(
        event="MINT",
        verdict="ALLOW",
        owner="alice@corp.local",
        sub="spiffe://corp.local/agent/root-agent",
        jti=jti,
        parent_jti=None,
        lineage=[jti],
        detail={"index": index},
    )


def test_fresh_writer_creates_empty_checkpoint(tmp_path: Path, clock) -> None:
    writer, public_path, _ = _new_writer(tmp_path, clock)
    assert writer.events_path.exists() and writer.events_path.read_bytes() == b""
    assert writer.snapshot_head()["count"] == 0
    assert writer.snapshot_head()["head_hash"] == GENESIS_HASH
    assert public_path.exists()
    assert writer.public_key_path.exists()
    assert (writer.events_path.stat().st_mode & 0o777) == 0o640
    report = verify_audit_files(writer.events_path, [writer.public_key_path])
    assert report.valid, report.errors
    assert report.count == 0 and report.head_hash == GENESIS_HASH


def test_append_and_verify_chain(tmp_path: Path, clock) -> None:
    writer, _, _ = _new_writer(tmp_path, clock)
    first = _append_mint(writer, 1)
    second = _append_mint(writer, 2)
    assert first["seq"] == 1 and second["seq"] == 2
    assert first["prev_event_hash"] == GENESIS_HASH
    assert second["prev_event_hash"] != first["prev_event_hash"]
    lines = writer.events_path.read_text().splitlines()
    assert len(lines) == 2
    assert lines[0] == json.dumps(first, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    report = verify_audit_files(writer.events_path, [writer.public_key_path])
    assert report.valid, report.errors
    assert report.count == 2
    assert report.head_hash == writer.snapshot_head()["head_hash"]


def test_verify_detects_edited_field(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    _append_mint(env.audit, 2)
    assert env.verify_audit().valid
    raw = env.audit.events_path.read_text()
    tampered = raw.replace('"verdict":"ALLOW"', '"verdict":"DENY"', 1)
    env.audit.events_path.write_text(tampered)
    report = env.verify_audit()
    assert not report.valid
    assert "signature" in " ".join(report.errors).lower()


def test_verify_detects_deleted_or_reordered_entry(tmp_path: Path, env) -> None:
    for index in range(1, 4):
        _append_mint(env.audit, index)
    lines = env.audit.events_path.read_text().splitlines()
    env.audit.events_path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    report = env.verify_audit()
    assert not report.valid
    env.audit.events_path.write_text("\n".join(reversed(lines)) + "\n")
    report = env.verify_audit()
    assert not report.valid
    env.audit.events_path.write_text("\n".join([lines[0], lines[0], lines[1], lines[2]]) + "\n")
    assert not env.verify_audit().valid


def test_verify_detects_tail_truncation(tmp_path: Path, env) -> None:
    for index in range(1, 4):
        _append_mint(env.audit, index)
    lines = env.audit.events_path.read_text().splitlines()
    env.audit.events_path.write_text("\n".join(lines[:2]) + "\n")
    report = env.verify_audit()
    assert not report.valid
    assert "head" in " ".join(report.errors).lower()


def test_verify_detects_partial_line_and_blank_line(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    raw = env.audit.events_path.read_bytes()
    env.audit.events_path.write_bytes(raw[:-1])
    assert not env.verify_audit().valid
    env.audit.events_path.write_bytes(raw + b"\n")
    assert not env.verify_audit().valid
    env.audit.events_path.write_bytes(b"\xef\xbb\xbf" + raw)
    assert not env.verify_audit().valid


def test_verify_detects_duplicate_key_and_invalid_utf8(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    line = env.audit.events_path.read_text()
    duplicated = line.replace('"detail":', '"detail":{"x":1},"detail":', 1)
    env.audit.events_path.write_text(duplicated)
    report = env.verify_audit()
    assert not report.valid
    env.audit.events_path.write_bytes(line.encode() + b"\xff\n")
    assert not env.verify_audit().valid


def test_verify_head_tampering_and_missing_head(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    head = json.loads(env.audit.head_path.read_text())
    head["count"] = 99
    env.audit.head_path.write_text(json.dumps(head))
    report = env.verify_audit()
    assert not report.valid
    _append_mint(env.audit, 2)  # restore? writer still has internal state; verification only
    assert env.verify_audit().valid
    head = json.loads(env.audit.head_path.read_text())
    head["updated_at"] += 1
    env.audit.head_path.write_text(json.dumps(head))
    assert not env.verify_audit().valid
    env.audit.head_path.unlink()
    assert not env.verify_audit().valid


def test_verify_wrong_public_key_and_expected_head(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    report = env.verify_audit()
    assert report.valid
    other = generate_key_bundle(tmp_path / "other")
    wrong = verify_audit_files(env.audit.events_path, [other.audit_public_key])
    assert not wrong.valid
    bad_expected = verify_audit_files(
        env.audit.events_path, [env.audit.public_key_path], expected_head="abc"
    )
    assert not bad_expected.valid
    wrong_expected = verify_audit_files(
        env.audit.events_path, [env.audit.public_key_path], expected_head="0" * 64
    )
    assert not wrong_expected.valid
    good = verify_audit_files(
        env.audit.events_path, [env.audit.public_key_path], expected_head=report.head_hash
    )
    assert good.valid


def test_snapshot_rollback_requires_external_pin(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    _append_mint(env.audit, 2)
    events_snapshot = env.audit.events_path.read_bytes()
    head_snapshot = env.audit.head_path.read_bytes()
    _append_mint(env.audit, 3)
    current = env.verify_audit()
    assert current.valid and current.count == 3
    env.audit.events_path.write_bytes(events_snapshot)
    env.audit.head_path.write_bytes(head_snapshot)
    # A self-consistent old snapshot looks valid without an external pin.
    assert env.verify_audit().valid
    pinned = verify_audit_files(
        env.audit.events_path,
        [env.audit.public_key_path],
        expected_head=current.head_hash,
    )
    assert not pinned.valid
    assert "expected head" in " ".join(pinned.errors)


def test_expected_head_and_missing_files(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    report = verify_audit_files(env.audit.events_path, [env.audit.public_key_path])
    assert report.valid
    missing = verify_audit_files(tmp_path / "missing.jsonl", [env.audit.public_key_path])
    assert not missing.valid
    empty_keys = verify_audit_files(env.audit.events_path, [])
    assert not empty_keys.valid
    # zero events but a valid head is accepted
    head = json.loads(env.audit.head_path.read_text())
    assert head["count"] == 1


def test_verify_accepts_mapping_and_key_objects(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    public = load_public_key(env.audit.public_key_path)
    assert verify_audit_files(env.audit.events_path, {environ_kid(public): public}).valid
    assert verify_audit_files(env.audit.events_path, [public]).valid
    keys = load_verification_keys([env.audit.public_key_path])
    assert verify_audit_files(env.audit.events_path, keys).valid


def environ_kid(public: Any) -> str:
    return kid_from_public_key(public)


def test_append_validation_failures_do_not_write(tmp_path: Path, env) -> None:
    size_before = env.audit.events_path.stat().st_size
    bad_events = [
        {"event": "BOGUS", "verdict": "ALLOW"},
        {"event": "MINT", "verdict": "MAYBE"},
        {"event": "MINT", "verdict": "ALLOW", "jti": "bad"},
        {"event": "MINT", "verdict": "ALLOW", "lineage": ["tok_" + "a" * 32, "tok_" + "a" * 32]},
        {"event": "MINT", "verdict": "ALLOW", "target": {"bad": 1}},
        {"event": "MINT", "verdict": "ALLOW", "detail": "not-an-object"},
        {"event": "MINT", "verdict": "ALLOW", "scope": "x" * 200},
    ]
    for bad in bad_events:
        with pytest.raises(AuditWriteError):
            env.audit.append(**bad)  # type: ignore[arg-type]
    assert env.audit.events_path.stat().st_size == size_before
    assert env.audit.snapshot_head()["count"] == 0


def test_non_canonicalizable_detail_is_audit_write_error(env) -> None:
    size_before = env.audit.events_path.stat().st_size
    with pytest.raises(AuditWriteError, match="canonicalizable"):
        env.audit.append(event="MINT", verdict="ALLOW", detail={1: "bad-key"})
    assert env.audit.events_path.stat().st_size == size_before
    assert env.audit.snapshot_head()["count"] == 0


def test_head_write_failure_rolls_back(
    tmp_path: Path, env, monkeypatch: pytest.MonkeyPatch
) -> None:
    _append_mint(env.audit, 1)
    size_before = env.audit.events_path.stat().st_size
    head_before = env.audit.head_path.read_bytes()
    state_before = env.audit.snapshot_head()

    def fail_head(**_: Any) -> None:
        raise AuditWriteError("injected head failure")

    monkeypatch.setattr(env.audit, "_write_head_atomic", fail_head)
    with pytest.raises(AuditWriteError, match="injected"):
        _append_mint(env.audit, 2)
    assert env.audit.events_path.stat().st_size == size_before
    assert env.audit.head_path.read_bytes() == head_before
    assert env.audit.snapshot_head() == state_before
    assert env.verify_audit().valid


def test_fstat_failure_does_not_truncate_log(env, monkeypatch: pytest.MonkeyPatch) -> None:
    import agentiam.audit as audit_module

    _append_mint(env.audit, 1)
    before = env.audit.events_path.read_bytes()

    def fail_fstat(fd: int) -> Any:
        raise OSError("injected fstat failure")

    monkeypatch.setattr(audit_module.os, "fstat", fail_fstat)
    with pytest.raises(AuditWriteError, match="append"):
        _append_mint(env.audit, 2)
    monkeypatch.undo()
    assert env.audit.events_path.read_bytes() == before
    assert env.audit.snapshot_head()["count"] == 1


def test_unrecoverable_rollback_marks_writer_failed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    import agentiam.audit as audit_module

    _append_mint(env.audit, 1)

    def fail_head(**_: Any) -> None:
        raise AuditWriteError("injected head failure")

    def fail_truncate(fd: int, size: int) -> None:
        raise OSError("injected truncate failure")

    monkeypatch.setattr(env.audit, "_write_head_atomic", fail_head)
    monkeypatch.setattr(audit_module.os, "ftruncate", fail_truncate)
    with pytest.raises(AuditWriteError, match="injected head failure"):
        _append_mint(env.audit, 2)
    with pytest.raises(AuditWriteError, match="failed state"):
        _append_mint(env.audit, 3)


def test_append_write_failure_rolls_back(
    tmp_path: Path, env, monkeypatch: pytest.MonkeyPatch
) -> None:
    import agentiam.audit as audit_module

    _append_mint(env.audit, 1)
    size_before = env.audit.events_path.stat().st_size

    def fail_write(fd: int, data: bytes) -> None:
        # Write a partial prefix then fail, forcing the rollback path.
        import os

        os.write(fd, data[:10])
        raise OSError("injected write failure")

    monkeypatch.setattr(audit_module, "_write_all", fail_write)
    with pytest.raises(AuditWriteError, match="append"):
        _append_mint(env.audit, 2)
    monkeypatch.setattr(audit_module, "_write_all", audit_module._write_all)
    assert env.audit.events_path.stat().st_size == size_before
    assert env.verify_audit().valid


def test_writer_startup_refuses_tampered_chain(tmp_path: Path, env) -> None:
    _append_mint(env.audit, 1)
    _append_mint(env.audit, 2)
    raw = env.audit.events_path.read_text().replace('"index":1', '"index":9', 1)
    env.audit.events_path.write_text(raw)
    with pytest.raises(AuditIntegrityError, match="startup verification"):
        AuditWriter(
            env.audit.audit_dir,
            env.runtime.audit_key,
            verify_public_keys=env.runtime.keyring.public_keys,
            clock=env.clock,
        )


def test_writer_startup_refuses_missing_events_with_head(tmp_path: Path, clock) -> None:
    writer, _, key = _new_writer(tmp_path, clock)
    writer.events_path.unlink()
    with pytest.raises(AuditIntegrityError, match=r"events\.jsonl is missing"):
        AuditWriter(tmp_path / "audit", key, clock=clock)


def test_restart_resumes_sequence(tmp_path: Path, clock) -> None:
    writer, public_path, key = _new_writer(tmp_path, clock)
    _append_mint(writer, 1)
    _append_mint(writer, 2)
    writer2 = AuditWriter(tmp_path / "audit", key, clock=clock)
    third = _append_mint(writer2, 3)
    assert third["seq"] == 3
    report = verify_audit_files(writer2.events_path, [public_path])
    assert report.valid and report.count == 3


def test_audit_key_rotation_retains_old_events(tmp_path: Path, clock) -> None:
    first, first_public, first_key = _new_writer(tmp_path, clock)
    _append_mint(first, 1)
    new_key, _, new_public = _signing_key(tmp_path / "rotation")
    old_public = load_public_key(first_public)
    second = AuditWriter(
        tmp_path / "audit",
        new_key,
        verify_public_keys={first_key.kid: old_public},
        clock=clock,
    )
    _append_mint(second, 2)
    report = verify_audit_files(second.events_path, [first_public, new_public])
    assert report.valid, report.errors
    assert report.count == 2
    with_new_only = verify_audit_files(second.events_path, [new_public])
    assert not with_new_only.valid


def test_concurrent_appends_are_serialized(tmp_path: Path, clock) -> None:
    writer, public_path, _ = _new_writer(tmp_path, clock)

    def append(index: int) -> int:
        return int(_append_mint(writer, index)["seq"])

    with ThreadPoolExecutor(max_workers=8) as pool:
        sequences = list(pool.map(append, range(1, 33)))
    assert sorted(sequences) == list(range(1, 33))
    report = verify_audit_files(writer.events_path, [public_path])
    assert report.valid and report.count == 32


def test_head_publication_and_permissions(tmp_path: Path, clock) -> None:
    writer, _, _ = _new_writer(tmp_path, clock)
    _append_mint(writer, 1)
    head = json.loads(writer.head_path.read_text())
    assert head["count"] == 1 and head["seq"] == 1
    assert head["kid"] == writer.snapshot_head()["kid"]
    assert "signature" in head
    assert (writer.public_key_path.stat().st_mode & 0o777) == 0o644
    assert (writer.events_path.stat().st_mode & 0o777) == 0o640
    assert (writer.audit_dir.stat().st_mode & 0o777) == 0o700


def test_audit_dir_path_cannot_be_created_fails(tmp_path: Path, clock) -> None:
    key, _, _ = _signing_key(tmp_path)
    file_path = tmp_path / "not-a-dir"
    file_path.write_text("x")
    with pytest.raises(AuditWriteError):
        AuditWriter(file_path, key, clock=clock)


def test_verify_empty_log_without_head_is_invalid(tmp_path: Path, clock) -> None:
    writer, _, _ = _new_writer(tmp_path, clock)
    writer.head_path.unlink()
    report = verify_audit_files(writer.events_path, [writer.public_key_path])
    assert not report.valid
