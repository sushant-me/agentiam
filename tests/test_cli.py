from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from agentiam.cli import main
from agentiam.runtime import build_control_runtime
from tests.conftest import (
    ADMIN_TOKEN,
    CHILD_SUB,
    LOCK_HASH,
    MODEL_ID,
    OWNER,
    PROMPT_HASH,
    PROMPT_HASH_CHILD,
    ROOT_SUB,
    make_mcp_lock,
)


def _json_stdout(capsys: pytest.CaptureFixture[str]) -> dict:
    captured = capsys.readouterr()
    return json.loads(captured.out)


def test_keygen_cli(tmp_path: Path, capsys) -> None:
    out_dir = tmp_path / "keys"
    assert main(["keygen", "--out", str(out_dir)]) == 0
    payload = _json_stdout(capsys)
    assert Path(payload["private_key"]).exists()
    assert Path(payload["public_key"]).exists()
    assert Path(payload["audit_private_key"]).exists()
    assert payload["kid"].startswith("k_")
    assert stat.S_IMODE(Path(payload["private_key"]).stat().st_mode) == 0o600
    # A second keygen without --overwrite is denied.
    assert main(["keygen", "--out", str(out_dir)]) == 1
    captured = capsys.readouterr()
    assert "DENY: config_error" in captured.err
    assert main(["keygen", "--out", str(out_dir), "--overwrite"]) == 0
    _json_stdout(capsys)


def test_cli_mint_and_verify(env, capsys) -> None:
    env.runtime.close()
    out_file = env.config_path.parent / "root-token.json"
    rc = main(
        [
            "mint",
            "--config",
            str(env.config_path),
            "--sub",
            ROOT_SUB,
            "--owner",
            OWNER,
            "--model-id",
            MODEL_ID,
            "--system-prompt-sha256",
            PROMPT_HASH,
            "--mcp-lock-sha256",
            LOCK_HASH,
            "--scope",
            "github:pr:read",
            "--scope",
            "github:comment:write",
            "--constraint",
            "max_requests=5",
            "--ttl-seconds",
            "120",
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    payload = _json_stdout(capsys)
    assert payload["depth"] == 0
    assert payload["scopes"] == ["github:comment:write", "github:pr:read"]
    assert payload["constraints"] == {"max_requests": 5}
    assert payload["exp"] - payload["iat"] == 120
    assert out_file.exists()
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert json.loads(out_file.read_text()) == payload
    fresh = build_control_runtime(env.config_path)
    try:
        verified = fresh.service.verify(payload["token"])
        assert verified.jti == payload["jti"]
    finally:
        fresh.close()


def test_doctor_reports_healthy_startup(env, capsys) -> None:
    env.runtime.close()
    assert main(["doctor", "--config", str(env.config_path)]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] == "ok"
    assert payload["trust_domain"] == "corp.local"
    assert payload["scopes"] == len(env.runtime.scopes.scopes)
    assert payload["active_kid"].startswith("k_")
    assert payload["audit_kid"].startswith("k_")
    assert payload["admin_secret_resolved"] is True
    assert ADMIN_TOKEN not in captured.out
    assert ADMIN_TOKEN not in captured.err


def test_doctor_rejects_non_loopback_bind_without_flag(env, capsys) -> None:
    env.runtime.close()
    assert main(["doctor", "--config", str(env.config_path), "--host", "0.0.0.0"]) == 1
    captured = capsys.readouterr()
    assert "DENY: config_error" in captured.err and "allow-public-bind" in captured.err
    assert (
        main(
            [
                "doctor",
                "--config",
                str(env.config_path),
                "--host",
                "0.0.0.0",
                "--allow-public-bind",
            ]
        )
        == 0
    )
    payload = _json_stdout(capsys)
    assert payload["bind"] == "0.0.0.0:18443"


def test_doctor_detects_tampered_audit(env, capsys) -> None:
    assert env.mint()
    env.runtime.close()
    raw = env.audit.events_path.read_text().replace('"owner"', '"other"', 1)
    env.audit.events_path.write_text(raw)
    assert main(["doctor", "--config", str(env.config_path)]) == 1
    captured = capsys.readouterr()
    assert "DENY:" in captured.err


def test_cli_mint_with_mcp_lock_file(tmp_path: Path, env, capsys) -> None:
    env.runtime.close()
    lock_path = make_mcp_lock(tmp_path / "mcp-lock.json")
    rc = main(
        [
            "mint",
            "--config",
            str(env.config_path),
            "--sub",
            ROOT_SUB,
            "--owner",
            OWNER,
            "--model-id",
            MODEL_ID,
            "--system-prompt-sha256",
            PROMPT_HASH,
            "--mcp-lock",
            str(lock_path),
            "--scope",
            "github:pr:read",
        ]
    )
    assert rc == 0
    payload = _json_stdout(capsys)
    from agentiam.identity import sha256_file

    assert payload["mcp_lock_sha256"] == sha256_file(lock_path)


def test_cli_delegate_revoke_and_audit_verification(env, capsys) -> None:
    env.runtime.close()
    root_file = env.config_path.parent / "root-cli.json"
    assert (
        main(
            [
                "mint",
                "--config",
                str(env.config_path),
                "--sub",
                ROOT_SUB,
                "--owner",
                OWNER,
                "--model-id",
                MODEL_ID,
                "--system-prompt-sha256",
                PROMPT_HASH,
                "--mcp-lock-sha256",
                LOCK_HASH,
                "--scope",
                "github:pr:read",
                "--scope",
                "github:comment:write",
                "--constraint",
                "max_requests=5",
                "--out",
                str(root_file),
            ]
        )
        == 0
    )
    root = _json_stdout(capsys)
    child_file = env.config_path.parent / "child-cli.json"
    assert (
        main(
            [
                "delegate",
                "--config",
                str(env.config_path),
                "--parent-token-file",
                str(root_file),
                "--sub",
                CHILD_SUB,
                "--model-id",
                "child-cli-model",
                "--system-prompt-sha256",
                PROMPT_HASH_CHILD,
                "--scope",
                "github:pr:read",
                "--constraint",
                "max_requests=2",
                "--out",
                str(child_file),
            ]
        )
        == 0
    )
    child = _json_stdout(capsys)
    assert child["depth"] == 1
    assert child["parent_jti"] == root["jti"]
    assert child["lineage"] == [root["jti"], child["jti"]]
    assert child["constraints"] == {"max_requests": 2}
    assert Path(child_file).stat().st_mode & 0o777 == 0o600
    # Revoke the root and confirm the child is denied after restart.
    assert main(["revoke", "--config", str(env.config_path), root["jti"]]) == 0
    revoked = _json_stdout(capsys)
    assert revoked["revoked"] is True and revoked["jti"] == root["jti"]
    fresh = build_control_runtime(env.config_path)
    try:
        with pytest.raises(Exception) as exc:
            fresh.service.verify(child["token"])
        assert exc.value.code.value == "lineage_revoked"
    finally:
        fresh.close()
    assert (
        main(
            [
                "verify-audit",
                str(env.audit.events_path),
                "--public-key",
                str(env.audit.public_key_path),
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert captured.out.startswith("VALID:") and "head=" in captured.out


def test_cli_verify_audit_json_and_failure(env, capsys) -> None:
    token = env.mint()
    report_cmd = [
        "verify-audit",
        str(env.audit.events_path),
        "--public-key",
        str(env.audit.public_key_path),
        "--json",
    ]
    assert main(report_cmd) == 0
    report = _json_stdout(capsys)
    assert report["valid"] is True and report["count"] == 1
    # Wrong external head must fail.
    assert (
        main(
            [
                "verify-audit",
                str(env.audit.events_path),
                "--public-key",
                str(env.audit.public_key_path),
                "--expected-head",
                "0" * 64,
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "INVALID:" in captured.err
    # Tampered log fails and returns nonzero.
    raw = env.audit.events_path.read_text().replace('"scopes"', '"other"', 1)
    env.audit.events_path.write_text(raw)
    assert main(report_cmd) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["valid"] is False
    assert token.jti


def test_cli_mint_errors(env, capsys) -> None:
    env.runtime.close()
    base = [
        "mint",
        "--config",
        str(env.config_path),
        "--sub",
        ROOT_SUB,
        "--owner",
        OWNER,
        "--model-id",
        MODEL_ID,
        "--system-prompt-sha256",
        PROMPT_HASH,
        "--mcp-lock-sha256",
        LOCK_HASH,
        "--scope",
        "github:pr:read",
    ]
    assert main([*base, "--ttl-seconds", "9999"]) == 1
    captured = capsys.readouterr()
    assert "DENY: malformed_request" in captured.err
    assert main([*base, "--constraint", "bad=constraint"]) == 1
    assert "DENY: config_error" in capsys.readouterr().err
    assert main([*base, "--constraint", "max_requests=abc"]) == 1
    assert "DENY: config_error" in capsys.readouterr().err


def test_cli_delegate_lock_mismatch(env, capsys) -> None:
    env.runtime.close()
    root_file = env.config_path.parent / "root-lock.json"
    assert (
        main(
            [
                "mint",
                "--config",
                str(env.config_path),
                "--sub",
                ROOT_SUB,
                "--owner",
                OWNER,
                "--model-id",
                MODEL_ID,
                "--system-prompt-sha256",
                PROMPT_HASH,
                "--mcp-lock-sha256",
                LOCK_HASH,
                "--scope",
                "github:pr:read",
                "--out",
                str(root_file),
            ]
        )
        == 0
    )
    capsys.readouterr()
    rc = main(
        [
            "delegate",
            "--config",
            str(env.config_path),
            "--parent-token-file",
            str(root_file),
            "--sub",
            CHILD_SUB,
            "--model-id",
            "child-lock-model",
            "--system-prompt-sha256",
            PROMPT_HASH_CHILD,
            "--scope",
            "github:pr:read",
            "--mcp-lock-sha256",
            "f" * 64,
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "DENY: workload_mismatch" in captured.err


def test_cli_parent_token_raw_wire_file(env, capsys) -> None:
    root = env.mint()
    env.runtime.close()
    raw_file = env.config_path.parent / "parent.wire"
    raw_file.write_text(root.to_wire() + "\n")
    rc = main(
        [
            "delegate",
            "--config",
            str(env.config_path),
            "--parent-token-file",
            str(raw_file),
            "--sub",
            CHILD_SUB,
            "--model-id",
            "child-raw-model",
            "--system-prompt-sha256",
            PROMPT_HASH_CHILD,
            "--scope",
            "github:pr:read",
        ]
    )
    # env service minted the root after env.runtime.close? No, before close.
    assert rc == 0
    payload = _json_stdout(capsys)
    assert payload["parent_jti"] == root.jti


def test_cli_serve_refuses_public_bind(env, capsys) -> None:
    assert main(["serve", "--config", str(env.config_path), "--host", "0.0.0.0"]) == 1
    captured = capsys.readouterr()
    assert "allow-public-bind" in captured.err


def test_cli_missing_config(capsys) -> None:
    assert main(["revoke", "--config", "/nonexistent/broker.yaml", "tok_x"]) == 1
    assert "DENY: config_error" in capsys.readouterr().err
