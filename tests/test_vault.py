from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from agentiam.errors import ConfigError, DenialCode
from agentiam.vault import (
    EnvVault,
    FileVault,
    VaultAdapter,
    VaultError,
    build_vault,
)


def test_env_vault_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTIAM_TEST_SECRET", "s3cr3t-value")
    vault = EnvVault()
    assert vault.get_secret("AGENTIAM_TEST_SECRET") == "s3cr3t-value"
    assert isinstance(vault, VaultAdapter)


def test_env_vault_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTIAM_MISSING_SECRET", raising=False)
    vault = EnvVault()
    with pytest.raises(VaultError) as exc:
        vault.get_secret("AGENTIAM_MISSING_SECRET")
    assert exc.value.code == DenialCode.VAULT_ERROR
    assert "AGENTIAM_MISSING_SECRET" in exc.value.message
    with pytest.raises(VaultError):
        vault.get_secret("../bad")
    with pytest.raises(VaultError):
        vault.get_secret("has space")
    monkeypatch.setenv("EMPTY_SECRET", "")
    with pytest.raises(VaultError, match="not set"):
        vault.get_secret("EMPTY_SECRET")
    monkeypatch.setenv("HUGE_SECRET", "x" * (16 * 1024 + 1))
    with pytest.raises(VaultError, match="size"):
        vault.get_secret("HUGE_SECRET")


def test_file_vault_json_and_reload(tmp_path: Path) -> None:
    path = tmp_path / "vault.json"
    path.write_text(json.dumps({"TOKEN": "one"}))
    path.chmod(0o600)
    vault = FileVault(path)
    assert vault.get_secret("TOKEN") == "one"
    path.write_text(json.dumps({"TOKEN": "two"}))
    assert vault.get_secret("TOKEN") == "two"
    with pytest.raises(VaultError, match="not found"):
        vault.get_secret("OTHER")


def test_file_vault_yaml(tmp_path: Path) -> None:
    path = tmp_path / "vault.yaml"
    path.write_text("TOKEN: yaml-secret\n")
    path.chmod(0o600)
    assert FileVault(path).get_secret("TOKEN") == "yaml-secret"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o666])
def test_file_vault_rejects_loose_permissions(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "vault.json"
    path.write_text('{"TOKEN":"x"}')
    path.chmod(mode)
    with pytest.raises(VaultError, match="group/world"):
        FileVault(path).get_secret("TOKEN")


def test_file_vault_rejects_bad_files(tmp_path: Path) -> None:
    with pytest.raises(VaultError, match="stat"):
        FileVault(tmp_path / "missing.json").get_secret("TOKEN")
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(VaultError, match="regular file"):
        FileVault(directory).get_secret("TOKEN")
    path = tmp_path / "vault.json"
    path.write_text("[1, 2]")
    path.chmod(0o600)
    with pytest.raises(VaultError, match="invalid vault"):
        FileVault(path).get_secret("TOKEN")
    path.write_text('{"TOKEN": 123}')
    with pytest.raises(VaultError, match="not a string"):
        FileVault(path).get_secret("TOKEN")
    path.write_text('{"TOKEN": "a", "TOKEN": "b"}')
    with pytest.raises(VaultError, match="invalid vault"):
        FileVault(path).get_secret("TOKEN")
    path.write_text('{"TOKEN": "x"}')
    path.chmod(0o600)
    with pytest.raises(VaultError):
        FileVault(path).get_secret("../TOKEN")


def test_file_vault_rejects_oversized_file(tmp_path: Path) -> None:
    path = tmp_path / "vault.json"
    path.write_text('{"TOKEN":"' + "x" * (1024 * 1024 + 1) + '"}')
    path.chmod(0o600)
    with pytest.raises(VaultError, match="size"):
        FileVault(path).get_secret("TOKEN")


def test_file_vault_error_does_not_echo_secret(tmp_path: Path) -> None:
    path = tmp_path / "vault.json"
    secret = "SUPER_SECRET_VALUE_123"
    path.write_text(json.dumps({"TOKEN": secret}))
    path.chmod(0o644)
    with pytest.raises(VaultError) as exc:
        FileVault(path).get_secret("TOKEN")
    assert secret not in str(exc.value)


def test_build_vault_adapter_selection(tmp_path: Path, env) -> None:
    assert isinstance(build_vault(env.runtime.config), EnvVault)
    # use dataclasses.replace to test file config without needing a new broker
    vault_file = tmp_path / "vault.json"
    vault_file.write_text('{"TOKEN":"x"}')
    vault_file.chmod(0o600)
    cfg = replace(env.runtime.config, vault_adapter="file", vault_file=vault_file)
    built = build_vault(cfg)
    assert isinstance(built, FileVault)
    with pytest.raises(ConfigError):
        build_vault(replace(env.runtime.config, vault_adapter="file", vault_file=None))
    with pytest.raises(ConfigError):
        build_vault(replace(env.runtime.config, vault_adapter="bogus"))
