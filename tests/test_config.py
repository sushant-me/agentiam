from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from agentiam.config import (
    is_loopback_host,
    load_broker_config,
    load_scopes,
    load_yaml_mapping,
    validate_scope_name,
)
from agentiam.errors import ConfigError


def _base_broker(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": 1,
        "trust_domain": "corp.local",
        "bind_host": "127.0.0.1",
        "bind_port": 8443,
        "max_ttl_seconds": 900,
        "default_ttl_seconds": 300,
        "max_delegation_depth": 5,
        "clock_skew_seconds": 5,
        "max_body_bytes": 16 * 1024 * 1024,
        "revocation_db": "./state/revocations.sqlite3",
        "audit_dir": "./audit",
        "active_signing_key": "./keys/signing_key.pem",
        "verify_public_keys": [],
        "audit_signing_key": "./keys/audit_signing_key.pem",
        "vault_adapter": "env",
        "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
        "scopes_file": "./scopes.yaml",
    }
    data.update(overrides)
    return data


def _write_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _binding(**overrides: Any) -> dict[str, Any]:
    binding: dict[str, Any] = {
        "upstream_origin": "https://api.github.com",
        "allowed_methods": ["GET"],
        "allowed_path_regex": "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls$",
        "vault_secret_ref": "GITHUB_READ_TOKEN",
        "inject_header": "Authorization",
        "inject_template": "Bearer {secret}",
    }
    binding.update(overrides)
    return binding


def _write_scopes(path: Path, scopes: dict[str, Any] | None = None) -> Path:
    data = {
        "version": 1,
        "scopes": scopes if scopes is not None else {"github:pr:read": _binding()},
    }
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def test_valid_broker_config_and_relative_paths(tmp_path: Path) -> None:
    config_path = _write_yaml(tmp_path / "broker.yaml", _base_broker(tmp_path))
    cfg = load_broker_config(config_path)
    assert cfg.version == 1
    assert cfg.trust_domain == "corp.local"
    assert cfg.bind_host == "127.0.0.1"
    assert cfg.bind_port == 8443
    assert cfg.max_ttl_seconds == 900
    assert cfg.default_ttl_seconds == 300
    assert cfg.max_delegation_depth == 5
    assert cfg.clock_skew_seconds == 5
    assert cfg.max_response_bytes == 16 * 1024 * 1024
    assert cfg.revocation_db == (tmp_path / "state" / "revocations.sqlite3").resolve()
    assert cfg.audit_dir == (tmp_path / "audit").resolve()
    assert cfg.active_signing_key == (tmp_path / "keys" / "signing_key.pem").resolve()
    assert cfg.scopes_file == (tmp_path / "scopes.yaml").resolve()
    assert cfg.vault_file is None
    assert cfg.admin_token_ref == "AGENTIAM_ADMIN_TOKEN"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("trust_domain", "Corp.Local"),
        ("trust_domain", "corp..local"),
        ("trust_domain", "corp.local/evil"),
        ("bind_port", 0),
        ("bind_port", 65536),
        ("bind_port", True),
        ("max_ttl_seconds", 0),
        ("max_ttl_seconds", 901),
        ("default_ttl_seconds", 0),
        ("default_ttl_seconds", 901),
        ("max_delegation_depth", -1),
        ("max_delegation_depth", 33),
        ("clock_skew_seconds", -1),
        ("clock_skew_seconds", 6),
        ("max_body_bytes", 0),
        ("max_body_bytes", 64 * 1024 * 1024 + 1),
        ("max_response_bytes", 0),
        ("upstream_timeout_seconds", 0),
        ("upstream_timeout_seconds", 301),
        ("active_kid", "bad"),
        ("active_kid", "k_123"),
        ("vault_adapter", "hashicorp_vault"),
        ("vault_adapter", "bogus"),
        ("vault_file", "./vault.json"),
        ("verify_public_keys", "not-a-list"),
        ("unknown_field", 1),
        ("version", 2),
        ("version", True),
        ("bind_host", "bad host"),
    ],
)
def test_invalid_broker_config_fields(tmp_path: Path, field: str, value: Any) -> None:
    data = _base_broker(tmp_path)
    if field == "vault_file":
        data["vault_adapter"] = "env"
    data[field] = value
    config_path = _write_yaml(tmp_path / "broker.yaml", data)
    with pytest.raises(ConfigError):
        load_broker_config(config_path)


def test_default_ttl_cannot_exceed_max(tmp_path: Path) -> None:
    data = _base_broker(tmp_path, max_ttl_seconds=100, default_ttl_seconds=101)
    with pytest.raises(ConfigError, match="default_ttl_seconds"):
        load_broker_config(_write_yaml(tmp_path / "broker.yaml", data))


def test_file_vault_requires_vault_file(tmp_path: Path) -> None:
    data = _base_broker(tmp_path, vault_adapter="file")
    with pytest.raises(ConfigError, match="vault_file is required"):
        load_broker_config(_write_yaml(tmp_path / "broker.yaml", data))
    data["vault_file"] = "./vault.json"
    cfg = load_broker_config(_write_yaml(tmp_path / "broker.yaml", data))
    assert cfg.vault_file == (tmp_path / "vault.json").resolve()


def test_missing_required_fields(tmp_path: Path) -> None:
    data = _base_broker(tmp_path)
    del data["active_signing_key"]
    with pytest.raises(ConfigError, match="active_signing_key"):
        load_broker_config(_write_yaml(tmp_path / "broker.yaml", data))
    data = _base_broker(tmp_path)
    del data["trust_domain"]
    with pytest.raises(ConfigError, match="trust_domain"):
        load_broker_config(_write_yaml(tmp_path / "broker.yaml", data))


def test_yaml_duplicate_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "dup.yaml"
    path.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate"):
        load_yaml_mapping(path)


def test_yaml_duplicate_nested_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "dup2.yaml"
    path.write_text("outer:\n  a: 1\n  a: 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate"):
        load_yaml_mapping(path)


def test_yaml_alias_rejected(tmp_path: Path) -> None:
    path = tmp_path / "alias.yaml"
    path.write_text("a: &x 1\nb: *x\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="alias"):
        load_yaml_mapping(path)


def test_yaml_non_mapping_and_non_string_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "list.yaml"
    path.write_text("- 1\n- 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="mapping"):
        load_yaml_mapping(path)
    path.write_text("1: a\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="keys must be strings"):
        load_yaml_mapping(path)


def test_yaml_bom_invalid_utf8_and_size(tmp_path: Path) -> None:
    path = tmp_path / "bom.yaml"
    path.write_bytes(b"\xef\xbb\xbfa: 1\n")
    with pytest.raises(ConfigError, match="BOM"):
        load_yaml_mapping(path)
    path.write_bytes(b"a: \xff\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_yaml_mapping(path)
    path.write_bytes(b"a: 1\n")
    with pytest.raises(ConfigError, match="limit"):
        load_yaml_mapping(path, max_bytes=2)
    with pytest.raises(ConfigError):
        load_yaml_mapping(tmp_path / "missing.yaml")


def test_scope_grammar() -> None:
    assert validate_scope_name("github:pr:read") == "github:pr:read"
    for bad in [
        "github:pr",
        "github:pr:read:write",
        "GitHub:pr:read",
        "github::read",
        "github:pr:*",
        "github:pr:read\n",
        "a" * 33 + ":pr:read",
        "github:pr:read/evil",
        "",
    ]:
        with pytest.raises(ConfigError):
            validate_scope_name(bad)


def test_valid_scopes_file(tmp_path: Path) -> None:
    path = _write_scopes(tmp_path / "scopes.yaml")
    scopes = load_scopes(path)
    assert list(scopes.scopes) == ["github:pr:read"]
    binding = scopes.scopes["github:pr:read"]
    assert binding.upstream_origin == "https://api.github.com"
    assert binding.scheme == "https"
    assert binding.host == "api.github.com"
    assert binding.port == 443
    assert binding.allowed_methods == ("GET",)
    assert binding.injected_header if False else binding.inject_header == "Authorization"
    assert binding.inject_template == "Bearer {secret}"


def test_loopback_http_origin_allowed(tmp_path: Path) -> None:
    path = _write_scopes(
        tmp_path / "scopes.yaml",
        {"github:pr:read": _binding(upstream_origin="http://127.0.0.1:9999")},
    )
    binding = load_scopes(path).scopes["github:pr:read"]
    assert binding.upstream_origin == "http://127.0.0.1:9999"
    assert binding.port == 9999
    for origin in ["http://localhost:8080", "http://[::1]:8080"]:
        path = _write_scopes(
            tmp_path / "scopes.yaml", {"github:pr:read": _binding(upstream_origin=origin)}
        )
        assert load_scopes(path).scopes["github:pr:read"].upstream_origin == origin


@pytest.mark.parametrize(
    "origin",
    [
        "http://api.github.com",
        "https://user:pass@api.github.com",
        "https://api.github.com/",
        "https://api.github.com/v1",
        "https://api.github.com?x=1",
        "https://api.github.com#frag",
        "ftp://api.github.com",
        "https://api..github.com",
        "https://-bad.example.com",
        "https://api.github.com:99999",
        "api.github.com",
        "",
        "https://api_example.com",
    ],
)
def test_unsafe_upstream_origins_rejected(tmp_path: Path, origin: str) -> None:
    data = {"version": 1, "scopes": {"github:pr:read": _binding(upstream_origin=origin)}}
    path = _write_scopes(tmp_path / "scopes.yaml", data["scopes"])
    if not isinstance(origin, str) or origin == "":
        pass
    with pytest.raises(ConfigError):
        load_scopes(path)


def test_scopes_file_unknown_fields_and_shape(tmp_path: Path) -> None:
    path = tmp_path / "scopes.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "scopes": {}, "extra": 1}))
    with pytest.raises(ConfigError, match="unknown"):
        load_scopes(path)
    path.write_text(yaml.safe_dump({"version": 1, "scopes": {}}))
    with pytest.raises(ConfigError, match="non-empty"):
        load_scopes(path)
    path.write_text(yaml.safe_dump({"version": 2, "scopes": {"github:pr:read": _binding()}}))
    with pytest.raises(ConfigError, match="version"):
        load_scopes(path)
    path.write_text(yaml.safe_dump({"version": 1, "scopes": {"bad": _binding()}}))
    with pytest.raises(ConfigError, match="invalid scope"):
        load_scopes(path)
    bad = _binding()
    bad["extra"] = True
    path.write_text(yaml.safe_dump({"version": 1, "scopes": {"github:pr:read": bad}}))
    with pytest.raises(ConfigError, match="unknown"):
        load_scopes(path)
    path.write_text(yaml.safe_dump({"version": 1, "scopes": {"github:pr:read": "nope"}}))
    with pytest.raises(ConfigError, match="mapping"):
        load_scopes(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("allowed_methods", []),
        ("allowed_methods", ["get"]),
        ("allowed_methods", ["GET", "GET"]),
        ("allowed_methods", ["CONNECT"]),
        ("allowed_methods", "GET"),
        ("allowed_path_regex", "/repos/.+"),
        ("allowed_path_regex", "^/repos/["),
        ("allowed_path_regex", ".*"),
        ("vault_secret_ref", "../secret"),
        ("vault_secret_ref", "has space"),
        ("inject_header", "Bad Header"),
        ("inject_header", "Host"),
        ("inject_header", "Connection"),
        ("inject_header", "X-AgentIAM-Token"),
        ("inject_template", "Bearer secret"),
        ("inject_template", "Bearer {secret} {secret}"),
        ("inject_template", "Bearer {secret}\nX-Leak: 1"),
        ("inject_template", "Bearer {secret} {other}"),
        ("upstream_origin", 123),
        ("allowed_path_regex", 123),
    ],
)
def test_invalid_scope_binding_fields(tmp_path: Path, field: str, value: Any) -> None:
    binding = _binding(**{field: value})
    path = _write_scopes(tmp_path / "scopes.yaml", {"github:pr:read": binding})
    with pytest.raises(ConfigError):
        load_scopes(path)


def test_missing_scope_binding_fields(tmp_path: Path) -> None:
    for required in [
        "upstream_origin",
        "allowed_methods",
        "allowed_path_regex",
        "vault_secret_ref",
        "inject_header",
        "inject_template",
    ]:
        binding = _binding()
        del binding[required]
        path = _write_scopes(tmp_path / "scopes.yaml", {"github:pr:read": binding})
        with pytest.raises(ConfigError, match="missing required"):
            load_scopes(path)


def test_origin_normalization_default_and_explicit_port(tmp_path: Path) -> None:
    path = _write_scopes(
        tmp_path / "scopes.yaml",
        {"github:pr:read": _binding(upstream_origin="https://api.github.com:443")},
    )
    binding = load_scopes(path).scopes["github:pr:read"]
    assert binding.upstream_origin == "https://api.github.com"
    assert binding.port == 443
    path = _write_scopes(
        tmp_path / "scopes.yaml",
        {"github:pr:read": _binding(upstream_origin="http://[::1]:8080")},
    )
    binding = load_scopes(path).scopes["github:pr:read"]
    assert binding.host == "::1"
    assert binding.upstream_origin == "http://[::1]:8080"


def test_is_loopback_host() -> None:
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.10.20.30")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert is_loopback_host("localhost")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("example.com")
    assert not is_loopback_host("127.0.0.1.evil.com")
