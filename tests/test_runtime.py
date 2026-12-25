from __future__ import annotations

import pytest

from agentiam.errors import ConfigError
from agentiam.runtime import build_broker_runtime
from agentiam.vault import VaultError


def test_startup_requires_admin_secret(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTIAM_ADMIN_TOKEN", raising=False)
    with pytest.raises((VaultError, ConfigError)):
        build_broker_runtime(env.config_path)


def test_startup_rejects_non_printable_admin_token(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTIAM_ADMIN_TOKEN", "bad\nadmin")
    with pytest.raises(ConfigError, match="printable ASCII"):
        build_broker_runtime(env.config_path)


def test_non_loopback_bind_requires_explicit_flag(env) -> None:
    with pytest.raises(ConfigError, match="allow-public-bind"):
        build_broker_runtime(env.config_path, host_override="0.0.0.0")
    runtime = build_broker_runtime(env.config_path, host_override="0.0.0.0", allow_public_bind=True)
    try:
        assert runtime.bind_host == "0.0.0.0"
        assert runtime.app is not None
    finally:
        runtime.close()


def test_port_override_is_recorded(env) -> None:
    runtime = build_broker_runtime(env.config_path, port_override=19999)
    try:
        assert runtime.bind_port == 19999
    finally:
        runtime.close()


def test_health_route_does_not_expose_state(env) -> None:
    routes = [getattr(route, "path", "") for route in env.app.routes]
    assert "/healthz" in routes
    assert all("token" not in route.lower() for route in routes)
