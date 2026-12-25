"""Component wiring for the broker and operator CLI."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from starlette.applications import Starlette

from .audit import AuditWriter
from .config import (
    BrokerConfig,
    ScopesConfig,
    is_loopback_host,
    load_broker_config,
    load_scopes,
)
from .delegation import TokenService
from .errors import ConfigError
from .identity import (
    AuditSigningKey,
    KeyRing,
    audit_signing_key_from_config,
    keyring_from_config,
)
from .injector import create_app
from .revocation import RevocationStore
from .vault import VaultAdapter, build_vault


@dataclass
class ControlRuntime:
    config: BrokerConfig
    scopes: ScopesConfig
    keyring: KeyRing
    audit_key: AuditSigningKey
    revocations: RevocationStore
    audit: AuditWriter
    service: TokenService

    def close(self) -> None:
        self.revocations.close()


@dataclass
class BrokerRuntime(ControlRuntime):
    vault: VaultAdapter
    admin_token: str
    app: Starlette
    bind_host: str
    bind_port: int


def build_control_runtime(
    config_path: str | Path,
    *,
    clock: Callable[[], float] | None = None,
) -> ControlRuntime:
    """Load keys/config/store and construct the deterministic control plane."""

    config = load_broker_config(config_path)
    scopes = load_scopes(config.scopes_file)
    keyring = keyring_from_config(config)
    audit_key = audit_signing_key_from_config(config)
    clock_fn: Callable[[], float] = clock if clock is not None else time.time
    audit = AuditWriter(
        config.audit_dir,
        audit_key,
        verify_public_keys=keyring.public_keys,
        clock=clock_fn,
    )
    revocations = RevocationStore(
        config.revocation_db, clock_skew_seconds=config.clock_skew_seconds
    )
    try:
        service = TokenService(
            config=config,
            scopes=scopes,
            keyring=keyring,
            revocations=revocations,
            audit=audit,
            clock=clock_fn,
        )
    except Exception:
        revocations.close()
        raise
    return ControlRuntime(
        config=config,
        scopes=scopes,
        keyring=keyring,
        audit_key=audit_key,
        revocations=revocations,
        audit=audit,
        service=service,
    )


def build_broker_runtime(
    config_path: str | Path,
    *,
    allow_public_bind: bool = False,
    host_override: str | None = None,
    port_override: int | None = None,
    clock: Callable[[], float] | None = None,
    transport: Any | None = None,
) -> BrokerRuntime:
    """Load every component, enforce startup integrity, and build the ASGI app."""

    control = build_control_runtime(config_path, clock=clock)
    config = control.config
    bind_host = host_override if host_override is not None else config.bind_host
    bind_port = port_override if port_override is not None else config.bind_port
    if not allow_public_bind and not is_loopback_host(bind_host):
        control.close()
        raise ConfigError(
            f"refusing to bind non-loopback host {bind_host!r} without --allow-public-bind"
        )
    try:
        vault = build_vault(config)
        admin_token = vault.get_secret(config.admin_token_ref)
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in admin_token):
            raise ConfigError("admin token must be printable ASCII to be sent in a header")
        app = create_app(
            control.service,
            control.scopes,
            vault,
            admin_token=admin_token,
            transport=transport,
            clock=clock,
        )
    except Exception:
        control.close()
        raise
    return BrokerRuntime(
        config=config,
        scopes=control.scopes,
        keyring=control.keyring,
        audit_key=control.audit_key,
        revocations=control.revocations,
        audit=control.audit,
        service=control.service,
        vault=vault,
        admin_token=admin_token,
        app=app,
        bind_host=bind_host,
        bind_port=bind_port,
    )
