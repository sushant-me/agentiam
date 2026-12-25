"""Pluggable secret-vault adapters used only at the network boundary."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Protocol, runtime_checkable

from .config import BrokerConfig, load_yaml_mapping, validate_secret_ref
from .errors import AgentIAMError, ConfigError, DenialCode

MAX_SECRET_BYTES = 16 * 1024
MAX_VAULT_FILE_BYTES = 1024 * 1024


class VaultError(AgentIAMError):
    """Raised when a secret cannot be retrieved; never includes secret material."""

    def __init__(self, message: str) -> None:
        super().__init__(DenialCode.VAULT_ERROR, message)


@runtime_checkable
class VaultAdapter(Protocol):
    def get_secret(self, ref: str) -> str:
        """Resolve one secret reference or raise VaultError."""


def _validate_ref(ref: str) -> str:
    try:
        return validate_secret_ref(ref)
    except ConfigError as exc:
        raise VaultError(f"invalid secret reference: {ref!r}") from exc


def _validate_secret_value(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise VaultError("secret is empty or not a string")
    raw = value.encode("utf-8", errors="strict")
    if len(raw) > MAX_SECRET_BYTES:
        raise VaultError("secret exceeds size limit")
    if "\x00" in value:
        raise VaultError("secret contains a NUL byte")
    return value


class EnvVault:
    """Read secrets from environment variables named by the reference."""

    def get_secret(self, ref: str) -> str:
        name = _validate_ref(ref)
        value = os.environ.get(name)
        if value is None or value == "":
            raise VaultError(f"secret reference {name!r} is not set")
        return _validate_secret_value(value)


class FileVault:
    """Read a 0600 JSON/YAML mapping of reference -> secret.

    The file is reloaded on every request so secret rotation does not require a
    broker restart. Loose permissions and malformed stores fail closed.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, object]:
        try:
            st = self.path.stat()
        except OSError as exc:
            raise VaultError(f"cannot stat vault file: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise VaultError("vault file is not a regular file")
        if st.st_size > MAX_VAULT_FILE_BYTES:
            raise VaultError("vault file exceeds size limit")
        if st.st_mode & 0o077:
            raise VaultError("vault file must not be group/world-accessible (mode 0600 required)")
        try:
            loaded = load_yaml_mapping(self.path, max_bytes=MAX_VAULT_FILE_BYTES)
        except ConfigError as exc:
            raise VaultError(f"invalid vault file: {exc}") from exc
        return loaded

    def get_secret(self, ref: str) -> str:
        name = _validate_ref(ref)
        mapping = self._load()
        if name not in mapping:
            raise VaultError(f"secret reference {name!r} not found")
        return _validate_secret_value(mapping[name])


def build_vault(config: BrokerConfig) -> VaultAdapter:
    if config.vault_adapter == "env":
        return EnvVault()
    if config.vault_adapter == "file":
        if config.vault_file is None:
            raise ConfigError("vault_file is required for the file vault adapter")
        return FileVault(config.vault_file)
    raise ConfigError(f"unsupported vault adapter: {config.vault_adapter!r}")
