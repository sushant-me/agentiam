"""Strict configuration loading and cross-field validation.

Both YAML files are operator-trusted inputs, but the loader still rejects
ambiguous YAML (duplicate keys, anchors/aliases, non-string keys), unknown
fields, and unsafe upstream/injection settings so that a typo fails closed at
startup instead of weakening the proxy silently.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Hashable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from yaml.nodes import MappingNode

from .errors import ConfigError

MAX_CONFIG_BYTES = 1024 * 1024
TRUST_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
SCOPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}$")
SECRET_REF_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
KID_RE = re.compile(r"^k_[0-9a-f]{16}$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_FORBIDDEN_INJECT_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
        "x-agentiam-token",
        "x-agentiam-admin",
    }
)


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys, aliases, and anchors."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise ConfigError("YAML aliases are forbidden in configuration")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        if not isinstance(node, MappingNode):
            raise ConfigError("YAML mapping expected")
        mapping: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ConfigError("YAML mapping keys must be strings")
            if key in mapping:
                raise ConfigError(f"duplicate YAML key: {key!r}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_yaml_mapping(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> dict[str, Any]:
    """Load exactly one YAML mapping, rejecting BOM, invalid UTF-8 and aliases."""

    config_path = Path(path)
    try:
        raw = config_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read configuration {config_path}: {exc}") from exc
    if len(raw) > max_bytes:
        raise ConfigError(f"configuration exceeds {max_bytes} byte limit: {config_path}")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ConfigError(f"UTF-8 BOM is forbidden in configuration: {config_path}")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"configuration is not valid UTF-8: {config_path}") from exc
    try:
        loaded = yaml.load(text, Loader=_StrictLoader)
    except ConfigError:
        raise
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {config_path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError(f"configuration root must be a mapping: {config_path}")
    return loaded


def _reject_unknown(mapping: dict[str, Any], allowed: frozenset[str], *, where: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise ConfigError(f"unknown field(s) in {where}: {', '.join(unknown)}")


def _require_int(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise ConfigError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _require_str(value: Any, name: str, *, max_length: int = 1024) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{name} must be a non-empty string")
    if len(value) > max_length:
        raise ConfigError(f"{name} exceeds {max_length} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ConfigError(f"{name} contains control characters")
    return value


def validate_trust_domain(value: str) -> str:
    if not TRUST_DOMAIN_RE.fullmatch(value) or ".." in value:
        raise ConfigError(
            "trust_domain must be lowercase ASCII labels separated by single dots "
            "(max 253 characters)"
        )
    return value


def validate_scope_name(scope: str) -> str:
    if not SCOPE_RE.fullmatch(scope):
        raise ConfigError(
            f"invalid scope {scope!r}: expected <provider>:<resource>:<action> "
            "(lowercase segments, 1-32 chars each)"
        )
    return scope


def validate_secret_ref(ref: str) -> str:
    if not SECRET_REF_RE.fullmatch(ref) or ".." in ref:
        raise ConfigError(f"invalid vault secret reference {ref!r}")
    return ref


def _resolve(base_dir: Path, value: str, name: str) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve(strict=False)


@dataclass(frozen=True)
class BrokerConfig:
    version: int
    trust_domain: str
    bind_host: str
    bind_port: int
    max_ttl_seconds: int
    default_ttl_seconds: int
    max_delegation_depth: int
    clock_skew_seconds: int
    max_body_bytes: int
    revocation_db: Path
    audit_dir: Path
    active_signing_key: Path
    active_kid: str | None
    verify_public_keys: tuple[Path, ...]
    audit_signing_key: Path | None
    vault_adapter: str
    vault_file: Path | None
    admin_token_ref: str
    scopes_file: Path
    max_response_bytes: int
    upstream_timeout_seconds: int
    config_path: Path
    base_dir: Path


@dataclass(frozen=True)
class ScopeBinding:
    name: str
    upstream_origin: str
    scheme: str
    host: str
    port: int
    allowed_methods: tuple[str, ...]
    allowed_path_regex: str
    allowed_path_pattern: re.Pattern[str]
    vault_secret_ref: str
    inject_header: str
    inject_template: str


@dataclass(frozen=True)
class ScopesConfig:
    version: int
    scopes: dict[str, ScopeBinding]
    path: Path


def _validate_origin(origin: Any, scope_where: str) -> tuple[str, str, str, int]:
    value = _require_str(origin, f"{scope_where}.upstream_origin", max_length=512)
    if value.endswith("/") or "?" in value or "#" in value or "@" in value:
        raise ConfigError(
            f"{scope_where}.upstream_origin must be a bare origin without path/userinfo"
        )
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise ConfigError(f"{scope_where}.upstream_origin is invalid: {exc}") from exc
    if parsed.scheme not in ("http", "https"):
        raise ConfigError(f"{scope_where}.upstream_origin must use http or https")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigError(
            f"{scope_where}.upstream_origin must not include a path, query or fragment"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{scope_where}.upstream_origin must not include userinfo")
    host = parsed.hostname
    if host is None or not host:
        raise ConfigError(f"{scope_where}.upstream_origin is missing a host")
    host = host.lower()
    if any(ord(ch) > 0x7F for ch in host):
        raise ConfigError(f"{scope_where}.upstream_origin host must be ASCII")
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ConfigError(f"{scope_where}.upstream_origin has an invalid port") from exc
    if not 1 <= port <= 65535:
        raise ConfigError(f"{scope_where}.upstream_origin has an invalid port")
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            # Hostnames may resolve to any address; they must still use HTTPS.
            # Reject malformed label syntax to avoid parser differentials.
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
                raise ConfigError(f"{scope_where}.upstream_origin host is malformed") from None
            if ".." in host:
                raise ConfigError(f"{scope_where}.upstream_origin host is malformed") from None
    if parsed.scheme == "http" and not is_loopback:
        raise ConfigError(
            f"{scope_where}.upstream_origin must use https unless the host is loopback"
        )
    default_port = 443 if parsed.scheme == "https" else 80
    rendered_host = f"[{host}]" if ":" in host else host
    origin = f"{parsed.scheme}://{rendered_host}"
    if port != default_port:
        origin = f"{origin}:{port}"
    return origin, parsed.scheme, host, port


def _validate_methods(methods: Any, scope_where: str) -> tuple[str, ...]:
    if not isinstance(methods, list) or not methods:
        raise ConfigError(f"{scope_where}.allowed_methods must be a non-empty list")
    result: list[str] = []
    for method in methods:
        if not isinstance(method, str) or method != method.upper():
            raise ConfigError(f"{scope_where}.allowed_methods entries must be uppercase strings")
        if method not in _ALLOWED_METHODS:
            raise ConfigError(
                f"{scope_where}.allowed_methods contains unsupported method {method!r}"
            )
        if method in result:
            raise ConfigError(f"{scope_where}.allowed_methods contains duplicate {method!r}")
        result.append(method)
    return tuple(result)


def _validate_scope_binding(name: str, raw: Any) -> ScopeBinding:
    where = f"scopes.{name}"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    _reject_unknown(
        raw,
        frozenset(
            {
                "upstream_origin",
                "allowed_methods",
                "allowed_path_regex",
                "vault_secret_ref",
                "inject_header",
                "inject_template",
            }
        ),
        where=where,
    )
    for required in (
        "upstream_origin",
        "allowed_methods",
        "allowed_path_regex",
        "vault_secret_ref",
        "inject_header",
        "inject_template",
    ):
        if required not in raw:
            raise ConfigError(f"{where} is missing required field {required!r}")
    origin, scheme, host, port = _validate_origin(raw["upstream_origin"], where)
    methods = _validate_methods(raw["allowed_methods"], where)
    regex = _require_str(raw["allowed_path_regex"], f"{where}.allowed_path_regex", max_length=2048)
    if not (regex.startswith("^") and regex.endswith("$")):
        raise ConfigError(f"{where}.allowed_path_regex must be anchored with ^ and $")
    try:
        compiled = re.compile(regex)
    except re.error as exc:
        raise ConfigError(f"{where}.allowed_path_regex does not compile: {exc}") from exc
    secret_ref = validate_secret_ref(
        _require_str(raw["vault_secret_ref"], f"{where}.vault_secret_ref", max_length=128)
    )
    header = _require_str(raw["inject_header"], f"{where}.inject_header", max_length=128)
    if not HEADER_NAME_RE.fullmatch(header):
        raise ConfigError(f"{where}.inject_header is not a valid HTTP header name")
    if header.lower() in _FORBIDDEN_INJECT_HEADERS:
        raise ConfigError(f"{where}.inject_header may not be {header!r}")
    template = _require_str(raw["inject_template"], f"{where}.inject_template", max_length=512)
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in template):
        raise ConfigError(f"{where}.inject_template must be printable ASCII")
    placeholder_count = template.count("{secret}")
    brace_count = template.count("{") + template.count("}")
    if placeholder_count != 1 or brace_count != 2:
        raise ConfigError(
            f"{where}.inject_template must contain exactly one {{secret}} placeholder"
        )
    return ScopeBinding(
        name=name,
        upstream_origin=origin,
        scheme=scheme,
        host=host,
        port=port,
        allowed_methods=methods,
        allowed_path_regex=regex,
        allowed_path_pattern=compiled,
        vault_secret_ref=secret_ref,
        inject_header=header,
        inject_template=template,
    )


def load_scopes(path: str | Path) -> ScopesConfig:
    scopes_path = Path(path)
    raw = load_yaml_mapping(scopes_path)
    _reject_unknown(raw, frozenset({"version", "scopes"}), where=f"scopes config {scopes_path}")
    if type(raw.get("version")) is not int or raw.get("version") != 1:
        raise ConfigError("scopes config version must be 1")
    scopes_raw = raw.get("scopes")
    if not isinstance(scopes_raw, dict) or not scopes_raw:
        raise ConfigError("scopes config must contain a non-empty 'scopes' mapping")
    bindings: dict[str, ScopeBinding] = {}
    for name, binding in scopes_raw.items():
        if not isinstance(name, str):
            raise ConfigError("scope names must be strings")
        validate_scope_name(name)
        bindings[name] = _validate_scope_binding(name, binding)
    return ScopesConfig(version=1, scopes=bindings, path=scopes_path.resolve(strict=False))


def load_broker_config(path: str | Path) -> BrokerConfig:
    config_path = Path(path).resolve(strict=False)
    base_dir = config_path.parent
    raw = load_yaml_mapping(config_path)
    allowed = frozenset(
        {
            "version",
            "trust_domain",
            "bind_host",
            "bind_port",
            "max_ttl_seconds",
            "default_ttl_seconds",
            "max_delegation_depth",
            "clock_skew_seconds",
            "max_body_bytes",
            "revocation_db",
            "audit_dir",
            "active_signing_key",
            "active_kid",
            "verify_public_keys",
            "audit_signing_key",
            "vault_adapter",
            "vault_file",
            "admin_token_ref",
            "scopes_file",
            "max_response_bytes",
            "upstream_timeout_seconds",
        }
    )
    _reject_unknown(raw, allowed, where=f"broker config {config_path}")
    if type(raw.get("version")) is not int or raw.get("version") != 1:
        raise ConfigError("broker config version must be 1")
    if "trust_domain" not in raw:
        raise ConfigError("broker config is missing trust_domain")
    trust_domain = validate_trust_domain(
        _require_str(raw["trust_domain"], "trust_domain", max_length=253)
    )
    bind_host = _require_str(raw.get("bind_host", "127.0.0.1"), "bind_host", max_length=253)
    if any(ch.isspace() for ch in bind_host):
        raise ConfigError("bind_host must not contain whitespace")
    bind_port = _require_int(raw.get("bind_port", 8443), "bind_port", minimum=1, maximum=65535)
    max_ttl = _require_int(
        raw.get("max_ttl_seconds", 900), "max_ttl_seconds", minimum=1, maximum=900
    )
    default_ttl = _require_int(
        raw.get("default_ttl_seconds", 300),
        "default_ttl_seconds",
        minimum=1,
        maximum=max_ttl,
    )
    max_depth = _require_int(
        raw.get("max_delegation_depth", 5), "max_delegation_depth", minimum=0, maximum=32
    )
    clock_skew = _require_int(
        raw.get("clock_skew_seconds", 5), "clock_skew_seconds", minimum=0, maximum=5
    )
    max_body = _require_int(
        raw.get("max_body_bytes", 16 * 1024 * 1024),
        "max_body_bytes",
        minimum=1,
        maximum=64 * 1024 * 1024,
    )
    max_response = _require_int(
        raw.get("max_response_bytes", max_body),
        "max_response_bytes",
        minimum=1,
        maximum=64 * 1024 * 1024,
    )
    upstream_timeout = _require_int(
        raw.get("upstream_timeout_seconds", 30),
        "upstream_timeout_seconds",
        minimum=1,
        maximum=300,
    )
    if "active_signing_key" not in raw:
        raise ConfigError("broker config is missing active_signing_key")
    active_key = _resolve(
        base_dir,
        _require_str(raw["active_signing_key"], "active_signing_key"),
        "active_signing_key",
    )
    active_kid = raw.get("active_kid")
    if active_kid is not None and (
        not isinstance(active_kid, str) or not KID_RE.fullmatch(active_kid)
    ):
        raise ConfigError("active_kid must be null or a kid of the form k_<16 lowercase hex>")
    verify_keys_raw = raw.get("verify_public_keys", [])
    if not isinstance(verify_keys_raw, list):
        raise ConfigError("verify_public_keys must be a list of public-key paths")
    verify_keys: list[Path] = []
    for index, item in enumerate(verify_keys_raw):
        verify_keys.append(
            _resolve(
                base_dir,
                _require_str(item, f"verify_public_keys[{index}]"),
                f"verify_public_keys[{index}]",
            )
        )
    audit_key_raw = raw.get("audit_signing_key")
    audit_key: Path | None = None
    if audit_key_raw is not None:
        audit_key = _resolve(
            base_dir, _require_str(audit_key_raw, "audit_signing_key"), "audit_signing_key"
        )
    vault_adapter = raw.get("vault_adapter", "env")
    if vault_adapter not in ("env", "file"):
        if vault_adapter == "hashicorp_vault":
            raise ConfigError(
                "vault_adapter 'hashicorp_vault' is not bundled; use 'env' or 'file' "
                "or supply a custom VaultAdapter in embedding code"
            )
        raise ConfigError("vault_adapter must be 'env' or 'file'")
    vault_file_raw = raw.get("vault_file")
    vault_file: Path | None = None
    if vault_adapter == "file":
        if vault_file_raw is None:
            raise ConfigError("vault_file is required when vault_adapter is 'file'")
        vault_file = _resolve(base_dir, _require_str(vault_file_raw, "vault_file"), "vault_file")
    elif vault_file_raw is not None:
        raise ConfigError("vault_file must not be set when vault_adapter is 'env'")
    admin_token_ref = validate_secret_ref(
        _require_str(
            raw.get("admin_token_ref", "AGENTIAM_ADMIN_TOKEN"), "admin_token_ref", max_length=128
        )
    )
    revocation_db = _resolve(
        base_dir,
        _require_str(raw.get("revocation_db", "./state/revocations.sqlite3"), "revocation_db"),
        "revocation_db",
    )
    audit_dir = _resolve(
        base_dir, _require_str(raw.get("audit_dir", "./audit"), "audit_dir"), "audit_dir"
    )
    scopes_file = _resolve(
        base_dir,
        _require_str(raw.get("scopes_file", "./scopes.yaml"), "scopes_file"),
        "scopes_file",
    )
    return BrokerConfig(
        version=1,
        trust_domain=trust_domain,
        bind_host=bind_host,
        bind_port=bind_port,
        max_ttl_seconds=max_ttl,
        default_ttl_seconds=default_ttl,
        max_delegation_depth=max_depth,
        clock_skew_seconds=clock_skew,
        max_body_bytes=max_body,
        revocation_db=revocation_db,
        audit_dir=audit_dir,
        active_signing_key=active_key,
        active_kid=active_kid,
        verify_public_keys=tuple(verify_keys),
        audit_signing_key=audit_key,
        vault_adapter=vault_adapter,
        vault_file=vault_file,
        admin_token_ref=admin_token_ref,
        scopes_file=scopes_file,
        max_response_bytes=max_response,
        upstream_timeout_seconds=upstream_timeout,
        config_path=config_path,
        base_dir=base_dir,
    )


def is_loopback_host(host: str) -> bool:
    """Return True for localhost, loopback IPs, and IPv4-mapped loopback."""

    if host == "localhost":
        return True
    candidate = host.strip("[]")
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False
