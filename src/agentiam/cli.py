"""Operator CLI: keygen, doctor, serve, mint, delegate, revoke, and verify-audit."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .audit import verify_audit_files
from .delegation import Token
from .errors import AgentIAMError, ConfigError
from .identity import (
    generate_key_bundle,
    sha256_file,
    validate_sha256_hex,
    verify_mcp_lock_file,
)
from .runtime import build_broker_runtime, build_control_runtime
from .strict_json import StrictJSONError, parse_json_strict


def _emit(payload: object) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp_path: Path | None = None
    try:
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temp_path = Path(name)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _token_payload(token: Token) -> dict[str, Any]:
    return {
        "token": token.to_wire(),
        "jti": token.jti,
        "kid": token.kid,
        "parent_jti": token.parent_jti,
        "lineage": list(token.lineage),
        "depth": token.depth,
        "sub": token.sub,
        "owner": token.owner,
        "workload_sha256": token.workload_sha256,
        "mcp_lock_sha256": token.mcp_lock_sha256,
        "scopes": list(token.scopes),
        "constraints": dict(token.constraints),
        "iat": token.iat,
        "exp": token.exp,
    }


def _output_token(token: Token, out: str | None) -> int:
    payload = _token_payload(token)
    if out:
        data = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        _atomic_write(Path(out), data, mode=0o600)
    _emit(payload)
    return 0


def _constraint_map(items: Sequence[str] | None) -> dict[str, str | int] | None:
    if items is None:
        return None
    result: dict[str, str | int] = {}
    for item in items:
        if "=" not in item:
            raise ConfigError("constraint must have the form key=value")
        key, value = item.split("=", 1)
        if key in result:
            raise ConfigError(f"duplicate constraint key {key!r}")
        if key == "max_requests":
            if not value.isdigit():
                raise ConfigError("max_requests constraint must be a positive integer")
            result[key] = int(value)
        elif key == "repo":
            if not value:
                raise ConfigError("repo constraint must not be empty")
            result[key] = value
        else:
            raise ConfigError(f"unsupported constraint key {key!r}")
    return result


def _prompt_sha256(args: argparse.Namespace) -> str:
    if args.system_prompt_file is not None:
        return sha256_file(args.system_prompt_file)
    value = args.system_prompt_sha256
    try:
        return validate_sha256_hex(value, name="system_prompt_sha256")
    except ConfigError as exc:
        raise ConfigError(str(exc)) from exc


def _lock_sha256(args: argparse.Namespace) -> str:
    if args.mcp_lock is not None:
        return verify_mcp_lock_file(args.mcp_lock).file_sha256
    return validate_sha256_hex(args.mcp_lock_sha256, name="mcp_lock_sha256")


def _optional_lock_sha256(args: argparse.Namespace) -> str | None:
    if getattr(args, "mcp_lock", None) is None and getattr(args, "mcp_lock_sha256", None) is None:
        return None
    return _lock_sha256(args)


def _read_parent_token(args: argparse.Namespace) -> str:
    inline = args.parent_token
    if inline is not None:
        if not isinstance(inline, str):
            raise ConfigError("parent token must be a string")
        return inline
    path = Path(args.parent_token_file)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read parent token file: {exc}") from exc
    if len(raw) > 256 * 1024:
        raise ConfigError("parent token file is too large")
    try:
        text = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ConfigError("parent token file is not valid UTF-8") from exc
    if not text:
        raise ConfigError("parent token file is empty")
    if text.startswith("{"):
        try:
            parsed = parse_json_strict(text)
        except StrictJSONError as exc:
            raise ConfigError(f"invalid token envelope JSON: {exc}") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("token"), str):
            raise ConfigError("token envelope must contain a string 'token' field")
        return str(parsed["token"])
    return text


def _add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", required=True, help="path to broker.yaml")


def _cmd_keygen(args: argparse.Namespace) -> int:
    result = generate_key_bundle(args.out, overwrite=args.overwrite)
    _emit(
        {
            "private_key": str(result.private_key),
            "public_key": str(result.public_key),
            "kid": result.kid,
            "audit_private_key": str(result.audit_private_key),
            "audit_public_key": str(result.audit_public_key),
            "audit_kid": result.audit_kid,
        }
    )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    runtime = build_broker_runtime(
        args.config,
        allow_public_bind=args.allow_public_bind,
        host_override=args.host,
        port_override=args.port,
    )
    import uvicorn

    try:
        uvicorn.run(
            runtime.app,
            host=runtime.bind_host,
            port=runtime.bind_port,
            log_level="warning",
            access_log=False,
            server_header=False,
            date_header=False,
        )
    finally:
        runtime.close()
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    """Validate every startup prerequisite without binding a network socket."""
    runtime = build_broker_runtime(
        args.config,
        allow_public_bind=args.allow_public_bind,
        host_override=args.host,
        port_override=args.port,
    )
    try:
        head = runtime.audit.snapshot_head()
        _emit(
            {
                "status": "ok",
                "version": __version__,
                "trust_domain": runtime.config.trust_domain,
                "bind": f"{runtime.bind_host}:{runtime.bind_port}",
                "scopes": len(runtime.scopes.scopes),
                "active_kid": runtime.keyring.active_kid,
                "audit_kid": runtime.audit_key.kid,
                "audit_events": head["count"],
                "audit_head": head["head_hash"],
                "revocation_db": str(runtime.config.revocation_db),
                "audit_dir": str(runtime.config.audit_dir),
                "vault_adapter": runtime.config.vault_adapter,
                "admin_secret_resolved": True,
            }
        )
        return 0
    finally:
        runtime.close()


def _cmd_mint(args: argparse.Namespace) -> int:
    runtime = build_control_runtime(args.config)
    try:
        token = runtime.service.mint_root(
            sub=args.sub,
            owner=args.owner,
            model_id=args.model_id,
            system_prompt_sha256=_prompt_sha256(args),
            mcp_lock_sha256=_lock_sha256(args),
            scopes=args.scope,
            constraints=_constraint_map(args.constraint),
            ttl_seconds=args.ttl_seconds,
        )
        return _output_token(token, args.out)
    finally:
        runtime.close()


def _cmd_delegate(args: argparse.Namespace) -> int:
    runtime = build_control_runtime(args.config)
    try:
        token = runtime.service.delegate(
            _read_parent_token(args),
            sub=args.sub,
            model_id=args.model_id,
            system_prompt_sha256=_prompt_sha256(args),
            scopes=args.scope,
            constraints=_constraint_map(args.constraint),
            ttl_seconds=args.ttl_seconds,
            owner=args.owner,
            mcp_lock_sha256=_optional_lock_sha256(args),
        )
        return _output_token(token, args.out)
    finally:
        runtime.close()


def _cmd_revoke(args: argparse.Namespace) -> int:
    runtime = build_control_runtime(args.config)
    try:
        actor = args.actor or os.environ.get("USER") or "operator"
        result = runtime.service.revoke(args.jti, reason=args.reason, actor=actor)
        _emit(result)
        return 0
    finally:
        runtime.close()


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    report = verify_audit_files(
        args.events,
        list(args.public_key),
        head_path=args.head,
        expected_head=args.expected_head,
    )
    if args.json:
        _emit(report.to_dict())
    elif report.valid:
        sys.stdout.write(f"VALID: {report.count} event(s), head={report.head_hash}\n")
    else:
        sys.stderr.write("INVALID: " + "; ".join(report.errors) + "\n")
    return 0 if report.valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentiam",
        description="Deterministic cryptographic workload identity and ZSP broker for AI agents",
    )
    parser.add_argument("--version", action="version", version=f"agentiam {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate token and audit Ed25519 keypairs")
    keygen.add_argument("--out", required=True, help="key directory")
    keygen.add_argument("--overwrite", action="store_true", help="replace existing key files")
    keygen.set_defaults(func=_cmd_keygen)

    serve = sub.add_parser("serve", help="run the broker and ZSP injector proxy")
    _add_config(serve)
    serve.add_argument("--host", help="override bind_host from config")
    serve.add_argument("--port", type=int, help="override bind_port from config")
    serve.add_argument(
        "--allow-public-bind",
        action="store_true",
        help="explicit permission for a non-loopback bind (use behind mTLS proxy)",
    )
    serve.set_defaults(func=_cmd_serve)

    doctor = sub.add_parser(
        "doctor",
        help="validate config, keys, audit, state and vault without binding a socket",
    )
    _add_config(doctor)
    doctor.add_argument("--host", help="override bind_host from config")
    doctor.add_argument("--port", type=int, help="override bind_port from config")
    doctor.add_argument(
        "--allow-public-bind",
        action="store_true",
        help="accept a non-loopback bind during the preflight (does not bind)",
    )
    doctor.set_defaults(func=_cmd_doctor)

    for name, func in (("mint", _cmd_mint), ("delegate", _cmd_delegate)):
        cmd = sub.add_parser(name, help=f"{name} a workload token")
        _add_config(cmd)
        if name == "delegate":
            cmd.add_argument("--parent-token", help="parent token wire string")
            cmd.add_argument(
                "--parent-token-file", help="file containing a token wire string or JSON envelope"
            )
        cmd.add_argument("--sub", required=True, help="SPIFFE subject")
        if name == "mint":
            cmd.add_argument("--owner", required=True, help="human sponsor email")
        else:
            cmd.add_argument("--owner", help="must equal parent owner (for invariant tests)")
        cmd.add_argument("--model-id", required=True, help="model identifier")
        prompt = cmd.add_mutually_exclusive_group(required=True)
        prompt.add_argument("--system-prompt-file", help="file whose raw bytes are hashed")
        prompt.add_argument("--system-prompt-sha256", help="precomputed SHA-256 hex")
        lock = cmd.add_mutually_exclusive_group(required=(name == "mint"))
        lock.add_argument(
            "--mcp-lock", help="path to auditmcp mcp-lock.json (validated and hashed)"
        )
        lock.add_argument("--mcp-lock-sha256", help="precomputed lockfile SHA-256 hex")
        cmd.add_argument("--scope", action="append", required=True, help="scope (repeatable)")
        cmd.add_argument("--constraint", action="append", help="constraint key=value (repeatable)")
        cmd.add_argument("--ttl-seconds", type=int, help="requested lifetime")
        cmd.add_argument("--out", help="write JSON token envelope (0600) in addition to stdout")
        cmd.set_defaults(func=func)

    revoke = sub.add_parser("revoke", help="revoke a token jti and its descendant lineage")
    _add_config(revoke)
    revoke.add_argument("jti", help="token jti (root or intermediate)")
    revoke.add_argument("--reason", default="operator_revoked")
    revoke.add_argument("--actor", help="actor recorded in the audit event")
    revoke.set_defaults(func=_cmd_revoke)

    verify = sub.add_parser("verify-audit", help="offline verification of the signed audit chain")
    verify.add_argument("events", help="path to events.jsonl")
    verify.add_argument(
        "--public-key",
        action="append",
        required=True,
        help="Ed25519 public key PEM (repeatable for rotated audit keys)",
    )
    verify.add_argument("--head", help="head checkpoint path (default: sibling head.json)")
    verify.add_argument("--expected-head", help="externally pinned 64-hex head hash")
    verify.add_argument("--json", action="store_true", help="emit a JSON verification report")
    verify.set_defaults(func=_cmd_verify_audit)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:  # pragma: no cover - argparse enforces required subcommand
        parser.print_help()
        return 2
    try:
        return int(func(args))
    except AgentIAMError as exc:
        sys.stderr.write(f"DENY: {exc.code.value}: {exc.message}\n")
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
