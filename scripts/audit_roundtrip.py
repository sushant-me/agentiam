#!/usr/bin/env python3
"""Release-gate check: produce a signed audit chain and verify it offline via the CLI."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from agentiam.audit import verify_audit_files
from agentiam.identity import generate_key_bundle
from agentiam.runtime import build_control_runtime

OWNER = "release@corp.local"
LOCK = "a" * 64


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="agentiam-audit-gate-"))
    runtime = None
    try:
        keys = generate_key_bundle(base / "keys")
        scopes = {
            "version": 1,
            "scopes": {
                "github:pr:read": {
                    "upstream_origin": "https://api.github.com",
                    "allowed_methods": ["GET"],
                    "allowed_path_regex": "^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls$",
                    "vault_secret_ref": "GITHUB_READ_TOKEN",
                    "inject_header": "Authorization",
                    "inject_template": "Bearer {secret}",
                }
            },
        }
        scopes_path = base / "scopes.yaml"
        scopes_path.write_text(yaml.safe_dump(scopes, sort_keys=False), encoding="utf-8")
        config = {
            "version": 1,
            "trust_domain": "corp.local",
            "bind_host": "127.0.0.1",
            "bind_port": 18443,
            "max_ttl_seconds": 900,
            "default_ttl_seconds": 300,
            "max_delegation_depth": 5,
            "clock_skew_seconds": 5,
            "max_body_bytes": 16 * 1024 * 1024,
            "revocation_db": str(base / "state" / "revocations.sqlite3"),
            "audit_dir": str(base / "audit"),
            "active_signing_key": str(keys.private_key),
            "verify_public_keys": [],
            "audit_signing_key": str(keys.audit_private_key),
            "vault_adapter": "env",
            "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
            "scopes_file": str(scopes_path),
        }
        config_path = base / "broker.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        runtime = build_control_runtime(config_path)
        root = runtime.service.mint_root(
            sub="spiffe://corp.local/agent/release-root",
            owner=OWNER,
            model_id="release-model",
            system_prompt_sha256="b" * 64,
            mcp_lock_sha256=LOCK,
            scopes=["github:pr:read"],
            constraints={},
            ttl_seconds=300,
        )
        child = runtime.service.delegate(
            root.to_wire(),
            sub="spiffe://corp.local/agent/release-child",
            model_id="release-child-model",
            system_prompt_sha256="c" * 64,
            scopes=["github:pr:read"],
            constraints={},
            ttl_seconds=60,
        )
        runtime.service.revoke(child.jti, reason="release_gate", actor="verify.sh")
        events_path = runtime.audit.events_path
        head_path = runtime.audit.head_path
        public_key = runtime.audit.public_key_path
        report = verify_audit_files(events_path, [public_key])
        if not report.valid:
            print(
                "audit roundtrip failed before CLI check: " + "; ".join(report.errors),
                file=sys.stderr,
            )
            return 1
        command = [
            sys.executable,
            "-m",
            "agentiam.cli",
            "verify-audit",
            str(events_path),
            "--public-key",
            str(public_key),
            "--expected-head",
            report.head_hash,
        ]
        valid_run = subprocess.run(command, capture_output=True, text=True, check=False)
        if valid_run.returncode != 0:
            print(valid_run.stderr, file=sys.stderr)
            return 1
        print(valid_run.stdout.strip())
        # Tamper copy must be rejected by the CLI.
        tampered = base / "tampered"
        tampered.mkdir()
        shutil.copy2(events_path, tampered / "events.jsonl")
        shutil.copy2(head_path, tampered / "head.json")
        raw = (tampered / "events.jsonl").read_text(encoding="utf-8")
        (tampered / "events.jsonl").write_text(
            raw.replace('"verdict":"ALLOW"', '"verdict":"DENY"', 1), encoding="utf-8"
        )
        bad_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "agentiam.cli",
                "verify-audit",
                str(tampered / "events.jsonl"),
                "--public-key",
                str(public_key),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if bad_run.returncode == 0:
            print("tampered audit log was unexpectedly accepted", file=sys.stderr)
            return 1
        print("tampered copy rejected as expected")
        return 0
    finally:
        if runtime is not None:
            runtime.close()
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
