#!/usr/bin/env python3
"""100,000-check deterministic stress campaign for agentiam.

Distribution (for 100,000 checks):
  * 40,000 token mutation / strict-wire verification checks
  * 20,000 delegation-tree invariant checks
  * 40,000 strict JSON parser/adversarial input checks

The campaign deliberately uses an in-memory audit sink for the delegation and
token loops; audit durability is covered by the audit test suite and by the
100,000-check campaign's separate end-to-end audit checks in pytest/benchmarks.
Every check is deterministic and folded into a SHA-256 digest.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agentiam.config import load_broker_config, load_scopes
from agentiam.delegation import Token, TokenService, encode_token_wire
from agentiam.errors import Denial
from agentiam.identity import (
    encode_signature,
    generate_key_bundle,
    keyring_from_config,
)
from agentiam.revocation import RevocationStore
from agentiam.strict_json import (
    StrictJSONError,
    canonical_json,
    parse_json_strict,
)

READ_SECRET = "ghp_stress_secret_0123456789ABCDEF"
ADMIN_TOKEN = "admin_stress_secret_0123456789"
OWNER = "alice@corp.local"
TRUST_DOMAIN = "corp.local"
LOCK_HASH = "a" * 64


class _NullAudit:
    def append(self, **kwargs: Any) -> dict[str, Any]:
        return {}


class _Clock:
    def __init__(self, value: int) -> None:
        self.value = value

    def __call__(self) -> float:
        return float(self.value)


def _code(fn: Any) -> str:
    try:
        fn()
    except Denial as exc:
        return exc.code.value
    except Exception as exc:
        code = getattr(exc, "code", None)
        if code is not None and hasattr(code, "value"):
            return str(code.value)
        return f"unexpected:{type(exc).__name__}"
    return "valid"


def _raw_wire(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sign(claims: dict[str, Any], keyring: Any) -> str:
    payload = {key: value for key, value in claims.items() if key != "sig"}
    signature = keyring.sign(canonical_json(payload))
    return encode_token_wire({**payload, "sig": encode_signature(signature)})


def _write_config(base: Path) -> Path:
    keygen = generate_key_bundle(base / "keys")
    scopes = {
        "version": 1,
        "scopes": {
            name: {
                "upstream_origin": "http://127.0.0.1:9",
                "allowed_methods": ["GET", "POST"],
                "allowed_path_regex": "^/x$",
                "vault_secret_ref": "STRESS_SECRET",
                "inject_header": "Authorization",
                "inject_template": "Bearer {secret}",
            }
            for name in [
                "github:pr:read",
                "github:comment:write",
                "test:echo:read",
                "test:echo:write",
                "stripe:invoice:list",
                "db:row:read",
            ]
        },
    }
    (base / "scopes.yaml").write_text(yaml.safe_dump(scopes, sort_keys=False), encoding="utf-8")
    config = {
        "version": 1,
        "trust_domain": TRUST_DOMAIN,
        "bind_host": "127.0.0.1",
        "bind_port": 18443,
        "max_ttl_seconds": 900,
        "default_ttl_seconds": 300,
        "max_delegation_depth": 5,
        "clock_skew_seconds": 5,
        "max_body_bytes": 16 * 1024 * 1024,
        "revocation_db": str(base / "state" / "revocations.sqlite3"),
        "audit_dir": str(base / "audit"),
        "active_signing_key": str(keygen.private_key),
        "audit_signing_key": str(keygen.audit_private_key),
        "vault_adapter": "env",
        "admin_token_ref": "AGENTIAM_ADMIN_TOKEN",
        "scopes_file": str(base / "scopes.yaml"),
    }
    path = base / "broker.yaml"
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def _build_service(base: Path, clock: _Clock) -> tuple[TokenService, RevocationStore, Any]:
    config = load_broker_config(_write_config(base))
    scopes = load_scopes(config.scopes_file)
    keyring = keyring_from_config(config)
    revocations = RevocationStore(config.revocation_db, clock_skew_seconds=5)
    service = TokenService(
        config=config,
        scopes=scopes,
        keyring=keyring,
        revocations=revocations,
        audit=_NullAudit(),  # type: ignore[arg-type]
        clock=clock,
    )
    return service, revocations, keyring


def _mint(
    service: TokenService,
    *,
    sub: str,
    scopes: list[str],
    ttl: int = 900,
    constraints: dict[str, Any] | None = None,
    model_id: str = "stress-model",
) -> Token:
    return service.mint_root(
        sub=sub,
        owner=OWNER,
        model_id=model_id,
        system_prompt_sha256=hashlib.sha256(sub.encode()).hexdigest(),
        mcp_lock_sha256=LOCK_HASH,
        scopes=scopes,
        constraints=constraints or {},
        ttl_seconds=ttl,
    )


def _token_checks(
    service: TokenService,
    keyring: Any,
    clock: _Clock,
    checks: int,
    rng: random.Random,
    digest: Any,
) -> dict[str, int]:
    scopes = ["github:pr:read", "github:comment:write"]
    roots = [
        _mint(service, sub=f"spiffe://corp.local/agent/stress-root-{index}", scopes=scopes, ttl=300)
        for index in range(32)
    ]
    now = service.now()
    expected_by_type = [
        "valid",
        "invalid_signature",
        "invalid_signature",
        "invalid_signature",
        "invalid_signature",
        "malformed_json",
        "malformed_json",
        "malformed_json",
        "malformed_request",
        "token_expired",
        "token_expired",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "malformed_token",
        "valid",
    ]
    counts: dict[str, int] = {}
    for index in range(checks):
        base = roots[index % len(roots)]
        raw = base.to_dict()
        kind = index % len(expected_by_type)
        expected = expected_by_type[kind]
        wire: str
        if kind == 0:
            wire = base.to_wire()
        elif kind == 1:
            sig = bytearray(base64.b64decode(raw["sig"]))
            position = rng.randrange(len(sig))
            sig[position] ^= 1 << rng.randrange(8)
            raw["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
            wire = encode_token_wire(raw)
        elif kind == 2:
            raw["scopes"] = ["github:pr:read"]
            wire = encode_token_wire(raw)
        elif kind == 3:
            raw["kid"] = "k_" + "0" * 16
            wire = encode_token_wire(raw)
        elif kind == 4:
            raw["sig"] = base64.b64encode(b"x" * rng.choice([32, 63, 65])).decode("ascii")
            wire = encode_token_wire(raw)
        elif kind == 5:
            encoded = canonical_json(base.to_dict())
            wire = _raw_wire(encoded[:-1] + b',"jti":"' + base.jti.encode() + b'"}')
        elif kind == 6:
            encoded = canonical_json(base.to_dict()).replace(
                b'"owner":"alice@corp.local"', b'"owner":"\\ud800"'
            )
            wire = _raw_wire(encoded)
        elif kind == 7:
            wire = _raw_wire(b"\xef\xbb\xbf" + canonical_json(base.to_dict()))
        elif kind == 8:
            wire = ["A", "!!!!", base.to_wire() + "=", base.to_wire() + " ", ""][index % 5]
        elif kind == 9:
            wire = _sign({**raw, "iat": now + 6, "exp": now + 66}, keyring)
        elif kind == 10:
            wire = _sign({**raw, "iat": now - 60, "exp": now - 10}, keyring)
        elif kind == 11:
            wire = _sign({**raw, "lineage": ["tok_" + "1" * 32, base.jti]}, keyring)
        elif kind == 12:
            fake_lineage = [base.jti] + ["tok_" + f"{i:032x}" for i in range(1, 7)]
            wire = _sign(
                {**raw, "depth": 6, "lineage": fake_lineage, "parent_jti": fake_lineage[-2]},
                keyring,
            )
        elif kind == 13:
            wire = _sign({**raw, "iat": now, "exp": now}, keyring)
        elif kind == 14:
            wire = _sign({**raw, "iat": now, "exp": now + 901}, keyring)
        elif kind == 15:
            wire = _sign({**raw, "scopes": []}, keyring)
        elif kind == 16:
            wire = _sign({**raw, "scopes": ["INVALID"]}, keyring)
        elif kind == 17:
            wire = _sign({**raw, "owner": "not-an-owner"}, keyring)
        elif kind == 18:
            wire = _sign({**raw, "constraints": {"unknown": "x"}}, keyring)
        else:
            wire = _sign({**raw, "iat": now + 5, "exp": now + 65}, keyring)
        actual = _code(lambda wire=wire: service.verify(wire))
        if actual != expected:
            raise AssertionError(
                f"token check {index} (kind {kind}) expected {expected}, got {actual}"
            )
        counts[actual] = counts.get(actual, 0) + 1
        digest.update(f"token:{kind}:{actual};".encode())
    return counts


def _delegation_checks(
    service: TokenService,
    clock: _Clock,
    checks: int,
    rng: random.Random,
    digest: Any,
) -> dict[str, int]:
    by_depth: dict[int, list[Token]] = {depth: [] for depth in range(6)}
    constrained: list[Token] = []
    roots: list[Token] = []
    scope_sets = [
        ["github:pr:read", "github:comment:write"],
        ["test:echo:read", "test:echo:write"],
        ["github:pr:read"],
        ["stripe:invoice:list", "db:row:read", "github:pr:read"],
    ]
    for root_index, root_scopes in enumerate(scope_sets):
        root = _mint(
            service, sub=f"spiffe://corp.local/agent/stress-tree-{root_index}", scopes=root_scopes
        )
        roots.append(root)
        by_depth[0].append(root)
        token = root
        for depth in range(1, 6):
            token = service.delegate(
                token.to_wire(),
                sub=f"spiffe://corp.local/agent/stress-tree-{root_index}-d{depth}",
                model_id="stress-model",
                system_prompt_sha256=hashlib.sha256(f"{root_index}-{depth}".encode()).hexdigest(),
                scopes=list(token.scopes),
                constraints=None,
                ttl_seconds=300,
            )
            by_depth[depth].append(token)
    root_constrained = _mint(
        service,
        sub="spiffe://corp.local/agent/stress-constrained-root",
        scopes=["github:pr:read", "github:comment:write"],
        constraints={"repo": "octo/repo", "max_requests": 5000},
    )
    constrained.append(root_constrained)
    by_depth[0].append(root_constrained)
    token = root_constrained
    for depth in range(1, 6):
        token = service.delegate(
            token.to_wire(),
            sub=f"spiffe://corp.local/agent/stress-constrained-d{depth}",
            model_id="stress-model",
            system_prompt_sha256=hashlib.sha256(f"constrained-{depth}".encode()).hexdigest(),
            scopes=list(token.scopes),
            constraints=dict(token.constraints),
            ttl_seconds=300,
        )
        constrained.append(token)
        by_depth[depth].append(token)
    universe = [
        "github:pr:read",
        "github:comment:write",
        "test:echo:read",
        "test:echo:write",
        "stripe:invoice:list",
        "db:row:read",
    ]
    counts: dict[str, int] = {}
    now = service.now()
    for index in range(checks):
        marker = rng.random()
        counter_value = index
        actual: str
        if marker < 0.32:
            depth = rng.randrange(0, 5)
            parent = by_depth[depth][rng.randrange(len(by_depth[depth]))]
            chosen = list(parent.scopes)
            rng.shuffle(chosen)
            chosen = chosen[: rng.randint(1, len(chosen))]
            remaining = parent.exp - now
            ttl = rng.randint(1, max(1, min(60, remaining)))
            if parent.constraints:
                child_constraints: dict[str, Any] = {}
                if "repo" in parent.constraints:
                    child_constraints["repo"] = parent.constraints["repo"]
                if "max_requests" in parent.constraints:
                    parent_max = int(parent.constraints["max_requests"])
                    child_constraints["max_requests"] = rng.randint(1, max(1, min(100, parent_max)))
            else:
                options = [
                    {},
                    {"max_requests": rng.randint(1, 50)},
                    {"repo": "octo/repo", "max_requests": rng.randint(1, 50)},
                ]
                child_constraints = options[rng.randrange(len(options))]
            child = service.delegate(
                parent.to_wire(),
                sub=f"spiffe://corp.local/agent/stress-child-{counter_value}",
                model_id="stress-child-model",
                system_prompt_sha256=hashlib.sha256(f"child-{counter_value}".encode()).hexdigest(),
                scopes=chosen,
                constraints=child_constraints,
                ttl_seconds=ttl,
                owner=parent.owner,
                mcp_lock_sha256=parent.mcp_lock_sha256,
            )
            verified = service.verify(child.to_wire())
            assert verified.depth == depth + 1
            assert verified.parent_jti == parent.jti
            assert verified.lineage == (*parent.lineage, child.jti)
            assert set(verified.scopes) <= set(parent.scopes)
            assert verified.exp <= parent.exp
            assert verified.owner == parent.owner
            assert verified.mcp_lock_sha256 == parent.mcp_lock_sha256
            by_depth[depth + 1].append(child)
            if "max_requests" in child.constraints and len(constrained) < 1000:
                constrained.append(child)
            actual = "valid"
        elif marker < 0.42:
            parent = by_depth[rng.randrange(0, 6)][0]
            new_scope = next(scope for scope in universe if scope not in parent.scopes)
            actual = _code(
                lambda parent=parent, new_scope=new_scope, counter_value=counter_value: (
                    service.delegate(
                        parent.to_wire(),
                        sub=f"spiffe://corp.local/agent/stress-escape-{counter_value}",
                        model_id="stress-child-model",
                        system_prompt_sha256="c" * 64,
                        scopes=[*parent.scopes, new_scope],
                        constraints=dict(parent.constraints),
                        ttl_seconds=1,
                    )
                )
            )
            assert actual == "attenuation_violation", actual
        elif marker < 0.50:
            parent = by_depth[rng.randrange(0, 6)][0]
            actual = _code(
                lambda parent=parent, counter_value=counter_value: service.delegate(
                    parent.to_wire(),
                    sub=f"spiffe://corp.local/agent/stress-empty-{counter_value}",
                    model_id="stress-child-model",
                    system_prompt_sha256="c" * 64,
                    scopes=[],
                    constraints=dict(parent.constraints),
                    ttl_seconds=1,
                )
            )
            assert actual == "attenuation_violation", actual
        elif marker < 0.58:
            parent = by_depth[rng.randrange(0, 6)][0]
            beyond_ttl = parent.exp - now + 1
            actual = _code(
                lambda parent=parent, beyond_ttl=beyond_ttl, counter_value=counter_value: (
                    service.delegate(
                        parent.to_wire(),
                        sub=f"spiffe://corp.local/agent/stress-ttl-{counter_value}",
                        model_id="stress-child-model",
                        system_prompt_sha256="c" * 64,
                        scopes=list(parent.scopes),
                        constraints=dict(parent.constraints),
                        ttl_seconds=beyond_ttl,
                    )
                )
            )
            assert actual == "attenuation_violation", actual
        elif marker < 0.64:
            parent = by_depth[5][rng.randrange(len(by_depth[5]))]
            actual = _code(
                lambda parent=parent, counter_value=counter_value: service.delegate(
                    parent.to_wire(),
                    sub=f"spiffe://corp.local/agent/stress-depth-{counter_value}",
                    model_id="stress-child-model",
                    system_prompt_sha256="c" * 64,
                    scopes=list(parent.scopes),
                    constraints=dict(parent.constraints),
                    ttl_seconds=1,
                )
            )
            assert actual == "attenuation_violation", actual
        elif marker < 0.70:
            parent = by_depth[rng.randrange(0, 6)][0]
            actual = _code(
                lambda parent=parent, counter_value=counter_value: service.delegate(
                    parent.to_wire(),
                    sub=f"spiffe://corp.local/agent/stress-owner-{counter_value}",
                    model_id="stress-child-model",
                    system_prompt_sha256="c" * 64,
                    scopes=list(parent.scopes),
                    constraints=dict(parent.constraints),
                    ttl_seconds=1,
                    owner="mallory@corp.local",
                )
            )
            assert actual == "attenuation_violation", actual
        elif marker < 0.75:
            parent = by_depth[rng.randrange(0, 6)][0]
            wrong_lock = "f" * 64 if parent.mcp_lock_sha256 != "f" * 64 else "e" * 64
            actual = _code(
                lambda parent=parent, wrong_lock=wrong_lock, counter_value=counter_value: (
                    service.delegate(
                        parent.to_wire(),
                        sub=f"spiffe://corp.local/agent/stress-lock-{counter_value}",
                        model_id="stress-child-model",
                        system_prompt_sha256="c" * 64,
                        scopes=list(parent.scopes),
                        constraints=dict(parent.constraints),
                        ttl_seconds=1,
                        mcp_lock_sha256=wrong_lock,
                    )
                )
            )
            assert actual == "workload_mismatch", actual
        elif marker < 0.90:
            parent = constrained[rng.randrange(len(constrained))]
            parent_max = int(parent.constraints.get("max_requests", 1))
            widened = dict(parent.constraints)
            widened["max_requests"] = parent_max + 1
            actual = _code(
                lambda parent=parent, widened=widened, counter_value=counter_value: (
                    service.delegate(
                        parent.to_wire(),
                        sub=f"spiffe://corp.local/agent/stress-widen-{counter_value}",
                        model_id="stress-child-model",
                        system_prompt_sha256="c" * 64,
                        scopes=list(parent.scopes),
                        constraints=widened,
                        ttl_seconds=1,
                    )
                )
            )
            assert actual == "attenuation_violation", actual
        else:
            parent = next(token for token in constrained if "repo" in token.constraints)
            dropped = dict(parent.constraints)
            dropped.pop("repo", None)
            if not dropped:
                dropped = {"max_requests": 1}
            actual = _code(
                lambda parent=parent, dropped=dropped, counter_value=counter_value: (
                    service.delegate(
                        parent.to_wire(),
                        sub=f"spiffe://corp.local/agent/stress-drop-{counter_value}",
                        model_id="stress-child-model",
                        system_prompt_sha256="c" * 64,
                        scopes=list(parent.scopes),
                        constraints=dropped,
                        ttl_seconds=1,
                    )
                )
            )
            assert actual == "attenuation_violation", actual
        counts[actual] = counts.get(actual, 0) + 1
        digest.update(f"delegation:{actual};".encode())
    return counts


def _strict_json_checks(checks: int, rng: random.Random, digest: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for index in range(checks):
        kind = index % 10
        accepted = False
        try:
            if kind == 0:
                key = f"k{rng.randrange(100000)}"
                value = rng.randrange(10**9)
                assert parse_json_strict(f'{{"{key}":{value}}}'.encode()) == {key: value}
                accepted = True
            elif kind == 1:
                key = f"d{rng.randrange(1000)}"
                parse_json_strict(f'{{"{key}":1,"{key}":2}}'.encode())
            elif kind == 2:
                token = [b"NaN", b"Infinity", b"-Infinity", b"1e999"][index % 4]
                parse_json_strict(b'{"x":' + token + b"}")
            elif kind == 3:
                parse_json_strict(b'{"x":"\\ud800"}')
            elif kind == 4:
                parse_json_strict(b"\xef\xbb\xbf{}")
            elif kind == 5:
                parse_json_strict(b'{"x":"\xff"}')
            elif kind == 6:
                depth = 65 + (index % 20)
                parse_json_strict(b"[" * depth + b"0" + b"]" * depth)
            elif kind == 7:
                depth = 1 + (index % 64)
                assert parse_json_strict(b"[" * depth + b"0" + b"]" * depth) is not None
                accepted = True
            elif kind == 8:
                parse_json_strict(b"{} trailing")
            else:
                parse_json_strict(b'{"a":1,}')
        except StrictJSONError:
            accepted = False
        expected = kind in (0, 7)
        if accepted != expected:
            raise AssertionError(
                f"strict JSON check {index} kind {kind}: "
                f"expected accepted={expected}, got {accepted}"
            )
        counts["accepted" if accepted else "rejected"] = (
            counts.get("accepted" if accepted else "rejected", 0) + 1
        )
        digest.update(f"json:{kind}:{accepted};".encode())
    return counts


@dataclass
class StressReport:
    checks: int
    token_checks: int
    delegation_checks: int
    strict_json_checks: int
    digest: str
    elapsed_seconds: float
    breakdown: dict[str, Any]


def run_stress(checks: int = 100_000) -> StressReport:
    if checks < 5 or checks % 5 != 0:
        raise ValueError("checks must be >= 5 and divisible by 5")
    token_checks = checks * 2 // 5
    delegation_checks = checks // 5
    strict_checks = checks - token_checks - delegation_checks
    workdir = Path(tempfile.mkdtemp(prefix="agentiam-stress-"))
    clock = _Clock(1_900_000_000)
    rng = random.Random(0x5A6E17)
    digest = hashlib.sha256()
    start = time.perf_counter()
    service: TokenService | None = None
    revocations: RevocationStore | None = None
    try:
        service, revocations, keyring = _build_service(workdir, clock)
        token_counts = _token_checks(service, keyring, clock, token_checks, rng, digest)
        delegation_counts = _delegation_checks(service, clock, delegation_checks, rng, digest)
        json_counts = _strict_json_checks(strict_checks, rng, digest)
    finally:
        if revocations is not None:
            revocations.close()
        shutil.rmtree(workdir, ignore_errors=True)
    elapsed = time.perf_counter() - start
    total = token_checks + delegation_checks + strict_checks
    assert total == checks
    return StressReport(
        checks=checks,
        token_checks=token_checks,
        delegation_checks=delegation_checks,
        strict_json_checks=strict_checks,
        digest=digest.hexdigest(),
        elapsed_seconds=round(elapsed, 3),
        breakdown={
            "token": token_counts,
            "delegation": delegation_counts,
            "strict_json": json_counts,
        },
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checks", type=int, default=100_000)
    parser.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent.parent / "benchmarks" / "results_stress.json"),
    )
    args = parser.parse_args(argv)
    report = run_stress(args.checks)
    payload = {
        "schema_version": 1,
        "checks": report.checks,
        "categories": {
            "token_mutations": report.token_checks,
            "delegation_trees": report.delegation_checks,
            "strict_json": report.strict_json_checks,
        },
        "failures": 0,
        "digest": report.digest,
        "elapsed_seconds": report.elapsed_seconds,
        "breakdown": report.breakdown,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(
        f"stress: {report.checks} checks passed in {report.elapsed_seconds:.2f}s; "
        f"digest={report.digest}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
