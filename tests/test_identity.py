from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from agentiam.errors import ConfigError, Denial, DenialCode
from agentiam.identity import (
    AUDIT_PRIVATE_KEY_FILENAME,
    AUDIT_PUBLIC_KEY_FILENAME,
    PRIVATE_KEY_FILENAME,
    PUBLIC_KEY_FILENAME,
    compute_workload_sha256,
    decode_signature_strict,
    encode_signature,
    generate_key_bundle,
    kid_from_public_key,
    load_private_key,
    load_public_key,
    public_key_from_private,
    validate_model_id,
    validate_owner,
    validate_spiffe_uri,
    verify_mcp_lock_bytes,
    verify_mcp_lock_file,
    write_keypair,
)
from agentiam.strict_json import canonical_sha256
from tests.conftest import LOCK_HASH, OWNER, PROMPT_HASH, ROOT_SUB, TRUST_DOMAIN, make_mcp_lock


@pytest.mark.parametrize(
    "slug",
    ["ab", "root-agent", "agent.v1", "a_b", "a1.b-c_d", "a" + "b" * 62],
)
def test_valid_spiffe_subjects(slug: str) -> None:
    uri = f"spiffe://{TRUST_DOMAIN}/agent/{slug}"
    assert validate_spiffe_uri(uri, TRUST_DOMAIN) == slug


@pytest.mark.parametrize(
    "uri",
    [
        "spiffe://corp.local/agent/a",
        "spiffe://corp.local/agent/",
        "spiffe://corp.local/agent/../admin",
        "spiffe://corp.local/agent/a..b",
        "spiffe://corp.local/agent/Upper",
        "spiffe://corp.local/agent/wild*",
        "spiffe://corp.local/agent/a%2fb",
        "spiffe://corp.local/agent/a?x=1",
        "spiffe://corp.local/agent/a#frag",
        "spiffe://other.local/agent/root-agent",
        "https://corp.local/agent/root-agent",
        "spiffe://CORP.LOCAL/agent/root-agent",
        "spiffe://corp.local/agent/" + "a" * 64,
        "spiffe://corp.local/agent/root-agent\x00",
        "spiffe://corp.local/agent/root-agent\n",
        "spiffe://corp.local/worker/root-agent",
    ],
)
def test_invalid_spiffe_subjects(uri: str) -> None:
    with pytest.raises(Denial) as exc:
        validate_spiffe_uri(uri, TRUST_DOMAIN)
    assert exc.value.code == DenialCode.MALFORMED_REQUEST


def test_spiffe_non_string_rejected() -> None:
    with pytest.raises(Denial):
        validate_spiffe_uri(None, TRUST_DOMAIN)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "owner",
    ["alice@corp.local", "a+b@example.com", "first.last@sub.example.org", "x@a.b"],
)
def test_valid_owners(owner: str) -> None:
    assert validate_owner(owner) == owner


@pytest.mark.parametrize(
    "owner",
    [
        "",
        "alice",
        "alice@",
        "@example.com",
        "alice@@example.com",
        "alice@example",
        "alice@example..com",
        "alice@example.com\n",
        "alice@example.com ",
        "a" * 250 + "@e.co",
        "alice@exa_mple.com",
    ],
)
def test_invalid_owners(owner: str) -> None:
    with pytest.raises(Denial):
        validate_owner(owner)


def test_model_id_validation() -> None:
    assert validate_model_id("claude-sonnet-4-6") == "claude-sonnet-4-6"
    for bad in ["", "x" * 201, "bad\nmodel", "bad\x7fmodel"]:
        with pytest.raises(Denial):
            validate_model_id(bad)


def test_workload_fingerprint_known_vector_and_sensitivity() -> None:
    kwargs = {
        "model_id": "test-model-1",
        "system_prompt_sha256": PROMPT_HASH,
        "mcp_lock_sha256": LOCK_HASH,
        "owner": OWNER,
        "sub": ROOT_SUB,
        "trust_domain": TRUST_DOMAIN,
    }
    digest = compute_workload_sha256(**kwargs)
    expected_payload = {
        "model_id": "test-model-1",
        "system_prompt_sha256": PROMPT_HASH,
        "mcp_lock_sha256": LOCK_HASH,
        "owner": OWNER,
        "sub": ROOT_SUB,
    }
    assert digest == canonical_sha256(expected_payload)
    variants = [
        {**kwargs, "model_id": "other"},
        {**kwargs, "system_prompt_sha256": "c" * 64},
        {**kwargs, "mcp_lock_sha256": "d" * 64},
        {**kwargs, "owner": "bob@corp.local"},
        {**kwargs, "sub": "spiffe://corp.local/agent/other-agent"},
    ]
    assert all(compute_workload_sha256(**variant) != digest for variant in variants)


def test_workload_fingerprint_rejects_bad_hashes() -> None:
    base = {
        "model_id": "m",
        "system_prompt_sha256": "g" * 64,
        "mcp_lock_sha256": LOCK_HASH,
        "owner": OWNER,
        "sub": ROOT_SUB,
        "trust_domain": TRUST_DOMAIN,
    }
    with pytest.raises(Denial):
        compute_workload_sha256(**base)
    with pytest.raises(Denial):
        compute_workload_sha256(**{**base, "system_prompt_sha256": "A" * 64})


def test_keygen_permissions_and_kid(tmp_path: Path) -> None:
    result = write_keypair(tmp_path)
    private_path, public_path, kid = result
    private_stat = private_path.stat()
    public_stat = public_path.stat()
    assert stat.S_IMODE(private_stat.st_mode) == 0o600
    assert stat.S_IMODE(public_stat.st_mode) == 0o644
    assert private_stat.st_size > 0
    private = load_private_key(private_path)
    public = load_public_key(public_path)
    assert public_key_from_private(private).public_bytes_raw() == public.public_bytes_raw()
    assert kid_from_public_key(public) == kid
    assert kid.startswith("k_") and len(kid) == 18
    # Deterministic: the same public key yields the same kid.
    assert kid_from_public_key(load_public_key(public_path)) == kid
    with pytest.raises(ConfigError, match="already exist"):
        write_keypair(tmp_path)
    write_keypair(tmp_path, overwrite=True)


def test_keygen_bundle_creates_audit_key(tmp_path: Path) -> None:
    result = generate_key_bundle(tmp_path)
    assert Path(result.private_key).name == PRIVATE_KEY_FILENAME
    assert Path(result.public_key).name == PUBLIC_KEY_FILENAME
    assert Path(result.audit_private_key).name == AUDIT_PRIVATE_KEY_FILENAME
    assert Path(result.audit_public_key).name == AUDIT_PUBLIC_KEY_FILENAME
    assert result.audit_kid != result.kid
    for path in (result.private_key, result.audit_private_key):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for path in (result.public_key, result.audit_public_key):
        assert stat.S_IMODE(path.stat().st_mode) == 0o644


def test_private_key_loose_permissions_rejected(tmp_path: Path) -> None:
    private_path, _, _ = write_keypair(tmp_path)
    os.chmod(private_path, 0o640)
    with pytest.raises(ConfigError, match="group/world"):
        load_private_key(private_path)
    os.chmod(private_path, 0o604)
    with pytest.raises(ConfigError, match="group/world"):
        load_private_key(private_path)
    os.chmod(private_path, 0o400)
    assert load_private_key(private_path) is not None


def test_invalid_key_files_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_text("not a key")
    with pytest.raises(ConfigError):
        load_public_key(bad)
    bad.chmod(0o600)
    with pytest.raises(ConfigError):
        load_private_key(bad)
    with pytest.raises(ConfigError):
        load_public_key(tmp_path / "missing.pem")
    with pytest.raises(ConfigError):
        load_private_key(tmp_path / "missing.pem")
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(ConfigError):
        load_public_key(directory)


def test_keyring_adjacent_public_mismatch_rejected(tmp_path: Path, env) -> None:
    # Generate a second key and overwrite the adjacent public key with it.
    write_keypair(tmp_path / "other")
    public_path = Path(env.runtime.config.active_signing_key).parent / PUBLIC_KEY_FILENAME
    public_path.write_bytes((tmp_path / "other" / PUBLIC_KEY_FILENAME).read_bytes())
    from agentiam.identity import keyring_from_config

    with pytest.raises(ConfigError, match="does not match"):
        keyring_from_config(env.runtime.config)


def test_verify_keys_supports_rotation(tmp_path: Path, make_env) -> None:
    env = make_env()
    old_keyring = env.runtime.keyring
    old_token = env.mint()
    # Generate a fresh keypair and configure it as active, retaining old public key.
    new_keys = generate_key_bundle(tmp_path / "newkeys")
    old_public = Path(env.runtime.config.active_signing_key).parent / PUBLIC_KEY_FILENAME
    from agentiam.identity import keyring_from_config

    config = env.runtime.config
    from dataclasses import replace

    rotated = replace(
        config,
        active_signing_key=new_keys.private_key,
        active_kid=None,
        verify_public_keys=(*config.verify_public_keys, old_public),
    )
    new_keyring = keyring_from_config(rotated)
    assert new_keyring.active_kid == new_keys.kid
    assert new_keyring.active_kid != old_keyring.active_kid
    assert old_token.kid == old_keyring.active_kid
    old_payload = b"agentiam-rotation-test"
    sig = encode_signature(old_keyring.sign(old_payload))
    raw_sig = decode_signature_strict(sig)
    assert new_keyring.verify(old_keyring.active_kid, raw_sig, old_payload)
    assert not new_keyring.verify("k_" + "0" * 16, raw_sig, old_payload)
    with pytest.raises(ValueError):
        decode_signature_strict(sig.rstrip("="))


def test_signature_strict_base64() -> None:
    raw = b"x" * 64
    encoded = encode_signature(raw)
    assert decode_signature_strict(encoded) == raw
    with pytest.raises(ValueError):
        decode_signature_strict(encoded[:-4])
    with pytest.raises(ValueError):
        decode_signature_strict("!!!!")
    with pytest.raises(ValueError):
        decode_signature_strict(123)


def test_mcp_lock_pin_valid(tmp_path: Path) -> None:
    lock_path = make_mcp_lock(tmp_path / "mcp-lock.json")
    pin = verify_mcp_lock_file(lock_path)
    assert len(pin.file_sha256) == 64
    assert pin.tool_count == 1
    assert pin.tools_digest == canonical_sha256([{"name": "read_file", "sha256": "d" * 64}])
    # Exact-byte pinning: whitespace changes the file pin but remains valid.
    document = json.loads(lock_path.read_text())
    raw = json.dumps(document).encode()
    pin2 = verify_mcp_lock_bytes(raw)
    assert pin2.file_sha256 != pin.file_sha256
    assert pin2.tools_digest == pin.tools_digest


def test_mcp_lock_tampering_rejected(tmp_path: Path) -> None:
    lock_path = make_mcp_lock(tmp_path / "mcp-lock.json")
    document = json.loads(lock_path.read_text())
    document["tools"][0]["sha256"] = "e" * 64
    lock_path.write_text(json.dumps(document))
    with pytest.raises(Denial) as exc:
        verify_mcp_lock_file(lock_path)
    assert exc.value.code == DenialCode.WORKLOAD_MISMATCH


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b'{"lockfile_version":1,"digest_algorithm":"sha256","tools":[{"name":"a","sha256":"'
        + b"a" * 64
        + b'"}],"tools_digest":"'
        + b"b" * 64
        + b'"}',
        b'{"lockfile_version":1,"digest_algorithm":"sha256","tools":[{"name":"a","sha256":"'
        + b"a" * 64
        + b'"},{"name":"a","sha256":"'
        + b"a" * 64
        + b'"}],"tools_digest":"x"}',
        b'{"lockfile_version":1,"lockfile_version":1}',
        b'{"lockfile_version":1,"digest_algorithm":"sha256","tools":[],"tools_digest":"\\ud800"}',
    ],
)
def test_mcp_lock_malformed_rejected(raw: bytes) -> None:
    with pytest.raises(Denial) as exc:
        verify_mcp_lock_bytes(raw)
    assert exc.value.code == DenialCode.WORKLOAD_MISMATCH
