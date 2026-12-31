# Production Deployment Guide

## 1. Baseline checklist

1. **Dedicated OS user / container.** Run `agentiam serve` as an unprivileged account separate from agent runtimes. The broker user owns the signing keys, audit directory, SQLite store, and vault file. Agents should have no filesystem access to those paths.
2. **Generate fresh keys on the broker host.**
   ```bash
   agentiam keygen --out /protected/keys
   chmod 700 /protected/keys
   agentiam doctor --config /etc/agentiam/broker.yaml
   ```
   Verify `signing_key.pem`, `audit_signing_key.pem` are 0600; public keys are 0644. `doctor`
   validates the same startup checks as `serve` without binding a socket; run it after the config
   and vault are in place and before every service restart.
3. **Use a vault that is not the agent environment.** `env` is convenient for development; in production prefer `file` with a 0600 secret file owned by the broker user, or embed a custom `VaultAdapter` for cloud KMS/HSM/HashiCorp Vault. Never pass upstream keys to agent processes.
4. **Set a strong random admin secret** in the vault reference named by `admin_token_ref` (default `AGENTIAM_ADMIN_TOKEN`). The broker refuses to start if it cannot resolve it. Use a value unique to this broker, not an upstream API key.
5. **Keep `bind_host: 127.0.0.1`** for local agents. If agents run on other hosts, put the broker behind an mTLS reverse proxy and bind only to the private interface with `--allow-public-bind`. The broker speaks HTTP; do not expose it directly on untrusted networks.
6. **Pin `mcp-lock.json` at mint.** Generate the auditmcp lockfile, review it, and use `agentiam mint --mcp-lock` (or the HTTP API with the exact SHA-256 of the validated lockfile bytes). Set `mcp_lock_sha256` explicitly in the human sponsor's registration workflow.
7. **Scope config review.** For every scope binding verify:
   - `upstream_origin` is the exact API origin (https unless loopback);
   - `allowed_methods` is the minimum;
   - `allowed_path_regex` is anchored and does not use `.*` or broad character classes;
   - `vault_secret_ref` is the least-privileged upstream token;
   - `inject_header`/`inject_template` are correct.
8. **Run the release gate before deployment:**
   ```bash
   ./scripts/verify.sh
   ```

## 2. Systemd-style service sketch

```ini
[Unit]
Description=agentiam ZSP broker
After=network-online.target

[Service]
Type=simple
User=agentiam
Group=agentiam
WorkingDirectory=/opt/agentiam
EnvironmentFile=/etc/agentiam/agentiam.env
ExecStart=/opt/agentiam/.venv/bin/agentiam serve --config /etc/agentiam/broker.yaml
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/agentiam /var/log/agentiam
ProtectKernelTunables=true
ProtectControlGroups=true
CapabilityBoundingSet=
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
```

Set `/etc/agentiam/agentiam.env` to 0600 owned by the service user; it should contain only vault-mode-appropriate secrets if using `env`. With `vault_adapter: file`, use a 0600 file owned by `agentiam` and no environment secrets. Adjust `ReadWritePaths` to the configured `audit_dir`, `revocation_db` directory, and any key/vault paths; keys should be read-only in production.

## 3. Key rotation

### Token signing key (zero downtime for live short-TTL tokens)

1. Generate a new keypair in a new directory (do not overwrite the old public key):
   ```bash
   agentiam keygen --out /protected/keys/rotation-2027-01
   ```
2. Edit `broker.yaml`:
   - `active_signing_key: /protected/keys/rotation-2027-01/signing_key.pem`
   - append the old `public_key.pem` path to `verify_public_keys`
   - leave `active_kid` null (or set it to the new key's kid printed by keygen)
   - keep `audit_signing_key` pointing at the **stable** audit key (recommended: the original `audit_signing_key.pem`), or if rotating the audit key too, add the old audit public key to `verify_public_keys` and pass both public keys to offline verification.
3. Restart the broker. Old tokens signed by the old key verify until their TTL; all newly minted/delegated tokens use the new active key.
4. After at least `max_ttl_seconds + clock_skew_seconds` have elapsed and all old tokens have expired, remove the old public key from `verify_public_keys` and archive it with the audit records.

### Dedicated audit key rotation

1. Generate a new keypair; set `audit_signing_key` to the new private key.
2. Keep every historical audit public key available; add paths as needed.
3. Restart. New events/head are signed with the new audit key; startup verifies old events using the supplied historical public keys.
4. Offline verification:
   ```bash
   agentiam verify-audit audit/events.jsonl \
     --public-key audit-2026-public.pem \
     --public-key audit-2027-public.pem \
     --expected-head <pinned-hash>
   ```

## 4. External audit-head pinning

`head.json` detects tampering inside the broker's audit directory only if an attacker cannot rewrite it. Periodically export its `head_hash` to an append-only external store (object-lock bucket, write-once archive, SIEM/WORM sink, or a signed transparency log). On incident review, run:

```bash
agentiam verify-audit audit/events.jsonl --public-key audit/public_key.pem \
  --expected-head <externally-pinned-head-hash>
```

A self-consistent old prefix passes without the external pin; the pin is what detects snapshot rollback.

## 5. Revocation operations

- Revoke one leaf/intermediate/root:
  ```bash
  agentiam revoke --config /etc/agentiam/broker.yaml <jti> --reason "incident-123" --actor "oncall@corp.local"
  ```
  HTTP equivalent: `POST /v1/revoke` with the admin credential.
- Revoking any `jti` kills every descendant because every request checks all lineage entries.
- Tombstones are persisted in SQLite WAL and survive restarts. They are safe to prune automatically only after `expires_at + clock_skew_seconds`; the store's `prune(now)` enforces that boundary.
- To verify a kill immediately, issue a proxy request with the descendant token; expect `403 lineage_revoked`.

## 6. Backups and recovery

- Back up `revocations.sqlite3` (and `-wal`/`-shm` consistently), `audit/events.jsonl`, `audit/head.json`, public keys, and configuration. **Never** copy private keys to backups without strong encryption/HSM controls.
- Test restore in an isolated environment: start the broker against the restored state; startup fails if the audit chain does not verify.
- `revocation_db` loss is **fail-open for revocation** only if the operator starts with an empty store: old tokens not yet expired would become valid again. Treat loss of the revocation store as a security incident: rotate the signing key or revoke at the key level, and rotate vault secrets. Do not silently recreate an empty DB after an integrity failure.

## 7. Monitoring and alerting

Suggested high-signal alerts:

- any `audit_integrity_error` at startup (`AuditWriter` refuses);
- any `audit_write_error`, `revocation_store_error`, `vault_error` spike;
- repeated `invalid_signature`, `lineage_revoked`, `attenuation_violation`, `scope_violation`, `quota_exceeded`, `authentication_error`;
- `INJECT_SCRUB` events (credential reflection detected; investigate upstream/logging immediately);
- `CONTROL_DENY` events (admin auth failures or invalid control requests);
- `REVOKE` events, especially outside an expected incident window;
- audit `head.json` count/head hash drift from your external pin.

The broker's access log is disabled by the CLI to avoid query-string leakage. Ship structured metrics/events from a reverse proxy or add a trusted exporter that does not serialize token headers or vault values.

## 8. Upgrade and rollback

1. Run `./scripts/verify.sh` in a staging checkout.
2. Back up state and audit.
3. Drain agents or accept that in-flight tokens remain valid for their short TTL.
4. Deploy, restart, verify `/healthz` and a canary mint/verify/revoke flow.
5. Check `verify-audit` with the pinned head before removing the old deployment.

Schema changes to `revocations.sqlite3` are additive in the current release (`quotas` table); take a consistent backup before upgrading. Audit event field changes are not backward compatible: keep the existing verifier version for old logs if you change the schema.

## 9. Container deployment

The repository ships a multi-stage `Dockerfile` and a hardened Compose profile:

- runtime image runs as UID/GID `10001:10001`, with no build toolchain or package manager in the final stage;
- base image and uv builder image are pinned by multi-arch digest; Dependabot updates them weekly;
- Compose uses `read_only: true`, a small `noexec` `/tmp`, `cap_drop: ALL`, `no-new-privileges`, and publishes only `127.0.0.1:8443:8443`;
- keys, SQLite state, and audit live in the `agentiam-data` named volume;
- the image healthcheck calls `/healthz`, and `agentiam doctor` is available inside the running container.

```bash
export AGENTIAM_ADMIN_TOKEN="$(openssl rand -hex 24)"
docker compose build
docker compose run --rm agentiam keygen --out /var/lib/agentiam/keys
docker compose up -d
docker compose exec agentiam agentiam doctor --config /etc/agentiam/broker.yaml --allow-public-bind
```

Run `./scripts/docker_smoke.sh` after changing the image or startup policy. It builds the image, starts it with a read-only root filesystem and dropped capabilities, validates `/healthz`, runs `doctor`, checks the UID, and confirms the admin secret is absent from the doctor output. The broker still speaks HTTP inside the container: terminate TLS and authenticate agents at an mTLS reverse proxy before exposing it beyond the host.
