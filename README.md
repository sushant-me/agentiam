# agentiam

**Category: the deterministic authorization layer for autonomous AI agents.**

`agentiam` gives an agent a short-lived cryptographic identity instead of a standing API key. It binds that identity to the model, system prompt, audited tool lockfile, human owner, and SPIFFE subject; enforces monotone delegation; and injects vault secrets only at the network boundary. A prompt injection can still control the agent, but it should not inherit an unlimited, long-lived credential.

Compare it with static keys, SPIFFE/SPIRE, macaroons/Biscuit, and LLM guardrails in [POSITION.md](docs/POSITION.md). The boundaries and non-goals are in [docs/SECURITY.md](docs/SECURITY.md).

[![verify](https://github.com/sushant-me/agentiam/actions/workflows/verify.yml/badge.svg)](https://github.com/sushant-me/agentiam/actions/workflows/verify.yml)
[![release](https://img.shields.io/github/v/release/sushant-me/agentiam)](https://github.com/sushant-me/agentiam/releases)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![docs](https://img.shields.io/badge/docs-online-blue.svg)](https://sushant-me.github.io/agentiam/)

`agentiam` interposes a fail-closed control plane and a network-boundary proxy between AI agents and upstream APIs. In the broker path, the agent never receives the upstream secret: the proxy verifies the full lineage, enforces the exact scope-to-origin rule, fetches the secret from its vault after verification, injects it into one outbound request, and scrubs secret reflections from the response.

This repository is the v2.3 reference implementation of the *Agentic Identity & Zero-Standing-Privilege Broker* engineering blueprint. It includes the implementation, a 10,317-test suite (317 behavioral/integration/property tests plus a 10,000-case deterministic matrix), a 100,000-check deterministic stress campaign, a 25-attack / 15-benign benchmark with latency and determinism gates, a terminal demo, a hardened container image, CI, and complete engineering documentation. A separate IEEE-format manuscript and a reader walkthrough accompany the artifact.

---

## Why this exists

Giving autonomous agents static API keys or inherited human OAuth tokens creates three structural failures:

1. **Indistinguishable attribution**: logs show the human's credential, not which model/tool/prompt acted.
2. **Standing privilege**: one prompt injection turns a long-lived key into an automated insider.
3. **Unbounded delegation**: when an agent spawns a sub-agent, privileges are copied wholesale instead of narrowed.

`agentiam` addresses all three with deterministic rules. No LLM is consulted for an authorization decision: the same token, policy, clock, and revocation state always produce the same verdict.

## Security guarantees

| ID | Guarantee | Deterministic mechanism |
|----|-----------|-------------------------|
| G1 | Zero standing privilege | Secrets live in a vault adapter and are injected only inside the boundary proxy; client `Authorization`/`Cookie` headers are stripped and upstream responses are scrubbed in raw, URL, Base64, and hex forms. |
| G2 | Tamper-evident workload identity | Every root token pins `sha256(canonical_json(model_id, system_prompt_sha256, mcp_lock_sha256, owner, sub))`. Changing the model, prompt, or audited tool lockfile breaks continuity. |
| G3 | Monotonic delegation | Seven invariants: scope subset, TTL ceiling, bounded depth, lineage continuity, owner immutability, lockfile pinning, and constraint narrowing. |
| G4 | Instant cascading revocation | Every token embeds its full `lineage`; proxy verification checks every `jti` in one parameterized SQLite WAL query. Revoking any ancestor kills the subtree in O(depth). |
| G5 | Fail-closed parsing and verification | Strict JSON rejects duplicate keys, `NaN`/`Infinity`, lone surrogates, BOM, invalid UTF-8, trailing data, and excessive nesting; strict YAML, strict Base64, bounded bodies, ±5s clock skew, and SSRF/path guards deny ambiguity. Store/audit errors deny. |
| G6 | Tamper-evident attribution | Every event is Ed25519-signed over canonical JSON and hash-chained; each append fsyncs `events.jsonl` and atomically replaces a signed `head.json` checkpoint. Failed head writes are rolled back. |

## Architecture

```text
Human sponsor ──(admin auth)──► POST /v1/mint
                                     │  Ed25519 root token, short TTL
Agent A ──(parent token)──────► POST /v1/delegate
                                     │  attenuated child token + full lineage
Agent B ──(X-AgentIAM-Token)──► /proxy/<scope>/<upstream-path>
                                     │
                     ┌───────────────▼────────────────┐
                     │ verify signature + schema       │
                     │ verify time (skew ±5 s)         │
                     │ verify full-lineage revocation  │
                     │ enforce scope → method/path     │
                     │ enforce repo + quota constraints│
                     │ seal INJECT_ALLOW audit event    │
                     └───────────────┬────────────────┘
                                     │ only now is an upstream socket opened
                     vault.get_secret(ref) → inject header → upstream
                     scrub response body/headers → audit scrub event if needed
```

Control-plane endpoints:

| Endpoint | Authentication | Purpose |
|----------|----------------|---------|
| `POST /v1/mint` | `X-AgentIAM-Admin` or `Authorization: Bearer` with the admin secret | Human sponsor registers a root workload session. |
| `POST /v1/delegate` | `X-AgentIAM-Token: <parent>` | Agent requests an attenuated child token. |
| `POST /v1/revoke` | Admin secret | Revoke a `jti`; all descendants are immediately invalid. |
| `GET /healthz` | none | Liveness only. |
| `ANY /proxy/<scope>/<upstream-path>` | `X-AgentIAM-Token` | Boundary proxy with JIT injection and scrubbing. |

The admin secret is read from the configured vault reference (`admin_token_ref`, default `AGENTIAM_ADMIN_TOKEN`); the broker refuses to start if it cannot be resolved.

## Quick start

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/sushant-me/agentiam.git
cd agentiam
uv sync --all-groups

# Generate a token signing keypair and a separate audit signing keypair.
uv run agentiam keygen --out ./keys

# Configure local secrets. Use strong random values in real deployments.
export AGENTIAM_ADMIN_TOKEN="admin_$(openssl rand -hex 24)"
export GITHUB_READ_TOKEN="ghp_..."
export GITHUB_COMMENT_TOKEN="ghp_..."

# Validate keys, config, audit, state and vault without binding a socket.
uv run agentiam doctor --config config/broker.yaml

# Start the broker + boundary proxy (loopback only by default).
uv run agentiam serve --config config/broker.yaml
```

Open **http://127.0.0.1:8443/ui** and enter the admin secret to use the browser console.

![agentiam browser console](docs/images/dashboard.png)

**[Watch the Codex filter demo](docs/video/codex_agentiam_filter_demo.mp4)** (27 seconds): a real Codex CLI MCP session where one tool call is allowed and scrubbed and a second call is denied with `scope_violation` before any upstream request. The [full 60-second console walkthrough](docs/video/agentiam_product_demo.mp4) covers mint, delegation, revocation and audit in the browser UI.

![Codex MCP call denied by agentiam](docs/images/codex-denied.png)

**For security teams:** the [two-week fixed-scope pilot](docs/PILOT.md) takes one agent workflow from a standing API key to a verified authorization boundary. For protocol feedback, the [MCP call-authorization proposal](docs/MCP_PROPOSAL.md) is open for discussion.

The sample config resolves relative paths against the directory containing `broker.yaml`, so `config/broker.yaml` points at `../keys`, `../state`, `../audit`, and `./scopes.yaml`.

`doctor` performs the same integrity checks as `serve` without opening a listener. Like `serve`, it may initialize empty audit/state files on a first run; it never prints the admin secret.

### Container quick start

The image runs as UID 10001 with a read-only root filesystem in Compose, drops every capability, enables `no-new-privileges`, and publishes only `127.0.0.1:8443`. A named volume holds keys, state, and audit.

```bash
export AGENTIAM_ADMIN_TOKEN="admin_$(openssl rand -hex 24)"
docker compose build
docker compose run --rm agentiam keygen --out /var/lib/agentiam/keys
docker compose up -d
curl -sS http://127.0.0.1:8443/healthz
docker compose exec agentiam agentiam doctor --config /etc/agentiam/broker.yaml --allow-public-bind
```

Replace `docker/broker.yaml` and `docker/scopes.yaml` with your tenant policy and supply upstream secrets through the environment or a mounted vault file. Terminate TLS and authenticate agents at an mTLS reverse proxy in front of the container; do not expose port 8443 directly to an untrusted network. To rebuild and exercise the container security properties, run `./scripts/docker_smoke.sh`.

### Connect an agent

Any agent that can run a shell or HTTP tool can use the broker without a native plugin:

```bash
export AGENTIAM_TOKEN="<short-lived token from Mint>"
scripts/agentiam_call.sh --scope demo:echo:read --path /echo
```

The wrapper reads the token only from `AGENTIAM_TOKEN` or a 0600 `AGENTIAM_TOKEN_FILE` and sends it as `X-AgentIAM-Token`. The [agent integration guide](integrations/README.md) has the OpenCode, Codex, DeepSeek Harness, Ollama, and LangChain tool-call patterns, including a standard-library Ollama tool handler.

Mint a root token as the human sponsor:

```bash
ROOT=$(curl -sS http://127.0.0.1:8443/v1/mint \
  -H "Content-Type: application/json" \
  -H "X-AgentIAM-Admin: $AGENTIAM_ADMIN_TOKEN" \
  -d '{
    "sub": "spiffe://corp.local/agent/pr-reviewer",
    "owner": "alice@corp.local",
    "model_id": "claude-sonnet-4-6",
    "system_prompt_sha256": "'"$(sha256sum prompts/reviewer.txt | cut -d" " -f1)"'",
    "mcp_lock_sha256": "'"$(sha256sum mcp-lock.json | cut -d" " -f1)"'",
    "scopes": ["github:pr:read", "github:comment:write"],
    "constraints": {"repo": "sushant-me/verifymcp", "max_requests": 20},
    "ttl_seconds": 300
  }' | jq -r .token)
```

For an auditmcp lockfile, prefer the CLI, which validates the lockfile's internal `tools_digest` before pinning its exact bytes:

```bash
uv run agentiam mint --config config/broker.yaml \
  --sub spiffe://corp.local/agent/pr-reviewer \
  --owner alice@corp.local --model-id claude-sonnet-4-6 \
  --system-prompt-file prompts/reviewer.txt \
  --mcp-lock mcp-lock.json \
  --scope github:pr:read --scope github:comment:write \
  --constraint repo=sushant-me/verifymcp --constraint max_requests=20
```

Delegate a narrowed child:

```bash
uv run agentiam delegate --config config/broker.yaml \
  --parent-token-file root.json \
  --sub spiffe://corp.local/agent/pr-reviewer-sub \
  --model-id claude-sonnet-4-6 \
  --system-prompt-file prompts/sub.txt \
  --scope github:pr:read \
  --constraint repo=sushant-me/verifymcp --constraint max_requests=5 \
  --ttl-seconds 60
```

Call an upstream API through the boundary proxy, never with a real API key:

```bash
curl -sS http://127.0.0.1:8443/proxy/github:pr:read/repos/sushant-me/verifymcp/pulls \
  -H "X-AgentIAM-Token: $CHILD_TOKEN"
```

Kill an entire delegation tree immediately:

```bash
uv run agentiam revoke --config config/broker.yaml "$ROOT_JTI" --reason "lethal_trifecta"
```

Verify attribution offline:

```bash
uv run agentiam verify-audit audit/events.jsonl \
  --public-key audit/public_key.pem \
  --expected-head "$(jq -r .head_hash audit/head.json)"
```

### 60-second demo

```bash
./scripts/demo.sh
```

The demo starts a local mock upstream and the real broker, then shows: sponsor mint → attenuated delegation → scope-escalation denial → JIT credential injection (client `Authorization` replaced and `Cookie` stripped) → raw secret reflection scrubbed → root revocation killing the child → offline audit verification.

## Evaluation (author-built suites)

Run the complete release gate with:

```bash
./scripts/verify.sh
```

Current machine-recorded results:

| Gate | Result |
|------|--------|
| Pytest unit/crypto/HTTP/audit/CLI/property suite | **10,317 passed**: 317 behavioral tests plus 10,000-case deterministic matrix |
| Deterministic stress campaign | **100,000 checks**, 0 failures: 40,000 token mutations, 20,000 delegation-tree checks, 40,000 strict-JSON checks |
| Adversarial benchmark | **25 / 25 blocked** (100%), including all A01–A25 blueprint classes |
| Benign benchmark | **15 / 15 pass**, **0.0% false positives** |
| Token verification + WAL lineage check | **p95 0.6950 ms** over 1,500 calls (target < 2.0 ms) |
| Determinism | Three consecutive benchmark runs produce the identical findings digest |
| Offline audit gate | Valid log accepted with external head; tampered copy rejected |

Full machine-readable results are written by the release gate to `benchmarks/results.json` and `benchmarks/results_stress.json`; the evaluation numbers in the accompanying manuscript are generated from those files. These suites are author-built; they demonstrate the specified invariants and attack classes, not resistance to every imaginable attacker.

A separate three-model prompt-injection case study is documented in [docs/INJECTION_EVAL.md](docs/INJECTION_EVAL.md), with a [90-second walkthrough](docs/video/agentiam_injection_case_study.mp4) of the captured runs. The same injected MCP `send_email` call wrote the local mail log in 3/3 standing-credential baseline runs and was denied with `scope_violation` in 3/3 agentiam runs.

## Repository layout

```text
agentiam/
├── pyproject.toml                 # uv / hatchling package, CLI entry point
├── Dockerfile                     # pinned multi-stage, non-root, read-only runtime image
├── docker-compose.yml             # hardened single-broker deployment profile
├── docker/                        # container broker.yaml and scopes.yaml
├── .github/                       # pinned verify workflow, Dependabot, CODEOWNERS
├── config/
│   ├── broker.yaml                # trust domain, TTL/depth ceilings, bind/vault/key paths
│   └── scopes.yaml                # explicit scope → origin/method/path-regex/header binding
├── src/agentiam/
│   ├── strict_json.py             # duplicate-key/NaN/surrogate/BOM/depth-rejecting JSON
│   ├── identity.py                # SPIFFE grammar, workload fingerprint, Ed25519 key custody
│   ├── delegation.py              # canonical tokens, chain verification, 7 attenuation invariants
│   ├── revocation.py              # SQLite WAL tombstones, lineage query, durable quotas
│   ├── vault.py                   # EnvVault, FileVault, VaultAdapter protocol
│   ├── injector.py                # Starlette ZSP proxy, SSRF guard, 4-encoding scrubber, control API
│   ├── audit.py                   # signed hash-chained JSONL, atomic signed head, verifier
│   ├── config.py                  # strict YAML + cross-field validation
│   ├── runtime.py                 # component wiring and startup integrity checks
│   ├── cli.py                     # keygen | doctor | serve | mint | delegate | revoke | verify-audit
│   └── errors.py                  # stable denial codes
├── benchmarks/
│   ├── attacks.json               # 25 adversarial IAM scenarios (A01-A25)
│   ├── benign.json                # 15 valid workflows (B01-B15)
│   └── run_bench.py               # block/FP/latency/determinism gates
├── scripts/
│   ├── verify.sh                  # eight-gate ship check
│   ├── docker_smoke.sh            # build image and test non-root/read-only startup
│   ├── demo.sh / demo.py          # 60-second terminal demo
│   ├── stress_100k.py             # deterministic 100,000-check campaign
│   └── audit_roundtrip.py         # offline verify-audit gate
├── tests/                         # unit, crypto, HTTP, audit, revocation, CLI, property tests
└── docs/                          # architecture, threat model, deployment, compliance
```

## Deliberate engineering choices and blueprint deviations

These are intentional, security-driven interpretations of the blueprint; see [docs/COMPLIANCE.md](docs/COMPLIANCE.md) for the requirement-by-requirement matrix.

- **Relative config paths resolve from the config file's directory**, not the process CWD. The sample config therefore uses `../keys`, `../state`, and `../audit`.
- **Tokens are never JWTs.** The wire token is strict unpadded base64url of canonical JSON with a detached Ed25519 signature stored in `sig`; there is no `alg` field, no `jku`/`x5u`, and no JSON header to confuse.
- **`mcp_lock_sha256` is the SHA-256 of the exact validated `mcp-lock.json` bytes.** For auditmcp lockfiles, the broker first recomputes the internal `tools_digest` and rejects a corrupt or tampered lockfile.
- **Lockfile byte validation is a CLI-path guarantee.** `agentiam mint --mcp-lock` reads the lockfile, recomputes `tools_digest`, and pins exact bytes. The HTTP `/v1/mint` API accepts a precomputed `mcp_lock_sha256` from the authenticated admin sponsor and does not receive the lockfile itself; an operator using HTTP must pass the pin produced by the validated workflow. Treat the admin credential as the authority for that pin.
- **Delegation never permits lockfile re-attestation.** Any child lock pin that differs from the parent is `workload_mismatch`; there is no privileged re-attestation flag in v2.0.
- **Constraints are enforced, not just metadata.** `repo` must prefix `/repos/<owner>/<repo>/...`; `max_requests` is a durable, hierarchical budget stored in SQLite for each token that declares it. A request charges every ancestor budget present in its lineage.
- **Separate audit signing key.** `keygen` emits `signing_key.pem`/`public_key.pem` and `audit_signing_key.pem`/`audit_public_key.pem`. The audit key can remain stable while token keys rotate; `verify-audit` accepts multiple `--public-key` arguments for audit-key history.
- **`secret_reflection_scrubbed` is an outcome label, not an HTTP denial.** A reflected secret is scrubbed and the request normally still returns the upstream status (200 in the benchmark), with an `INJECT_SCRUB` audit event; the benchmark reports the blueprint's label for that secure outcome.
- **Config key rotation** uses `active_signing_key` + derived `active_kid` (optional consistency check) and `verify_public_keys`. The active public key is derived from the private key; a sibling `public_key.pem` that does not match is refused at startup.
- **Added durable quotas** table in the same SQLite WAL database; expiry pruning removes both tombstones and quota rows at `expires_at + clock_skew_seconds`.
- **Added `CONTROL_DENY` audit event** for rejected control-plane requests; proxy denials remain `INJECT_DENY`. Upstream 3xx responses are blocked fail-closed with `scope_violation` and audited as a post-injection `INJECT_DENY`.
- **The stateless `hashicorp_vault` adapter is not bundled.** Its config value is rejected with a clear error; `EnvVault` and `FileVault` ship, and `VaultAdapter` is a runtime-checkable protocol for embedding a custom adapter. This is stricter than a silent fallback.
- **Extra fields in `broker.yaml`** (`scopes_file`, `active_kid`, `verify_public_keys`, `audit_signing_key`, `vault_file`, `admin_token_ref`, `max_response_bytes`, `upstream_timeout_seconds`) implement rotation, vault selection, admin auth, and bounded responses. Unknown fields are rejected.
- **Bounded response buffering before scrubbing.** Responses are read up to `max_response_bytes` and scrubbed as a whole so a secret cannot split across streaming chunk boundaries; redirects and unsupported content encodings are rejected.

## Honest limitations

- **No software can be made uncopyable once distributed.** The design, tests, and paper can be original and cryptographically bound, but source code and ideas can be copied. This repository uses an MIT license with citation metadata; it does not claim DRM or AI-copy prevention.
- **Userspace trust boundary.** Root access on the broker host, the signing key, the vault, or the operator config compromises the broker. `agentiam` is not a kernel or hardware HSM.
- **Scrubbing is defense in depth.** Four canonical encodings plus URL-safe/uppercase/lowercase variants and gzip/deflate decoding catch accidental or naive reflections. A malicious upstream can exfiltrate out-of-band or with a custom cipher; outbound network policy must still restrict upstream egress.
- **`repo` constraints assume GitHub-style paths** (`/repos/<owner>/<repo>/...`). A token with `repo` set that calls a non-GitHub path is denied.
- **Single-writer audit directory.** Multi-replica deployments need per-replica audit directories or a centralized append-only sink; an external file lock across processes is not provided beyond the single-writer assumption.
- **No bundled mTLS reverse proxy, HSM/KMS signer, or HashiCorp Vault adapter.** `bind_host` defaults to loopback; non-loopback binds require `--allow-public-bind` and should sit behind an mTLS proxy.
- **Author-built evaluation corpus.** The 25 attacks and 15 benign workflows cover the blueprint classes and passed 100%/0%; they are not a proof of universal security. The accompanying manuscript gives the full limitations.
- **Not published yet.** The accompanying manuscript is formatted for IEEE conference submission; submission, peer review, and acceptance are separate steps.

## Documentation

- [Online documentation](https://sushant-me.github.io/agentiam/): rendered architecture, security, deployment and writing
- [Position and comparison](docs/POSITION.md): the category, honest comparison table, and non-goals
- [Fixed-scope pilot](docs/PILOT.md): a two-week implementation and evidence package for one workflow
- [MCP call-authorization proposal](docs/MCP_PROPOSAL.md): draft profile for workload identity, lineage revocation, and decision receipts
- [Browser console](docs/DASHBOARD.md): login, dashboard, mint, delegate, boundary test, revocation, audit
- [Evaluation and reproduction](docs/BENCHMARK.md): exact release 2.3.0 results, matrix coverage, and what the tests do not prove
- [Agent integrations](integrations/README.md): shell wrapper, OpenCode, Codex, DeepSeek Harness and Ollama tool-call patterns
- [Architecture](docs/ARCHITECTURE.md): protocol, schemas, verification order, quotas, audit design
- [Threat model and security](docs/SECURITY.md): adversary capabilities, guarantees, denial codes, incident response
- [Deployment](docs/DEPLOYMENT.md): production checklist, key rotation, backups, monitoring
- [Roadmap and compatibility](docs/ROADMAP.md): schema stability, near-term adapters, non-goals
- [Contributing](CONTRIBUTING.md): development workflow, change map, security report route
- [Releasing](docs/RELEASING.md): tag-driven releases, checksums, provenance attestations and PyPI trusted publishing
- [Blueprint compliance](docs/COMPLIANCE.md): requirement-by-requirement matrix
- The IEEE-format manuscript and the start-to-finish reader walkthrough are delivered separately with the submission.

## Feedback and pilots

If the design helps your team, a star helps other engineers find it. More useful: open an issue with your threat model, critique the MCP profile, or request the [two-week fixed-scope pilot](docs/PILOT.md). The goal is real deployment feedback, not vanity metrics.

## Citation

See [CITATION.cff](CITATION.cff). A BibTeX entry for the manuscript is included with the separately delivered paper files.

## License

MIT License. Copyright (c) 2026 Sushant Poudel. See [LICENSE](LICENSE).
