# Roadmap and Compatibility

`agentiam` is a small deterministic core with adapters at its edges. This page records what is intended to stay stable, what may change, and what is deliberately out of scope.

## Compatibility promises

| Surface | Promise |
|---------|---------|
| Token wire schema | `schema_version: 1` is fixed. Any new token field or semantic change requires a new schema version, verifier dispatch, and an explicit migration test. |
| Audit event schema | Events are signed canonical JSON with a fixed field set. New event types are additive; a verifier that does not know a type fails closed. |
| Configuration | `version: 1` is strict: unknown fields are rejected. New optional fields keep a default that preserves current behavior. |
| CLI | Existing command names and exit codes remain stable. New commands are additive. |
| Python API | `agentiam` follows semantic versioning. Breaking imports or constructor signatures require a major version. |
| On-disk state | SQLite schema changes ship with a forward-only migration and a backup note. Audit keys can be rotated without rewriting old events by passing old public keys to verification. |

Release versions follow SemVer. Security fixes get a patch release; new adapters or CLI commands get a minor release; a token or configuration break gets a major release.

## Near-term work

1. **Hardware-backed signing.** Implement `VaultAdapter`/signer adapters for PKCS#11, cloud KMS, and HashiCorp Transit so private keys never enter the broker process.
2. **Deployment reference.** Ship a tested mTLS reverse-proxy example and a Kubernetes manifest with a read-only root filesystem, non-root user, and persistent state volume.
3. **Operations visibility.** Add a structured metrics exporter for counts and latencies only, with a test that query strings, tokens, and secrets never appear in metrics.
4. **Release engineering.** Publish signed wheels and container images from CI with provenance attestations, and add reproducible-build checks.
5. **External evaluation.** Commission an independent red-team review and publish the scope and results alongside the current author-built corpus.

## Research and longer-term work

- A machine-checked model of the token, delegation and revocation state machine (TLA+ or Alloy), with refinement tests against the Python implementation.
- Policy adapters beyond the current `repo` and `max_requests` constraints, while keeping the rule that every child policy is equal or strictly narrower.
- A post-quantum migration study for the signing layer. Ed25519 is the current suite; a future suite must be versioned in the token rather than silently negotiated, and old keys must remain verifiable during a rotation window.
- Federation between trust domains and an OIDC/SPIFFE workload identity bridge, without giving the broker a dependency on an LLM.

## Non-goals

- Making source code or ideas impossible to copy. The project is MIT-licensed and makes no DRM or anti-AI claim.
- Detecting prompt injection inside a model. `agentiam` limits what a compromised agent can do; it does not read the model's mind.
- A universal security proof. The test campaigns are evidence for the implemented invariants, not a proof about every deployment.
