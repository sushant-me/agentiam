# Releasing

Releases are tag-driven and run the same eight-gate check as local development.

## Release checklist

1. Update the version in `pyproject.toml`, `src/agentiam/__init__.py`, `CITATION.cff`, the container metadata, and `CHANGELOG.md`.
2. Run `./scripts/verify.sh` and `./scripts/docker_smoke.sh` locally.
3. Commit and push `main`.
4. Tag and push:

   ```bash
   git tag -a vX.Y.Z -m "agentiam X.Y.Z"
   git push origin vX.Y.Z
   ```

5. The `release` workflow runs the release gate, the container smoke test, writes `SHA256SUMS`, creates GitHub build-provenance attestations, and publishes a GitHub Release with the wheel, source archive, checksums and generated notes.

## PyPI trusted publishing

The `release` workflow contains a `pypi` job that uses PyPI trusted publishing (OIDC). It is skipped until the repository variable `PYPI_PUBLISH` is set to `true`.

To enable it once:

1. Create or claim the `agentiam` project on PyPI.
2. Add a trusted publisher for owner `sushant-me`, repository `agentiam`, workflow `release.yml`, environment `pypi`.
3. Create a GitHub Actions environment named `pypi` (optionally require reviewer approval).
4. Set the repository variable `PYPI_PUBLISH=true`.
5. Run the `pypi` job from a release workflow run or publish the next tag.

No long-lived PyPI token is stored in GitHub. The job requests a short-lived OIDC token and PyPI trusts only the configured repository, workflow and environment.

## Signing status

The project publishes SHA-256 checksums and GitHub artifact attestations. A Git tag is a normal annotated tag unless the maintainer signs it with their own GPG or SSH key; the repository does not contain a signing private key. Verify a release with `gh attestation verify <artifact> --repo sushant-me/agentiam` and compare `SHA256SUMS`.
