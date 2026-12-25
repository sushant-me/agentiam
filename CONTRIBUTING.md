# Contributing

Thanks for helping improve `agentiam`. The project values small, verifiable changes over large rewrites.

## Development setup

```bash
uv sync --all-groups
.venv/bin/pytest
./scripts/verify.sh
```

`verify.sh` is the release gate: formatting, lint, strict mypy, 10,000-case matrix plus behavioral tests, the 100,000-check stress campaign, the attack/benign benchmark, the offline audit roundtrip and package builds. A pull request should pass it unchanged.

## Where changes belong

| Change | Primary files | Required tests |
|--------|---------------|----------------|
| New scope or upstream policy | `config/scopes.yaml` | configuration and injector tests |
| New constraint | `src/agentiam/delegation.py`, `src/agentiam/injector.py` | delegation, injector and stress tests |
| Token or signing rule | `src/agentiam/delegation.py`, `src/agentiam/identity.py` | delegation, matrix and stress tests |
| Revocation or quota behavior | `src/agentiam/revocation.py` | revocation and injector tests |
| Proxy hygiene or scrubbing | `src/agentiam/injector.py` | injector tests and benchmark |
| Audit schema or verifier | `src/agentiam/audit.py` | audit tests and `scripts/audit_roundtrip.py` |
| New CLI command | `src/agentiam/cli.py` | CLI tests and README |

Read `docs/ARCHITECTURE.md` before changing a boundary. The invariants in the paper and `docs/SECURITY.md` are contracts; changing one requires a new schema version and a migration note.

## Code standards

- Python 3.11, type hints everywhere, `ruff` formatting and linting, strict `mypy` for `src/agentiam`.
- No new runtime dependency without a written reason. The deterministic core must not call a model provider.
- Never log or return a vault secret, token wire value, or admin credential. Audit details stay secret-free.
- Error paths are fail-closed and must map to a stable denial code in `src/agentiam/errors.py`.
- Add a regression test for every security fix and update the relevant documentation in the same change.

## Security reports

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Commit and pull request

Keep commits focused. Describe the threat or user problem, the behavior change, and the commands you ran. Do not include generated keys, vault files, audit logs, or credentials in a commit.
