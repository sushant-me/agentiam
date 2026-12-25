from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agentiam.errors import DenialCode
from agentiam.revocation import RevocationStore, RevocationStoreError


def _store(tmp_path: Path, **kwargs: object) -> RevocationStore:
    return RevocationStore(tmp_path / "state" / "revocations.sqlite3", **kwargs)


def test_store_schema_wal_and_permissions(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        path = store.path
        assert path.exists()
        assert (path.stat().st_mode & 0o777) == 0o600
        with sqlite3.connect(path) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()
            synchronous = conn.execute("PRAGMA synchronous").fetchone()
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert mode is not None and str(mode[0]).lower() == "wal"
        assert synchronous is not None and int(synchronous[0]) == 2
        assert {"revocations", "quotas"} <= tables
    finally:
        store.close()


def test_revoke_and_lineage_query(tmp_path: Path) -> None:
    with _store(tmp_path, clock_skew_seconds=5) as store:
        assert store.revoke(
            "tok_" + "a" * 32, revoked_at=100, expires_at=200, reason="test", actor="alice"
        )
        assert not store.revoke(
            "tok_" + "a" * 32, revoked_at=101, expires_at=300, reason="again", actor="bob"
        )
        assert store.is_any_revoked(["tok_" + "a" * 32])
        assert store.is_any_revoked(["tok_" + "b" * 32, "tok_" + "a" * 32])
        assert not store.is_any_revoked(["tok_" + "c" * 32])
        assert store.count() == 1


def test_revocation_persists_across_reopen(tmp_path: Path) -> None:
    path = tmp_path / "state" / "revocations.sqlite3"
    with RevocationStore(path) as first:
        first.revoke("tok_persist", revoked_at=10, expires_at=1000, reason="r", actor="a")
    with RevocationStore(path) as second:
        assert second.is_any_revoked(["tok_persist"])
        assert second.count() == 1


def test_prune_boundary(tmp_path: Path) -> None:
    with _store(tmp_path, clock_skew_seconds=5) as store:
        store.revoke("tok_old", revoked_at=10, expires_at=100, reason="old", actor="a")
        store.revoke("tok_edge", revoked_at=10, expires_at=200, reason="edge", actor="a")
        store.revoke("tok_fresh", revoked_at=10, expires_at=300, reason="fresh", actor="a")
        # now = expires_at + skew is not strictly greater, so tok_edge survives.
        assert store.prune(now=205) == 1
        assert not store.is_any_revoked(["tok_old"])
        assert store.is_any_revoked(["tok_edge"])
        assert store.is_any_revoked(["tok_fresh"])
        assert store.prune(now=206) == 1
        assert not store.is_any_revoked(["tok_edge"])
        assert store.is_any_revoked(["tok_fresh"])
        assert store.count() == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"jti": "", "revoked_at": 1, "expires_at": 2, "reason": "r", "actor": "a"},
        {"jti": "tok_x", "revoked_at": 2, "expires_at": 2, "reason": "r", "actor": "a"},
        {"jti": "tok_x", "revoked_at": -1, "expires_at": 2, "reason": "r", "actor": "a"},
        {"jti": "tok_x", "revoked_at": 1, "expires_at": 2, "reason": "", "actor": "a"},
        {"jti": "tok_x", "revoked_at": 1, "expires_at": 2, "reason": "r", "actor": ""},
        {"jti": "tok_x", "revoked_at": True, "expires_at": 2, "reason": "r", "actor": "a"},
    ],
)
def test_revoke_input_validation(tmp_path: Path, kwargs: dict[str, object]) -> None:
    with _store(tmp_path) as store, pytest.raises(RevocationStoreError):
        store.revoke(**kwargs)  # type: ignore[arg-type]


def test_lineage_query_input_validation(tmp_path: Path) -> None:
    with _store(tmp_path) as store:
        with pytest.raises(RevocationStoreError):
            store.is_any_revoked([])
        with pytest.raises(RevocationStoreError):
            store.is_any_revoked(["tok_" + "a" * 32] * 65)
        with pytest.raises(RevocationStoreError):
            store.is_any_revoked([""])


def test_closed_store_fails_closed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.close()
    store.close()  # idempotent
    with pytest.raises(RevocationStoreError) as exc:
        store.is_any_revoked(["tok_any"])
    assert exc.value.code == DenialCode.REVOCATION_STORE_ERROR
    with pytest.raises(RevocationStoreError):
        store.revoke("tok_any", revoked_at=1, expires_at=2, reason="r", actor="a")
    with pytest.raises(RevocationStoreError):
        store.consume_quota(["tok_any"])


def test_corrupt_store_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "state" / "revocations.sqlite3"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not a sqlite database at all")
    with pytest.raises(RevocationStoreError):
        RevocationStore(path)


def test_store_error_after_sqlite_connection_failure(tmp_path: Path) -> None:
    with _store(tmp_path) as store:
        assert store._conn is not None
        store._conn.close()
        with pytest.raises(RevocationStoreError):
            store.is_any_revoked(["tok_any"])


def test_quota_consume_and_hierarchical_limits(tmp_path: Path) -> None:
    with _store(tmp_path) as store:
        root = "tok_" + "1" * 32
        child = "tok_" + "2" * 32
        store.set_quota(root, limit_count=2, expires_at=1000)
        store.set_quota(child, limit_count=1, expires_at=1000)
        # First child request charges both root and child.
        assert store.consume_quota([root, child])
        # Second child request fails on the child's exhausted budget without
        # charging the root a second time.
        assert not store.consume_quota([root, child])
        # Root still has one remaining slot for another descendant.
        grandchild = "tok_" + "3" * 32
        assert store.consume_quota([root, grandchild])
        assert not store.consume_quota([root, grandchild])
        with sqlite3.connect(store.path) as conn:
            rows = dict(conn.execute("SELECT jti, used_count FROM quotas").fetchall())
        assert rows[root] == 2
        assert rows[child] == 1
        assert grandchild not in rows


def test_quota_persistence_and_prune(tmp_path: Path) -> None:
    path = tmp_path / "state" / "revocations.sqlite3"
    with RevocationStore(path, clock_skew_seconds=5) as store:
        store.set_quota("tok_q", limit_count=1, expires_at=100)
        assert store.consume_quota(["tok_q"])
        assert not store.consume_quota(["tok_q"])
    with RevocationStore(path, clock_skew_seconds=5) as store:
        assert not store.consume_quota(["tok_q"])
        assert store.prune(now=106) == 1
        # A pruned quota no longer blocks because the token itself is expired.
        assert store.consume_quota(["tok_q"])


def test_quota_input_validation(tmp_path: Path) -> None:
    with _store(tmp_path) as store:
        with pytest.raises(RevocationStoreError):
            store.set_quota("tok_q", limit_count=0, expires_at=100)
        with pytest.raises(RevocationStoreError):
            store.set_quota("tok_q", limit_count=1, expires_at=-1)
        with pytest.raises(RevocationStoreError):
            store.set_quota("tok_q", limit_count=True, expires_at=100)
        with pytest.raises(RevocationStoreError):
            store.consume_quota([])
        assert store.consume_quota(["tok_q"])  # no quota is set, so nothing is charged


def test_concurrent_revokes_and_quota_consumption(tmp_path: Path) -> None:
    with _store(tmp_path) as store:

        def revoke(index: int) -> bool:
            return store.revoke(
                f"tok_{index:032x}",
                revoked_at=100 + index,
                expires_at=1000,
                reason="concurrent",
                actor="tester",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(revoke, range(64)))
        assert sum(1 for item in results if item) == 64
        assert store.count() == 64
        store.set_quota("tok_" + "f" * 32, limit_count=25, expires_at=1000)
        with ThreadPoolExecutor(max_workers=8) as pool:
            consumed = list(pool.map(lambda _: store.consume_quota(["tok_" + "f" * 32]), range(50)))
        assert sum(1 for item in consumed if item) == 25
        with sqlite3.connect(store.path) as conn:
            used = conn.execute(
                "SELECT used_count FROM quotas WHERE jti = ?", ("tok_" + "f" * 32,)
            ).fetchone()
        assert used is not None and used[0] == 25


def test_constructor_validates_options(tmp_path: Path) -> None:
    with pytest.raises(RevocationStoreError):
        RevocationStore(tmp_path / "db", clock_skew_seconds=-1)
    with pytest.raises(RevocationStoreError):
        RevocationStore(tmp_path / "db", busy_timeout_ms=0)
