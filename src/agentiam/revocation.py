"""Durable SQLite WAL revocation store with O(depth) lineage checks."""

from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Sequence
from pathlib import Path

from .errors import AgentIAMError, DenialCode

SCHEMA = """
CREATE TABLE IF NOT EXISTS revocations (
    jti          TEXT PRIMARY KEY,
    revoked_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    reason       TEXT NOT NULL,
    actor        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revocations_exp ON revocations(expires_at);
CREATE TABLE IF NOT EXISTS quotas (
    jti          TEXT PRIMARY KEY,
    limit_count  INTEGER NOT NULL,
    used_count   INTEGER NOT NULL DEFAULT 0,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quotas_exp ON quotas(expires_at);
"""


class RevocationStoreError(AgentIAMError):
    """Raised whenever the revocation store cannot produce a trustworthy answer."""

    def __init__(self, message: str) -> None:
        super().__init__(DenialCode.REVOCATION_STORE_ERROR, message)


def _require_text(value: object, name: str, *, max_length: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise RevocationStoreError(
            f"{name} must be a non-empty string of at most {max_length} chars"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise RevocationStoreError(f"{name} contains control characters")
    return value


class RevocationStore:
    """Single-process, durable revocation store.

    All methods fail closed: any SQLite or I/O error becomes a
    ``revocation_store_error`` denial rather than "not revoked".
    """

    def __init__(
        self,
        path: str | Path,
        *,
        clock_skew_seconds: int = 5,
        busy_timeout_ms: int = 250,
    ) -> None:
        if type(clock_skew_seconds) is not int or not 0 <= clock_skew_seconds <= 60:
            raise RevocationStoreError("clock_skew_seconds must be between 0 and 60")
        if type(busy_timeout_ms) is not int or not 1 <= busy_timeout_ms <= 10_000:
            raise RevocationStoreError("busy_timeout_ms must be between 1 and 10000")
        self.path = Path(path)
        self.clock_skew_seconds = clock_skew_seconds
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            conn = sqlite3.connect(
                str(self.path),
                timeout=busy_timeout_ms / 1000.0,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn = conn
            conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise RevocationStoreError("revocation store could not enable WAL mode")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(SCHEMA)
            try:
                if self.path.exists() and stat.S_ISREG(self.path.stat().st_mode):
                    os.chmod(self.path, 0o600)
            except OSError as exc:
                raise RevocationStoreError(
                    f"cannot secure revocation store permissions: {exc}"
                ) from exc
        except AgentIAMError:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            raise
        except (sqlite3.Error, OSError) as exc:
            if self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.close()
                self._conn = None
            raise RevocationStoreError(f"cannot open revocation store: {exc}") from exc

    def _connection(self) -> sqlite3.Connection:
        conn = self._conn
        if conn is None:
            raise RevocationStoreError("revocation store is closed")
        return conn

    def revoke(
        self,
        jti: str,
        *,
        revoked_at: int,
        expires_at: int,
        reason: str,
        actor: str,
    ) -> bool:
        """Durably insert a tombstone; return True iff this call inserted it."""

        clean_jti = _require_text(jti, "jti")
        clean_reason = _require_text(reason, "reason")
        clean_actor = _require_text(actor, "actor")
        if type(revoked_at) is not int or type(expires_at) is not int:
            raise RevocationStoreError("revocation timestamps must be integers")
        if revoked_at < 0 or expires_at <= revoked_at:
            raise RevocationStoreError("expires_at must be greater than revoked_at")
        with self._lock:
            try:
                cursor = self._connection().execute(
                    "INSERT INTO revocations (jti, revoked_at, expires_at, reason, actor) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(jti) DO NOTHING",
                    (clean_jti, revoked_at, expires_at, clean_reason, clean_actor),
                )
                return cursor.rowcount > 0
            except sqlite3.Error as exc:
                raise RevocationStoreError(f"revocation write failed: {exc}") from exc

    def is_any_revoked(self, jtis: Sequence[str]) -> bool:
        """Return True if any jti in the full lineage has a live tombstone."""

        if not jtis or len(jtis) > 64:
            raise RevocationStoreError("lineage must contain 1-64 jti values")
        clean = [_require_text(item, "lineage jti") for item in jtis]
        unique = list(dict.fromkeys(clean))
        placeholders = ",".join("?" for _ in unique)
        query = f"SELECT jti FROM revocations WHERE jti IN ({placeholders}) LIMIT 1"
        with self._lock:
            try:
                row = self._connection().execute(query, unique).fetchone()
                return row is not None
            except sqlite3.Error as exc:
                raise RevocationStoreError(f"revocation query failed: {exc}") from exc

    def prune(self, now: int | None = None) -> int:
        """Delete tombstones and quota rows that expired strictly before ``now - skew``."""

        current = int(time.time()) if now is None else now
        if type(current) is not int:
            raise RevocationStoreError("now must be an integer")
        with self._lock:
            try:
                cursor = self._connection().execute(
                    "DELETE FROM revocations WHERE expires_at + ? < ?",
                    (self.clock_skew_seconds, current),
                )
                removed = int(cursor.rowcount)
                quota_cursor = self._connection().execute(
                    "DELETE FROM quotas WHERE expires_at + ? < ?",
                    (self.clock_skew_seconds, current),
                )
                return removed + int(quota_cursor.rowcount)
            except sqlite3.Error as exc:
                raise RevocationStoreError(f"revocation prune failed: {exc}") from exc

    def count(self) -> int:
        with self._lock:
            try:
                row = self._connection().execute("SELECT COUNT(*) FROM revocations").fetchone()
                if row is None:
                    raise RevocationStoreError("revocation count returned no row")
                return int(row[0])
            except sqlite3.Error as exc:
                raise RevocationStoreError(f"revocation count failed: {exc}") from exc

    def set_quota(self, jti: str, *, limit_count: int, expires_at: int) -> None:
        """Persist the max_requests budget attached to a token."""

        clean_jti = _require_text(jti, "jti")
        if type(limit_count) is not int or limit_count < 1:
            raise RevocationStoreError("quota limit must be a positive integer")
        if type(expires_at) is not int or expires_at < 0:
            raise RevocationStoreError("quota expiry must be a non-negative integer")
        with self._lock:
            try:
                self._connection().execute(
                    "INSERT INTO quotas (jti, limit_count, used_count, expires_at) "
                    "VALUES (?, ?, 0, ?)",
                    (clean_jti, limit_count, expires_at),
                )
            except sqlite3.Error as exc:
                raise RevocationStoreError(f"quota write failed: {exc}") from exc

    def consume_quota(self, lineage: Sequence[str]) -> bool:
        """Atomically charge every ancestor budget that exists for this lineage.

        Returns False (and charges nothing) if any token in the lineage has
        exhausted its budget.  Rejects all requests fail-closed if the
        transaction cannot commit.
        """

        if not lineage or len(lineage) > 64:
            raise RevocationStoreError("lineage must contain 1-64 jti values")
        unique = list(dict.fromkeys(_require_text(item, "lineage jti") for item in lineage))
        with self._lock:
            conn = self._connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                charged: list[str] = []
                for jti in unique:
                    row = conn.execute(
                        "SELECT limit_count, used_count FROM quotas WHERE jti = ?",
                        (jti,),
                    ).fetchone()
                    if row is None:
                        continue
                    limit_count, used_count = int(row[0]), int(row[1])
                    if used_count >= limit_count:
                        conn.execute("ROLLBACK")
                        return False
                    charged.append(jti)
                for jti in charged:
                    conn.execute(
                        "UPDATE quotas SET used_count = used_count + 1 WHERE jti = ?",
                        (jti,),
                    )
                conn.execute("COMMIT")
                return True
            except sqlite3.Error as exc:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise RevocationStoreError(f"quota transaction failed: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            conn = self._conn
            self._conn = None
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error as exc:
                    raise RevocationStoreError(f"revocation store close failed: {exc}") from exc

    def __enter__(self) -> RevocationStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
