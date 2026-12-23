"""Locked disk-backed SQLite session store for defs and inspectable slices."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from tokdsl._compat import (
    O_BINARY,
    O_NOFOLLOW,
    chmod_safe,
    fchmod_safe,
    is_symlink_loop_error,
    lock_file,
    unlock_file,
)

_SESSION_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_LOCK_MAX_RETRIES = 16


def _index_to_slice_id(index: int) -> str:
    """Convert a 0-based integer index to a bijective base-26 lowercase ID."""
    if index < 0:
        raise ValueError("slice index must be non-negative")
    chars: list[str] = []
    n = index
    while True:
        n, rem = divmod(n, 26)
        chars.append(chr(ord("a") + rem))
        if n == 0:
            break
        n -= 1
    return "".join(reversed(chars))


def _ensure_private_file(path: Path, label: str) -> None:
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_BINARY, 0o600)
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise ValueError(f"{label} must not be a symlink: {path}") from exc
        raise
    try:
        fchmod_safe(fd, 0o600)
    finally:
        os.close(fd)


def _latest_mtime(db_path: Path) -> float:
    latest = db_path.lstat().st_mtime
    wal_path = Path(f"{db_path}-wal")
    try:
        if not wal_path.is_symlink():
            latest = max(latest, wal_path.lstat().st_mtime)
    except FileNotFoundError:
        pass
    return latest


def _unlink_session_files(db_path: Path, lock_path: Path | None) -> bool:
    removed_db = False
    try:
        db_path.unlink()
        removed_db = True
    except (FileNotFoundError, PermissionError):
        pass
    for suffix in ("-wal", "-shm"):
        try:
            Path(f"{db_path}{suffix}").unlink()
        except (FileNotFoundError, PermissionError):
            pass
    if lock_path is not None:
        try:
            lock_path.unlink()
        except (FileNotFoundError, PermissionError):
            pass
    return removed_db


def prune_expired_sessions(
    session_dir: Path,
    ttl_seconds: int = 86400,
    *,
    exclude_db: Path | None = None,
) -> int:
    """Prune expired session SQLite files (and sidecars) without creating a session."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    raw_dir = Path(session_dir).expanduser()
    if raw_dir.is_symlink():
        raise ValueError(f"session_dir must not be a symlink: {raw_dir}")
    if not raw_dir.exists():
        return 0
    resolved_dir = raw_dir.resolve()
    cutoff = time.time() - ttl_seconds
    self_st: os.stat_result | None = None
    if exclude_db is not None:
        try:
            self_st = exclude_db.lstat()
        except FileNotFoundError:
            self_st = None
    removed = 0
    for entry in list(resolved_dir.glob("*.sqlite")):
        if exclude_db is not None and entry.name == exclude_db.name:
            continue
        try:
            entry_st = entry.lstat()
            if self_st is not None and os.path.samestat(entry_st, self_st):
                continue
            if _latest_mtime(entry) >= cutoff:
                continue
        except FileNotFoundError:
            continue

        stem = entry.name.removesuffix(".sqlite")
        lock_path = resolved_dir / f"{stem}.lock"
        # Explicit pre-open check covers Windows where O_NOFOLLOW is 0.
        if lock_path.is_symlink():
            continue
        try:
            fd = os.open(lock_path, os.O_RDWR | O_NOFOLLOW | O_BINARY)
        except FileNotFoundError:
            if _unlink_session_files(entry, None):
                removed += 1
            continue
        except OSError:
            # Includes ELOOP for symlinked lock files; never prune unlocked.
            continue

        acquired = False
        should_unlink_lock = False
        try:
            try:
                lock_file(fd, exclusive=True, blocking=False)
                acquired = True
            except BlockingIOError:
                continue
            try:
                lock_st = os.lstat(lock_path)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(lock_st.st_mode):
                continue
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (lock_st.st_dev, lock_st.st_ino):
                continue
            try:
                entry_st = entry.lstat()
                if self_st is not None and os.path.samestat(entry_st, self_st):
                    continue
                if _latest_mtime(entry) >= cutoff:
                    continue
            except FileNotFoundError:
                continue
            if _unlink_session_files(entry, None):
                removed += 1
                should_unlink_lock = True
        finally:
            try:
                if acquired:
                    unlock_file(fd)
            except OSError:
                pass
            os.close(fd)
        # Unlink the lock file only after closing its handle (Windows forbids
        # deleting open files with WinError 32).
        if should_unlink_lock:
            try:
                lock_path.unlink()
            except (FileNotFoundError, PermissionError):
                pass
    return removed


class SessionStore:
    """Persistent per-session store for alias bindings and omitted-line slices."""

    def __init__(self, session_dir: Path, session_id: str, ttl_seconds: int = 86400) -> None:
        if not isinstance(session_id, str) or _SESSION_ID_RE.fullmatch(session_id) is None:
            raise ValueError(f"Invalid session_id: {session_id!r}")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")

        raw_dir = Path(session_dir).expanduser()
        if raw_dir.is_symlink():
            raise ValueError(f"session_dir must not be a symlink: {raw_dir}")
        raw_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        chmod_safe(raw_dir, 0o700)

        self.session_dir = raw_dir.resolve()
        self.session_id = session_id
        self.ttl_seconds = ttl_seconds
        self.db_path = self.session_dir / f"{session_id}.sqlite"
        self.lock_path = self.session_dir / f"{session_id}.lock"

        if self.db_path.is_symlink():
            raise ValueError(f"session DB must not be a symlink: {self.db_path}")
        if self.lock_path.is_symlink():
            raise ValueError(f"session lock file must not be a symlink: {self.lock_path}")

        with self._locked():
            self._init_db()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        fd: int | None = None
        for _ in range(_LOCK_MAX_RETRIES):
            try:
                candidate = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_BINARY, 0o600)
            except OSError as exc:
                if is_symlink_loop_error(exc):
                    raise ValueError(f"session lock file must not be a symlink: {self.lock_path}") from exc
                raise
            acquired = False
            try:
                fchmod_safe(candidate, 0o600)
                lock_file(candidate, exclusive=True, blocking=True)
                acquired = True
                try:
                    st = os.lstat(self.lock_path)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    raise ValueError(f"session lock file must not be a symlink: {self.lock_path}")
                fst = os.fstat(candidate)
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                    continue
                fd = candidate
                break
            finally:
                if fd is None:
                    try:
                        if acquired:
                            unlock_file(candidate)
                    finally:
                        os.close(candidate)
        if fd is None:
            raise RuntimeError(f"Failed to acquire stable lock file: {self.lock_path}")
        try:
            yield
        finally:
            try:
                unlock_file(fd)
            finally:
                os.close(fd)

    def _chmod_sidecars(self) -> None:
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            try:
                if not sidecar.is_symlink():
                    chmod_safe(sidecar, 0o600)
            except FileNotFoundError:
                continue

    def _connect(self) -> sqlite3.Connection:
        _ensure_private_file(self.db_path, "session DB")
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        with self._locked():
            conn = self._connect()
            try:
                with conn:
                    yield conn
            finally:
                conn.close()
                self._chmod_sidecars()

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS defs (
                        alias TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS slices (
                        seq INTEGER PRIMARY KEY,
                        slice_id TEXT UNIQUE NOT NULL,
                        content TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS read_cache (
                        path TEXT PRIMARY KEY,
                        sha256 TEXT NOT NULL,
                        line_count INTEGER NOT NULL,
                        slice_id TEXT NOT NULL,
                        masked_text TEXT NOT NULL,
                        saw_full INTEGER NOT NULL DEFAULT 1
                    )
                    """
                )
                cols = {row[1] for row in conn.execute("PRAGMA table_info(read_cache)").fetchall()}
                if "saw_full" not in cols:
                    conn.execute(
                        "ALTER TABLE read_cache ADD COLUMN saw_full INTEGER NOT NULL DEFAULT 1"
                    )
        finally:
            conn.close()
            self._chmod_sidecars()

    def set_def(self, alias: str, value: str) -> None:
        if not alias:
            raise ValueError("alias must be non-empty")
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO defs (alias, value)
                VALUES (?, ?)
                ON CONFLICT(alias) DO UPDATE SET value = excluded.value
                """,
                (alias, value),
            )

    def get_def(self, alias: str) -> str | None:
        with self._db() as conn:
            row = conn.execute(
                "SELECT value FROM defs WHERE alias = ?",
                (alias,),
            ).fetchone()
            return row[0] if row is not None else None

    def list_defs(self) -> dict[str, str]:
        with self._db() as conn:
            rows = conn.execute(
                "SELECT alias, value FROM defs ORDER BY alias"
            ).fetchall()
            return {row[0]: row[1] for row in rows}

    def reset_defs(self) -> None:
        with self._db() as conn:
            conn.execute("DELETE FROM defs")

    def save_slice(self, content: str) -> str:
        with self._db() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), -1) + 1 FROM slices"
            ).fetchone()
            next_idx = int(row[0])
            slice_id = _index_to_slice_id(next_idx)
            conn.execute(
                "INSERT INTO slices (seq, slice_id, content) VALUES (?, ?, ?)",
                (next_idx, slice_id, content),
            )
            return slice_id

    def get_slice(
        self,
        slice_id: str,
        start: int = 1,
        end: int | None = None,
    ) -> str | None:
        if start < 1:
            raise ValueError("start must be >= 1")
        if end is not None and end < start:
            raise ValueError("end must be >= start")
        with self._db() as conn:
            row = conn.execute(
                "SELECT content FROM slices WHERE slice_id = ?",
                (slice_id,),
            ).fetchone()
        if row is None:
            return None
        lines = row[0].splitlines()
        return "\n".join(lines[start - 1 : end])

    def get_read_cache(self, path_key: str) -> dict[str, str | int | bool] | None:
        with self._db() as conn:
            row = conn.execute(
                "SELECT sha256, line_count, slice_id, masked_text, saw_full FROM read_cache WHERE path = ?",
                (path_key,),
            ).fetchone()
        if row is None:
            return None
        return {
            "sha256": row[0],
            "line_count": int(row[1]),
            "slice_id": row[2],
            "masked_text": row[3],
            "saw_full": bool(row[4]),
        }

    def set_read_cache(
        self,
        path_key: str,
        sha256: str,
        line_count: int,
        slice_id: str,
        masked_text: str,
        *,
        saw_full: bool = True,
    ) -> None:
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO read_cache (path, sha256, line_count, slice_id, masked_text, saw_full)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    sha256 = excluded.sha256,
                    line_count = excluded.line_count,
                    slice_id = excluded.slice_id,
                    masked_text = excluded.masked_text,
                    saw_full = excluded.saw_full
                """,
                (path_key, sha256, line_count, slice_id, masked_text, 1 if saw_full else 0),
            )

    def prune_expired(self) -> int:
        return prune_expired_sessions(
            self.session_dir,
            self.ttl_seconds,
            exclude_db=self.db_path,
        )
