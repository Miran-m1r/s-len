"""Append-only redacted JSONL audit logger with strict file permissions."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from tokdsl._compat import (
    IS_WINDOWS,
    O_BINARY,
    O_DIRECTORY,
    O_NOFOLLOW,
    chmod_safe,
    fchmod_safe,
    is_symlink_loop_error,
    lock_file,
    unlock_file,
)


def _ensure_private_dir(directory: Path, label: str, *, chmod_existing: bool = False) -> None:
    """Create missing directories with mode 0o700 while refusing symlinks."""
    if directory.is_symlink():
        raise PermissionError(f"{label} directory must not be a symlink: {directory}")
    missing: list[Path] = []
    cur = directory
    while not cur.exists():
        if cur.is_symlink():
            raise PermissionError(f"{label} directory must not be a symlink: {cur}")
        missing.append(cur)
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    for target in reversed(missing):
        target.mkdir(mode=0o700, exist_ok=True)
        chmod_safe(target, 0o700)
    if chmod_existing and not IS_WINDOWS:
        dir_flags = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW
        try:
            fd = os.open(directory, dir_flags)
        except OSError as exc:
            if is_symlink_loop_error(exc):
                raise PermissionError(
                    f"{label} directory must not be a symlink: {directory}"
                ) from exc
            raise
        try:
            fchmod_safe(fd, 0o700)
        finally:
            os.close(fd)


_DEFAULT_MAX_AUDIT_BYTES = 10 * 1024 * 1024
_DEFAULT_AUDIT_BACKUPS = 3


class AuditLogger:
    """Append-only JSONL audit logger with optional size rotation (dirs 0o700, file 0o600, symlink-safe)."""

    def __init__(
        self,
        audit_path: Path,
        *,
        max_bytes: int = _DEFAULT_MAX_AUDIT_BYTES,
        backup_count: int = _DEFAULT_AUDIT_BACKUPS,
    ) -> None:
        raw_path = Path(audit_path).expanduser()
        if raw_path.is_symlink():
            raise PermissionError(f"Audit log must not be a symlink: {raw_path}")
        _ensure_private_dir(raw_path.parent, "Audit")
        self.audit_path = raw_path.parent.resolve() / raw_path.name
        if self.audit_path.is_symlink():
            raise PermissionError(f"Audit log must not be a symlink: {self.audit_path}")
        self.max_bytes = max(0, int(max_bytes))
        self.backup_count = max(0, int(backup_count))

    def _rotate_if_needed(self, incoming_len: int) -> None:
        if self.max_bytes <= 0 or self.backup_count <= 0:
            return
        try:
            if self.audit_path.is_symlink() or not self.audit_path.exists():
                return
            if self.audit_path.stat().st_size + incoming_len <= self.max_bytes:
                return
        except OSError:
            return
        oldest = self.audit_path.parent / f"{self.audit_path.name}.{self.backup_count}"
        try:
            if oldest.exists() or oldest.is_symlink():
                oldest.unlink()
        except OSError:
            pass
        for idx in range(self.backup_count - 1, 0, -1):
            src = self.audit_path.parent / f"{self.audit_path.name}.{idx}"
            dst = self.audit_path.parent / f"{self.audit_path.name}.{idx + 1}"
            try:
                if src.exists() and not src.is_symlink():
                    os.replace(src, dst)
            except OSError:
                pass
        first = self.audit_path.parent / f"{self.audit_path.name}.1"
        try:
            if not self.audit_path.is_symlink():
                os.replace(self.audit_path, first)
        except OSError:
            pass

    def log(
        self,
        *,
        session_id: str,
        tool: str,
        op: str,
        redacted_argv: tuple[str, ...],
        tier: str,
        exit_code: int,
        raw_tokens: int,
        compressed_tokens: int,
    ) -> None:
        """Append one redacted JSONL audit record with mode 0o600."""
        _ensure_private_dir(self.audit_path.parent, "Audit")
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session_id": session_id,
            "tool": tool,
            "op": op,
            "redacted_argv": list(redacted_argv),
            "tier": tier,
            "exit_code": int(exit_code),
            "raw_tokens": max(0, int(raw_tokens)),
            "compressed_tokens": max(0, int(compressed_tokens)),
        }
        line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")

        # Lock a sibling lock file rather than byte 0 of audit.jsonl so Windows
        # mandatory byte locking never blocks concurrent stats/ui/audit readers.
        lock_path = self.audit_path.parent / f"{self.audit_path.name}.lock"
        if lock_path.is_symlink():
            raise PermissionError(f"Audit lock must not be a symlink: {lock_path}")
        lock_flags = os.O_RDWR | os.O_CREAT | O_NOFOLLOW | O_BINARY
        try:
            lock_fd = os.open(lock_path, lock_flags, 0o600)
        except OSError as exc:
            if is_symlink_loop_error(exc):
                raise PermissionError(f"Audit lock must not be a symlink: {lock_path}") from exc
            raise
        acquired = False
        try:
            fchmod_safe(lock_fd, 0o600)
            lock_file(lock_fd, exclusive=True, blocking=True)
            acquired = True
            self._rotate_if_needed(len(line))

            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW | O_BINARY
            # Explicit pre-open check covers Windows where O_NOFOLLOW is 0.
            if self.audit_path.is_symlink():
                raise PermissionError(f"Audit log must not be a symlink: {self.audit_path}")
            try:
                fd = os.open(self.audit_path, flags, 0o600)
            except OSError as exc:
                if is_symlink_loop_error(exc):
                    raise PermissionError(f"Audit log must not be a symlink: {self.audit_path}") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Audit log must be a regular file: {self.audit_path}")
                fchmod_safe(fd, 0o600)
                view = memoryview(line)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError(f"Short write to audit log: {self.audit_path}")
                    written += n
            finally:
                os.close(fd)
        finally:
            try:
                if acquired:
                    unlock_file(lock_fd)
            finally:
                os.close(lock_fd)
