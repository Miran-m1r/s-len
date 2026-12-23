"""Cross-platform OS primitives (POSIX fcntl/chmod + Windows msvcrt compatibility)."""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows only
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX only
    _msvcrt = None

IS_WINDOWS = sys.platform == "win32"
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_BINARY = getattr(os, "O_BINARY", 0)
ELOOP = getattr(errno, "ELOOP", None)


def is_symlink_loop_error(exc: OSError) -> bool:
    """Return True when an OSError signals a symlink loop (POSIX ELOOP)."""
    return ELOOP is not None and exc.errno == ELOOP


def fchmod_safe(fd: int, mode: int) -> None:
    """Apply POSIX file descriptor mode bits when supported by the platform."""
    fn = getattr(os, "fchmod", None)
    if fn is not None:
        fn(fd, mode)


def chmod_safe(path: Path | str, mode: int) -> None:
    """Apply POSIX permission bits when not on Windows (Windows uses NTFS ACLs)."""
    if not IS_WINDOWS:
        os.chmod(path, mode)


def check_mode_strict_safe(mode: int, path: Path, label: str) -> None:
    """Enforce mode <= 0o600 on POSIX; no-op on Windows where NTFS ACLs apply."""
    if IS_WINDOWS:
        return
    if (mode & 0o077) != 0 or mode > 0o600:
        raise PermissionError(
            f"{label} permissions are too permissive ({oct(mode)}); expected <= 0o600: {path}"
        )


def lock_file(fd: int, *, exclusive: bool = True, blocking: bool = True) -> None:
    """Acquire an advisory lock on ``fd`` (POSIX flock or Windows msvcrt byte lock)."""
    if _fcntl is not None:
        op = _fcntl.LOCK_EX if exclusive else _fcntl.LOCK_SH
        if not blocking:
            op |= _fcntl.LOCK_NB
        _fcntl.flock(fd, op)
        return
    if _msvcrt is not None:  # pragma: no cover - Windows only
        pos = os.lseek(fd, 0, os.SEEK_CUR)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            mode = _msvcrt.LK_LOCK if blocking else _msvcrt.LK_NBLCK
            try:
                _msvcrt.locking(fd, mode, 1)
            except OSError as exc:
                if not blocking and exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise BlockingIOError(str(exc)) from exc
                raise
        finally:
            os.lseek(fd, pos, os.SEEK_SET)
        return
    raise RuntimeError("No file locking backend available on this platform")


def unlock_file(fd: int) -> None:
    """Release an advisory lock previously acquired with :func:`lock_file`."""
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        return
    if _msvcrt is not None:  # pragma: no cover - Windows only
        pos = os.lseek(fd, 0, os.SEEK_CUR)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        finally:
            os.lseek(fd, pos, os.SEEK_SET)
        return
