"""Master key loader, HKDF-derived AEAD vault, HMAC aliasing, and sink provenance."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from tokdsl._compat import (
    O_BINARY,
    O_NOFOLLOW,
    check_mode_strict_safe,
    chmod_safe,
    fchmod_safe,
    is_symlink_loop_error,
    lock_file,
    unlock_file,
)

import keyring
import keyring.errors
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_KEY_LEN = 32
_NONCE_LEN = 12
_KEYRING_ACCOUNT = "master_key"
_HKDF_HMAC_INFO = b"tokdsl-hmac"
_HKDF_AEAD_INFO = b"tokdsl-aead"
_MAX_ALIAS_LEN = 32
_COLLISION_TRIES_PER_LEN = 8
_OPEN_MAX_RETRIES = 8
from tokdsl.resources import read_resource_text


class UnmaskDeniedError(PermissionError):
    """Raised when resolving an alias is rejected by sink provenance policy."""

    def __init__(self, alias: str, sink: str, reason: str, preview: str = "") -> None:
        self.alias = alias
        self.sink = sink
        self.reason = reason
        self.preview = preview
        message = f"Unmask denied for {alias} at sink {sink!r}: {reason}"
        if preview:
            message = f"{message} ({preview})"
        super().__init__(message)


class UnknownAliasError(KeyError):
    """Raised when an alias does not exist in the vault."""


@dataclass(frozen=True)
class AliasRecord:
    """Decrypted vault metadata and secret value for a single alias."""

    alias: str
    category: str
    value: str
    origin_path: str | None
    origin_key: str | None
    allowed_sinks: tuple[str, ...]


def _check_mode_strict(mode: int, path: Path, label: str) -> None:
    check_mode_strict_safe(mode, path, label)


def _ensure_private_parent(parent: Path, label: str) -> None:
    if parent.is_symlink():
        raise PermissionError(f"{label} directory must not be a symlink: {parent}")
    missing: list[Path] = []
    cur = parent
    while not cur.exists():
        if cur.is_symlink():
            raise PermissionError(f"{label} directory must not be a symlink: {cur}")
        missing.append(cur)
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        chmod_safe(directory, 0o700)


def _read_existing_key_file(key_file: Path) -> bytes | None:
    # Explicit pre-open check covers Windows where O_NOFOLLOW is 0.
    if key_file.is_symlink():
        raise PermissionError(f"Key file must not be a symlink: {key_file}")
    try:
        fd = os.open(key_file, os.O_RDONLY | O_NOFOLLOW | O_BINARY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise PermissionError(f"Key file must not be a symlink: {key_file}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Key file must be a regular file: {key_file}")
        _check_mode_strict(stat.S_IMODE(st.st_mode), key_file, "Key file")
        chunks: list[bytes] = []
        remaining = _KEY_LEN + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) != _KEY_LEN:
        raise ValueError(
            f"Invalid master key length in {key_file}: expected {_KEY_LEN} bytes, got {len(data)}"
        )
    return data


@contextmanager
def _lock_key_file(resolved_path: Path) -> Iterator[None]:
    lock_path = Path(f"{resolved_path}.lock")
    fd: int | None = None
    for _ in range(_OPEN_MAX_RETRIES):
        try:
            candidate = os.open(lock_path, os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_BINARY, 0o600)
        except OSError as exc:
            if is_symlink_loop_error(exc):
                raise PermissionError(f"Key lock file must not be a symlink: {lock_path}") from exc
            raise
        acquired = False
        try:
            fchmod_safe(candidate, 0o600)
            lock_file(candidate, exclusive=True, blocking=True)
            acquired = True
            try:
                st = os.lstat(lock_path)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Key lock file must not be a symlink: {lock_path}")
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
        raise RuntimeError(f"Failed to acquire stable key lock file: {lock_path}")
    try:
        yield
    finally:
        try:
            unlock_file(fd)
        finally:
            os.close(fd)


def _decode_keychain_key(stored: str, service: str) -> bytes:
    try:
        decoded = base64.b64decode(stored, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(
            f"Invalid master key encoding in keychain service {service!r}"
        ) from exc
    if len(decoded) != _KEY_LEN:
        raise ValueError(
            f"Invalid master key length in keychain service {service!r}: "
            f"expected {_KEY_LEN} bytes"
        )
    return decoded


def _write_key_file_atomic(resolved_path: Path, candidate: bytes) -> bytes | None:
    tmp_path: Path | None = None
    try:
        for _ in range(_OPEN_MAX_RETRIES):
            attempt = resolved_path.parent / f".{resolved_path.name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(
                    attempt,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_BINARY,
                    0o600,
                )
            except FileExistsError:
                continue
            except OSError as exc:
                if is_symlink_loop_error(exc):
                    raise PermissionError(
                        f"Key temp file must not be a symlink: {attempt}"
                    ) from exc
                raise
            tmp_path = attempt
            try:
                fchmod_safe(fd, 0o600)
                view = memoryview(candidate)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError(f"Short write creating key file: {resolved_path}")
                    written += n
                os.fsync(fd)
            finally:
                os.close(fd)
            break
        else:
            raise RuntimeError(f"Failed to allocate temp key file in: {resolved_path.parent}")

        try:
            os.link(tmp_path, resolved_path)
        except FileExistsError:
            return _read_existing_key_file(resolved_path)
        return candidate
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass


def _load_or_create_key_file_locked(resolved_path: Path) -> bytes:
    for _ in range(_OPEN_MAX_RETRIES):
        existing = _read_existing_key_file(resolved_path)
        if existing is not None:
            return existing
        published = _write_key_file_atomic(resolved_path, secrets.token_bytes(_KEY_LEN))
        if published is not None:
            return published
    raise RuntimeError(f"Failed to load or create key file cleanly: {resolved_path}")


def _read_keychain_key(service: str) -> bytes | None:
    try:
        stored = keyring.get_password(service, _KEYRING_ACCOUNT)
    except keyring.errors.KeyringError:
        return None
    if stored is None:
        return None
    return _decode_keychain_key(stored, service)


def load_or_create_master_key(
    key_file: Path,
    *,
    use_keychain: bool = True,
    service: str = "tokdsl",
) -> bytes:
    """Load or create the 256-bit master key via Keychain or a 0600 key file."""
    if use_keychain:
        keychain_key = _read_keychain_key(service)
        if keychain_key is not None:
            return keychain_key

    raw_path = Path(key_file).expanduser()
    _ensure_private_parent(raw_path.parent, "Key file")
    resolved_path = raw_path.parent.resolve() / raw_path.name

    if not use_keychain:
        existing = _read_existing_key_file(resolved_path)
        if existing is not None:
            return existing

    # Hold the key lock across the entire check-Keychain -> check-key_file ->
    # migrate-or-generate-and-write-fallback path so KeyringError never drops
    # the lock before the fallback key file is published.
    with _lock_key_file(resolved_path):
        if use_keychain:
            try:
                stored = keyring.get_password(service, _KEYRING_ACCOUNT)
            except keyring.errors.KeyringError:
                return _load_or_create_key_file_locked(resolved_path)
            if stored is not None:
                return _decode_keychain_key(stored, service)

            existing = _read_existing_key_file(resolved_path)
            if existing is not None:
                encoded = base64.b64encode(existing).decode("ascii")
                try:
                    keyring.set_password(service, _KEYRING_ACCOUNT, encoded)
                except keyring.errors.KeyringError:
                    pass
                return existing

            candidate = secrets.token_bytes(_KEY_LEN)
            encoded = base64.b64encode(candidate).decode("ascii")
            try:
                keyring.set_password(service, _KEYRING_ACCOUNT, encoded)
            except keyring.errors.KeyringError:
                return _load_or_create_key_file_locked(resolved_path)
            return candidate

        return _load_or_create_key_file_locked(resolved_path)


def _ensure_private_vault_file(path: Path) -> None:
    for _ in range(_OPEN_MAX_RETRIES):
        try:
            fd = os.open(path, os.O_RDWR | O_NOFOLLOW | O_BINARY)
        except FileNotFoundError:
            try:
                fd = os.open(
                    path,
                    os.O_RDWR | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_BINARY,
                    0o600,
                )
            except FileExistsError:
                continue
            except OSError as exc:
                if is_symlink_loop_error(exc):
                    raise PermissionError(f"Vault path must not be a symlink: {path}") from exc
                raise
            try:
                fchmod_safe(fd, 0o600)
            finally:
                os.close(fd)
            return
        except OSError as exc:
            if is_symlink_loop_error(exc):
                raise PermissionError(f"Vault path must not be a symlink: {path}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Vault path must be a regular file: {path}")
            _check_mode_strict(stat.S_IMODE(st.st_mode), path, "Vault file")
        finally:
            os.close(fd)
        return
    raise RuntimeError(f"Failed to validate or create vault file cleanly: {path}")


def _load_tokens_spec(tokens_spec: dict[str, Any] | None) -> tuple[str, str, int]:
    data = tokens_spec
    if data is None:
        data = json.loads(read_resource_text("tokens.json"))
    if not isinstance(data, dict):
        raise ValueError("tokens_spec must be a dict")
    prefix = data.get("alias_prefix")
    alphabet = data.get("alias_alphabet")
    min_len = data.get("alias_min_len")
    if not isinstance(prefix, str) or not prefix:
        raise ValueError("tokens_spec['alias_prefix'] must be a non-empty string")
    if (
        not isinstance(alphabet, str)
        or len(alphabet) < 2
        or len(set(alphabet)) != len(alphabet)
        or any(ch.isdigit() for ch in alphabet)
    ):
        raise ValueError(
            "tokens_spec['alias_alphabet'] must contain at least 2 unique non-digit characters"
        )
    if isinstance(min_len, bool) or not isinstance(min_len, int) or min_len < 1:
        raise ValueError("tokens_spec['alias_min_len'] must be a positive integer")
    return prefix, alphabet, min_len


def _derive_subkey(master_key: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=None,
        info=info,
    ).derive(master_key)


def _format_safe_preview(record: AliasRecord) -> str:
    parts = [f"category={record.category}"]
    if record.origin_key:
        parts.append(f"origin_key={record.origin_key}")
    if record.allowed_sinks:
        parts.append(f"allowed={','.join(record.allowed_sinks)}")
    return "; ".join(parts)


class Vault:
    """AEAD-encrypted SQLite secret vault with deterministic HMAC letter-only aliases."""

    def __init__(
        self,
        vault_path: Path,
        master_key: bytes,
        tokens_spec: dict[str, Any] | None = None,
    ) -> None:
        if not isinstance(master_key, (bytes, bytearray, memoryview)):
            raise ValueError("master_key must be bytes")
        key_bytes = bytes(master_key)
        if len(key_bytes) != _KEY_LEN:
            raise ValueError(f"master_key must be exactly {_KEY_LEN} bytes")

        self.alias_prefix, self.alias_alphabet, self.alias_min_len = _load_tokens_spec(tokens_spec)
        escaped_prefix = re.escape(self.alias_prefix)
        alpha_class = "".join(re.escape(ch) for ch in self.alias_alphabet)
        self._alias_re = re.compile(
            rf"(?<![A-Za-z0-9_])(?<!{escaped_prefix})"
            rf"{escaped_prefix}[{alpha_class}]{{{self.alias_min_len},}}"
            rf"(?![A-Za-z0-9_])"
        )

        self._hmac_key = _derive_subkey(key_bytes, _HKDF_HMAC_INFO)
        self._aead = AESGCM(_derive_subkey(key_bytes, _HKDF_AEAD_INFO))

        raw_path = Path(vault_path).expanduser()
        if raw_path.is_symlink():
            raise PermissionError(f"Vault path must not be a symlink: {raw_path}")
        _ensure_private_parent(raw_path.parent, "Vault")
        self.vault_path = raw_path.parent.resolve() / raw_path.name

        with self._db(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    alias TEXT PRIMARY KEY,
                    value_hmac TEXT UNIQUE NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL
                )
                """
            )

    @contextmanager
    def _db(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        _ensure_private_vault_file(self.vault_path)
        conn = sqlite3.connect(self.vault_path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                if write:
                    conn.execute("COMMIT")
            except BaseException:
                if write and conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    def _value_lookup_hmac(self, value: str) -> str:
        return hmac.new(
            self._hmac_key,
            b"lookup\x00" + value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _derive_alias(self, value: str, counter: int, length: int) -> str:
        msg = b"alias\x00" + str(counter).encode("ascii") + b"\x00" + value.encode("utf-8")
        digest = hmac.new(self._hmac_key, msg, hashlib.sha256).digest()
        n = int.from_bytes(digest, "big")
        base = len(self.alias_alphabet)
        chars: list[str] = []
        for _ in range(length):
            n, rem = divmod(n, base)
            chars.append(self.alias_alphabet[rem])
        return f"{self.alias_prefix}{''.join(chars)}"

    def _encrypt_record(self, record: AliasRecord) -> tuple[bytes, bytes]:
        nonce = os.urandom(_NONCE_LEN)
        payload = json.dumps(
            {
                "alias": record.alias,
                "category": record.category,
                "value": record.value,
                "origin_path": record.origin_path,
                "origin_key": record.origin_key,
                "allowed_sinks": list(record.allowed_sinks),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        ciphertext = self._aead.encrypt(nonce, payload, record.alias.encode("utf-8"))
        return nonce, ciphertext

    def _decrypt_record(self, alias: str, nonce: bytes, ciphertext: bytes) -> AliasRecord:
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, alias.encode("utf-8"))
            data = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Vault entry integrity check failed for {alias}") from exc
        if (
            not isinstance(data, dict)
            or data.get("alias") != alias
            or not isinstance(data.get("value"), str)
        ):
            raise ValueError(f"Vault entry integrity check failed for {alias}")
        raw_sinks = data.get("allowed_sinks", [])
        if not isinstance(raw_sinks, list) or not all(isinstance(s, str) for s in raw_sinks):
            raise ValueError(f"Vault entry integrity check failed for {alias}")
        raw_origin_path = data.get("origin_path")
        raw_origin_key = data.get("origin_key")
        if raw_origin_path is not None and not isinstance(raw_origin_path, str):
            raise ValueError(f"Vault entry integrity check failed for {alias}")
        if raw_origin_key is not None and not isinstance(raw_origin_key, str):
            raise ValueError(f"Vault entry integrity check failed for {alias}")
        return AliasRecord(
            alias=alias,
            category=str(data.get("category", "")),
            value=data["value"],
            origin_path=raw_origin_path or None,
            origin_key=raw_origin_key or None,
            allowed_sinks=tuple(raw_sinks),
        )

    def mask_value(
        self,
        value: str,
        category: str,
        *,
        origin_path: str | None = None,
        origin_key: str | None = None,
        allowed_sinks: tuple[str, ...] = (),
    ) -> str:
        """Deterministically mask a value into a letter-only alias and store it encrypted."""
        origin_path = origin_path or None
        origin_key = origin_key or None
        lookup = self._value_lookup_hmac(value)
        with self._db(write=True) as conn:
            row = conn.execute(
                "SELECT alias, nonce, ciphertext FROM entries WHERE value_hmac = ?",
                (lookup,),
            ).fetchone()
            if row is not None:
                alias, nonce, ciphertext = row
                existing = self._decrypt_record(alias, nonce, ciphertext)
                if not hmac.compare_digest(lookup, self._value_lookup_hmac(existing.value)):
                    raise ValueError(f"Vault entry integrity check failed for {alias}")
                merged_origin_path = existing.origin_path or origin_path
                merged_origin_key = existing.origin_key or origin_key
                extra_sinks: list[str] = list(allowed_sinks)
                if (
                    origin_path is not None
                    and merged_origin_path is not None
                    and origin_path != merged_origin_path
                ):
                    extra_sinks.append(f"file:{origin_path}")
                merged_sinks = tuple(dict.fromkeys((*existing.allowed_sinks, *extra_sinks)))
                merged_category = existing.category or category
                updated = AliasRecord(
                    alias=alias,
                    category=merged_category,
                    value=existing.value,
                    origin_path=merged_origin_path,
                    origin_key=merged_origin_key,
                    allowed_sinks=merged_sinks,
                )
                if updated != existing:
                    new_nonce, new_ct = self._encrypt_record(updated)
                    conn.execute(
                        "UPDATE entries SET nonce = ?, ciphertext = ? WHERE alias = ?",
                        (new_nonce, new_ct, alias),
                    )
                return alias

            counter = 0
            while True:
                length = self.alias_min_len + (counter // _COLLISION_TRIES_PER_LEN)
                if length > _MAX_ALIAS_LEN:
                    raise RuntimeError("Failed to allocate unique alias")
                alias = self._derive_alias(value, counter, length)
                taken = conn.execute(
                    "SELECT 1 FROM entries WHERE alias = ?",
                    (alias,),
                ).fetchone()
                if taken is None:
                    break
                counter += 1

            record = AliasRecord(
                alias=alias,
                category=category,
                value=value,
                origin_path=origin_path,
                origin_key=origin_key,
                allowed_sinks=tuple(dict.fromkeys(allowed_sinks)),
            )
            nonce, ciphertext = self._encrypt_record(record)
            conn.execute(
                "INSERT INTO entries (alias, value_hmac, nonce, ciphertext) VALUES (?, ?, ?, ?)",
                (alias, lookup, nonce, ciphertext),
            )
            return alias

    def resolve_alias(self, alias: str, *, sink: str) -> str:
        """Resolve an alias for an authorized sink, failing closed otherwise."""
        with self._db(write=False) as conn:
            row = conn.execute(
                "SELECT nonce, ciphertext FROM entries WHERE alias = ?",
                (alias,),
            ).fetchone()
        if row is None:
            raise UnknownAliasError(alias)
        nonce, ciphertext = row
        record = self._decrypt_record(alias, nonce, ciphertext)
        origin_allowed = (
            bool(record.origin_path) and sink == f"file:{record.origin_path}"
        )
        if origin_allowed or sink in record.allowed_sinks:
            return record.value
        raise UnmaskDeniedError(
            alias=alias,
            sink=sink,
            reason="sink not authorized by alias provenance",
            preview=_format_safe_preview(record),
        )

    def all_secrets(self) -> list[tuple[str, str]]:
        """Return all (alias, plaintext) pairs for outbound secret scrubbing."""
        with self._db(write=False) as conn:
            rows = conn.execute(
                "SELECT alias, nonce, ciphertext FROM entries ORDER BY alias"
            ).fetchall()
        return [
            (alias, self._decrypt_record(alias, nonce, ciphertext).value)
            for alias, nonce, ciphertext in rows
        ]

    def has_alias(self, alias: str) -> bool:
        """Return True if the exact alias exists in the vault."""
        with self._db(write=False) as conn:
            row = conn.execute(
                "SELECT 1 FROM entries WHERE alias = ?",
                (alias,),
            ).fetchone()
        return row is not None

    def find_aliases_in_text(self, text: str) -> list[str]:
        """Return unique alias-shaped tokens in text using configured prefix and boundaries."""
        return list(dict.fromkeys(self._alias_re.findall(text)))
