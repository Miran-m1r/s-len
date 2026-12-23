"""Configuration loader for tokdsl trusted roots and policy settings."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tokdsl._compat import O_NOFOLLOW, is_symlink_loop_error

DEFAULT_SAFE_RAW_CMDS: tuple[str, ...] = ("echo", "pwd", "which", "uname", "date", "wc")
DEFAULT_SESSION_TTL_SECONDS = 86400
_KNOWN_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "trusted_roots",
        "strict_all_env_values",
        "always_mask_keys",
        "never_mask_keys",
        "internal_identifiers",
        "allowed_apps",
        "allowed_http_hosts",
        "allowed_http_headers",
        "safe_raw_cmds",
        "static_t2_allowlist",
        "session_ttl_seconds",
        "mask_pii",
    }
)


@dataclass(frozen=True)
class Config:
    """Immutable runtime configuration for tokdsl."""

    trusted_roots: tuple[Path, ...]
    config_dir: Path
    state_dir: Path
    key_file: Path
    vault_path: Path
    audit_path: Path
    session_dir: Path
    strict_all_env_values: bool
    always_mask_keys: tuple[str, ...]
    never_mask_keys: tuple[str, ...]
    internal_identifiers: tuple[str, ...]
    allowed_apps: tuple[str, ...]
    allowed_http_hosts: tuple[str, ...]
    safe_raw_cmds: tuple[str, ...]
    static_t2_allowlist: tuple[str, ...]
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS
    allowed_http_headers: tuple[str, ...] = ()
    mask_pii: bool = False


def _check_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")


def _read_toml_no_symlink(path: Path) -> dict[str, Any]:
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW)
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise ValueError(f"config_path must not be a symlink: {path}") from exc
        raise
    with os.fdopen(fd, "rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Config root must be a TOML table: {path}")
    return data


def _get_str_tuple(
    data: dict[str, Any],
    key: str,
    default: tuple[str, ...] = (),
) -> tuple[str, ...]:
    if key not in data:
        return default
    raw = data[key]
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Config field '{key}' must be a list of strings")
    return tuple(raw)


def _get_bool(data: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in data:
        return default
    raw = data[key]
    if not isinstance(raw, bool):
        raise ValueError(f"Config field '{key}' must be a boolean")
    return raw


def _get_positive_int(data: dict[str, Any], key: str, default: int) -> int:
    if key not in data:
        return default
    raw = data[key]
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ValueError(f"Config field '{key}' must be a positive integer")
    return raw


def load_config(
    config_path: Path | None = None,
    cli_roots: list[Path] | None = None,
    state_dir: Path | None = None,
) -> Config:
    """Load configuration from an optional TOML file and explicit CLI roots.

    Never adds the current working directory to ``trusted_roots`` implicitly.
    Refuses symlinked config files and symlinked key file paths.
    """
    home = Path.home()
    data: dict[str, Any] = {}

    if config_path is None:
        # Prefer ~/.config/s-len/config.toml when present, else keep legacy ~/.config/tokdsl.
        slen_cfg_dir = home / ".config" / "s-len"
        legacy_cfg_dir = home / ".config" / "tokdsl"
        if slen_cfg_dir.exists() or slen_cfg_dir.is_symlink():
            raw_cfg_dir = slen_cfg_dir
        else:
            raw_cfg_dir = legacy_cfg_dir
        _check_not_symlink(raw_cfg_dir, "config_dir")
        raw_cfg_path = raw_cfg_dir / "config.toml"
        _check_not_symlink(raw_cfg_path, "config_path")
        if raw_cfg_path.exists():
            data = _read_toml_no_symlink(raw_cfg_path)
        resolved_cfg_dir = raw_cfg_dir.resolve()
    else:
        raw_cfg_path = Path(config_path).expanduser()
        _check_not_symlink(raw_cfg_path, "config_path")
        if not raw_cfg_path.exists():
            raise FileNotFoundError(f"Config file not found: {raw_cfg_path}")
        data = _read_toml_no_symlink(raw_cfg_path)
        resolved_cfg_dir = raw_cfg_path.parent.resolve()

    unknown_keys = sorted(set(data) - _KNOWN_CONFIG_KEYS)
    if unknown_keys:
        raise ValueError(f"Unknown config field(s): {', '.join(unknown_keys)}")

    key_file = resolved_cfg_dir / "master.key"
    _check_not_symlink(key_file, "key_file")

    raw_state_dir = (
        Path(state_dir).expanduser()
        if state_dir is not None
        else home / ".local" / "state" / "tokdsl"
    )
    _check_not_symlink(raw_state_dir, "state_dir")
    resolved_state_dir = raw_state_dir.resolve()

    toml_roots = _get_str_tuple(data, "trusted_roots")
    for root in toml_roots:
        if not root.strip():
            raise ValueError("Config field 'trusted_roots' entries must be non-empty paths")

    combined_roots: list[Path] = []
    if cli_roots:
        for root in cli_roots:
            if not str(root).strip():
                raise ValueError("CLI root entries must be non-empty paths")
            combined_roots.append(Path(root).expanduser().resolve())
    combined_roots.extend(Path(root).expanduser().resolve() for root in toml_roots)
    trusted_roots = tuple(dict.fromkeys(combined_roots))

    return Config(
        trusted_roots=trusted_roots,
        config_dir=resolved_cfg_dir,
        state_dir=resolved_state_dir,
        key_file=key_file,
        vault_path=resolved_state_dir / "vault.sqlite",
        audit_path=resolved_state_dir / "audit.jsonl",
        session_dir=resolved_state_dir / "sessions",
        strict_all_env_values=_get_bool(data, "strict_all_env_values", default=False),
        always_mask_keys=_get_str_tuple(data, "always_mask_keys"),
        never_mask_keys=_get_str_tuple(data, "never_mask_keys"),
        internal_identifiers=_get_str_tuple(data, "internal_identifiers"),
        allowed_apps=_get_str_tuple(data, "allowed_apps"),
        allowed_http_hosts=_get_str_tuple(data, "allowed_http_hosts"),
        safe_raw_cmds=_get_str_tuple(data, "safe_raw_cmds", default=DEFAULT_SAFE_RAW_CMDS),
        static_t2_allowlist=_get_str_tuple(data, "static_t2_allowlist"),
        session_ttl_seconds=_get_positive_int(
            data, "session_ttl_seconds", default=DEFAULT_SESSION_TTL_SECONDS
        ),
        allowed_http_headers=tuple(h.lower() for h in _get_str_tuple(data, "allowed_http_headers")),
        mask_pii=_get_bool(data, "mask_pii", default=False),
    )
