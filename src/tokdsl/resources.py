"""Load bundled spec and prompt resources via importlib.resources with repo fallback."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FALLBACK_PATHS: dict[str, Path] = {
    "tokens.json": _REPO_ROOT / "spec" / "tokens.json",
    "macros.toml": _REPO_ROOT / "spec" / "macros.toml",
    "config.example.toml": _REPO_ROOT / "spec" / "config.example.toml",
    "SKILL.md": _REPO_ROOT / "SKILL.md",
    "TERSE.md": _REPO_ROOT / "TERSE.md",
}


def read_resource_text(name: str) -> str:
    """Read a bundled spec/prompt resource as UTF-8 text (wheel-safe)."""
    pkg_file = resources.files("tokdsl.data").joinpath(name)
    if pkg_file.is_file():
        return pkg_file.read_text(encoding="utf-8")
    fallback = _FALLBACK_PATHS.get(name)
    if fallback is not None and fallback.is_file():
        return fallback.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Bundled resource not found: {name}")


def resource_path(name: str) -> Path:
    """Return a filesystem Path for a bundled resource when directly backed on disk."""
    pkg_file = resources.files("tokdsl.data").joinpath(name)
    if pkg_file.is_file():
        candidate = Path(str(pkg_file))
        if candidate.is_file():
            return candidate
    fallback = _FALLBACK_PATHS.get(name)
    if fallback is not None and fallback.is_file():
        return fallback
    raise FileNotFoundError(f"Bundled resource not found or zip-only (use read_resource_text): {name}")
