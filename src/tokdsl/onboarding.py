"""One-command onboarding (setup) and environment diagnostics (doctor) for S-len."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

from tokdsl._compat import IS_WINDOWS, chmod_safe
from tokdsl.config import load_config
from tokdsl.resources import read_resource_text

SUPPORTED_IDES: tuple[str, ...] = ("claude", "cursor", "antigravity")


def detect_ides(root: Path, *, home: Path | None = None) -> list[str]:
    """Detect installed or project-configured AI coding IDEs."""
    user_home = (home or Path.home()).expanduser()
    resolved_root = Path(root).expanduser()
    found: list[str] = []

    if (
        (resolved_root / ".claude").is_dir()
        or (user_home / ".claude").is_dir()
        or shutil.which("claude") is not None
    ):
        found.append("claude")
    if (
        (resolved_root / ".cursor").is_dir()
        or (user_home / ".cursor").is_dir()
        or shutil.which("cursor") is not None
    ):
        found.append("cursor")
    if (
        (resolved_root / ".antigravity").is_dir()
        or (user_home / ".gemini" / "antigravity").is_dir()
    ):
        found.append("antigravity")
    return found


def render_default_config(root: Path) -> str:
    """Render a minimal, valid ~/.config/s-len/config.toml seeded with ``root``."""
    root_posix = Path(root).expanduser().resolve().as_posix()
    root_json = json.dumps(root_posix)
    return (
        f"trusted_roots = [{root_json}]\n"
        "\n"
        "# Optional privacy & policy settings:\n"
        "# internal_identifiers = [\"AcmeInternal\"]\n"
        "# mask_pii = false\n"
        "# allowed_apps = []\n"
        "# allowed_http_hosts = []\n"
        "# allowed_http_headers = []\n"
    )


def default_config_path(*, home: Path | None = None) -> Path:
    """Return the preferred config file path (~/.config/s-len/config.toml unless legacy exists)."""
    user_home = (home or Path.home()).expanduser()
    slen_dir = user_home / ".config" / "s-len"
    legacy_dir = user_home / ".config" / "tokdsl"
    if not (slen_dir.exists() or slen_dir.is_symlink()) and (
        legacy_dir.exists() or legacy_dir.is_symlink()
    ):
        return legacy_dir / "config.toml"
    return slen_dir / "config.toml"


def _check(name: str, status: str, detail: str, fix: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"name": name, "status": status, "detail": detail}
    if fix:
        item["fix"] = fix
    return item


def _ide_has_slen(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    mcp = data.get("mcpServers")
    return isinstance(mcp, dict) and "s-len" in mcp


def run_doctor(
    *,
    root: Path | None = None,
    home: Path | None = None,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Run read-only health checks across Python, CLI, resources, config, keys, and IDEs."""
    user_home = (home or Path.home()).expanduser()
    project_root = (root or Path.cwd()).expanduser().resolve()
    checks: list[dict[str, Any]] = []

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 12):
        checks.append(_check("python", "ok", f"Python {py_ver}"))
    else:
        checks.append(
            _check(
                "python",
                "fail",
                f"Python {py_ver} (< 3.12)",
                "Install Python 3.12+ (or use uv tool install --python '>=3.12' ...)",
            )
        )

    # 2. s-len CLI on PATH
    cli_bin = shutil.which("s-len")
    if cli_bin:
        checks.append(_check("cli", "ok", cli_bin))
    else:
        checks.append(
            _check(
                "cli",
                "warn",
                "s-len not found on PATH",
                "Re-run installer or use 'python3 -m tokdsl.cli'",
            )
        )

    # 3. Bundled resources
    missing_res: list[str] = []
    for res_name in ("SKILL.md", "TERSE.md", "macros.toml", "tokens.json"):
        try:
            if not read_resource_text(res_name).strip():
                missing_res.append(res_name)
        except Exception:
            missing_res.append(res_name)
    if missing_res:
        checks.append(
            _check(
                "resources",
                "fail",
                f"Missing bundled resource(s): {', '.join(missing_res)}",
                "Reinstall s-len package",
            )
        )
    else:
        checks.append(_check("resources", "ok", "SKILL.md, TERSE.md, macros.toml, tokens.json"))

    # 4. Config & trusted_roots
    cfg_obj = None
    cfg_file = (
        Path(config_path).expanduser()
        if config_path is not None
        else default_config_path(home=user_home)
    )
    try:
        if cfg_file.is_symlink() or cfg_file.parent.is_symlink():
            checks.append(
                _check("config", "fail", f"Symlink refused: {cfg_file}", "Replace with a regular file")
            )
        elif cfg_file.exists():
            cfg_obj = load_config(config_path=cfg_file)
            roots_count = len(cfg_obj.trusted_roots)
            if roots_count == 0:
                checks.append(
                    _check(
                        "config",
                        "warn",
                        f"{cfg_file} loaded (no trusted_roots configured)",
                        "Add trusted_roots or run 's-len setup --root <repo>'",
                    )
                )
            else:
                checks.append(
                    _check("config", "ok", f"{cfg_file} ({roots_count} trusted root(s))")
                )
        else:
            checks.append(
                _check(
                    "config",
                    "warn",
                    f"No config file yet ({cfg_file})",
                    "Run 's-len setup --root <repo>' to create one",
                )
            )
    except Exception as exc:
        checks.append(_check("config", "fail", f"Invalid config: {exc}", f"Fix {cfg_file}"))

    # 5. Master key / keystore
    key_file = (cfg_obj.key_file if cfg_obj is not None else cfg_file.parent / "master.key")
    if key_file.is_symlink():
        checks.append(
            _check("key_file", "fail", f"Symlink refused: {key_file}", "Replace with a regular file")
        )
    elif key_file.exists():
        if IS_WINDOWS:
            checks.append(_check("key_file", "ok", f"{key_file} (protect with NTFS ACLs / icacls)"))
        else:
            mode = stat.S_IMODE(key_file.stat().st_mode)
            if (mode & 0o077) != 0 or mode > 0o600:
                checks.append(
                    _check(
                        "key_file",
                        "fail",
                        f"{key_file} mode {oct(mode)} too permissive",
                        f"chmod 600 '{key_file}'",
                    )
                )
            else:
                checks.append(_check("key_file", "ok", f"{key_file} ({oct(mode)})"))
    else:
        checks.append(
            _check(
                "key_file",
                "ok",
                "No fallback key file yet (OS keystore or auto-created on first run)",
            )
        )

    # 6. Audit path
    audit_path = (
        cfg_obj.audit_path
        if cfg_obj is not None
        else user_home / ".local" / "state" / "tokdsl" / "audit.jsonl"
    )
    if audit_path.is_symlink() or audit_path.parent.is_symlink():
        checks.append(_check("audit", "fail", f"Symlink refused: {audit_path}"))
    elif audit_path.exists():
        checks.append(_check("audit", "ok", f"{audit_path} ({audit_path.stat().st_size:,} B)"))
    else:
        checks.append(_check("audit", "ok", f"{audit_path} (will be created on first call)"))

    # 7. IDE wiring
    detected = detect_ides(project_root, home=user_home)
    if not detected:
        checks.append(
            _check(
                "ides",
                "warn",
                "No Claude Code / Cursor / Antigravity config directories detected",
                "Run 's-len setup --ide claude|cursor|antigravity --root <repo>'",
            )
        )
    else:
        for ide in detected:
            if ide == "claude":
                paths = (
                    project_root / ".claude" / "settings.json",
                    user_home / ".claude" / "settings.json",
                )
            elif ide == "cursor":
                paths = (
                    project_root / ".cursor" / "mcp.json",
                    user_home / ".cursor" / "mcp.json",
                )
            else:
                paths = (
                    project_root / ".antigravity" / "mcp.json",
                    user_home / ".gemini" / "antigravity" / "mcp_config.json",
                )
            hit = next((p for p in paths if _ide_has_slen(p)), None)
            if hit is not None:
                checks.append(_check(f"ide:{ide}", "ok", f"configured in {hit}"))
            else:
                checks.append(
                    _check(
                        f"ide:{ide}",
                        "warn",
                        f"{ide} detected, s-len not configured yet",
                        f"Run 's-len setup --ide {ide} --root \"{project_root}\"'",
                    )
                )

    # 8. Optional tools
    tools_ok = [name for name in ("git", "pytest", "uv") if shutil.which(name)]
    checks.append(
        _check("tools", "ok", f"found: {', '.join(tools_ok) if tools_ok else 'none'}")
    )

    counts = {
        "ok": sum(1 for c in checks if c["status"] == "ok"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
    }
    return {
        "root": str(project_root),
        "platform": sys.platform,
        "healthy": counts["fail"] == 0,
        "counts": counts,
        "checks": checks,
    }


def format_doctor_text(report: dict[str, Any]) -> str:
    """Format doctor report as readable terminal lines."""
    symbols = {"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}
    lines = [f"S-len doctor ({report['platform']} | root={report['root']})"]
    for item in report["checks"]:
        sym = symbols.get(item["status"], "[?]")
        lines.append(f"{sym} {item['name']}: {item['detail']}")
        if item.get("fix"):
            lines.append(f"       -> fix: {item['fix']}")
    c = report["counts"]
    status = "HEALTHY" if report["healthy"] else "ACTION NEEDED"
    lines.append(f"summary: {status} (ok={c['ok']} warn={c['warn']} fail={c['fail']})")
    return "\n".join(lines)


def ensure_private_config_dir(cfg_file: Path) -> None:
    cfg_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    chmod_safe(cfg_file.parent, 0o700)


def ide_config_targets(
    ide: str,
    *,
    root: Path,
    global_scope: bool,
    home: Path | None = None,
) -> list[Path]:
    """Return config file paths written for a given IDE target."""
    user_home = (home or Path.home()).expanduser()
    resolved_root = Path(root).expanduser().resolve()
    if ide == "claude":
        return [
            user_home / ".claude" / "settings.json"
            if global_scope
            else resolved_root / ".claude" / "settings.json"
        ]
    if ide == "cursor":
        base = user_home / ".cursor" if global_scope else resolved_root / ".cursor"
        return [base / "mcp.json", base / "hooks.json"]
    if ide == "antigravity":
        return [
            user_home / ".gemini" / "antigravity" / "mcp_config.json"
            if global_scope
            else resolved_root / ".antigravity" / "mcp.json"
        ]
    raise ValueError(f"unsupported IDE target: {ide!r}")


def format_setup_summary(result: dict[str, Any]) -> str:
    lines = [
        f"S-len setup {'(dry-run) ' if result['dry_run'] else ''}complete for {result['root']}"
    ]
    if result["config_action"] == "created":
        lines.append(f"  config created: {result['config_path']}")
    elif result["config_action"] == "exists":
        lines.append(f"  config kept:    {result['config_path']}")
    elif result["config_action"] == "would-create":
        lines.append(f"  would create:   {result['config_path']}")
    for entry in result["written"]:
        lines.append(f"  {entry['label']}: {entry['path']}")
    if not result["ides"]:
        lines.append("  no IDEs detected; re-run with --ide claude|cursor|antigravity")
    if "antigravity" in result["ides"]:
        lines.append("  tip: run 's-len init antigravity --print-rule' for SKILL.md + TERSE.md rules")
    lines.append("  next: run 's-len doctor' to verify everything")
    return "\n".join(lines)
