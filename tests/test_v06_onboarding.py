"""Tests for S-len onboarding: setup, doctor, IDE detection, and default config creation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tokdsl import cli
from tokdsl.onboarding import (
    default_config_path,
    detect_ides,
    format_doctor_text,
    render_default_config,
    run_doctor,
)


def test_detect_ides_and_default_config_tomllib_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".gemini" / "antigravity").mkdir(parents=True)
    monkeypatch.setattr("shutil.which", lambda _name: None)

    assert detect_ides(proj, home=fake_home) == ["claude", "cursor", "antigravity"]

    rendered = render_default_config(proj)
    parsed = tomllib.loads(rendered)
    assert parsed["trusted_roots"] == [proj.resolve().as_posix()]

    # Legacy fallback when ~/.config/tokdsl exists and ~/.config/s-len does not.
    (fake_home / ".config" / "tokdsl").mkdir(parents=True)
    assert default_config_path(home=fake_home) == fake_home / ".config" / "tokdsl" / "config.toml"
    (fake_home / ".config" / "s-len").mkdir(parents=True)
    assert default_config_path(home=fake_home) == fake_home / ".config" / "s-len" / "config.toml"


def test_cli_setup_and_doctor_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    proj = tmp_path / "repo"
    proj.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/s-len" if name == "s-len" else None)

    # Dry-run writes nothing.
    assert (
        cli.main(["setup", "--root", str(proj), "--ide", "claude", "--ide", "cursor", "--dry-run", "--json"])
        == 0
    )
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["config_action"] == "would-create"
    assert not (fake_home / ".config" / "s-len" / "config.toml").exists()
    assert not (proj / ".claude" / "settings.json").exists()

    # Real setup creates config.toml + claude + cursor + antigravity configs.
    assert (
        cli.main(["setup", "--root", str(proj), "--ide", "claude", "--ide", "cursor", "--ide", "antigravity"])
        == 0
    )
    capsys.readouterr()
    assert (fake_home / ".config" / "s-len" / "config.toml").exists()
    assert (proj / ".claude" / "settings.json").exists()
    assert (proj / ".cursor" / "mcp.json").exists()
    assert (proj / ".cursor" / "hooks.json").exists()
    assert (proj / ".antigravity" / "mcp.json").exists()

    # Running setup again keeps existing config and stays idempotent.
    assert cli.main(["setup", "--root", str(proj), "--ide", "claude", "--json"]) == 0
    res2 = json.loads(capsys.readouterr().out)
    assert res2["config_action"] == "exists"
    claude_cfg = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert len(claude_cfg["hooks"]["PreToolUse"]) == 1

    # Doctor reports HEALTHY.
    assert cli.main(["doctor", "--root", str(proj), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["healthy"] is True
    assert doc["counts"]["fail"] == 0
    statuses = {c["name"]: c["status"] for c in doc["checks"]}
    assert statuses["ide:claude"] == "ok"
    assert statuses["ide:cursor"] == "ok"
    assert statuses["ide:antigravity"] == "ok"
    assert "HEALTHY" in format_doctor_text(doc)


def test_doctor_flags_permissive_key_on_posix_and_symlink_config(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".config" / "s-len"
    cfg_dir.mkdir(parents=True)
    cfg_file = cfg_dir / "config.toml"
    cfg_file.write_text(render_default_config(tmp_path), encoding="utf-8")
    key_file = cfg_dir / "master.key"
    key_file.write_bytes(b"k" * 32)
    if sys.platform != "win32":
        os.chmod(key_file, 0o644)
        rep = run_doctor(root=tmp_path, home=fake_home)
        assert rep["healthy"] is False
        assert any(c["name"] == "key_file" and c["status"] == "fail" for c in rep["checks"])
        os.chmod(key_file, 0o600)
        rep_ok = run_doctor(root=tmp_path, home=fake_home)
        assert rep_ok["healthy"] is True

    # Symlinked config file fails doctor.
    sym_cfg = tmp_path / "sym.toml"
    sym_cfg.symlink_to(cfg_file)
    rep_sym = run_doctor(root=tmp_path, home=fake_home, config_path=sym_cfg)
    assert rep_sym["healthy"] is False


def test_install_scripts_present_and_valid() -> None:
    root = Path(__file__).resolve().parents[1]
    sh_script = root / "scripts" / "install.sh"
    ps_script = root / "scripts" / "install.ps1"
    assert sh_script.exists() and ps_script.exists()
    assert "uv tool install" in sh_script.read_text(encoding="utf-8")
    assert "uv tool install" in ps_script.read_text(encoding="utf-8")
    if sys.platform != "win32":
        subprocess.run(["sh", "-n", str(sh_script)], check=True)
