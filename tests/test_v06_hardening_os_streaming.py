"""Tests for S-len v0.6.0 hardening, OS adapters, streaming stats, rotation, and config path."""

from __future__ import annotations

import base64
import json
import urllib.parse
import zlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tokdsl import cli
from tokdsl.audit import AuditLogger
from tokdsl.benchmark import format_report, run_benchmark
from tokdsl.config import load_config
from tokdsl.hooks import evaluate_pre_tool_use
from tokdsl.masker import Masker, _is_valid_iban, _is_valid_luhn
from tokdsl.os_adapters import (
    build_os_app_open_argv,
    build_os_kill_argv,
    resolve_linux_desktop_exec,
)
from tokdsl.stats import compute_stats, compute_stats_from_audit, load_audit_records
from tokdsl.vault import Vault


def test_scrub_mixed_case_hex_zlib_and_double_encodings(tmp_path: Path) -> None:
    cfg = load_config(cli_roots=[tmp_path], state_dir=tmp_path / "state")
    vault = Vault(cfg.vault_path, b"k" * 32)
    masker = Masker(vault, cfg)

    secret = "sk-proj-v06SuperSecret99"
    alias = vault.mask_value(secret, "secret", origin_path=str(tmp_path / ".env"))

    # Mixed-case hex.
    raw_hex = secret.encode("utf-8").hex()
    mixed_hex = "".join(ch.upper() if i % 2 else ch.lower() for i, ch in enumerate(raw_hex))
    out_hex = masker.scrub_output(f"leak={mixed_hex}")
    assert mixed_hex not in out_hex and alias in out_hex

    # Double encodings: b64(url_encode(secret)), url_encode(b64(secret)), b64(hex(secret)).
    b64_url = base64.b64encode(urllib.parse.quote(secret, safe="").encode()).decode()
    url_b64 = urllib.parse.quote(base64.b64encode(secret.encode()).decode(), safe="")
    b64_hex = base64.b64encode(raw_hex.encode()).decode()
    for label, blob in (("b64_url", b64_url), ("url_b64", url_b64), ("b64_hex", b64_hex)):
        out = masker.scrub_output(f"{label}={blob}")
        assert blob not in out and alias in out, f"{label} leaked"

    # Base64-zlib blob containing secret.
    zlib_blob = base64.b64encode(zlib.compress(f"payload {secret}".encode())).decode()
    out_z = masker.scrub_output(f"z={zlib_blob}")
    assert f"[REDACTED:{alias}]" in out_z

    # Oversized zlib blob (>64 KB) is redacted even without secret match.
    big_blob = base64.b64encode(zlib.compress(b"A" * 80000)).decode()
    out_big = masker.scrub_output(f"big={big_blob}")
    assert "[REDACTED:oversized_zlib]" in out_big


def test_expanded_opt_in_pii_masking_with_checksums(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text("mask_pii = true\n", encoding="utf-8")
    cfg = load_config(config_path=cfg_path, cli_roots=[tmp_path], state_dir=tmp_path / "state")
    vault = Vault(cfg.vault_path, b"p" * 32)
    masker = Masker(vault, cfg)

    valid_iban = "DE89 3704 0044 0532 0130 00"
    bad_iban = "DE00 3704 0044 0532 0130 00"
    valid_card = "4532 0151 1283 0366"
    bad_card = "4532 0151 1283 0367"
    assert _is_valid_iban(valid_iban) and not _is_valid_iban(bad_iban)
    assert _is_valid_luhn(valid_card) and not _is_valid_luhn(bad_card)

    sample = (
        f"pub6=2606:4700:4700::1111 lo6=::1 doc6=2001:db8::1 "
        f"iban={valid_iban} bad={bad_iban} "
        f"card={valid_card} id={bad_card} "
        f"phone=+90 532 123 4567"
    )
    out = masker.mask_text(sample)
    assert "2606:4700:4700::1111" not in out
    assert "::1" in out and "2001:db8::1" in out
    assert valid_iban not in out and bad_iban in out
    assert valid_card not in out and bad_card in out
    assert "+90 532 123 4567" not in out


def test_hooks_obfuscation_and_fail_closed(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for cmd in (
        'cat ".e""nv"',
        "python3 -c \"print(open('.env').read())\"",
        "node -e \"console.log(require('fs').readFileSync('.env','utf8'))\"",
        "powershell -EncodedCommand ZQBjAGgAbwA=",
    ):
        res = evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": cmd}})
        assert res is not None, f"expected deny for {cmd!r}"
        assert res["hookSpecificOutput"]["permissionDecision"] == "deny"

    monkeypatch.setattr("sys.stdin", type("S", (), {"read": lambda self: "{bad"})())
    assert cli.main(["hook", "pre", "--fail-closed"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"

    monkeypatch.setattr("sys.stdin", type("S", (), {"read": lambda self: "{bad"})())
    assert cli.main(["hook", "cursor-pre", "--fail-closed"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["permission"] == "deny"


def test_os_adapters_windows_hardening_and_linux_desktop(tmp_path: Path) -> None:
    # Windows script extensions blocked unless explicitly allowlisted.
    with pytest.raises(ValueError, match="blocked executable script"):
        build_os_app_open_argv("evil.ps1", platform="win32")
    with pytest.raises(ValueError, match="blocked executable script"):
        build_os_app_open_argv(r"C:\tmp\run.bat", platform="win32")
    argv_ok, env_ok = build_os_app_open_argv("run.bat", platform="win32", allow_script=True)
    assert "$env:SLEN_TARGET" in argv_ok[-1] and env_ok == {"SLEN_TARGET": "run.bat"}

    # Display name alias mapped cleanly.
    _, env_code = build_os_app_open_argv("Visual Studio Code", platform="win32")
    assert env_code == {"SLEN_TARGET": "code"}

    # Unsupported Windows kill signals fail cleanly instead of faking TERM.
    with pytest.raises(ValueError, match="not natively supported"):
        build_os_kill_argv(123, "INT", platform="win32")
    with pytest.raises(ValueError, match="not natively supported"):
        build_os_kill_argv(123, "HUP", platform="win32")

    # Linux .desktop resolution.
    apps = tmp_path / "apps"
    apps.mkdir()
    (apps / "hidden.desktop").write_text(
        "[Desktop Entry]\nName=MyApp\nExec=/usr/bin/bad\nNoDisplay=true\n",
        encoding="utf-8",
    )
    (apps / "org.example.myapp.desktop").write_text(
        "[Desktop Entry]\nName=MyApp\nExec=env FOO=1 /usr/bin/myapp --flag %U\n",
        encoding="utf-8",
    )
    assert resolve_linux_desktop_exec("MyApp", desktop_dirs=(apps,)) == ["/usr/bin/myapp", "--flag"]


def test_streaming_stats_audit_rotation_config_fallback_and_antigravity_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(audit_path, max_bytes=350, backup_count=2)
    for i in range(40):
        logger.log(
            session_id=f"s{i % 3}",
            tool="x",
            op="r",
            redacted_argv=("r", f"f{i}.py"),
            tier="T0",
            exit_code=0,
            raw_tokens=100 + i,
            compressed_tokens=40,
        )
    # Size rotation created backup files.
    assert (tmp_path / "audit.jsonl.1").exists()
    assert (tmp_path / "audit.jsonl.2").exists()
    assert not (tmp_path / "audit.jsonl.3").exists()

    # Streaming stats matches non-streaming stats and caps recent to 25.
    log2 = tmp_path / "full.jsonl"
    l2 = AuditLogger(log2, max_bytes=0)
    for i in range(30):
        l2.log(
            session_id="s1",
            tool="x",
            op="t",
            redacted_argv=(),
            tier="T1",
            exit_code=0,
            raw_tokens=200,
            compressed_tokens=50,
        )
    s_stream = compute_stats_from_audit(log2)
    s_mem = compute_stats(load_audit_records(log2))
    assert s_stream == s_mem
    assert s_stream["total_calls"] == 30
    assert len(s_stream["recent"]) == 25

    # Prefer ~/.config/s-len/config.toml over legacy ~/.config/tokdsl/config.toml.
    fake_home = tmp_path / "home"
    (fake_home / ".config" / "tokdsl").mkdir(parents=True)
    (fake_home / ".config" / "s-len").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    assert load_config().config_dir == (fake_home / ".config" / "s-len").resolve()

    # Antigravity --print-rule outputs SKILL.md + TERSE.md.
    capsys.readouterr()
    assert cli.main(["init", "antigravity", "--root", str(tmp_path), "--print-rule"]) == 0
    rule_out = capsys.readouterr().out
    assert "mcp__s-len__x" in rule_out and "S-len" in rule_out

    # Benchmark header reflects v0.6.0.
    res = run_benchmark(Path("tests/fixtures"), mcp_prefix="mcp__tokdsl__")
    assert "S-len v0.6.0 Offline Benchmark" in format_report(res)
