"""Tests for S-len v0.5: Windows compatibility/adapter, IDE init, stats, and HTML dashboard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tokdsl import _compat, cli
from tokdsl.audit import AuditLogger
from tokdsl.config import load_config
from tokdsl.hooks import (
    build_antigravity_mcp_config,
    build_claude_settings,
    build_cursor_hooks_config,
    build_cursor_mcp_config,
    evaluate_cursor_hook,
    evaluate_pre_tool_use,
    process_post_tool_use,
)
from tokdsl.macros import (
    MacroSpec,
    PolicyDeniedError,
    RiskTier,
    _build_os_app_open_argv,
    _build_os_clip_get_argv,
    _build_os_clip_set_argv,
    _build_os_kill_argv,
    _build_os_port_argv,
    _build_os_ps_argv,
    _build_os_reveal_argv,
    _build_os_url_open_argv,
    _check_os_adapter,
    _filter_netstat_port,
)
from tokdsl.masker import Masker
from tokdsl.stats import (
    compute_stats,
    format_stats_text,
    load_audit_records,
    render_dashboard_html,
)
from tokdsl.vault import Vault


def test_compat_windows_mode_check_and_locking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dummy = tmp_path / "master.key"
    dummy.write_bytes(b"k" * 32)
    monkeypatch.setattr(_compat, "IS_WINDOWS", True)
    # On Windows, NTFS ACLs apply so POSIX 0o644 check must not fail.
    _compat.check_mode_strict_safe(0o644, dummy, "Key file")
    _compat.chmod_safe(dummy, 0o600)

    lock_path = tmp_path / "t.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        _compat.lock_file(fd, exclusive=True, blocking=False)
        _compat.unlock_file(fd)
    finally:
        os.close(fd)


def test_windows_os_adapter_argv_builders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    spec = MacroSpec(
        id="os.ps",
        op="ps",
        domain="os",
        summary="ps",
        argv=("ps",),
        handler="os_ps",
        risk_tier=RiskTier.T0,
        output_compressor="log",
        allowed_unmask_sinks=(),
        os_adapter="macos",
        args=(),
        core=False,
    )
    for plat in ("darwin", "linux", "win32"):
        monkeypatch.setattr(sys, "platform", plat)
        _check_os_adapter(spec)
    monkeypatch.setattr(sys, "platform", "freebsd14")
    with pytest.raises(PolicyDeniedError):
        _check_os_adapter(spec)

    # Zero shell injection: target is passed via env var, never interpolated in -Command.
    evil_app = "Notepad & calc.exe"
    argv, env = _build_os_app_open_argv(evil_app, platform="win32")
    assert "$env:SLEN_TARGET" in argv[-1]
    assert evil_app not in " ".join(argv)
    assert env == {"SLEN_TARGET": evil_app}

    url_argv, url_env = _build_os_url_open_argv("https://example.com/?a=1&b=2", platform="win32")
    assert "$env:SLEN_TARGET" in url_argv[-1]
    assert "example.com" not in " ".join(url_argv)
    assert url_env == {"SLEN_TARGET": "https://example.com/?a=1&b=2"}

    assert _build_os_reveal_argv(tmp_path / "a.txt", platform="win32") == [
        "explorer.exe",
        f'/select,"{tmp_path / "a.txt"}"',
    ]
    assert _build_os_ps_argv(platform="win32") == ["tasklist", "/FO", "TABLE", "/NH"]

    monkeypatch.setattr("shutil.which", lambda name: None if name != "netstat" else "C:\\Windows\\System32\\netstat.exe")
    assert _build_os_port_argv(8080, platform="win32") == ["netstat", "-ano", "-p", "TCP"]
    sample_netstat = (
        "  TCP    0.0.0.0:80      0.0.0.0:0      LISTENING       100\n"
        "  TCP    127.0.0.1:8080  0.0.0.0:0      LISTENING       4242\n"
        "  TCP    127.0.0.1:8080  127.0.0.1:500  ESTABLISHED     4242\n"
        "  TCP    0.0.0.0:18080   0.0.0.0:0      LISTENING       9999\n"
    )
    filtered = _filter_netstat_port(sample_netstat, 8080)
    assert "4242" in filtered and "LISTENING" in filtered
    assert "100" not in filtered and "9999" not in filtered and "ESTABLISHED" not in filtered
    monkeypatch.setattr("shutil.which", lambda name: "C:\\pwsh.exe" if name == "pwsh" else None)
    port_ps = _build_os_port_argv(8080, platform="win32")
    assert "Get-NetTCPConnection" in port_ps[-1] and "8080" in port_ps[-1]

    assert _build_os_kill_argv(1234, "TERM", platform="win32") == ["taskkill", "/PID", "1234"]
    assert _build_os_kill_argv(1234, "KILL", platform="win32") == ["taskkill", "/F", "/PID", "1234"]
    assert "Get-Clipboard" in _build_os_clip_get_argv(platform="win32")[-1]
    clip_set_cmd = _build_os_clip_set_argv(platform="win32")[-1]
    assert "Set-Clipboard" in clip_set_cmd and "$null" in clip_set_cmd

    # Linux app_open uses shutil.which for plain binary names, falls back to xdg-open.
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/code" if name == "code" else None)
    assert _build_os_app_open_argv("code", platform="linux") == (["/usr/bin/code"], None)
    assert _build_os_app_open_argv("UnknownApp", platform="linux") == (["xdg-open", "UnknownApp"], None)


def test_windows_home_dir_pii_masking(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text('mask_pii = true\n', encoding="utf-8")
    cfg = load_config(config_path=cfg_path, cli_roots=[tmp_path], state_dir=tmp_path / "state")
    vault = Vault(cfg.vault_path, b"m" * 32)
    masker = Masker(vault, cfg)
    out = masker.mask_text(r"Traceback in C:\Users\miran\proj\app.py and C:/Users/dev/x.py")
    assert "C:\\Users\\miran\\" not in out
    assert "C:/Users/dev/" not in out
    assert r"~\proj\app.py" in out
    assert "~/x.py" in out


def test_windows_and_cursor_pre_tool_use_hooks(tmp_path: Path) -> None:
    for cmd in (
        "type .env",
        "Get-Content .env",
        r"gc C:\proj\.env.production",
        "Get-ChildItem Env:",
        "gci -Path Env:",
        "dir env:",
        "echo $env:OPENAI_API_KEY",
        "gci env:; type .env.example",
        r"type .env.example; type .aws\credentials",
        "cmd /c type .env",
        "Select-String KEY .env",
    ):
        res = evaluate_pre_tool_use({"tool_name": "Shell", "tool_input": {"command": cmd}})
        assert res is not None, f"expected deny for {cmd!r}"
        assert res["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Template .env.example remains allowed.
    assert (
        evaluate_pre_tool_use({"tool_name": "Shell", "tool_input": {"command": "type .env.example"}})
        is None
    )

    # Native Cursor hook payload/response shapes.
    assert evaluate_cursor_hook({"command": "cat .env"})["permission"] == "deny"
    assert evaluate_cursor_hook({"file_path": r"C:\proj\.env.local"})["permission"] == "deny"
    assert evaluate_cursor_hook({"command": "echo hello"}) == {"permission": "allow"}

    # PostToolUse handles Cursor/Windows "Shell" tool name too.
    cfg = load_config(cli_roots=[tmp_path], state_dir=tmp_path / "post_state")
    from tokdsl.engine import Engine

    eng = Engine(cfg, use_keychain=False)
    noisy = "sk-proj-FAKESECRET1234567890ABCD\n" + ("ok\n" * 40)
    post = process_post_tool_use({"tool_name": "Shell", "tool_response": {"stdout": noisy}}, eng)
    assert post is not None
    assert "sk-proj-FAKESECRET1234567890ABCD" not in post["hookSpecificOutput"]["additionalContext"]

    win_root = Path(tmp_path)
    claude_win = build_claude_settings({}, root=win_root, command="s-len", platform="win32")
    hook_cmd = claude_win["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "'" not in hook_cmd  # Windows list2cmdline never emits POSIX single quotes
    claude_win_2 = build_claude_settings(claude_win, root=win_root, command="s-len", platform="win32")
    assert len(claude_win_2["hooks"]["PreToolUse"]) == 1

    c_mcp = build_cursor_mcp_config({}, root=win_root)
    assert c_mcp["mcpServers"]["s-len"]["args"] == ["mcp", "--root", str(win_root.resolve())]
    c_hooks = build_cursor_hooks_config({}, root=win_root)
    assert c_hooks["version"] == 1
    assert "cursor-pre" in c_hooks["hooks"]["beforeShellExecution"][0]["command"]
    assert len(c_hooks["hooks"]["beforeShellExecution"]) == 1
    assert len(c_hooks["hooks"]["beforeReadFile"]) == 1
    c_hooks_2 = build_cursor_hooks_config(c_hooks, root=win_root)
    assert len(c_hooks_2["hooks"]["beforeShellExecution"]) == 1

    a_mcp = build_antigravity_mcp_config({}, root=win_root)
    assert a_mcp["mcpServers"]["s-len"]["command"] == "s-len"


def test_cli_init_cursor_antigravity_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["init", "cursor", "--root", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / ".cursor" / "mcp.json").exists()
    assert (tmp_path / ".cursor" / "hooks.json").exists()

    rc = cli.main(["init", "antigravity", "--root", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / ".antigravity" / "mcp.json").exists()

    # Running init again stays idempotent.
    assert cli.main(["init", "cursor", "--root", str(tmp_path)]) == 0
    hooks_data = json.loads((tmp_path / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    assert len(hooks_data["hooks"]["beforeShellExecution"]) == 1

    # Dry run does not write.
    dry_root = tmp_path / "dry"
    dry_root.mkdir()
    capsys.readouterr()
    assert cli.main(["init", "cursor", "--root", str(dry_root), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "beforeShellExecution" in out
    assert not (dry_root / ".cursor").exists()

    # --root must exist when writing (not --dry-run).
    assert cli.main(["init", "cursor", "--root", str(tmp_path / "does_not_exist")]) == 2

    # --version works.
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "0.6.0" in capsys.readouterr().out


def test_v05_binary_key_roundtrip_and_sibling_audit_lock(tmp_path: Path) -> None:
    from tokdsl.vault import _read_existing_key_file, _write_key_file_atomic

    key_bytes = b"\x0a\x0d\x1a\x00" * 8  # Contains LF, CR, Ctrl-Z (EOF in Win text mode), NUL
    assert len(key_bytes) == 32
    key_path = tmp_path / "master.key"
    assert _write_key_file_atomic(key_path, key_bytes) == key_bytes
    assert _read_existing_key_file(key_path) == key_bytes

    audit_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(audit_path)
    logger.log(
        session_id="s1",
        tool="x",
        op="r",
        redacted_argv=("r", "a.py"),
        tier="T0",
        exit_code=0,
        raw_tokens=100,
        compressed_tokens=20,
    )
    assert (tmp_path / "audit.jsonl.lock").exists()


def test_v05_stats_edge_cases_and_atomic_write_safety(tmp_path: Path) -> None:
    # Non-numeric JSON fields do not crash compute_stats.
    summary = compute_stats(
        [
            {
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "op": "neg",
                "tier": "T0",
                "exit_code": "bad",
                "raw_tokens": 10,
                "compressed_tokens": 50,
            },
            {
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "op": "weird",
                "tier": "T0",
                "exit_code": True,
                "raw_tokens": "abc",
                "compressed_tokens": [],
            },
        ]
    )
    assert summary["saved_tokens"] == -40
    html_doc = render_dashboard_html(summary)
    assert 'http-equiv="Content-Security-Policy"' in html_doc
    assert 'class="num bad">-40' in html_doc

    with pytest.raises(ValueError):
        compute_stats([], rate_per_million=float("nan"))
    with pytest.raises(ValueError):
        compute_stats([], rate_per_million=float("inf"))

    # Parent symlink refused in _write_text_atomic_private.
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    with pytest.raises(PermissionError):
        cli._write_text_atomic_private(link_dir / "out.html", "hi")

    # Cursor-pre CLI returns native JSON.
    rc = cli.main(["init", "claude", "--root", str(real_dir), "--dry-run"])
    assert rc == 0

    # Invalid port caught cleanly.
    assert cli.main(["ui", "--port", "99999", "--no-open"]) == 2


def test_cli_hook_malformed_json_warns(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", type("S", (), {"read": lambda self: "{bad"})())
    rc = cli.main(["hook", "pre"])
    assert rc == 0
    assert "invalid JSON" in capsys.readouterr().err


def test_stats_and_xss_safe_dashboard_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state_dir = tmp_path / "state"
    audit_path = state_dir / "audit.jsonl"
    logger = AuditLogger(audit_path)
    logger.log(
        session_id="s1",
        tool="x",
        op="t",
        redacted_argv=("t", "tests/"),
        tier="T1",
        exit_code=0,
        raw_tokens=1500,
        compressed_tokens=300,
    )
    # Append one malformed line and one old line plus XSS payload in op.
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat(timespec="seconds")
    xss_rec = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session_id": "s2",
        "tool": "x",
        "op": "<script>alert(1)</script>",
        "redacted_argv": [],
        "tier": "T0",
        "exit_code": 1,
        "raw_tokens": 500,
        "compressed_tokens": 100,
    }
    old_rec = {
        "ts": old_ts,
        "session_id": "old",
        "tool": "x",
        "op": "r",
        "redacted_argv": [],
        "tier": "T0",
        "exit_code": 0,
        "raw_tokens": 1000,
        "compressed_tokens": 1000,
    }
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write("{not json\n")
        fh.write(json.dumps(old_rec) + "\n")
        fh.write(json.dumps(xss_rec) + "\n")

    all_recs = load_audit_records(audit_path)
    assert len(all_recs) == 3
    recent_recs = load_audit_records(audit_path, since_days=7)
    assert len(recent_recs) == 2

    summary = compute_stats(recent_recs, rate_per_million=5.0)
    assert summary["total_calls"] == 2
    assert summary["ok_calls"] == 1
    assert summary["error_calls"] == 1
    assert summary["raw_tokens"] == 2000
    assert summary["compressed_tokens"] == 400
    assert summary["saved_tokens"] == 1600
    assert summary["savings_pct"] == 80.0
    assert summary["estimated_usd_saved"] == pytest.approx(0.008)

    text = format_stats_text(summary)
    assert "1,600" in text and "80.0%" in text

    html_doc = render_dashboard_html(summary)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "<svg" in html_doc
    assert "http://" not in html_doc and "https://" not in html_doc

    # Verify CLI stats & ui export using isolated HOME.
    home = tmp_path / "home"
    real_state = home / ".local" / "state" / "tokdsl"
    real_state.mkdir(parents=True)
    (real_state / "audit.jsonl").write_text(audit_path.read_text(encoding="utf-8"), encoding="utf-8")
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(
        os.environ,
        HOME=str(home),
        USERPROFILE=str(home),
        TOKDSL_NO_KEYCHAIN="1",
        PYTHONPATH=src_dir,
    )
    r_stats = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "stats", "--since", "7", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    parsed = json.loads(r_stats.stdout)
    assert parsed["saved_tokens"] == 1600

    out_html = tmp_path / "dashboard.html"
    subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "ui", "--since", "7", "--output", str(out_html), "--no-open"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert out_html.exists()
    assert "&lt;script&gt;" in out_html.read_text(encoding="utf-8")

    # Symlink refusal on audit log.
    link_audit = tmp_path / "audit_link.jsonl"
    link_audit.symlink_to(audit_path)
    with pytest.raises(PermissionError):
        load_audit_records(link_audit)
