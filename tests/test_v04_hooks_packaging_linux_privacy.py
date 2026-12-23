"""Tests for S-len v0.4: packaging, Claude hooks, Linux adapter, privacy & boundary hardening."""

from __future__ import annotations

import base64
import gzip
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.hooks import build_claude_settings, evaluate_pre_tool_use, process_post_tool_use
from tokdsl.macros import MacroSpec, PolicyDeniedError, RiskTier, _assert_sink_allowed, _check_os_adapter, _split_http_headers
from tokdsl.resources import read_resource_text


def _make_engine(tmp_path: Path, extra_toml: str = "") -> tuple[Engine, Path, Path]:
    repo = tmp_path / "repo"
    cfg_dir = tmp_path / "cfg"
    state_dir = tmp_path / "state"
    repo.mkdir(mode=0o700)
    cfg_dir.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    cfg_path = cfg_dir / "config.toml"
    cfg_path.write_text(extra_toml, encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = load_config(config_path=cfg_path, cli_roots=[repo], state_dir=state_dir)
    return Engine(cfg, use_keychain=False, master_key=os.urandom(32)), repo, cfg_path


def test_bundled_resources_match_repo_root():
    root = Path(__file__).resolve().parents[1]
    pairs = [
        ("tokens.json", root / "spec" / "tokens.json"),
        ("macros.toml", root / "spec" / "macros.toml"),
        ("config.example.toml", root / "spec" / "config.example.toml"),
        ("SKILL.md", root / "SKILL.md"),
        ("TERSE.md", root / "TERSE.md"),
    ]
    for name, repo_file in pairs:
        bundled = Path(__file__).resolve().parents[1] / "src" / "tokdsl" / "data" / name
        assert bundled.read_text(encoding="utf-8") == repo_file.read_text(encoding="utf-8")
        assert read_resource_text(name) == repo_file.read_text(encoding="utf-8")


def test_claude_hooks_pre_post_and_init_idempotent(tmp_path: Path):
    # PreToolUse blocks direct secret reads/commands but allows normal files & .env.example.
    assert evaluate_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/app/.env"}}) is not None
    assert evaluate_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/app/.env.example"}}) is None
    assert evaluate_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/home/u/.ssh/id_rsa"}}) is not None
    assert evaluate_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/app/src/main.py"}}) is None
    assert evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "cat .env"}}) is not None
    assert evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "printenv"}}) is not None
    assert evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "cat .env.example"}}) is None
    assert evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}}) is None

    # PostToolUse masks secrets and compresses verbose bash output, leaving tiny clean output untouched.
    eng, repo, _ = _make_engine(tmp_path)
    assert process_post_tool_use({"tool_name": "Bash", "tool_response": "ok"}, eng) is None
    secret = "sk-proj-hookPostSecretValue999999"
    post_sec = process_post_tool_use({"tool_name": "Bash", "tool_response": f"echo {secret}"}, eng)
    assert post_sec is not None
    ctx_txt = post_sec["hookSpecificOutput"]["additionalContext"]
    assert secret not in ctx_txt and "$" in ctx_txt

    noisy_pytest = "\n".join(
        ["============================= test session starts =============================="]
        + [f"tests/test_x.py::test_{i} PASSED [ 10%]" for i in range(30)]
        + ["========================= 30 passed in 0.50s ========================="]
    )
    post_cmp = process_post_tool_use({"tool_name": "Bash", "tool_response": noisy_pytest}, eng)
    assert post_cmp is not None and "compact summary" in post_cmp["hookSpecificOutput"]["additionalContext"]

    # Idempotent settings merge preserves existing servers/hooks.
    base = {"mcpServers": {"other": {"command": "x"}}, "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": []}]}}
    m1 = build_claude_settings(base, root=repo, command="s-len")
    m2 = build_claude_settings(m1, root=repo, command="s-len")
    assert m1 == m2
    assert "other" in m2["mcpServers"] and "s-len" in m2["mcpServers"]
    assert len(m2["hooks"]["PreToolUse"]) == 2
    assert len(m2["hooks"]["PostToolUse"]) == 1


def test_hex_gzip_scrub_and_opt_in_pii_masking(tmp_path: Path):
    eng, repo, _ = _make_engine(tmp_path, extra_toml="mask_pii = true\n")
    secret = "sk-proj-hexGzipSecretTest123456"
    env_file = repo / ".env"
    env_file.write_text(f"API_KEY={secret}\n", encoding="utf-8")
    eng.execute(f"r {env_file}", session_id="p1")

    hex_low = secret.encode("utf-8").hex()
    hex_up = hex_low.upper()
    gz_b64 = base64.b64encode(gzip.compress(f"payload {secret} end".encode("utf-8"))).decode("ascii")
    scrubbed = eng.masker.scrub_output(f"lo={hex_low} hi={hex_up} gz={gz_b64}")
    assert hex_low not in scrubbed
    assert hex_up not in scrubbed
    assert gz_b64 not in scrubbed
    assert "[REDACTED:" in scrubbed

    # Opt-in PII masking anonymizes home dir, external email, and public IP while exempting local/example values.
    pii_in = "path=/Users/alice/app/a.py mail=real@acme.io ex=dev@example.com pub=8.8.8.8 loc=127.0.0.1 priv=10.0.0.5"
    pii_out = eng.masker.mask_text(pii_in)
    assert "/Users/alice/" not in pii_out and "~/app/a.py" in pii_out
    assert "real@acme.io" not in pii_out
    assert "dev@example.com" in pii_out
    assert "8.8.8.8" not in pii_out
    assert "127.0.0.1" in pii_out
    assert "10.0.0.5" in pii_out


def test_linux_adapter_wc_allowlist_sink_guard_and_http_headers(tmp_path: Path):
    # Linux platform accepts macos-tagged os macros.
    spec = MacroSpec(
        id="os.url_open",
        op="url",
        domain="os",
        summary="",
        handler="os_url_open",
        argv=None,
        os_adapter="macos",
        risk_tier=RiskTier.T1,
        output_compressor="line",
        allowed_unmask_sinks=(),
        core=False,
        args=(),
    )
    with patch("tokdsl.macros.sys.platform", "linux"):
        _check_os_adapter(spec)

    # Generic allowed_unmask_sinks enforcement blocks unauthorized sink.
    with pytest.raises(PolicyDeniedError) as exc:
        _assert_sink_allowed(spec, "file:/tmp/a", "test")
    assert exc.value.code == "sink_denied"

    # Strict GNU wc flag allowlist escalates abbreviated --f/--fi/--fil/--file/--files0-from.
    eng, repo, _ = _make_engine(tmp_path, extra_toml='allowed_http_headers = ["Authorization"]\n')
    sample = repo / "a.txt"
    sample.write_text("one\ntwo\n", encoding="utf-8")
    for flag in ("--f", "--fi", "--fil", "--file", "--files0-from=x", "-z"):
        assert eng.execute(f"run wc {flag} {sample}", allow_t2=False, session_id="wc4").startswith("err need_t2 ")
    assert "2" in eng.execute(f"run wc -l {sample}", allow_t2=False, session_id="wc4")

    # HTTP custom header parser & allowlist enforcement.
    hdrs, body = _split_http_headers("<<<HEADERS\nAuthorization: Bearer $ab\n>>>END_HEADERS\n{\"ok\":true}")
    assert hdrs == [("Authorization", "Bearer $ab")] and body == '{"ok":true}'
    denied_hdr = eng.execute(
        "http http://127.0.0.1:9999/test GET <<EOF\n<<<HEADERS\nX-Evil: 1\n>>>END_HEADERS\nEOF",
        allow_t2=True,
        session_id="h1",
    )
    assert denied_hdr.startswith("err sink_denied ")


def test_cli_init_claude_dry_run_and_hook_pre(tmp_path: Path):
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    init_proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "init", "claude", "--root", str(tmp_path), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert init_proc.returncode == 0, init_proc.stderr
    cfg = json.loads(init_proc.stdout)
    assert "s-len" in cfg["mcpServers"]
    assert "PreToolUse" in cfg["hooks"] and "PostToolUse" in cfg["hooks"]

    pre_proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "hook", "pre", "--root", str(tmp_path)],
        input=json.dumps({"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / ".env")}}),
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert pre_proc.returncode == 0
    reply = json.loads(pre_proc.stdout)
    assert reply["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_v04_review_regressions(tmp_path: Path):
    # 1. Oversized gzip blob with secret at byte 0 MUST be redacted; non-boundary x_H4sI caught.
    eng, repo, _ = _make_engine(tmp_path, extra_toml="mask_pii = true\n")
    secret = "sk-proj-oversizedGzipSecret999999"
    env_file = repo / ".env"
    env_file.write_text(f"API_KEY={secret}\n", encoding="utf-8")
    eng.execute(f"r {env_file}", session_id="rv4")

    big_gz = base64.b64encode(gzip.compress(secret.encode() + b" " * 70000)).decode("ascii")
    out_gz = eng.masker.scrub_output(f"x_{big_gz}")
    assert big_gz not in out_gz and "[REDACTED:" in out_gz

    # 2. _mask_pii MUST NOT corrupt $ab@acme.io, git@github.com:org/repo, version=1.2.3.4, or 100.64.0.1
    pii_edge = "$ab@acme.io git@github.com:org/repo.git version=1.2.3.4 cgnat=100.64.0.1 pub=8.8.4.4"
    pii_edge_out = eng.masker.mask_text(pii_edge)
    assert "$ab@acme.io" in pii_edge_out
    assert "git@github.com:org/repo.git" in pii_edge_out
    assert "version=1.2.3.4" in pii_edge_out
    assert "100.64.0.1" in pii_edge_out
    assert "8.8.4.4" not in pii_edge_out

    # 3. PreToolUse catches $(cat .env), newline-chained commands, /usr/bin/cat, env -0, relative .ssh/config
    for cmd in (
        "echo $(cat .env)",
        "echo `cat .env`",
        "cat .env; true",
        "echo hi\ncat .env",
        "/usr/bin/cat .env",
        "env -0",
        "source .env && echo ok",
    ):
        assert evaluate_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": cmd}}) is not None, cmd
    assert evaluate_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": ".ssh/config"}}) is not None

    # 4. build_claude_settings idempotent with alternate/quoted command and null mcpServers
    s1 = build_claude_settings({"mcpServers": None, "hooks": None}, root=repo, command="/opt/my tools/s-len")
    s2 = build_claude_settings(s1, root=repo, command="/opt/my tools/s-len")
    assert len(s2["hooks"]["PreToolUse"]) == 1 and len(s2["hooks"]["PostToolUse"]) == 1

    # 5. _cmd_init rejects symlinked settings.json
    claude_dir = repo / ".claude"
    claude_dir.mkdir()
    real_target = tmp_path / "target.json"
    real_target.write_text("{}", encoding="utf-8")
    (claude_dir / "settings.json").symlink_to(real_target)
    sym_proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "init", "claude", "--root", str(repo)],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        timeout=15,
    )
    assert sym_proc.returncode != 0

    # 6. _split_http_headers rejects null bytes, duplicate case-insensitive keys, and Host override
    with pytest.raises(ValueError):
        _split_http_headers("<<<HEADERS\nAuthorization: ok\x00evil\n>>>END_HEADERS")
    with pytest.raises(ValueError):
        _split_http_headers("<<<HEADERS\nAuthorization: a\nauthorization: b\n>>>END_HEADERS")
    with pytest.raises(ValueError):
        _split_http_headers("<<<HEADERS\nHost: evil.com\n>>>END_HEADERS")
