from __future__ import annotations

import base64
import dataclasses
import json
import os
import stat
import sys
import time
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest

from tokdsl.audit import AuditLogger
from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.session import SessionStore


def test_engine_def_batch_read_and_audit_redacted(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".env").write_text("OPENAI_API_KEY=sk-proj-RealSecret987654\nPORT=3000\n", encoding="utf-8")
    (root / "a.txt").write_text("alpha\nbeta\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x09" * 32)
    out = eng.execute(f"def p {root}\nr p/.env\nr p/a.txt", session_id="s1")
    assert "sk-proj-RealSecret987654" not in out
    assert "PORT=3000" in out
    assert "alpha" in out
    audit_text = cfg.audit_path.read_text(encoding="utf-8")
    assert "sk-proj-RealSecret987654" not in audit_text
    row = json.loads(audit_text.splitlines()[0])
    assert {"session_id", "tool", "op", "tier", "exit_code", "raw_tokens", "compressed_tokens"} <= set(row)


def test_engine_scrubs_subprocess_leaks(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    secret = "sk-proj-EchoedLeak123456"
    (root / ".env").write_text(f"API_KEY={secret}\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0a" * 32)
    eng.execute(f"r {root}/.env", session_id="s2")
    out = eng.wrap_command([sys.executable, "-c", f"print('{secret}')"], session_id="s2")
    assert secret not in out
    assert "[REDACTED" in out or eng.vault.find_aliases_in_text(out)
    audit_text = cfg.audit_path.read_text(encoding="utf-8")
    assert secret not in audit_text


def test_engine_blocks_t2_on_x_and_allows_on_x2(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "temp.txt"
    target.write_text("bye", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0b" * 32)
    res_x = eng.execute(f"del {target}", allow_t2=False, session_id="s3")
    assert res_x.startswith("err need_t2") and target.exists()
    res_x2 = eng.execute(f"del {target}", allow_t2=True, session_id="s3")
    assert res_x2.startswith("ok") and not target.exists()


def test_engine_bad_ref_fails_fast(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0c" * 32)
    with patch("tokdsl.macros.subprocess.run") as mock_run:
        out = eng.execute("clips $zzunknown", allow_t2=False, session_id="s4")
    assert out.startswith("err bad_ref $zzunknown")
    mock_run.assert_not_called()


def test_engine_intra_script_def_and_rst_live_expansion(tmp_path: Path):
    root = tmp_path / "repo"
    sub = root / "sub"
    sub.mkdir(parents=True)
    (sub / "b.txt").write_text("from-sub\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0d" * 32)

    # Intra-script chained def, then write verbatim body containing alias name (must NOT expand),
    # then redefine alias name without expanding args[0], then rst clears defs.
    script = "\n".join(
        [
            f"def p {root}",
            "def q p/sub",
            "r q/b.txt",
            "w p/lit.txt <<2",
            "p/should/stay/literal",
            "q/also/literal",
            "r p/lit.txt",
            "def p overridden",
            "rst",
            "r p/lit.txt",
        ]
    )
    out = eng.execute(script, session_id="s5")
    assert "from-sub" in out
    assert (root / "lit.txt").read_text(encoding="utf-8") == "p/should/stay/literal\nq/also/literal"
    assert "p/should/stay/literal" in out
    # After rst, p/lit.txt is resolved relative to trusted root and does not exist.
    assert "err 1 file not found: p/lit.txt" in out


def test_engine_scrubs_encoded_macro_leaks_and_slices_and_special_tokens(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    secret = "custom-plain+secret/value=1234"
    env_file = root / ".env"
    env_file.write_text(f"API_SECRET={secret}\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0e" * 32)
    eng.execute(f"r {env_file}", session_id="s6")
    alias = eng.vault.mask_value(secret, "secret", origin_path=str(env_file.resolve()), origin_key="API_SECRET")

    variants = [
        secret,
        urllib.parse.quote(secret, safe=""),
        base64.b64encode(secret.encode("utf-8")).decode("ascii"),
        base64.b64encode(secret.encode("utf-8")).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii"),
        base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii").rstrip("="),
    ]
    payload = " ".join(variants) + " <|endoftext|>"

    # Macro path (raw.run allowed via allow_t2=True) must scrub before compression and not crash tiktoken.
    macro_out = eng.execute(
        f'run {sys.executable} -c "print({payload!r})"',
        allow_t2=True,
        session_id="s6",
    )
    for variant in variants:
        assert variant not in macro_out
    assert alias in macro_out
    assert "<|endoftext|>" in macro_out

    # Slice read path (sl) must also scrub secrets stored in a slice.
    store = SessionStore(cfg.session_dir, "s6", ttl_seconds=cfg.session_ttl_seconds)
    slice_id = store.save_slice(payload)
    slice_out = eng.execute(f"sl {slice_id} 1 1", session_id="s6")
    for variant in variants:
        assert variant not in slice_out
    assert alias in slice_out

    # Ensure audit log has valid JSON and no secret variants.
    audit_text = cfg.audit_path.read_text(encoding="utf-8")
    for variant in variants:
        assert variant not in audit_text
    for line in audit_text.splitlines():
        json.loads(line)


def test_engine_error_contract_and_sink_denied(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    secret = "sk-proj-SinkDeniedSecret999"
    env_file = root / ".env"
    env_file.write_text(f"OPENAI_API_KEY={secret}\n", encoding="utf-8")
    other_file = root / "other.txt"
    other_file.write_text("placeholder\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x0f" * 32)
    env_out = eng.execute(f"r {env_file}", session_id="s7")
    alias = eng.vault.find_aliases_in_text(env_out)[0]

    # bad_line, bad_op, bad_ref (slice & http), sink_denied (clips & cross-origin write).
    assert eng.execute("w foo <<5\nonly one", session_id="s7").startswith("err bad_line:1 ")
    assert eng.execute("nonexistentop arg", session_id="s7") == "err bad_op nonexistentop"
    assert eng.execute("sl zzz", session_id="s7") == "err bad_ref zzz"
    assert eng.execute("http https://api.example.com/?k=$zzmissing", allow_t2=True, session_id="s7") == (
        "err bad_ref $zzmissing"
    )
    assert eng.execute(f"clips {alias}", allow_t2=False, session_id="s7").startswith("err sink_denied ")
    assert eng.execute(f"w {other_file} <<1\n{alias}", allow_t2=True, session_id="s7").startswith(
        "err sink_denied "
    )
    assert eng.execute("rm temp.txt", allow_t2=False, session_id="s7") == "err bad_op rm"
    assert secret not in cfg.audit_path.read_text(encoding="utf-8")


def test_engine_audit_modes_symlink_guard_and_ttl_prune(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    state_dir = tmp_path / "state"
    # Pre-seed an expired session DB before initializing Engine.
    sessions_dir = state_dir / "sessions"
    expired = SessionStore(sessions_dir, "expired_sess", ttl_seconds=60)
    old_ts = time.time() - 90000
    os.utime(expired.db_path, (old_ts, old_ts))
    wal_path = Path(f"{expired.db_path}-wal")
    if wal_path.exists():
        os.utime(wal_path, (old_ts, old_ts))

    # Use a nested config_dir under tmp_path to avoid touching real ~/.config/tokdsl.
    cfg_file = tmp_path / "cfg" / "config.toml"
    cfg_file.parent.mkdir(mode=0o700)
    cfg_file.write_text("", encoding="utf-8")
    missing_cfg_dir = tmp_path / "new_cfg"
    cfg2 = dataclasses.replace(
        load_config(config_path=cfg_file, state_dir=state_dir, cli_roots=[root]),
        config_dir=missing_cfg_dir,
        key_file=missing_cfg_dir / "master.key",
    )
    eng = Engine(cfg2, use_keychain=False, master_key=b"\x10" * 32)
    eng.execute("h", session_id="s8")

    assert not expired.db_path.exists()
    assert stat.S_IMODE(missing_cfg_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(cfg2.state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(cfg2.audit_path.stat().st_mode) == 0o600

    # Direct AuditLogger creates parent dir 0700 and file 0600, and rejects symlinks.
    nested_audit = tmp_path / "audit_dir" / "sub" / "audit.jsonl"
    logger = AuditLogger(nested_audit)
    logger.log(
        session_id="s8",
        tool="x",
        op="r",
        redacted_argv=("r", "a.txt"),
        tier="T0",
        exit_code=0,
        raw_tokens=10,
        compressed_tokens=4,
    )
    assert stat.S_IMODE(nested_audit.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(nested_audit.stat().st_mode) == 0o600

    link_path = tmp_path / "audit_link.jsonl"
    link_path.symlink_to(nested_audit)
    with pytest.raises((PermissionError, ValueError)):
        AuditLogger(link_path)


def test_engine_binary_read_help_mask_stdin_and_env_example(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "blob.bin").write_bytes(b"hello\x00world")
    (root / ".env.example").write_text("API_KEY=your-placeholder-here\nPORT=3000\n", encoding="utf-8")
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x11" * 32)

    assert eng.execute(f"r {root}/blob.bin", session_id="s9") == "err 1 binary file omitted"
    example_out = eng.execute(f"r {root}/.env.example", session_id="s9")
    assert "API_KEY=your-placeholder-here" in example_out
    assert "PORT=3000" in example_out

    assert "fs:" in eng.help()
    assert "fs:" in eng.execute("h", session_id="s9")
    assert "del <path>" in eng.help("fs")

    masked = eng.mask_stdin("OPENAI_API_KEY=sk-proj-StdinSecret123456\n", source_path=root / ".env")
    assert "sk-proj-StdinSecret123456" not in masked
    assert eng.vault.find_aliases_in_text(masked)


def test_engine_tightens_existing_config_dir_and_rejects_symlink(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    existing_cfg_dir = tmp_path / "existing_cfg"
    existing_cfg_dir.mkdir()
    os.chmod(existing_cfg_dir, 0o755)
    cfg_file = existing_cfg_dir / "config.toml"
    cfg_file.write_text("", encoding="utf-8")
    existing_state_dir = tmp_path / "existing_state"
    existing_state_dir.mkdir()
    os.chmod(existing_state_dir, 0o755)

    cfg = load_config(config_path=cfg_file, state_dir=existing_state_dir, cli_roots=[root])
    Engine(cfg, use_keychain=False, master_key=b"\x12" * 32)
    assert stat.S_IMODE(existing_cfg_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(existing_state_dir.stat().st_mode) == 0o700

    link_cfg = tmp_path / "link_cfg"
    link_cfg.symlink_to(existing_cfg_dir)
    bad_cfg = dataclasses.replace(cfg, config_dir=link_cfg, key_file=link_cfg / "master.key")
    with pytest.raises(PermissionError):
        Engine(bad_cfg, use_keychain=False, master_key=b"\x12" * 32)


def test_engine_slice_scrubs_multiline_pem_before_range_slicing(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x13" * 32)
    pem_lines = [
        "-----BEGIN PRIVATE KEY-----",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
        "SECRETBODYLINE2222222222222222222222",
        "-----END PRIVATE KEY-----",
        "after-key",
    ]
    store = SessionStore(cfg.session_dir, "s_pem", ttl_seconds=cfg.session_ttl_seconds)
    slice_id = store.save_slice("\r\n".join(pem_lines) + "\r\n")

    out = eng.execute(f"sl {slice_id} 1 3", session_id="s_pem")
    assert "BEGIN PRIVATE KEY" not in out
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw" not in out
    assert "SECRETBODYLINE2222222222222222222222" not in out
    assert eng.vault.find_aliases_in_text(out)
    assert "after-key" in out


def test_engine_wrap_command_validates_compressor_before_exec(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x14" * 32)
    with patch("tokdsl.engine.subprocess.run") as mock_run:
        with pytest.raises(ValueError, match="Unknown compressor"):
            eng.wrap_command([sys.executable, "-c", "print('hi')"], compressor="bogus")
    mock_run.assert_not_called()

