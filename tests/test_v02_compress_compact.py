"""Tests for S-len v0.2 universal auto compressor, context compactor, and skip dirs."""

from __future__ import annotations

import base64
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from tokdsl.compactor import compact_context
from tokdsl.compressors import compress_output
from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.macros import _TREE_SKIP_DIRS
from tokdsl.session import SessionStore
from tokdsl.tokenizer_bench import load_scorers

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _make_engine(tmp_path: Path) -> Engine:
    repo = tmp_path / "repo"
    cfg_dir = tmp_path / "cfg"
    state_dir = tmp_path / "state"
    repo.mkdir(mode=0o700)
    cfg_dir.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    cfg_path = cfg_dir / "config.toml"
    cfg_path.write_text("", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = load_config(config_path=cfg_path, cli_roots=[repo], state_dir=state_dir)
    return Engine(cfg, use_keychain=False, master_key=os.urandom(32))


def test_auto_compressor_covers_common_commands_and_saves_tokens(tmp_path: Path):
    scorers = load_scorers(use_hf=False)
    o2 = scorers["o200k_base"]
    session = SessionStore(tmp_path / "sessions", "v02_auto")

    for name in (
        "docker_logs.txt",
        "kubectl_get.txt",
        "json_users.json",
        "pip_install.txt",
        "ls_la.txt",
        "ruff_mypy.txt",
        "pytest_output.txt",
        "sample.diff",
        "python_traceback.txt",
    ):
        raw = (FIXTURES / name).read_text(encoding="utf-8")
        cmp_out = compress_output(raw, "auto", session=session)
        assert o2(cmp_out) < o2(raw), f"{name}: expected compression ({o2(raw)} -> {o2(cmp_out)})"

    # Spot-check critical details survive intact.
    assert "ERROR connection failed: timeout to db" in compress_output(
        (FIXTURES / "docker_logs.txt").read_text(), "auto", session=session
    )
    assert "CrashLoop" in compress_output(
        (FIXTURES / "kubectl_get.txt").read_text(), "auto", session=session
    )
    json_cmp = compress_output((FIXTURES / "json_users.json").read_text(), "auto", session=session)
    assert 'cols=["id","name","role","active"]' in json_cmp and "alice" in json_cmp and "heidi" in json_cmp
    assert "Successfully installed" in compress_output(
        (FIXTURES / "pip_install.txt").read_text(), "auto", session=session
    )
    ls_cmp = compress_output((FIXTURES / "ls_la.txt").read_text(), "auto", session=session)
    assert "latest -> src/current.py" in ls_cmp and "README.md" in ls_cmp
    diag_cmp = compress_output((FIXTURES / "ruff_mypy.txt").read_text(), "auto", session=session)
    assert "src/auth/login.py:" in diag_cmp and "Found 4 errors" in diag_cmp
    pytest_cmp = compress_output((FIXTURES / "pytest_output.txt").read_text(), "auto", session=session)
    assert "=====" not in pytest_cmp
    assert "_____" not in pytest_cmp
    assert "FAILED" in pytest_cmp


def test_auto_archives_long_generic_output_losslessly(tmp_path: Path):
    session = SessionStore(tmp_path / "sessions", "v02_long")
    raw = "\n".join(f"event number {i} payload ok" for i in range(1, 101))
    out = compress_output(raw, "auto", session=session)
    assert "slice:" in out
    assert "event number 1 " in out
    assert "event number 100 " in out
    # Recover archived middle slice.
    slice_id = out.split("slice:", 1)[1].split("]", 1)[0]
    archived = session.get_slice(slice_id)
    assert archived is not None and "event number 50 payload ok" in archived


def test_auto_invalid_json_falls_back_safely():
    bad = '{"unclosed": [1, 2, 3'
    out = compress_output(bad, "auto")
    assert bad in out


def test_engine_compact_masks_secrets_preserves_refs_and_reduces_tokens(tmp_path: Path):
    eng = _make_engine(tmp_path)
    raw = (FIXTURES / "transcript_sample.txt").read_text(encoding="utf-8")
    o2 = load_scorers(use_hf=False)["o200k_base"]

    compacted = eng.compact(raw, session_id="cmp1")
    assert "sk-proj-fakeCompactTestSecret99999" not in compacted
    assert re.search(r"\$[a-z]{2,32}(?![A-Za-z0-9_])", compacted) is not None
    assert "@a" in compacted
    assert "src/calc.py:12" in compacted
    assert "err need_t2" in compacted
    assert "FAILED tests/test_a.py::test_add_basic" in compacted
    assert 'cols=["id","name","status"]' in compacted
    assert o2(compacted) < o2(raw)


def test_engine_compact_scrubs_encoded_copies_of_newly_masked_secrets(tmp_path: Path):
    eng = _make_engine(tmp_path)
    secret = "sk-proj-newlyDiscoveredCompactSecret999"
    b64 = base64.b64encode(secret.encode("ascii")).decode("ascii")
    out = eng.compact(f"encoded={b64} raw={secret}", session_id="cmp_b64")
    assert secret not in out
    assert b64 not in out
    assert re.search(r"\$[a-z]{2,32}(?![A-Za-z0-9_])", out) is not None


def test_compact_small_max_lines_and_envelope_must_keep():
    # Envelope noise must never drop lines holding $xx aliases or err codes.
    env_out = compact_context(
        "Request ID: $ab\n[debug meta err bad_ref]\nDuration: 12ms\nkeep me\n"
    )
    assert "$ab" in env_out
    assert "err bad_ref" in env_out
    assert "Duration: 12ms" not in env_out

    # max_section_lines=4 must not overlap head/tail or duplicate lines.
    five = "\n".join(f"item {i}" for i in range(5))
    small = compact_context(five, max_section_lines=4)
    assert len(small.splitlines()) == 4
    assert small.count("item 2") <= 1
    assert small.count("item 3") <= 1
    assert "item 0" in small and "item 4" in small and "2 lines omitted" in small


def test_pytest_banner_linear_time_and_id_alias_guard(tmp_path: Path):
    from tokdsl.compressors import _fold_pytest_banners

    evil = "=====" + (" " * 2500) + "====="
    t0 = time.monotonic()
    res = _fold_pytest_banners(evil)
    assert time.monotonic() - t0 < 0.2
    assert res != "="

    pure_div = "==========="
    assert _fold_pytest_banners(pure_div) == ""

    # 32-char lowercase hex-shaped $alias must not be mangled into $<hex>
    alias_32 = "$" + ("a" * 32)
    assert compress_output(alias_32, "auto") == alias_32

    # Sparse markdown table must preserve blank columns instead of shifting left.
    tbl = "| id | name | note | role |\n|---|---|---|---|\n| 1 | alice | | admin |"
    tbl_out = compress_output(tbl, "auto")
    assert "1 | alice |  | admin" in tbl_out

    # ls -lh decimal sizes and trusted root folding
    root = tmp_path / "repo"
    ls_txt = f"drwxr-xr-x 2 dev staff 4.2K Dec 22 10:00 src\nlrwxr-xr-x 1 dev staff 24 Dec 22 10:00 ln -> {root}/a.py\n-rw-r--r-- 1 dev staff 12 Dec 22 10:00 b.py"
    ls_out = compress_output(ls_txt, "auto", trusted_roots=(root,))
    assert "d src (4.2K)" in ls_out and "ln -> a.py" in ls_out

    # diagnostics folds roots inside error message body
    diag_txt = f"src/a.py:1: error: cannot load {root}/missing.py\nsrc/a.py:2: error: bad type"
    diag_out = compress_output(diag_txt, "auto", trusted_roots=(root,))
    assert str(root) not in diag_out and "missing.py" in diag_out


def test_compact_context_preserves_must_keep_lines_in_long_section(tmp_path: Path):
    session = SessionStore(tmp_path / "sessions", "cmp_mid")
    lines = [f"boring filler line {i}" for i in range(60)]
    lines[30] = "TOKEN=$ab kept in src/app.py:42"
    lines[31] = "err bad_ref $zz"
    out = compact_context("\n".join(lines), session=session, max_section_lines=20)
    assert "TOKEN=$ab kept in src/app.py:42" in out
    assert "err bad_ref $zz" in out
    assert "slice:" in out


def test_tree_skip_dirs_includes_venv_dist_build():
    for d in (".venv", "venv", "dist", "build"):
        assert d in _TREE_SKIP_DIRS


def test_cli_compact_and_wrap_default_auto(tmp_path: Path):
    repo = tmp_path / "repo"
    cfg_dir = tmp_path / "cfg"
    repo.mkdir(mode=0o700)
    cfg_dir.mkdir(mode=0o700)
    cfg_path = cfg_dir / "config.toml"
    cfg_path.write_text("", encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "TOKDSL_NO_KEYCHAIN": "1",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    raw = (FIXTURES / "transcript_sample.txt").read_text(encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "compact", "--stats", "--root", str(repo), "--config", str(cfg_path)],
        input=raw,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "sk-proj-fakeCompactTestSecret99999" not in proc.stdout
    assert "compact o200k_base:" in proc.stderr

    # wrap defaults to auto (compresses JSON array automatically)
    json_raw = (FIXTURES / "json_users.json").read_text(encoding="utf-8")
    json_file = repo / "u.json"
    json_file.write_text(json_raw, encoding="utf-8")
    wrap_proc = subprocess.run(
        [
            sys.executable, "-m", "tokdsl.cli", "wrap", "--root", str(repo), "--config", str(cfg_path),
            "--", sys.executable, "-c", f"print(open({str(json_file)!r}).read())",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert wrap_proc.returncode == 0, wrap_proc.stderr
    assert 'cols=["id","name","role","active"]' in wrap_proc.stdout
