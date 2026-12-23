"""Tests for S-len v0.3: fluff trimming, lockfile diff, AST skeleton, and read cache."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from tokdsl.compactor import compact_context
from tokdsl.compressors import compress_output
from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.fluff import trim_assistant_fluff, trim_input
from tokdsl.session import SessionStore
from tokdsl.skeleton import extract_skeleton
from tokdsl.tokenizer_bench import load_scorers


def _make_engine(tmp_path: Path) -> tuple[Engine, Path]:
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
    return Engine(cfg, use_keychain=False, master_key=os.urandom(32)), repo


def _big_python_module() -> str:
    parts = [
        "import os",
        "from pathlib import Path",
        "",
        "DEFAULT_TIMEOUT = 30",
        "MAX_RETRIES = 5",
        "",
        "class AuthService:",
        '    """Handles login and token checks."""',
        "",
        "    def __init__(self, issuer: str = 'app') -> None:",
        "        self.issuer = issuer",
        "        self.tokens: dict[str, str] = {}",
    ]
    for i in range(1, 10):
        parts.extend(
            [
                "",
                f"    def helper_{i}(self, value: int) -> int:",
                f'        """Compute step {i}."""',
                f"        total = value + {i}",
                f"        total = total * 2",
                f"        total = total - {i}",
                f"        if total < 0:",
                f"            return 0",
                f"        return total",
            ]
        )
    parts.extend(
        [
            "",
            "def verify_token(token: str) -> str:",
            '    """Return valid-v3 for tk_ tokens."""',
            "    if token.startswith('tk_'):",
            "        return 'valid-v3'",
            "    return 'invalid'",
            "",
        ]
    )
    return "\n".join(parts)


def test_fluff_trim_en_tr_preserves_negations_code_and_aliases():
    en = "Hi, could you please fix the bug in auth.py:42 without changing $ab? Thanks in advance!"
    en_out = trim_input(en)
    assert "fix the bug in auth.py:42 without changing $ab" in en_out
    assert "could you please" not in en_out.lower()
    assert "thanks in advance" not in en_out.lower()

    tr = "Merhaba, rica etsem acaba auth.py dosyasını düzelt ama $ab değişmesin. Şimdiden teşekkürler!"
    tr_out = trim_input(tr)
    assert "auth.py" in tr_out and "ama" in tr_out and "$ab" in tr_out
    assert "merhaba" not in tr_out.lower()
    assert "teşekkürler" not in tr_out.lower()

    # Code blocks and negations must stay intact.
    with_code = "Please explain this:\n```python\n# please keep me\nprint('hi')\n```\nDo not delete it."
    wc_out = trim_input(with_code)
    assert "# please keep me" in wc_out
    assert "Do not delete it" in wc_out

    # Assistant boilerplate removal
    reply = "Great question!\n\nFixed src/calc.py:12.\n\nLet me know if you have any questions!"
    assert trim_assistant_fluff(reply) == "Fixed src/calc.py:12."
    assert trim_assistant_fluff("Great question!") == ""
    assert "Great question!" not in compact_context(reply)


def test_lockfile_diff_omits_generated_files_but_keeps_code(tmp_path: Path):
    session = SessionStore(tmp_path / "sessions", "lockdiff")
    lock_lines = ["diff --git a/package-lock.json b/package-lock.json", "--- a/package-lock.json", "+++ b/package-lock.json", "@@ -1,3 +1,3 @@"]
    for i in range(40):
        lock_lines.append(f'-  "old_{i}": "{i}",')
        lock_lines.append(f'+  "new_{i}": "{i+1}",')
    code_lines = [
        "diff --git a/src/app.py b/src/app.py",
        "--- a/src/app.py",
        "+++ b/src/app.py",
        "@@ -1,2 +1,2 @@",
        "-return 1",
        "+return 2",
    ]
    raw = "\n".join(lock_lines + code_lines)
    out = compress_output(raw, "diff", session=session)
    assert "lockfile/gen +40/-40" in out
    assert "old_20" not in out
    assert "-return 1" in out and "+return 2" in out
    o2 = load_scorers(use_hf=False)["o200k_base"]
    assert o2(out) < o2(raw) * 0.4


def test_skeleton_adaptive_threshold_and_python_js_extraction():
    small_py = "def foo():\n    return 1\n" * 5
    txt, was_skel = extract_skeleton(small_py, "small.py")
    assert was_skel is False and txt == small_py

    big_py = _big_python_module()
    skel, was_skel = extract_skeleton(big_py, "src/auth.py")
    assert was_skel is True
    assert "DEFAULT_TIMEOUT = 30" in skel
    assert "class AuthService:" in skel
    assert "def verify_token(token: str) -> str:" in skel
    o2 = load_scorers(use_hf=False)["o200k_base"]
    assert o2(skel) < o2(big_py) * 0.6

    big_ts = "\n".join(
        [
            "export const API_VERSION = 'v2';",
            "export interface User { id: string; }",
            *[f"export function fn{i}(x: number): number {{\n  const y = x + {i};\n  const z = y * 2;\n  return z;\n}}" for i in range(25)],
        ]
    )
    ts_skel, ts_ok = extract_skeleton(big_ts, "src/api.ts")
    assert ts_ok is True and "API_VERSION" in ts_skel and "export function fn0" in ts_skel


def test_engine_sk_and_read_cache_unchanged_diff_and_full(tmp_path: Path):
    eng, repo = _make_engine(tmp_path)
    mod = repo / "auth.py"
    original = _big_python_module()
    mod.write_text(original, encoding="utf-8")

    # 1. Skeleton read returns compact map + slice recovery (saw_full=False)
    sk_out = eng.execute(f"sk {mod}", session_id="rc1")
    assert sk_out.startswith("# skeleton ")
    assert "DEFAULT_TIMEOUT = 30" in sk_out
    assert "slice:" in sk_out

    # 1b. Second sk while unchanged -> unchanged
    sk_again = eng.execute(f"sk {mod}", session_id="rc1")
    assert sk_again.startswith("unchanged ")

    # 2. First full read after sk MUST return full body (no amnesia!)
    full_first = eng.execute(f"r {mod}", session_id="rc1")
    assert "return 'valid-v3'" in full_first

    # 2b. Second full read while unchanged -> unchanged marker (same hash!)
    unchanged = eng.execute(f"r {mod}", session_id="rc1")
    assert unchanged.startswith("unchanged ")

    # 3. r <path> full always returns full body
    full = eng.execute(f"r {mod} full", session_id="rc1")
    assert "return 'valid-v3'" in full

    # 4. Small edit -> r returns incremental diff (never stale unchanged!)
    updated = original.replace("DEFAULT_TIMEOUT = 30", "DEFAULT_TIMEOUT = 90")
    mod.write_text(updated, encoding="utf-8")
    changed = eng.execute(f"r {mod}", session_id="rc1")
    assert changed.startswith("changed ")
    assert "-DEFAULT_TIMEOUT = 30" in changed
    assert "+DEFAULT_TIMEOUT = 90" in changed

    # 5. Re-reading after update -> unchanged again
    unchanged2 = eng.execute(f"r {mod}", session_id="rc1")
    assert unchanged2.startswith("unchanged ")

    # 6. Security: secret inside file is never cached in plaintext
    secret = "sk-proj-skeletonCacheSecret987654321"
    sec_file = repo / "sec.py"
    sec_file.write_text(f'API = "{secret}"\n' + ("x = 1\n" * 40), encoding="utf-8")
    sec_out = eng.execute(f"r {sec_file}", session_id="rc1")
    assert secret not in sec_out
    sec_again = eng.execute(f"r {sec_file}", session_id="rc1")
    assert sec_again.startswith("unchanged ")
    assert secret not in sec_again

    # 7. CLI s-len trim works cleanly
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "trim", "--stats"],
        input="Could you please run tests in auth.py? Thanks in advance!\n",
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "run tests in auth.py" in proc.stdout
    assert "trim o200k_base:" in proc.stderr
