"""Generate docs/demo.svg — a deterministic split-screen S-len terminal demo."""

from __future__ import annotations

import html
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import tiktoken

from tokdsl.compressors import compress_output
from tokdsl.config import load_config
from tokdsl.engine import Engine


def main() -> int:
    enc = tiktoken.get_encoding("o200k_base")
    pytest_raw = (ROOT / "tests" / "fixtures" / "pytest_output.txt").read_text(encoding="utf-8")
    env_raw = (
        "PORT=3000\n"
        "OPENAI_API_KEY=sk-proj-DEMOKEYFAKE1234567890ABCDEF\n"
        "DATABASE_URL=postgres://admin:S3cr3tPass!@db.internal:5432/app\n"
    )
    pytest_cmp = compress_output(pytest_raw, "auto")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        env_path = tmp_path / ".env"
        env_path.write_text(env_raw, encoding="utf-8")
        cfg = load_config(cli_roots=[tmp_path], state_dir=tmp_path / "state")
        eng = Engine(cfg, use_keychain=False)
        env_masked = eng.execute("r .env", allow_t2=False, session_id="demo")

    raw_tok = len(enc.encode(pytest_raw))
    cmp_tok = len(enc.encode(pytest_cmp))
    pct = (raw_tok - cmp_tok) / raw_tok * 100.0

    env_lines = env_masked.splitlines()
    cmp_lines = [ln for ln in pytest_cmp.splitlines() if ln.strip()][:5]

    e = lambda s: html.escape(s, quote=True)

    left_lines = [
        ("$ cat .env", "cmd"),
        ("PORT=3000", "txt"),
        ("OPENAI_API_KEY=sk-proj-DEMOKEYFAKE1234567890...", "bad"),
        ("DATABASE_URL=postgres://admin:S3cr3tPass!@...", "bad"),
        ("", "txt"),
        ("$ pytest -q", "cmd"),
        ("==== test session starts ====", "dim"),
        ("platform darwin -- Python 3.12.4, pytest-7.4.4", "dim"),
        ("collected 42 items", "dim"),
        ("....F..........F.........................", "txt"),
        ("____ ERROR collecting ... (120+ lines) ____", "bad"),
        (f"Total sent to cloud LLM: {raw_tok:,} tokens + 2 leaks", "bad"),
    ]

    right_lines = [
        ("x('r .env')", "cmd"),
        *[((ln[:46] + "..." if len(ln) > 49 else ln), "ok" if "$" in ln else "txt") for ln in env_lines[:3]],
        ("", "txt"),
        ("x('t tests/')", "cmd"),
        *[((ln[:46] + "..." if len(ln) > 49 else ln), "ok" if idx == 0 else "dim") for idx, ln in enumerate(cmp_lines[:5])],
        (f"Sent to cloud LLM: {cmp_tok:,} tokens ({-pct:+.1f}%) · 0 leaks", "ok"),
    ]

    def render_col(lines: list[tuple[str, str]], x: int, y0: int) -> str:
        out = []
        for i, (text, kind) in enumerate(lines):
            delay = round(0.15 * i, 2)
            y = y0 + i * 22
            fill = {
                "cmd": "#7cc4ff",
                "ok": "#32d74b",
                "bad": "#ff6961",
                "dim": "#8e8e93",
                "txt": "#e5e5ea",
            }[kind]
            out.append(
                f'<text x="{x}" y="{y}" fill="{fill}" class="mono">'
                f'<animate attributeName="opacity" from="0.2" to="1" begin="{delay}s" dur="0.3s" fill="freeze"/>'
                f"{e(text)}</text>"
            )
        return "\n".join(out)

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 416" width="920" height="416">
  <style>
    .title {{ font: 600 13px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    .badge {{ font: 600 11px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    .mono {{ font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; opacity: 1; }}
  </style>
  <rect width="920" height="416" rx="16" fill="#0d1117"/>
  <rect x="1" y="1" width="918" height="414" rx="15" fill="none" stroke="#30363d"/>
  <!-- header -->
  <circle cx="24" cy="24" r="6" fill="#ff5f56"/>
  <circle cx="44" cy="24" r="6" fill="#ffbd2e"/>
  <circle cx="64" cy="24" r="6" fill="#27c93f"/>
  <text x="460" y="28" text-anchor="middle" fill="#c9d1d9" class="title">S-len Split Demo — Same Task, {pct:.1f}% Fewer Tokens, Zero Secret Leaks</text>
  <line x1="0" y1="46" x2="920" y2="46" stroke="#21262d"/>
  <line x1="460" y1="46" x2="460" y2="366" stroke="#21262d"/>
  <!-- left pane header -->
  <text x="24" y="74" fill="#ff6961" class="badge">STANDARD BASH / READ_FILE  (UNMASKED)</text>
  {render_col(left_lines, 24, 102)}
  <!-- right pane header -->
  <text x="484" y="74" fill="#32d74b" class="badge">S-LEN MCP PROXY  (MASKED + COMPRESSED)</text>
  {render_col(right_lines, 484, 102)}
  <!-- footer bar -->
  <rect x="24" y="370" width="872" height="28" rx="8" fill="#161b22" stroke="#30363d"/>
  <text x="460" y="388" text-anchor="middle" fill="#8b949e" class="badge">Measured offline with o200k_base on tests/fixtures/pytest_output.txt · {raw_tok:,} → {cmp_tok:,} tokens ({-pct:+.1f}%) · deterministic $xx vault masking</text>
</svg>
"""
    out_path = ROOT / "docs" / "demo.svg"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(svg, encoding="utf-8")
    print(f"wrote {out_path} ({raw_tok} -> {cmp_tok}, {-pct:+.1f}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
