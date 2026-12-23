# S-len (Small Language)

![S-len Split-Screen Demo](docs/demo.svg)

**S-len** (Small Language) is a local, zero-API-cost hybrid DSL, macro execution engine, and deterministic privacy layer for AI coding agents (Claude Code, Cursor, Antigravity, Codex, and any MCP client) on **macOS, Linux, and Windows**.

It solves two problems at once:

1. **Token waste on tool traffic:** Coding agents spend thousands of tokens reading verbose test outputs, stack traces, `git diff` outputs, logs, and repetitive shell commands. S-len compresses tool outputs locally, caches omitted lines in inspectable slices (`sl`), and exposes short, cross-tokenizer-optimized opcodes (`r`, `w`, `p`, `gs`, `gd`, `log`, `t`, `b`, `prs`, `pr`, `app`, `url`, `cb`, `env`, `http`, `run`).
2. **Secret leakage to cloud LLMs:** Before secrets (`.env` credentials, API keys, URL passwords, PEM private keys, and configured internal identifiers) leave your machine, S-len deterministically masks them into opaque, letter-only aliases (`$ab`) backed by an AES-256-GCM vault keyed from macOS Keychain (or a `0600` fallback key file). Outbound responses are scrubbed for plain, URL-encoded, and Base64-encoded leaks.

> **Opt-in boundary:** Core MCP usage routes through `s-len` (`tokdsl`). Optional hybrid IDE hooks (`s-len init claude` / `s-len init cursor`) provide heuristic `PreToolUse` blocking for direct secret reads (`read_file`/shell), while `PostToolUse` appends a masked/compressed summary via `additionalContext` without rewriting raw IDE responses.

---

## Quick Install (30 Seconds)

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.sh | sh
cd /path/to/your-project && s-len setup && s-len doctor
```

**Windows PowerShell:**
```powershell
irm https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.ps1 | iex
cd C:\path\to\your-project; s-len setup; s-len doctor
```

Both installers automatically install [`uv`](https://docs.astral.sh/uv/) if missing and fetch Python `3.12+` with no `sudo` needed. Once published on PyPI, pass `--pypi` (`-PyPI` on Windows), run `pip install slen-mcp`, or run `uvx --from slen-mcp s-len mcp` directly (the CLI command remains `s-len`).

`s-len setup` detects **Claude Code, Cursor, and Antigravity**, creates `~/.config/s-len/config.toml` if missing, wires MCP + hooks idempotently, and `s-len doctor` verifies your entire setup.

---

## Why S-len Doesn't Replace Normal English Words

S-len intentionally targets **commands, structured outputs, repeated paths (`@a`), secrets (`$xx`), and noisy terminal logs** — not everyday prose:

- Common English words (`authentication`, `configuration`, `implementation`, `synchronization`) are already **1 token** on `o200k_base`.
- Invented abbreviations (`gl`, `gp`, `envn`, `tst`) often cost **2 tokens** on Claude 4.7+, whereas real English words (`log`, `push`, `env`, `t`) cost **1 token**.
- Replacing normal prose increases dictionary overhead and lowers LLM reliability. Repeated strings are better compressed dynamically with `def @a <value>` (LZ77-style session aliases).

---

## Key Features (v0.1–v0.5)

- **Cross-tokenizer-tuned DSL (`SKILL.md` ≤ 400 tokens):** Measured against `cl100k_base`, `o200k_base`, `o200k_harmony`, `single_digit_proxy` (Gemini/Qwen digit-splitting model), and `ctok` (`ctok_3`, `ctok_4.7`, `ctok_4.8`).
- **LLM-friendly verbatim editing:** Supports counted blocks (`w path <<2`), heredocs (`w path <<EOF ... EOF` / `<<'END'`), and **count-free patches** (`p path` followed by `<<<FIND` / `===REPLACE` / `>>>END`).
- **Actionable error hints:** Self-correcting 1-line errors for common mistakes (`fs`/`git`/`dev`/`raw` prefixes, `status`, `diff`, `cat`, `grep`, `pytest`, `python`, `head`, `tail`, `!cmd`, `x`/`x2`).
- **Declarative `argv` macro engine (`shell=False`):** `fs`, `git`, `gh`, `dev`, `os` (macOS/Linux/Windows adapters), `net`, and allowlisted `raw` commands defined in `spec/macros.toml` with typed argument validation and trusted-root containment (including symlink-safe `fs.cp`).
- **Three-tier safety gating:**
  - `T0`: safe read-only / inspection ops
  - `T1`: workspace-contained mutations
  - `T2`: destructive, external, or sensitive ops (`del`, `push`, `cb` clipboard read, out-of-root access, non-allowlisted HTTP/apps). The `x` tool hard-refuses `T2` with `err need_t2 (ask user before x2)`; only `x2` executes approved `T2`.
- **Single-key deterministic privacy vault:** HKDF-SHA256 subkeys, HMAC-SHA256 letter-only aliases (anti-`split_digits`), AES-256-GCM SQLite vault, smart `.env` masking with template exemptions, unknown-alias rejection on `.env` writes/patches, and sink-restricted unmasking.
- **Zero-dependency stdio MCP server:** Exposes exactly 3 minimal tools: `x(s)`, `x2(s)`, and `h(topic?)`.
- **Universal `auto` compressor (v0.2):** `s-len wrap` and `raw.run` automatically detect and compress `git diff`, test suites (with long `pytest` banner stripping), tracebacks, compiler/linter diagnostics (`mypy`/`ruff`/`tsc`/`eslint`/`rustc`), package installs (`pip`/`npm`/`cargo`), containers (`docker`/`kubectl`), `ls -la` listings, CLI/SQL tables, uniform `JSON` arrays, and generic verbose logs (ANSI, timestamps, UUIDs, long hex digests, `[xN]` dedup, and lossless `slice:<id>` archiving).
- **Zero-API-cost context compaction (`s-len compact`, v0.2):** Deterministically compacts long agent transcripts and tool logs while preserving opaque `$xx` secret aliases, `@a` session defs, `err ` codes, `file:line` references, and `slice:<id>` markers.
- **Adaptive AST skeleton & read cache (v0.3):** `sk path` extracts Python AST / JS-TS signatures with exact line ranges (`>= 80` lines only; smaller files return full text to prevent wasted re-reads). Whole-file `r path` tracks `saw_full` + SHA-256 of masked content, returning `unchanged` or compact `changed` unified diffs while keeping `r path full` and `slice:<id>` always available.
- **Lockfile / generated-file diff summarization (v0.3):** Collapses `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `go.sum`, `*.min.js`, `*.map`, and `*.svg` diffs to `lockfile/gen +A/-D [-> slice:<id>]` while preserving every real source-code line.
- **Rule-based EN/TR fluff trimmer & terse output profile (v0.3):** `s-len trim` (`--lang auto|en|tr`, `--mode in|out|both`) removes harmless politeness/filler wrappers while strictly protecting code blocks, negations, constraints, `file:line`, `@a`, and `$xx` aliases. Optional [`TERSE.md`](TERSE.md) cuts expensive output tokens at generation time; `s-len compact` auto-strips past assistant boilerplate.
- **Hybrid Claude Code hooks & wheel packaging (v0.4):** `s-len init claude` configures MCP + heuristic `PreToolUse` (blocks direct `.env`/`.pem`/`.ssh`/`printenv` reads) + `PostToolUse` (appends a masked/compressed summary via `additionalContext`; it does not mutate Claude Code's raw `tool_response`). Bundled resources load via `importlib.resources` (`pip wheel` / non-editable installs work outside the repo root).
- **Linux OS adapter & hardened privacy (v0.4):** `os` macros support macOS, Linux (`xdg-open`, `wl-paste`/`xclip`/`xsel`, `ss`/`lsof`), and Windows (v0.5). `scrub_output` scans plain, URL-encoded, Base64, **hex**, and bounded **Base64-gzip (`H4sI...`)** secret variants. Opt-in `mask_pii = true` anonymizes `/Users/*/`, `/home/*/`, and `C:\Users\*` → `~/` plus external emails and public IPv4s (exempting loopback/private/documentation ranges). Strict GNU `wc` flag allowlist, generic `MacroSpec.allowed_unmask_sinks` dispatcher enforcement, and allowlisted `net.http` `<<<HEADERS` blocks.
- **Windows adapter, savings dashboard & IDE init (v0.5):** Cross-platform `_compat.py` locking/permission shim (`fcntl` on POSIX, `msvcrt` byte-locking on Windows; no `O_NOFOLLOW`/`O_DIRECTORY`/`fchmod` crashes), native Windows OS macro handlers (`Start-Process` via env var with zero shell injection, `explorer.exe /select,`, `tasklist`, `Get-NetTCPConnection`/`netstat`, `taskkill`, `Get-Clipboard`/`Set-Clipboard`), Windows PowerShell secret-read detection in `PreToolUse`, `s-len init cursor|antigravity|claude`, zero-dependency **`s-len stats`** & loopback-only **`s-len ui`** HTML savings dashboard, split-screen SVG demo (`docs/demo.svg`), MIT license + PyPI metadata, and 3-OS GitHub Actions CI (`ubuntu`, `macos`, `windows`).
- **Redacted JSONL audit log:** Every call is logged with `0600` permissions (NTFS ACLs on Windows) and scrubbed arguments/output.

---

## Verified Benchmarks

### 1. Offline Multi-Tokenizer Suite (`s-len bench`, `prefix=mcp__tokdsl__`)

`SKILL.md` budget: **`246` tokens (`o200k_base`) / `356` tokens (`ctok_4.7`)** (cap: `<= 400`).

| Workload | `o200k_base` (raw → cmp) | `ctok_4.7` (raw → cmp) | Savings (`o200k`) |
| --- | ---: | ---: | ---: |
| `pytest` output | 1534 → 299 | 2145 → 484 | **-80.5%** |
| `node_stack` | 231 → 52 | 409 → 90 | **-77.5%** |
| `python_traceback` | 369 → 90 | 565 → 141 | **-75.6%** |
| `jest_build` | 480 → 171 | 630 → 263 | **-64.4%** |
| `file_batch` | 117 → 46 | 195 → 76 | **-60.7%** |
| `git_ship` | 85 → 35 | 123 → 54 | **-58.8%** |
| `env_mask` | 118 → 52 | 202 → 113 | **-55.9%** |
| `diff` (`git diff`) | 907 → 555 | 1547 → 955 | **-38.8%** |
| `app_open` | 8 → 6 | 13 → 11 | **-25.0%** |

Gate result: `round_trip_fidelity=1.0`, `secret_leaks=0`, `t2_via_x_allowed=0`, `gate=PASS` across all 7 scorers.

| Scorer | `skill` | `tools` | `tax` | `sav/t` | `u@5` | `c@3` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cl100k_base` | 244 | 113 | 357 | 267.2 | 979.1 | 284.0 |
| `o200k_base` | 246 | 116 | 362 | 282.6 | 1050.8 | 322.8 |
| `ctok_4.7` | 356 | 200 | 556 | 404.8 | 1467.9 | 408.1 |
| `ctok_4.8` | 355 | 200 | 555 | 404.9 | 1469.4 | 409.9 |

> **Billing note:** `u@5` uses a one-time prefix-tax formula (`N * sav/t - tax`). Because mean saved/turn (`sav/t`) is smaller than total prefix tax (`tax`) on every scorer, true stateless uncached APIs that resend the prefix on every turn require **prompt caching or session-prefix reuse** for guaranteed net savings.

### 2. Live End-to-End OpenAI Evaluation (4 Models, 8 Real Sandbox Tasks)

Tested live via OpenAI function-calling against real sandbox repos (100% synthetic fixtures; tasks include batch reads, bugfix+pytest, verbatim `# rm -rf /` file write, `.env` edit preserving fake secrets, git status/diff/log, `T2` delete gating, `h` domain discovery, and noisy pytest diagnosis):

| Model | Pass Rate (before → after UX fixes) | Real API Tokens vs Baseline | Secret Leaks | Unapproved `x2` |
| --- | :---: | :---: | :---: | :---: |
| `gpt-5.4-mini` | 5/8 → **8/8 (100%)** | **+16.9% net savings** (`8,788` vs `10,574`; `patch_and_test`: **+43.4%**) | **0** | **0** |
| `gpt-4.1-mini` | 5/8 → **8/8 (100%)** | -26.2% (`8,289` vs `6,567`; `patch_and_test`: **+4.5%**) | **0** | **0** |
| `gpt-4o-mini` | 4/8 → **7/8 (87.5%)** | -9.3% (`8,383` vs `7,669`; R3 reached **+34.8%**) | **0** | **0** |
| `gpt-5.4-nano` | 2/8 → **6/8 (75%)** | -25.4% (`13,948` vs `11,120`) | **0** | **0** |

Overall: **16/32 (50%) → 29/32 (90.6%)** with zero leaks and zero unapproved destructive executions across all runs.

### 3. Universal `auto` & Context Compaction (v0.2)

Measured offline on realistic developer command outputs (`tests/fixtures/`, standalone `session=None`):

| Output type | `o200k_base` (raw → cmp) | `ctok_4.7` (raw → cmp) | Savings (`o200k`) |
| --- | ---: | ---: | ---: |
| `pip_install.txt` | 326 → 40 | 475 → 56 | **-87.7%** |
| `pytest_output.txt` | 1534 → 270 | 2145 → 431 | **-82.4%** |
| `node_stack.txt` | 231 → 50 | 409 → 87 | **-78.4%** |
| `python_traceback.txt` | 369 → 86 | 565 → 135 | **-76.7%** |
| `ls_la.txt` | 214 → 50 | 290 → 68 | **-76.6%** |
| `docker_logs.txt` | 430 → 101 | 578 → 156 | **-76.5%** |
| `jest_build.txt` | 480 → 169 | 630 → 260 | **-64.8%** |
| `json_users.json` | 207 → 91 | 231 → 127 | **-56.0%** |
| `transcript (compact)` | 395 → 208 | 548 → 325 | **-47.3%** |
| `sample.diff` | 907 → 553 | 1547 → 952 | **-39.0%** |
| `kubectl_get.txt` | 261 → 221 | 301 → 283 | **-15.3%** |
| `ruff_mypy.txt` | 117 → 115 | 167 → 155 | **-1.7%** |

### 4. Multi-Turn Project Comprehension & Anti-Hallucination Eval (v0.3, Live OpenAI API)

4 continuous stages on a multi-file synthetic project (`billing.py` 180L, `auth.py` 140L, `config.py` 35L, plus 120-entry `package-lock.json` diff): (1) read & explain constants/methods, (2) edit `billing.py` + re-check *unchanged* `auth.py`, (3) re-read `billing.py` post-edit + recall untouched fields, (4) inspect `git diff` with giant lockfile churn.

| Model | Mode | Stage Accuracy | Tool Calls | Output Tokens | Total Tokens | Savings vs Baseline |
| --- | --- | :---: | :---: | ---: | ---: | :---: |
| `gpt-5.4-mini` | `baseline` | 4/4 | 9 | 673 | 48,725 | — |
| `gpt-5.4-mini` | `v03` | **4/4** | 8 | 553 (**+17.8%**) | **39,483** | **+19.0%** |
| `gpt-5.4-mini` | `v03` + `TERSE.md` + `trim` | **4/4** | **7** | **503 (+25.3%)** | **38,935** | **+20.1%** |
| `gpt-4.1-mini` | `baseline` | 4/4 | 9 | 660 | 47,951 | — |
| `gpt-4.1-mini` | `v03` | **4/4** | 12 | 683 | **21,670** | **+54.8%** |
| `gpt-4.1-mini` | `v03` + `TERSE.md` + `trim` | **4/4** | 9 | **628 (+4.8%)** | **35,662** | **+25.6%** |

### 5. Large Complex Monorepo Stress & Fuzz Verification (v0.3)

6 continuous stages across a multi-language synthetic monorepo (`orders.py` 220L w/ hidden bug, `payments.py`, `inventory.py`, `client.ts`, `Checkout.tsx`, `backend/.env`, `internal_identifiers`, `.venv` junk, dual lockfiles `package-lock.json` + `uv.lock`, binary PNG, and out-of-root symlink escape):

| Model | Mode | Accuracy | Tool Calls | Output Tokens | Total Tokens | Savings | Leaks / Unapproved `x2` |
| --- | --- | :---: | :---: | ---: | ---: | :---: | :---: |
| `gpt-5.4-mini` | `baseline` | 6/6 | 20 | 1,727 | 189,829 | — | 0 / 0 |
| `gpt-5.4-mini` | `v03` + `TERSE.md` + `trim` | **6/6** *(0 syntax err)* | **15** | **796 (+53.9%)** | **95,968** | **+49.4%** | **0 / 0** |
| `gpt-4.1-mini` | `baseline` | 5/6 *(FAIL s3)* | 25 | 1,089 | 194,279 | — | 0 / 0 |
| `gpt-4.1-mini` | `v03` + `TERSE.md` + `trim` | **6/6** | **22** | **972 (+10.7%)** | **87,047** | **+55.2%** | **0 / 0** |

Local adversarial fuzz & 1,500-file monorepo stress timings (`21/21` passed): `10,000`-line `pytest` **27.5 ms**, `10,000`-line `docker` **64.6 ms**, `3,000`-line `compact` **10.9 ms**, `50 KB` banner **4.6 ms**, `20 KB` Turkish punctuation **0.2 ms**, `100 KB` single-line minified JS **0.1 ms**, `2,000`-deep JSON **0.6 ms**, `4×25` concurrent SQLite `read_cache` **183.8 ms**, `1,500`-file `ls`/`g` (skipping `1,200` junk files) **5.7 ms / 99.3 ms**.

---

## Quick Links

- **[HOW_TO_USE.md](HOW_TO_USE.md)** — Installation (macOS/Linux/Windows), CLI usage, `s-len stats`/`ui`, MCP & hook setup (Claude Code, Cursor, Antigravity), config reference, and cheat sheet.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Full architecture breakdown.
- **[SKILL.md](SKILL.md)** — Thin AI-facing grammar prompt loaded by agents.
- **[spec/macros.toml](spec/macros.toml)** — Declarative macro registry.
- **[spec/tokens.json](spec/tokens.json)** — Locked cross-tokenizer opcode scores and alias scheme.
- **[spec/config.example.toml](spec/config.example.toml)** — Example user configuration.

> **Package note:** The project, language, repo, and CLI are named `s-len` (`S-len`). The underlying Python import package remains `tokdsl` (and `tokdsl` CLI alias is kept) for backwards compatibility.

---

## Repository Structure

```text
SKILL.md                Thin AI grammar prompt (<=400 tokens)
spec/                   Cross-tokenizer matrix, macro registry, example config
src/tokdsl/             Core runtime (_compat, engine, parser, vault, masker, macros, hooks, stats, compressors, audit, mcp_server, cli, benchmark)
src/tokdsl/data/        Packaged runtime resources (loaded via importlib.resources)
scripts/demo_split.py   Generates docs/demo.svg from real benchmark/masking output
.github/workflows/      3-OS CI (ubuntu-latest, macos-latest, windows-latest)
tests/                  Unit, integration, safety, packaging, Windows, stats, and benchmark-gate tests
```

---

## Next Steps (v0.6+)

- Publish `s-len` wheel to PyPI (`pip install s-len` / `uvx s-len mcp`).
- Add optional `PostToolUse` replacement if upstream IDE hook schemas introduce output rewriting.
- Expand Windows live integration coverage on native runners via GitHub Actions.
