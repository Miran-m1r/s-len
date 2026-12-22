# S-len (Small Language)

**S-len** (Small Language) is a local, zero-API-cost hybrid DSL, macro execution engine, and deterministic privacy layer for AI coding agents (Claude Code, Antigravity, Codex, and any MCP client).

It solves two problems at once:

1. **Token waste on tool traffic:** Coding agents spend thousands of tokens reading verbose test outputs, stack traces, `git diff` outputs, logs, and repetitive shell commands. S-len compresses tool outputs locally, caches omitted lines in inspectable slices (`sl`), and exposes short, cross-tokenizer-optimized opcodes (`r`, `w`, `p`, `gs`, `gd`, `log`, `t`, `b`, `prs`, `pr`, `app`, `url`, `cb`, `env`, `http`, `run`).
2. **Secret leakage to cloud LLMs:** Before secrets (`.env` credentials, API keys, URL passwords, PEM private keys, and configured internal identifiers) leave your machine, S-len deterministically masks them into opaque, letter-only aliases (`$ab`) backed by an AES-256-GCM vault keyed from macOS Keychain (or a `0600` fallback key file). Outbound responses are scrubbed for plain, URL-encoded, and Base64-encoded leaks.

> **Opt-in boundary:** v0.1 does not hook or block built-in IDE tools (`bash` / `read_file`). The zero-leak guarantee applies strictly to traffic routed through `s-len` (`tokdsl`).

---

## Why S-len Doesn't Replace Normal English Words

S-len intentionally targets **commands, structured outputs, repeated paths (`@a`), secrets (`$xx`), and noisy terminal logs** — not everyday prose:

- Common English words (`authentication`, `configuration`, `implementation`, `synchronization`) are already **1 token** on `o200k_base`.
- Invented abbreviations (`gl`, `gp`, `envn`, `tst`) often cost **2 tokens** on Claude 4.7+, whereas real English words (`log`, `push`, `env`, `t`) cost **1 token**.
- Replacing normal prose increases dictionary overhead and lowers LLM reliability. Repeated strings are better compressed dynamically with `def @a <value>` (LZ77-style session aliases).

---

## Key Features (v0.1)

- **Cross-tokenizer-tuned DSL (`SKILL.md` ≤ 400 tokens):** Measured against `cl100k_base`, `o200k_base`, `o200k_harmony`, `single_digit_proxy` (Gemini/Qwen digit-splitting model), and `ctok` (`ctok_3`, `ctok_4.7`, `ctok_4.8`).
- **LLM-friendly verbatim editing:** Supports counted blocks (`w path <<2`), heredocs (`w path <<EOF ... EOF` / `<<'END'`), and **count-free patches** (`p path` followed by `<<<FIND` / `===REPLACE` / `>>>END`).
- **Actionable error hints:** Self-correcting 1-line errors for common mistakes (`fs`/`git`/`dev`/`raw` prefixes, `status`, `diff`, `cat`, `grep`, `pytest`, `python`, `head`, `tail`, `!cmd`, `x`/`x2`).
- **Declarative `argv` macro engine (`shell=False`):** `fs`, `git`, `gh`, `dev`, `os` (macOS adapter), `net`, and allowlisted `raw` commands defined in `spec/macros.toml` with typed argument validation and trusted-root containment (including symlink-safe `fs.cp`).
- **Three-tier safety gating:**
  - `T0`: safe read-only / inspection ops
  - `T1`: workspace-contained mutations
  - `T2`: destructive, external, or sensitive ops (`del`, `push`, `cb` clipboard read, out-of-root access, non-allowlisted HTTP/apps). The `x` tool hard-refuses `T2` with `err need_t2 (ask user before x2)`; only `x2` executes approved `T2`.
- **Single-key deterministic privacy vault:** HKDF-SHA256 subkeys, HMAC-SHA256 letter-only aliases (anti-`split_digits`), AES-256-GCM SQLite vault, smart `.env` masking with template exemptions, unknown-alias rejection on `.env` writes/patches, and sink-restricted unmasking.
- **Zero-dependency stdio MCP server:** Exposes exactly 3 minimal tools: `x(s)`, `x2(s)`, and `h(topic?)`.
- **Redacted JSONL audit log:** Every call is logged with `0600` permissions and scrubbed arguments/output.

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

---

## Documentation

- **[HOW_TO_USE.md](HOW_TO_USE.md)** — Installation, CLI usage, MCP configuration (Claude Code, Antigravity, Codex), configuration file reference, S-len cheat sheet, and troubleshooting.
- **[SKILL.md](SKILL.md)** — The thin AI-facing grammar prompt loaded by agents.
- **[spec/macros.toml](spec/macros.toml)** — Declarative macro registry.
- **[spec/tokens.json](spec/tokens.json)** — Locked cross-tokenizer opcode scores and alias scheme.
- **[spec/config.example.toml](spec/config.example.toml)** — Example user configuration.

> **Package note:** In v0.1, the project, language, repo, and CLI are named `s-len` (`S-len`). The underlying Python import package remains `tokdsl` (and `tokdsl` CLI alias is kept) for backwards compatibility.

---

## Repository Structure

```text
SKILL.md                Thin AI grammar prompt (<=400 tokens)
spec/tokens.json        Cross-tokenizer opcode & alias matrix
spec/macros.toml        Declarative argv macro definitions
spec/config.example.toml Example user config
src/tokdsl/             Core runtime (engine, parser, vault, masker, macros, compressors, audit, mcp_server, cli, benchmark)
tests/                  130 unit, integration, safety, and benchmark-gate tests
```

---

## Roadmap (v0.2)

- **Universal command compression:** Expand compressors beyond `git diff`, tracebacks, and test runners to cover virtually all common developer commands (`docker`, `kubectl`, `ls`/`tree`/`find`, `npm`/`pip`/`cargo`/`go` installs and builds, compiler/linter outputs `tsc`/`rustc`/`ruff`/`eslint`, `git` subcommands `show`/`blame`/`branch`/`stash`, JSON/HTTP responses, tables, and a stronger adaptive generic compressor for arbitrary `run` output).
- **Context compaction mode:** Compact long agent-to-agent handoffs, tool history, and session memory without sacrificing factual fidelity or secret aliases.
- **Directory skip list & speed:** Skip `.venv`, `venv`, `dist`, `build` in `fs.tree`/`fs.grep` by default.
- **Cross-platform adapters:** Linux and Windows OS adapters alongside macOS.
- **Wheel packaging:** Switch repo-relative `spec/`/`SKILL.md` lookups to `importlib.resources`.
