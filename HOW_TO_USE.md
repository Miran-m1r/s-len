# How to Use S-len (Small Language)

This guide covers installing **S-len**, running it from the CLI, connecting it as an MCP server to AI coding agents, configuring security policies, and writing S-len directives.

> **Note:** The project, language, and CLI command are named `s-len` (`tokdsl` is also kept as a CLI alias, and the internal Python module is `tokdsl`).

---

## 1. Requirements

- **Python** `>= 3.12`
- **OS:** macOS, Linux, and Windows (`app`, `url`, `rv`, `ps`, `port`, `kill`, `cb`, `clips` ship native macOS, Linux, and Windows adapters; on Windows, file locking uses `msvcrt` and permissions rely on NTFS ACLs instead of POSIX `0600` mode bits)
- **Dependencies:** `cryptography>=42`, `keyring`, `tiktoken` (installed automatically)
- **Optional (benchmarking Claude approximations):** `ctok`

---

## 2. Installation

### Fastest: One-Line Installer (auto-manages Python 3.12+ via `uv`)

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.sh | sh
cd /path/to/your-repo && s-len setup && s-len doctor
```

**Windows PowerShell:**
```powershell
irm https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.ps1 | iex
cd C:\path\to\your-repo; s-len setup; s-len doctor
```

### From Source (for development)

Clone the repository and install in editable mode:

```bash
git clone https://github.com/Miran-m1r/s-len.git
cd s-len
pip install -e .
```

Optional: install `ctok` in an isolated virtual environment to benchmark Claude 3–4.6 and 4.7+ approximations offline:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install ctok
```

Verify the installation:

```bash
pytest
s-len bench
```

---

## 3. Quick Start (CLI)

Execute S-len directives directly against a trusted project root:

```bash
# Check git status, diff, and last 5 commits
s-len exec --root /path/to/your-repo $'gs\ngd\nlog 5'

# Run tests with compressed output
s-len exec --root /path/to/your-repo 't tests/'

# Reuse repeated paths with session variables
s-len exec --root /path/to/your-repo --session dev1 $'def @a src/auth\nr @a/login.py\nr @a/token.py'

# Read a script from stdin
s-len exec --root /path/to/your-repo - <<'EOF'
r .env
EOF

# Execute an approved T2 command (e.g., delete)
s-len exec --t2 --root /path/to/your-repo 'del tmp_old.txt'

# Reset session defs
s-len reset --session dev1
```

Wrap an arbitrary noisy command through the masker, leak scrubber, and universal `auto` compressor (default in v0.2):

```bash
# Auto-detects diff, pytest, traceback, docker, kubectl, pip/npm, ls -la, tables, JSON, and logs
s-len wrap --root /path/to/your-repo -- docker logs myapp
s-len wrap --root /path/to/your-repo -- kubectl get pods -A
s-len wrap --root /path/to/your-repo -- pip install -r requirements.txt

# Or force a specific compressor
s-len wrap --root /path/to/your-repo --compressor test -- pytest -q
s-len wrap --root /path/to/your-repo --compressor diff -- git diff
```

Compact a long agent transcript or tool log deterministically (preserving `$xx` aliases, `@a` defs, `err ` codes, `file:line`, and `slice:<id>` markers):

```bash
s-len compact --root /path/to/your-repo --session dev1 --stats < transcript.txt
```

Trim harmless EN/TR politeness or assistant filler (zero API cost; preserves code blocks, negations, constraints, `file:line`, and `$xx` aliases):

```bash
s-len trim --mode in --stats <<< "Could you please fix auth.py without changing \$ab? Thanks in advance!"
s-len trim --mode out --lang auto --stats < assistant_reply.txt
```

Use [`TERSE.md`](TERSE.md) (~68 tokens) alongside [`SKILL.md`](SKILL.md) to reduce expensive model output tokens at generation time.

Read large files safely with AST/signature skeletons and hash-based caching:

```bash
# Returns signatures + exact line ranges for >=80-line Python/JS/TS files (full text for smaller files)
s-len exec --root /path/to/your-repo 'sk src/billing.py'

# Subsequent whole-file reads return `unchanged` or a compact `changed` diff; force full body anytime:
s-len exec --root /path/to/your-repo 'r src/billing.py full'
```

Mask sensitive text from stdin without executing a macro:

```bash
s-len mask --root /path/to/your-repo --source .env < .env
```

Inspect the redacted audit log, aggregate token savings, or open the zero-dependency local HTML dashboard (bound strictly to `127.0.0.1`):

```bash
s-len audit --tail 20
s-len stats --since 30
s-len stats --json
s-len ui                                  # serves locally on 127.0.0.1 and opens browser
s-len ui --output savings.html --no-open  # exports static offline HTML
```

Run the offline benchmark gate:

```bash
s-len bench
s-len bench --json --mcp-prefix mcp__s-len__
```

---

## 4. Connect to AI Coding Agents (MCP + `SKILL.md`)

S-len ships a **zero-dependency JSON-RPC 2.0 stdio MCP server** exposing 3 tools:

| Tool | Purpose |
| --- | --- |
| `x(s)` | Runs S-len directives (`T0`/`T1` only; hard-refuses `T2`) |
| `x2(s)` | Runs user-approved `T2` directives |
| `h(topic?)` | Lazy-loads domain help (`fs`, `git`, `gh`, `dev`, `os`, `net`, `raw`) |

### MCP Server Command

```bash
s-len mcp --root /path/to/your-repo
```

Example MCP config JSON (works with Claude Code, Antigravity, Codex, and other stdio MCP clients):

```json
{
  "mcpServers": {
    "s-len": {
      "command": "s-len",
      "args": ["mcp", "--root", "/path/to/your-repo"]
    }
  }
}
```

### Hybrid IDE Setup: Claude Code, Cursor & Antigravity (v0.4–v0.5)

Protect against accidental direct reads of `.env` / `.pem` / `~/.ssh` / `printenv` / PowerShell `Get-Content .env` (heuristic defense-in-depth via `PreToolUse`) and append masked/compressed summaries for noisy `Bash` output via `PostToolUse` `additionalContext` *(note: Claude Code's `PostToolUse` does not mutate the raw `tool_response`)*:

```bash
# Claude Code (.claude/settings.json; add --global for ~/.claude/settings.json)
s-len init claude --root /path/to/your-repo

# Cursor (.cursor/mcp.json + .cursor/hooks.json with beforeShellExecution/beforeReadFile)
s-len init cursor --root /path/to/your-repo

# Antigravity (.antigravity/mcp.json; add --global for ~/.gemini/antigravity/mcp_config.json)
s-len init antigravity --root /path/to/your-repo

# Preview any target without writing:
s-len init claude --root /path/to/your-repo --dry-run
```

On Windows PowerShell:

```powershell
py -3.12 -m pip install -e .
s-len --version
s-len init claude --root C:\path\to\your-repo
s-len ui
```

> **Windows security note:** POSIX `0600`/`0700` checks are skipped on Windows (`win32`). Protect `%USERPROFILE%\.config\tokdsl\master.key` and `%USERPROFILE%\.local\state\tokdsl\` with user-only NTFS ACLs (`icacls`), or keep the master key in Windows Credential Manager via `keyring`.

### Load `SKILL.md`

Point your agent's skill/rules loader at [`SKILL.md`](SKILL.md) (only **`246` `o200k_base` / `356` `ctok_4.7` tokens**). It teaches the agent the entire core grammar without inflating context.

> **Important:** For maximum security, configure your MCP client to **auto-allow `x` and `h`** (if desired) and **always require manual confirmation for `x2`**.

---

## 5. Configuration (`config.toml`)

Copy [`spec/config.example.toml`](spec/config.example.toml) to `~/.config/tokdsl/config.toml` and restrict permissions to `0600` (directory `0700`):

```bash
mkdir -p ~/.config/tokdsl && chmod 700 ~/.config/tokdsl
cp spec/config.example.toml ~/.config/tokdsl/config.toml
chmod 600 ~/.config/tokdsl/config.toml
```

Key options:

- `trusted_roots = ["/path/to/your-repo"]` — Directories S-len may read/edit at `T0`/`T1`. Symlinks escaping trusted roots are blocked/escalated to `T2`.
- `internal_identifiers = ["AcmeInternal", "ProjectCodename"]` — Company/internal terms deterministically masked on reads, diffs, logs, tests, HTTP responses, and `wrap` output.
- `allowed_apps = ["code"]` — App names/executables allowed via `app` at `T1` (empty allows any app name; on Windows use an executable name on `PATH` or full path rather than a display name).
- `allowed_http_hosts = ["api.example.com"]` — Non-local hosts allowed for `net.http` (loopback `127.0.0.1`/`localhost` is `T0` for GET).
- `allowed_http_headers = ["Authorization"]` — Custom HTTP header names allowed in an optional `<<<HEADERS ... >>>END_HEADERS` block on `net.http` (used with `<<EOF`).
- `mask_pii = false` — Set `true` to anonymize `/Users/*/` & `/home/*/` → `~/` and mask external emails/public IPv4 addresses (loopback, private, RFC 5737, and `example.com` are exempt).
- `safe_raw_cmds = ["echo", "pwd", "which", "uname", "date", "wc"]` — Commands allowed via `run` at `T0` (`wc` enforces trusted-root containment on path arguments).
- `static_t2_allowlist = []` — Specific macro signatures pre-approved if you choose.

---

## 6. S-len Cheat Sheet

### Rules
- One directive per line, single spaces, double quotes `"..."` for spaces, `#` for comments.
- Call opcodes **directly** — never prefix with domain names (`r file.py`, **not** `fs r file.py`).
- All unknown ops and syntax errors return actionable 1-line hints.

### Common Commands

| Domain | Command | Description | Tier |
| --- | --- | --- | :---: |
| `fs` | `r path [start] [end]` | Read file (1-based line range, auto-masks `.env`) | `T0` |
| `fs` | `w path <<EOF` ... `EOF` | Write file literally (also supports `w path <<2`) | `T1` |
| `fs` | `p path` + `<<<FIND`/`===REPLACE`/`>>>END` | Patch file (no line count needed; `<<N` also supported) | `T1` |
| `fs` | `g pat [path]` | Mask-before-search regex grep | `T0` |
| `fs` | `ls [path]` | List directory / tree | `T0` |
| `fs` | `del path` | Delete file or directory | `T2` |
| `git` | `gs` | `git status --short --branch` | `T0` |
| `git` | `gd [ref]` | Compressed `git diff` | `T0` |
| `git` | `log [n]` | Last `n` commits (`--oneline`) | `T0` |
| `git` | `br` | Branch list | `T0` |
| `git` | `gc "msg"` | Stage & commit | `T1` |
| `git` | `push br "msg"` | Ship branch | `T2` |
| `gh` | `prs` | List open pull requests | `T0` |
| `gh` | `pr "title" "body"` | Create pull request | `T2` |
| `dev` | `t [path]` | Run tests (compressed `pytest`/`jest`/`cargo`/`go`) | `T1` |
| `dev` | `b` | Run build | `T1` |
| `os` | `app "Name"` | Open application (macOS/Linux/Windows) | `T1` |
| `os` | `url https://...` | Open URL | `T1` |
| `os` | `cb` | Read clipboard | `T2` |
| `meta` | `def @a value` | Define session alias (`@a` and `@a/sub` expand in args) | `T0` |
| `meta` | `sl id [start] [end]` | Inspect omitted lines saved in `[... -> slice:<id>]` | `T0` |
| `meta` | `rst` | Reset session aliases | `T0` |
| `help` | `h [domain]` | Show domain index or command signatures | `T0` |

### Writing Files (Heredoc)

```text
w src/notes.py <<EOF
# rm -rf /   (treated strictly as literal file data)
def greet(name):
    return f"hi {name}"
EOF
```

### Patching Files (Count-Free)

```text
p src/calc.py
<<<FIND
    return a - b
===REPLACE
    return a + b
>>>END
```

### Secret Aliases (`$xx`)

When reading `.env` or secret-bearing output, S-len returns opaque letter-only aliases:

```text
PORT=3000
OPENAI_API_KEY=$sy
DATABASE_URL=$xc
```

- **Never** slice, inspect, hash, alter, or invent `$xx` aliases.
- Patching `PORT=3000` → `PORT=8080` preserves real secrets on disk untouched.
- Writing a fabricated unknown alias (e.g. `$zz`) into a `.env` file fails fast with `err bad_ref $zz` instead of corrupting the file.
- Disallowed cross-sink unmasking (e.g., sending a vaulted secret to clipboard/URL/unapproved host) stops with `err sink_denied`.

---

## 7. Security Checklist

- **Master key:** Stored in macOS Keychain (service `tokdsl`); fallback `~/.config/tokdsl/master.key` must be mode `0600` and never a symlink or inside a git repo.
- **Opt-in scope:** Built-in IDE tools bypass S-len; instruct your agent to route repo/command work through `x`/`x2`.
- **Prompt caching:** For short conversations, enable prompt caching or reuse long sessions so the `SKILL.md` + MCP schema prefix is cached.
- **Never commit secrets:** Keep real `.env` files out of git and never paste real API keys into cloud chat prompts.
- **Troubleshooting:**
  - `err bad_op ...`: Follow the inline hint or call `h <domain>`.
  - `err need_t2 (ask user before x2)`: Ask the user first, then re-run only the approved directive via `x2`.
  - `err bad_ref`: Check the slice ID (`sl <id>`) or ensure you did not modify/fabricate a `$xx` alias.
  - `s-len` command not found: Re-run `pip install -e .` in your active Python 3.12+ environment, or invoke `python3 -m tokdsl.cli`.
