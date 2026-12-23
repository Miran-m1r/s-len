# Changelog

All notable changes to **S-len** (`s-len` / `tokdsl`) are documented here.

## [0.6.0] - 2026-12-23
### Added
- Extracted cross-platform OS command builders into `src/tokdsl/os_adapters.py` (re-exported from `macros.py` for compatibility).
- Linux `.desktop` file resolution in `os.app_open` (`shlex.split`, field-code stripping, `shell=False`).
- Windows `os.app_open` hardening: blocks script/installer extensions (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.hta`, `.msi`, etc.) when not explicitly allowlisted, and maps common display names (`"Visual Studio Code"` → `code`).
- `scrub_output` upgrades: case-insensitive mixed-case hex scrubbing, double-encoding variants (`base64(url_encode)`, `url_encode(base64)`, `base64(hex)`), and bounded Base64-zlib (`eJx`/`eJz`/`eJw`, 64 KB cap) scanning alongside gzip.
- Expanded opt-in `mask_pii`: global IPv6, MOD-97 validated IBAN, Luhn validated credit card numbers, and conservative international phone numbers.
- `PreToolUse`/`cursor-pre` heuristic coverage for quote-concatenation obfuscation, `python -c`/`node -e` secret reads, and PowerShell `-EncodedCommand`/`FromBase64String`, plus optional `--fail-closed` flag on `s-len hook`.
- `s-len init antigravity --print-rule` snippet output (`SKILL.md` + `TERSE.md`).
- Streaming `compute_stats_from_audit` in `stats.py` (bounded memory, keeps last 25 calls) and size-based log rotation in `AuditLogger` (`10 MB × 3` backups under `audit.jsonl.lock`).
- Preferred `~/.config/s-len/config.toml` lookup with seamless fallback to `~/.config/tokdsl/config.toml`.
- `s-len setup` (auto-detects Claude Code/Cursor/Antigravity, creates `~/.config/s-len/config.toml`, wires MCP + hooks idempotently) and `s-len doctor` (health checks + `--json`).
- One-line installers `scripts/install.sh` (macOS/Linux) and `scripts/install.ps1` (Windows PowerShell) powered by `uv`, plus automatic GitHub Release creation in `.github/workflows/publish.yml`.
- Updated `docs/ARCHITECTURE.md` to v0.6.0, updated `benchmark.py` banner to `S-len v0.6.0 Offline Benchmark`, and upgraded GitHub Actions to `checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, and `download-artifact@v8`.

### Fixed
- Windows `os.kill` now rejects unsupported `INT`/`HUP` cleanly instead of silently aliasing them to `taskkill /PID`.

## [0.5.0] - 2026-12-23
### Added
- Cross-platform `_compat.py` shim (`fcntl`/`msvcrt`, `O_BINARY`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, NTFS ACL handling).
- Windows OS macro adapters (`Start-Process` via `$env:SLEN_TARGET`, `explorer.exe /select,"..."`, `tasklist`, `Get-NetTCPConnection`/`netstat` filtering, `taskkill`, UTF-8 clipboard) and Windows `C:\Users\*` → `~\` PII anonymization.
- Multi-IDE setup: `s-len init cursor` (with native `s-len hook cursor-pre` schema), `s-len init antigravity`, and Windows PowerShell `PreToolUse` / `PostToolUse` rules.
- Zero-dependency `s-len stats` and loopback-only XSS-safe `s-len ui` local HTML dashboard (`audit.jsonl.lock` sibling lock).
- Split-screen animated README demo (`docs/demo.svg`, generated via `scripts/demo_split.py`), MIT `LICENSE`, PyPI metadata, `.github/workflows/ci.yml` (Ubuntu/macOS/Windows × Python 3.12/3.13), `.github/workflows/publish.yml` (OIDC Trusted Publishing), and `docs/RELEASING.md`.

### Fixed
- Real Windows CI fixes: `compressors.py` root folding for POSIX & Windows paths, `session.py` explicit pre-open symlink guard and close-before-unlink lock cleanup, `O_BINARY` on all raw `os.open` read/write paths, and cross-platform clipboard/TOML/mode-bit tests.

## [0.4.0] - 2026-12-23
- Clean wheel packaging via `importlib.resources` (`tokdsl.data`).
- Claude Code hybrid hooks (`s-len hook pre|post`, `s-len init claude`).
- Linux OS adapter, hex + bounded gzip scrubbing, opt-in `mask_pii`, strict GNU `wc` allowlist, generic `allowed_unmask_sinks` dispatcher, and `net.http` `<<<HEADERS` policy.

## [0.3.0] - 2026-12-23
- Adaptive AST/signature skeleton (`sk`) with `saw_full` read cache and incremental diffs.
- Lockfile/generated-file diff summarization.
- EN/TR `s-len trim` fluff trimmer and `TERSE.md` output profile.

## [0.2.0] - 2026-12-22
- Universal `auto` compressor (`diff`, `test`, `traceback`, `pkg`, `container`, `listing`, `diagnostics`, `table`, `json`, `dedup`).
- Deterministic context compaction (`s-len compact`).

## [0.1.0] - 2026-12-21
- Initial cross-tokenizer-optimized DSL (`SKILL.md`), declarative `argv` macro engine (`T0`/`T1`/`T2`), AES-256-GCM vault, deterministic `$xx` masking, stdio MCP server, and offline benchmark gate.
