# S-len v0.6.0 — Sistem Mimarisi

> **Özet:** Bu belge, **S-len** (`s-len` / iç paket: `tokdsl`) projesinin `v0.6.0` güncel mimarisini açıklar.

---

## 1. Genel Bakış

S-len, AI kodlama ajanları (Claude Code, Cursor, Antigravity, Codex ve herhangi bir stdio MCP istemcisi) ile yerel makine/repo arasına yerleştirilen **sıfır API maliyetli yerel ara katmandır**.

1. **Token ve bağlam sıkıştırması:** Kısa, tokenizer-uyumlu opcodes (`r`, `w`, `p`, `sk`, `gs`, `gd`, `log`, `t`, `b`, `env`, `http`, `run`…), evrensel `auto` sıkıştırıcı, kayıpsız `slice:<id>` arşivleme, AST/imza iskeleti (`sk`), `saw_full` okuma önbelleği, `s-len compact` ve EN/TR `s-len trim`.
2. **Deterministik gizlilik:** Hassas değerleri (`.env`, API anahtarları, URL parolaları, PEM özel anahtarları, `internal_identifiers`, opt-in PII) harf-tabanlı opak `$ab` takma adlarına çevirip `AES-256-GCM` kasasında tutar; çıkışta düz, URL-encoded, Base64, çift-kodlama, karışık-harf hex ve 64 KB sınırlı Base64-gzip/zlib sızıntılarını tarar.
3. **Katmanlı güvenlik:** `shell=False` + `argv` doğrulamalı deklaratif makro motoru (`T0`/`T1`/`T2`). `x` aracı `T2` işlemleri reddeder; yalnızca kullanıcı onaylı `x2` çalıştırır.

---

## 2. Mimari Diyagram

```mermaid
flowchart LR
    IDE["IDE / Ajan (Claude Code, Cursor, Antigravity, Codex)"]
    Hooks["hooks.py (PreToolUse / cursor-pre / PostToolUse)"]
    MCP["mcp_server.py (stdio: x, x2, h)"]
    CLI["cli.py (s-len CLI)"]
    Engine["engine.py (Orkestrasyon)"]

    Parser["parser.py"]
    Session["session.py (SQLite)"]
    Skeleton["skeleton.py"]
    Compactor["compactor.py"]
    Fluff["fluff.py"]
    Vault["vault.py (AES-256-GCM)"]
    Masker["masker.py"]
    Macros["macros.py + os_adapters.py"]
    Compat["_compat.py"]
    Compress["compressors.py"]
    Audit["audit.py (rotasyonlu JSONL + .lock)"]
    Stats["stats.py (streaming + 127.0.0.1 UI)"]
    Res["resources.py + data/"]

    IDE --> Hooks
    IDE --> MCP
    IDE --> CLI
    Hooks --> Engine
    MCP --> Engine
    CLI --> Engine
    CLI --> Fluff
    CLI --> Stats
    Engine --> Parser
    Engine --> Session
    Engine --> Skeleton
    Engine --> Compactor
    Engine --> Vault
    Engine --> Masker
    Engine --> Macros
    Engine --> Compress
    Engine --> Audit
    Engine --> Res
    Macros --> Compat
    Vault --> Compat
    Session --> Compat
    Audit --> Compat
    Audit --> Stats
```

---

## 3. Modül Sorumlulukları

| Modül | Görev |
| --- | --- |
| `_compat.py` | POSIX (`fcntl`, `fchmod`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, `ELOOP`) ↔ Windows (`msvcrt.locking`, `O_BINARY`, NTFS ACL uyumu) |
| `resources.py` + `data/` | `importlib.resources` üzerinden wheel/zip güvenli `tokens.json`, `macros.toml`, `config.example.toml`, `SKILL.md`, `TERSE.md` erişimi |
| `config.py` | `~/.config/s-len/config.toml` (tercih edilen) veya `~/.config/tokdsl/config.toml` (geriye dönük) yükleme; örtük `cwd` eklemez |
| `parser.py` | Satır bazlı DSL, `<<N`/`<<EOF` heredoc (`http` dahil), count-free `p` patch, `@a` oturum değişkenleri |
| `vault.py` | Keyring / `0600` anahtar dosyası, `HKDF-SHA256`, `HMAC-SHA256` harf-only `$xx`, `AES-256-GCM` SQLite kasası, sink provenance |
| `masker.py` | ANSI temizleme, akıllı `.env`, PEM/URL/Bearer/token, `scrub_output` (düz, URL, Base64, çift-kodlama, karışık-harf hex, 64 KB sınırlı gzip+zlib), opt-in `mask_pii` (ev dizini, e-posta, genel IPv4/IPv6, MOD-97 IBAN, Luhn kart, uluslararası telefon) |
| `macros.py` | 35 makro yürütücüsü, `T0`/`T1`/`T2` kapısı, `allowed_unmask_sinks` genel kontrolü, GNU `wc` allowlist, `net.http` `<<<HEADERS` |
| `os_adapters.py` | macOS (`open`, `lsof`, `pbpaste`/`pbcopy`), Linux (`shutil.which`, `.desktop` çözümleyici, `xdg-open`, `ss`/`lsof`, `wl-copy`/`xclip`/`xsel`) ve Windows (`Start-Process` + `$env:SLEN_TARGET` + script uzantısı koruması + görüntüleme adı takma adları, `explorer.exe /select,"..."`, `tasklist`, `Get-NetTCPConnection`/`netstat` filtresi, `taskkill` TERM/KILL, PowerShell UTF-8 clipboard) |
| `compressors.py` | Evrensel `auto` + `diff` (lockfile/generated özetli), `test`, `traceback`, `diagnostics`, `pkg`, `container`, `listing`, `table`, `json`, `dedup`, POSIX+Windows kök katlama |
| `compactor.py` | `$xx`, `@a`, `err `, `file:line`, `slice:<id>` korumalı transkript sıkıştırma |
| `skeleton.py` | Python AST + JS/TS imza iskeleti (`>= 80` satır eşiği) |
| `fluff.py` | EN/TR nezaket/dolgu temizleyici |
| `session.py` | SQLite oturum deposu (`defs`, `slices`, `read_cache` + `saw_full` + SHA-256), Windows güvenli `unlink` |
| `hooks.py` | Claude Code `PreToolUse`/`PostToolUse`, Cursor yerel `cursor-pre`, Antigravity MCP + `--print-rule` kural çıktısı; `--fail-closed` desteği |
| `audit.py` | Redacted JSONL günlüğü (`audit.jsonl.lock` ayrı kilit, varsayılan `10 MB × 3` boyut rotasyonu) |
| `stats.py` | Streaming `compute_stats_from_audit` (sınırlı bellek) ve `127.0.0.1` üzerinde XSS-güvenli, CSP'li sıfır bağımlılıklı HTML panel |
| `mcp_server.py` | Sıfır bağımlılıklı stdio JSON-RPC 2.0 MCP sunucusu (`x`, `x2`, `h`) |
| `cli.py` | `s-len` / `tokdsl` komut satırı arayüzü |
| `benchmark.py` / `tokenizer_bench.py` | 7 skorlayıcılı offline geçit testi |

---

## 4. Çapraz Platform & IDE Desteği

- **CI Matrisi (`.github/workflows/ci.yml`):** `ubuntu-latest`, `macos-latest`, `windows-latest` × Python `3.12`/`3.13` (`pytest -q` + `s-len bench`).
- **Yayın (`.github/workflows/publish.yml`):** `v*` tag veya manuel `workflow_dispatch` ile OIDC Trusted Publishing (`twine check --strict`, tag↔sürüm kontrolü, wheel smoke testi).
- **IDE'ler:** `s-len init claude`, `s-len init cursor`, `s-len init antigravity` (isteğe bağlı `--print-rule`).

---

## 5. Bilinen Sınırlar

- **`PostToolUse`** ham IDE `tool_response` çıktısını değiştirmez/sansürlemez; maskeli/sıkıştırılmış özeti `additionalContext` olarak ekler.
- **`PreToolUse` / `cursor-pre`** regex tabanlı sezgisel savunmadır; ağır obfuscation teknikleri tarafından aşılabilir. Gerçek sıfır-sızıntı garantisi yalnızca `s-len` üzerinden geçen trafik içindir.
- **Antigravity** için yerel `PreToolUse` hook şeması olmadığından `init antigravity` MCP config + `--print-rule` kural metni üretir.
- **Windows:** İzin sıkılaştırma NTFS ACL (`icacls`) veya Credential Manager'a bırakılır; `O_NOFOLLOW == 0` nedeniyle pre-open symlink kontrolü kullanılır; `os.kill` yalnızca `TERM` ve `KILL` destekler; `stats` USD değeri sabit oranla tahmindir.
- **Kısa / prompt-cache'siz görevler:** `SKILL.md` + MCP şema vergisi nedeniyle asıl net token tasarrufu çok turlu ve prompt-cache'li oturumlarda elde edilir.
