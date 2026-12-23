# S-len (Small Language) v0.3 — Tam Mimari ve İçerik Dokümantasyonu

- **Proje / Dil:** S-len (`s-len`, *Small Language*) — sürüm `0.3.0` (`pyproject.toml`)
- **Commit:** `c580269` (`main`)
- **Public GitHub:** https://github.com/Miran-m1r/s-len
- **Masaüstü Kopyası:** `~/Desktop/s-len` (`/Users/miran/Desktop/s-len`)
- **Python Paket Adı (geriye uyumlu):** `tokdsl` (`s-len` ve `tokdsl` CLI komutlarının ikisi de `tokdsl.cli:main` girişine bağlıdır)
- **Kod Büyüklüğü:** `17` kaynak modül (**`8.490` satır**) · `11` test dosyası (**`5.002` satır**, **`145` geçen test**) · `35` deklaratif makro · `7` tokenizer skorlayıcı

---

## 1. Genel Bakış ve Tasarım Felsefesi

**S-len**, yapay zekâ kodlama ajanları (Claude Code, Antigravity, Codex ve herhangi bir stdio MCP istemcisi) için yerel, **sıfır API maliyetli** üçlü bir hibrit sistemdir:

1. **Cross-Tokenizer Optimize Edilmiş Ara Dil (AI-only DSL):** İnsanların kolay okuması gerekmez; hedefi OpenAI (`cl100k_base`, `o200k_base`, `o200k_harmony`), Claude (`ctok_3`, `ctok_4.7`, `ctok_4.8`) ve Gemini/Qwen (`single_digit_proxy` / `split_digits=True`) tokenizer'larında düşük token tüketimi ve yüksek LLM doğruluğudur.
2. **Güvenlik Kapılı Deklaratif Makro Motoru:** Ajanların terminale uzun kabuk zincirleri yazması yerine tip doğrulamalı, `shell=False` çalışan, `T0`/`T1`/`T2` risk katmanlı **35** parametreli aksiyonu ateşlemesini sağlar.
3. **Tek Anahtarlı Deterministik Gizlilik ve Çıktı Sıkıştırma Katmanı:** Hassas verileri (`.env`, API anahtarları, URL şifreleri, PEM anahtarları, şirket içi tanımlayıcılar) dışarı çıkmadan önce macOS Keychain destekli AES-256-GCM kasada harf-tabanlı deterministik takma adlara (`$ab`) çevirir; gürültülü komut çıktılarını ve uzun oturum geçmişlerini kayıpsız `slice:<id>` arşivlemesiyle sıkıştırır.

### Neden Normal Konuşma Kelimeleri Kısaltılmadı?
- Çoğu uzun İngilizce kelime (`authentication`, `configuration`, `implementation`, `synchronization`) `o200k_base`'de **zaten 1 token** tutar.
- Uydurma kısaltmalar (`gl`, `gp`, `envn`, `tst`, `rm`) Claude 4.7+'da **2 token** tutarken gerçek İngilizce sözcükler (`log`, `push`, `env`, `t`, `del`) **1 token** tutar.
- Asıl token israfı komut şablonlarında, büyük test/build/diff/container/JSON çıktılarında, tekrar eden dosya yollarında (`def @a`), gizli anahtar/UUID/timestamp dizilerinde ve LLM'lerin **3×–5× daha pahalı olan çıktı (`output`) dolgularında** oluşur.

---

## 2. Üst Düzey Mimari Diyagramı

```mermaid
flowchart TD
    subgraph "Ajan / Kullanıcı Katmanı"
        AI["AI Kodlama Ajanı (Claude Code / Antigravity / Codex)"]
        SK["SKILL.md (262 o200k / 374 ctok_4.7 tok)"]
        TR["TERSE.md (~68 tok, opsiyonel output profili)"]
        USER["Geliştirici / Terminal"]
    end

    subgraph "Entegrasyon Katmanı"
        MCP["mcp_server.py (stdio JSON-RPC 2.0: x, x2, h)"]
        CLI["cli.py (mcp, exec, wrap, mask, compact, trim, audit, reset, bench)"]
    end

    subgraph "Çekirdek Orkestrasyon"
        ENG["engine.py (Engine)"]
        PAR["parser.py (DSL, <<N, <<EOF, sayımsız patch)"]
        SES["session.py (SQLite: defs, slices, read_cache + flock)"]
        CFG["config.py (trusted_roots, allowlists, TOML)"]
        AUD["audit.py (redacted JSONL, 0600)"]
    end

    subgraph "Gizlilik ve Çalıştırma Katmanı"
        VLT["vault.py (Keychain/0600, HKDF, HMAC, AES-256-GCM, sink)"]
        MSK["masker.py (smart .env, PEM/URL/API scanner, scrub_output)"]
        MAC["macros.py + spec/macros.toml (35 makro, shell=False, T0/T1/T2)"]
    end

    subgraph "Token Optimizasyon Katmanı (v0.1 → v0.3)"
        SKEL["skeleton.py (Python AST / JS-TS imza, >=80L)"]
        CMP["compressors.py (diff/lockfile, test, trace, auto, json, table, docker, pip, ls)"]
        COMP["compactor.py (bağlam sıkıştırma, must-keep koruması)"]
        FLU["fluff.py (EN/TR kural tabanlı dolgu temizleyici)"]
    end

    subgraph "Ölçüm ve Kalibrasyon"
        TB["tokenizer_bench.py → spec/tokens.json"]
        BM["benchmark.py + tests/fixtures/*"]
    end

    SK -.-> AI
    TR -.-> AI
    AI --> MCP
    USER --> CLI
    MCP --> ENG
    CLI --> ENG
    CLI --> FLU
    ENG --> PAR
    ENG --> SES
    ENG --> CFG
    ENG --> VLT
    ENG --> MSK
    ENG --> MAC
    ENG --> SKEL
    ENG --> CMP
    ENG --> COMP
    COMP --> FLU
    COMP --> CMP
    ENG --> AUD
    TB --> PAR
    TB --> VLT
    TB --> MAC
    BM --> ENG
    BM --> TB
```

---

## 3. İstek Yaşam Döngüsü (Sıralı Akış)

```mermaid
sequenceDiagram
    participant AI as "AI Ajanı"
    participant MCP as "mcp_server.py (x / x2 / h)"
    participant ENG as "engine.py"
    participant PAR as "parser.py"
    participant SES as "session.py (SQLite)"
    participant MAC as "macros.py"
    participant VLT as "vault.py & masker.py"
    participant OPT as "skeleton / compressors"
    participant AUD as "audit.py"

    AI->>MCP: tool call x(s="sk src/app.py\ngd")
    MCP->>ENG: execute(s, allow_t2=False, session_id)
    ENG->>PAR: parse_script(s, session=None)
    PAR-->>ENG: Directive[] / ParseError[]
    ENG->>SES: list_defs() (satır bazlı canlı genişletme)
    ENG->>MAC: validate args + trusted_roots + T0/T1/T2
    alt T2 ve allow_t2=False
        MAC-->>ENG: PolicyDeniedError(code="need_t2")
        ENG->>AUD: redacted JSONL (exit=126)
        ENG-->>AI: "err need_t2 (ask user before x2): ..."
    else İzinli (T0/T1 veya x2)
        MAC->>VLT: sink/origin kontrolü ile unmask (sadece yazma/patch/http)
        MAC-->>ENG: MacroResult (stdout, stderr, tier, source_path)
        ENG->>VLT: mask_text + scrub_output (plain/URL/Base64)
        ENG->>OPT: auto/diff/test/traceback veya sk + read_cache(saw_full, sha256)
        OPT->>SES: omitted/full içerik → save_slice() / set_read_cache()
        ENG->>AUD: redacted JSONL (0600)
        ENG-->>MCP: sıkıştırılmış ve maskelenmiş metin
        MCP-->>AI: JSON-RPC 2.0 text result
    end
```

---

## 4. Dizin ve Dosya Haritası

### Kaynak Kodlar (`src/tokdsl/` — `8.490` satır)

| Dosya | Satır | Ana Sorumluluk |
| --- | ---: | --- |
| [__init__.py](../src/tokdsl/__init__.py) | 3 | Paket sürümü ve giriş |
| [audit.py](../src/tokdsl/audit.py) | 113 | `0600` izinli, append-only, sızıntı temizlenmiş JSONL denetim günlüğü |
| [benchmark.py](../src/tokdsl/benchmark.py) | 549 | Offline 7-scorer benchmark paketi, prompt-tax break-even eğrileri ve v0.1+ pass/fail kapısı |
| [cli.py](../src/tokdsl/cli.py) | 309 | `s-len` / `tokdsl` CLI (`mcp`, `exec`, `wrap`, `mask`, `compact`, `trim`, `audit`, `reset`, `bench`) |
| [compactor.py](../src/tokdsl/compactor.py) | 210 | Deterministik bağlam/sohbet sıkıştırıcı (`$xx`, `@a`, `err`, `slice:`, `file:line` korumalı) |
| [compressors.py](../src/tokdsl/compressors.py) | 1.059 | `diff` (lockfile/generated özetlemeli), `traceback`, `test`, `build`, `status`, `dedup`, `ok_line`, `json`, `listing`, `table`, `pkg`, `container`, `diagnostics`, `auto` |
| [config.py](../src/tokdsl/config.py) | 179 | TOML yapılandırma yükleyici, bilinmeyen anahtar reddi, `trusted_roots` doğrulaması, varsayılan allowlist'ler |
| [engine.py](../src/tokdsl/engine.py) | 847 | Merkezi orkestratör (`execute`, `help`, `wrap_command`, `mask_stdin`, `compact`, `sk`, `r full`, `read_cache`, `_bad_op_hint`) |
| [fluff.py](../src/tokdsl/fluff.py) | 294 | Sıfır API maliyetli EN/TR nezaket ve asistan dolgu temizleyici (ReDoS'suz, Türkçe `İ` korumalı) |
| [macros.py](../src/tokdsl/macros.py) | 2.216 | TOML makro yükleyici, tip doğrulama, symlink-güvenli `fs.cp`, mask-before-search `fs.grep`, `wc` root kontrolü, SSRF korumalı `net.http`, macOS adaptörü, `T0`/`T1`/`T2` kapısı |
| [masker.py](../src/tokdsl/masker.py) | 556 | Akıllı `.env` maskeleme + template muafiyeti, doğrusal `O(n)` PEM/URL tarayıcıları, `internal_identifiers`, ANSI temizleme, plain/URL/Base64 `scrub_output` |
| [mcp_server.py](../src/tokdsl/mcp_server.py) | 212 | Sıfır bağımlılıklı JSON-RPC 2.0 stdio MCP sunucusu (`x`, `x2`, `h`), UTF-8 hata dayanıklılığı, stdout izolasyonu |
| [parser.py](../src/tokdsl/parser.py) | 247 | Satır bazlı kendi kendini senkronize eden parser, manuel quote tokenization, `<<N`, `<<EOF`/`<<'END'`, sayımsız `p` patch, `def` genişletme |
| [session.py](../src/tokdsl/session.py) | 414 | `fcntl.flock` + inode doğrulamalı SQLite oturum deposu (`defs`, `slices`, `read_cache` + `saw_full` migration), 24s TTL budama |
| [skeleton.py](../src/tokdsl/skeleton.py) | 169 | Adaptif `>=80` satır Python (`ast`) ve JS/TS imza/satır aralığı çıkarıcı |
| [tokenizer_bench.py](../src/tokdsl/tokenizer_bench.py) | 471 | Çoklu tokenizer ölçüm motoru (`tiktoken`, `ctok`, `single_digit_proxy`, opsiyonel HF) |
| [vault.py](../src/tokdsl/vault.py) | 642 | Keychain / `0600` anahtar yükleyici, HKDF-SHA256 alt anahtarları, HMAC-SHA256 harf-tabanlı takma ad, AES-256-GCM SQLite kasa, sink/origin provenance |

### Spesifikasyon, İstem ve Dokümantasyon

| Dosya | Satır | İçerik |
| --- | ---: | --- |
| [SKILL.md](../SKILL.md) | 24 | Ajanlara yüklenen ince S-len gramer istemi (`262` `o200k` / `374` `ctok_4.7` token) |
| [TERSE.md](../TERSE.md) | 5 | Opsiyonel kısa çıktı (output) profili (`~68` `o200k` token) |
| [spec/macros.toml](../spec/macros.toml) | 525 | 35 deklaratif makro tanımı (`argv`, tip, risk tier, sıkıştırıcı, unmask sink) |
| [spec/tokens.json](../spec/tokens.json) | 2.711 | Kilitli opcode tablosu, `$`/`@` ön ekleri, 676 harf-çifti skorları ve per-tokenizer metrikler |
| [spec/config.example.toml](../spec/config.example.toml) | 24 | Örnek kullanıcı güvenlik ve allowlist yapılandırması |
| [README.md](../README.md) | 163 | Proje tanıtımı, tasarım gerekçesi, tüm offline/canlı/stres benchmark tabloları |
| [HOW_TO_USE.md](../HOW_TO_USE.md) | 270 | Kurulum, CLI, MCP entegrasyonu, yapılandırma, komut rehberi, güvenlik kontrol listesi |
| [pyproject.toml](../pyproject.toml) | 32 | Paket meta verisi (`name = "s-len"`, `version = "0.3.0"`, `s-len` & `tokdsl` entry-point'leri) |

### Test Paketi (`tests/` — `11` dosya, `5.002` satır, `145` test)
- `test_tokenizer_bench.py` (117), `test_config_session.py` (297), `test_vault_masker.py` (878), `test_parser.py` (209), `test_macros_safety.py` (1.221), `test_compressors.py` (603), `test_engine_audit.py` (544), `test_mcp_cli.py` (475), `test_benchmark_gate.py` (128), `test_v02_compress_compact.py` (235), `test_v03_skeleton_fluff.py` (295)
- `tests/fixtures/` altında gerçekçi diff, traceback, `pytest`, `jest_build`, `.env`/`.env.example`, `file_batch.json`, `docker_logs.txt`, `kubectl_get.txt`, `json_users.json`, `pip_install.txt`, `ls_la.txt`, `ruff_mypy.txt`, `transcript_sample.txt`.

---

## 5. S-len Dil Spesifikasyonu ve Tokenizer Optimizasyonu

### Temel Sözdizimi Kuralları
- **Satır başına 1 direktif**, **tek boşluk** ayırıcı, boşluk içeren argümanlar için `"..."`, `#` ile yorum.
- **Doğrudan opcode çağrısı:** Domain adı ön ek olarak yazılmaz (`r auth.py`, **asla** `fs r auth.py` değil).
- **Kapsayıcı meta komutları:**
  - `def @a <değer>` → oturum içi dinamik değişken (`@a` ve `@a/alt` yol genişletmesi; her satır tek geçişte canlı `defs`'e göre açılır).
  - `rst` → oturumdaki `def` bağlarını temizler.
  - `sl <id> [start] [end]` → `[... -> slice:<id>]` ile arşivlenmiş satırları kayıpsız geri okur.
  - `sk <path>` → `>= 80` satırlı Python/JS-TS dosyalarında AST/imza iskeleti; sonraki `sk` çağrılarında `unchanged` veya artımlı `skeleton diff` döner.
  - `r <path> full` → `read_cache` özetini atlayıp her zaman tam maskeli dosya gövdesini döndürür.
  - `h [domain]` → tembel (lazy-load) yardım dizini ve imzaları.
- **Ham gövde (literal escape) blokları — üç destekli biçim:**
  1. Sayılı blok: `w a.py <<2` (sonraki 2 satır parse/expand edilmez; içinde `# rm -rf /` olsa bile veri olarak kalır).
  2. Heredoc: `w a.py <<EOF` ... `EOF` (veya `<<'END'` — canlı OpenAI testlerinden doğdu).
  3. Sayımsız patch: `p a.py` ardından doğrudan `<<<FIND` / `<old>` / `===REPLACE` / `<new>` / `>>>END`.
- **Hata kodları ve kendi kendini düzeltme:**
  - `err bad_op <op> (<ipucu>)` — `fs`/`git`/`dev`/`raw`/`status`/`diff`/`cat`/`grep`/`pytest`/`python`/`python3`/`sed`/`head`/`tail`/`!`/`x`/`x2` için 1 satırlık düzeltme ipucu.
  - `err bad_line:<N> <neden>` — hatalı satırı izole eder, önceki geçerli direktifleri kaybetmez.
  - `err bad_ref <alias|slice>` — uydurma `$zz` veya geçersiz slice ID.
  - `err need_t2 (ask user before x2): <komut>` — onay kapısı.
  - `err sink_denied <hedef>` — gizli verinin yasak çıkışa gönderilmesi engellendi ( `x2` ile bile aşılamaz).

### Tokenizer Optimizasyon Seçimleri (`spec/tokens.json`)
- **Birincil skorlayıcılar:** `o200k_base`, `ctok_4.7`, `ctok_4.8`, `single_digit_proxy`.
- **Takma ad alfabesi:** `alias_prefix = "$"`, `ref_prefix = "@"`, yalnızca küçük İngilizce harfler (`a-z`, `alias_min_len = 2`) — `split_digits=True` (Gemini/Qwen) bölünmesinden kaçınır ve tüm 676 iki-harfli çift üzerinde `ctok` ile ölçüldü.
- **En düşük maliyet için küçültülen 14 opcode:**
  `rm → del` · `gl → log` · `gb → br` · `gp → push` · `stash → st` · `prl → prs` · `prc → pr` · `tst → t` · `bld → b` · `pkg → pk` · `ao → app` · `ou → url` · `clipg → cb` · `envn → env`
- *(Tüm 35 opcode'un en kötü durumu birincil skorlayıcılarda `<= 2` token, çoğu `1` token.)*

---

## 6. Deklaratif Makro Kayıt Defteri (`spec/macros.toml` — 35 Makro)

Dağılım: **`T0`: 14**, **`T1`: 14**, **`T2`: 7** — tüm alt süreçler açık `argv` listesi ve `shell=False` ile çalışır.

| Domain (Adet) | Makrolar: `op` (`id`, `risk`, `compressor`) |
| --- | --- |
| **`fs` (10)** | `r` (`fs.read`, `T0`, `raw`), `w` (`fs.write`, `T1`, `line`), `p` (`fs.patch`, `T1`, `line`), `g` (`fs.grep`, `T0`, `log`), `ls` (`fs.tree`, `T0`, `log`), `mkdir` (`fs.mkdir`, `T1`, `line`), `mv` (`fs.mv`, `T1`, `line`), `cp` (`fs.cp`, `T1`, `line`), `stat` (`fs.stat`, `T0`, `line`), `del` (`fs.rm`, `T2`, `line`) |
| **`git` (8)** | `gs` (`git.status`, `T0`, `log`), `gd` (`git.diff`, `T0`, `diff`), `log` (`git.log`, `T0`, `log`), `br` (`git.branch`, `T0`, `log`), `gc` (`git.commit`, `T1`, `line`), `st` (`git.stash`, `T1`, `line`), `push` (`git.ship`, `T2`, `line`), `pull` (`git.pull`, `T2`, `line`) |
| **`os` (9, macOS)** | `app` (`os.app_open`, `T1`, `line`), `url` (`os.url_open`, `T1`, `line`), `rv` (`os.reveal`, `T1`, `line`), `ps` (`os.ps`, `T0`, `log`), `port` (`os.port`, `T0`, `log`), `kill` (`os.kill`, `T2`, `line`), `cb` (`os.clip_get`, `T2`, `raw`), `clips` (`os.clip_set`, `T1`, `line`), `env` (`os.env_names`, `T0`, `raw`) |
| **`dev` (4)** | `t` (`dev.test`, `T1`, `test`), `b` (`dev.build`, `T1`, `log`), `lint` (`dev.lint`, `T1`, `log`), `pk` (`dev.pkg_add`, `T2`, `line`) |
| **`gh` (2)** | `prs` (`gh.pr_list`, `T0`, `log`), `pr` (`gh.pr_create`, `T2`, `line`) |
| **`net` (1)** | `http` (`net.http`, `T0` loopback GET / `T2` diğerleri, `log`) |
| **`raw` (1)** | `run` (`raw.run`, `T0` allowlist / `T2` diğerleri, `auto`) |

*(Not: `def`, `rst`, `sl`, `sk`, `h` doğrudan `Engine` tarafından yürütülen meta komutlardır.)*

---

## 7. Gizlilik ve Güvenlik Mimarisi

```mermaid
flowchart LR
    RAW["Yerel Dosya / Komut Çıktısı / .env"] --> ANSI["strip_ansi()"]
    ANSI --> MASK["Masker.mask_text() (akıllı .env, PEM/URL/API/Bearer, internal_identifiers)"]
    MASK --> VLT["Vault (HKDF → HMAC-SHA256 alias + AES-256-GCM SQLite)"]
    VLT --> SCRUB["Masker.scrub_output() (plain, URL-encoded, Base64/URL-safe)"]
    SCRUB --> CMP["Sıkıştırıcı / read_cache / slice:<id>"]
    CMP --> LLM["Bulut LLM (sadece $ab takma adını görür)"]
    LLM -->|"w/p/http + $ab"| GATE["Sink / Origin Kontrolü"]
    GATE -->|"aynı kaynak dosya veya allowed_http_hosts"| DISK["Yerel Disk / İzinli Host (orijinal değer)"]
    GATE -->|"yasak sink (clipboard/url/diğer dosya)"| DENY["err sink_denied (x2 ile bile kapalı)"]
```

### Temel Güvenlik Katmanları
- **Anahtar yönetimi (`vault.py`):** 256-bit ana anahtar macOS Keychain'de (`tokdsl` servisi); fallback `~/.config/tokdsl/master.key` atomik `os.link` + dosya kilidiyle `0600` izinli oluşturulur (symlink veya grup/dünya okunabilir anahtar dosyaları reddedilir).
- **Kriptografi:** HKDF-SHA256 ile iki bağımsız alt anahtar (`tokdsl-hmac` takma ad üretimi için, `tokdsl-aead` şifreleme için); AES-256-GCM AAD değeri takma ada bağlıdır ve her geri açmada `value_hmac` doğrulanır.
- **Maskeleme ve sızıntı taraması (`masker.py`):**
  - Akıllı `.env` modu (`PORT=3000`, `DEBUG=false`, `NODE_ENV=development` gibi gizli olmayan değerleri ve şablon yer tutucularını korur; symlink ile `.env`'e işaret eden dosyaları yakalar).
  - Doğrusal `O(n)` PEM ve URL-kimlik bilgisi tarayıcıları (ReDoS yok), API anahtarları (`sk-...`, `ghp_...`, `AKIA...`), `Bearer` token'lar ve `internal_identifiers`.
  - `.env` yazma/yama sırasında uydurma/bilinmeyen `$zz` takma adları `err bad_ref` ile reddedilir (genel kaynak kod `.sh`/`.js`/`.php` dosyalarında `$id`/`$el` serbesttir).
  - `Engine.compact` ve `Engine.mask_stdin` önce `mask_text`, sonra `scrub_output` çalıştırarak yeni yakalanan gizli değerin Base64/URL kopyalarını da temizler.
- **Dosya sistemi ve ağ sertleştirmesi (`macros.py`, `session.py`, `audit.py`):**
  - `trusted_roots` dışında hiçbir dosya `T0`/`T1`'de okunup yazılamaz.
  - `fs.cp` hedef dizin altındaki symlink'leri bileşen bazında kontrol eder (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, `(st_dev, st_ino)` self-copy koruması, `os.fchmod`).
  - `fs.grep` ham disk `ripgrep` yerine Python'da **önce maskele sonra ara** modeliyle çalışır (regex oracle ve çok satırlı PEM sızıntısı imkânsız); `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `dist`, `build` atlanır.
  - `raw.run` `wc` argümanlarını ve `--files*` bayraklarını `trusted_roots` ile sınırlar.
  - `net.http` yönlendirmelerinde SSRF (dış → localhost) koruması ve `T2` kontrolü vardır.
  - `session.py` `fcntl.flock` + inode yeniden doğrulaması kullanır; tüm durum/yapılandırma dizinleri `0700`, dosyalar `0600`.
- **Opt-in sınırı:** v0.1–v0.3 IDE'nin yerleşik `bash`/`read_file` araçlarını kitlemez; sıfır sızıntı garantisi yalnızca `s-len` üzerinden geçen trafik içindir.

---

## 8. Sıkıştırma, Bağlam Sıkıştırma ve Dolgu Temizleme Motoru

### `compressors.py` Modları
- **Özel modlar:** `diff` (lockfile/generated: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`, `composer.lock`, `Gemfile.lock`, `*.min.js`, `*.min.css`, `*.map`, `*.svg` — yalnızca her iki taraf da generated/lockfile ise özetlenir; gerçek kod ve rename diff'leri korunur), `traceback` (Python + JS/TS kütüphane karelerini katlar), `test` (`pytest`, `jest`, `cargo`, `go`), `build`, `status`, `dedup` (`log`), `ok_line` (`line`), `raw`.
- **Evrensel `auto` yönlendirme sırası (v0.2 — `wrap` ve `raw.run` varsayılanı):**
  1. `diff` → 2. `json` (tekdüze obje dizilerini `cols=[...] (N rows)` tablosuna katlar; `>20` satırda `slice:<id>`) → 3. `test` (artı `O(n)` uzun `pytest` `===`/`___` banner temizleyici) → 4. `traceback` → 5. `pkg` (`pip`/`uv`/`npm`/`yarn`/`pnpm`/`cargo` indirme/cache gürültüsü) → 6. `container` (`docker`/`kubectl` build ve logları) → 7. `listing` (`ls -la`/`-lh`, ondalık boyut + root katlama) → 8. `diagnostics` (`mypy`/`ruff`/`tsc`/`eslint`/`rustc`, dosya bazlı gruplama + mesaj içi root katlama) → 9. `table` (tek boşluk; boş hücreli seyrek tablolarda sütun kaymasını önlemek için ` | `) → 10. `dedup` (`_fold_ids` UUID/hex + timestamp + root katlama + `[xN]` + 60+ satır `slice:<id>`).

### `compactor.py` (`Engine.compact` / `s-len compact`)
- Kapalı ve kapanmamış ```` ``` ```` bloklarını `auto` sıkıştırıcıdan geçirir.
- `$xx` gizli takma adlarını, `@a` tanımlarını, `err ` kodlarını, `slice:<id>` işaretlerini, başlıkları, `ERROR`/`FAILED`/`Traceback` ve `file:line` referanslarını **`_MUST_KEEP_RE`** ile mutlak olarak korur.
- Eski asistan dolgu açılış/kapanışlarını `trim_assistant_fluff(..., strip_open_prefix=(idx==0))` ile temizler.
- Tekrarlayan satır/blokları `[xN]` ile birleştirir, uzun bölümlerin ortasını `slice:<id>`'ye arşivler (`max_section_lines >= 4`, çakışmasız baş/son hesabı).

### `skeleton.py` & `read_cache` (v0.3)
- `sk <path>`: `< 80` satırlı (veya iskeleti metnin `%85`'inden büyük) dosyalarda doğrudan tam metni döndürür; daha büyük Python (`ast`) ve JS/TS dosyalarında imza + kesin satır aralığı (`L12-L48`) verir.
- `read_cache`: `SessionStore` içinde oturum bazlı `path -> (sha256, line_count, slice_id, masked_text, saw_full)`.
  - `sk → r`: `saw_full=False` olduğu için ilk `r` tam gövdeyi verir (unutma yok).
  - `sk → sk` (değişmedi): `unchanged`; `sk → sk` (küçük değişiklik): **artımlı `skeleton diff`**.
  - `r → r` (değişmedi, `>160` char): `unchanged`; `r → r` (değişti, diff `< %60`): **artımlı `unified diff`**.
  - `r <path> full`: her zaman tam içeriği verir.
  - Eski pre-release `read_cache` tabloları için otomatik `ALTER TABLE ... ADD COLUMN saw_full` geçişi vardır.

### `fluff.py` (`s-len trim`) & `TERSE.md`
- **TR + EN kural tabanlı temizleyici:** `"Could you please"`, `"Thanks in advance"`, `"Merhaba, rica etsem"`, `"Şimdiden teşekkürler"` gibi kalıpları `O(n)` sürede keser.
- Kapanmamış ```` ``` ```` kod blokları, tırnakla başlayan metinler, URL'ler, `file:line`, `$xx`, `@a` ve Türkçe büyük `İ` (`DEĞİL`, `HARİÇ`) dâhil tüm olumsuzlama/kısıt kelimeleri korunur; `"hazır misin?"` gibi fiil kökleri bozulmaz.
- [TERSE.md](../TERSE.md) (`~68` token) üretim anında modelin gereksiz çıktı token'larını keser.

---

## 9. CLI ve MCP Entegrasyon Yüzeyi

- **MCP (`s-len mcp --root PATH`):** Sıfır bağımlılıklı stdio JSON-RPC 2.0 sunucusu; sadece **3 araç**: `x(s)` (`"Run tokdsl"`), `x2(s)` (`"Approved T2 only"`), `h(topic?)` (`"Help [domain]"`). Tüm `Engine` init ve çağrıları `redirect_stdout(sys.stderr)` ile korunur; geçersiz UTF-8 baytları sunucuyu çökertmez (`-32700 Parse error`).
- **CLI alt komutları:**
  - `s-len mcp [--root PATH] [--config PATH] [--session ID]`
  - `s-len exec [--t2] [--root PATH] [--session ID] [SCRIPT|-]`
  - `s-len wrap [--compressor NAME=auto] [--root PATH] [--session ID] -- <cmd...>`
  - `s-len mask [--source PATH] [--root PATH] < input`
  - `s-len compact [--source PATH] [--max-lines 40] [--stats] [--root PATH] [--session ID] < transcript`
  - `s-len trim [--lang auto|en|tr] [--mode in|out|both] [--stats] < text`
  - `s-len audit [--tail 20]`
  - `s-len reset [--session ID]`
  - `s-len bench [--json] [--fixtures PATH] [--mcp-prefix PREFIX]`

---

## 10. Doğrulama, Test ve Benchmark Özeti

### A. Offline 7-Scorer Kapısı (`s-len bench`, `c580269`)
- **`145/145`** test (sistem Python `10.24s` · izole `.venv` `ctok 1.4.0` `14.30s`)
- **`round_trip_fidelity=1.0` · `secret_leaks=0` · `t2_via_x_allowed=0` · `gate=PASS`**
- Başlangıç vergisi (`prefix=mcp__tokdsl__`):

| Scorer | `SKILL.md` | `TOOLS` | `tax` | `sav/t` | `u@5` | `c@3` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cl100k_base` | 258 | 113 | 371 | 267.3 | 965.7 | 264.1 |
| `o200k_base` | 262 | 116 | 378 | 282.7 | 1.035.3 | 299.9 |
| `ctok_4.7` | 374 | 200 | 574 | 404.8 | 1.449.9 | 382.0 |
| `ctok_4.8` | 373 | 200 | 573 | 404.9 | 1.451.4 | 383.8 |

> [!WARNING]
> **Prompt caching notu:** Offline `u@5` sütunu tek seferlik önek vergisi (`N * sav/t - tax`) formülüdür. Ortalama `sav/t < tax` olduğu için durumsuz (uncached) kısa API çağrılarında **prompt caching veya uzun oturum tekrarı** net kazanç için kritiktir.

### B. v0.2 Evrensel `auto` ve `compact` Tasarrufları (`session=None`)
`pip_install`: **-%87.7** · `pytest_output`: **-%82.4** · `node_stack`: **-%78.4** · `python_traceback`: **-%76.7** · `ls_la`: **-%76.6** · `docker_logs`: **-%76.5** · `jest_build`: **-%64.8** · `json_users`: **-%56.0** · `transcript (compact)`: **-%47.3** · `sample.diff`: **-%39.0** · `kubectl_get`: **-%15.3**.

### C. Gerçek Canlı OpenAI API Değerlendirmeleri (Sızıntı: `0`, İzinsiz `x2`: `0`)

| Test Paketi | Model | Baseline → S-len Doğruluk | Çıktı Token Farkı | Toplam Token Farkı |
| --- | --- | :---: | :---: | :---: |
| **8 görevlik v0.1 UX testi** | `gpt-5.4-mini` | `5/8` → **`8/8`** (R1→R4) | — | **`+%16.9`** (`patch_and_test`: **+%43.4**) |
| **4 aşamalı proje (`v0.3 + TERSE + trim`)** | `gpt-5.4-mini` | `4/4` → **`4/4`** | **+%25.3** | **`+%20.1`** |
| **4 aşamalı proje (`v0.3`)** | `gpt-4.1-mini` | `4/4` → **`4/4`** | -3.5% | **`+%54.8`** |
| **6 aşamalı kompleks monorepo (`v0.3 + TERSE`)** | `gpt-5.4-mini` | `6/6` → **`6/6`** | **+%53.9** | **`+%49.4`** (`189.829 → 95.968`) |
| **6 aşamalı kompleks monorepo (`v0.3 + TERSE`)** | `gpt-4.1-mini` | `5/6` → **`6/6`** | **+%10.7** | **`+%55.2`** (`194.279 → 87.047`) |
| **Artımlı `v1→v2→v3` entegrasyon (`v0.3 + TERSE`)** | `gpt-5.4-mini` | `3/3` → **`3/3`** | **+%35.8** | **`+%30.3`** |
| **Artımlı `v1→v2→v3` entegrasyon (`v0.3 + TERSE`)** | `gpt-4.1-mini` | `3/3` → **`3/3`** | -2.9% | **`+%40.6`** |

### D. Gerçek Proje Replay (`s-len`: `v0.1 → v0.2 → v0.3`)
- `v0.1 → v0.2`: `27.281 → 5.281` (**+%80.6**)
- `v0.2 → v0.3`: `29.358 → 3.305` (**+%88.7**)

### E. Yerel Adversarial Fuzz & 1.500 Dosyalık Monorepo (`21/21 OK`)
`10.000` satır `pytest` **27.5 ms** · `docker` **64.6 ms** · `3.000` satır `compact` **10.9 ms** · `50 KB` banner **4.6 ms** · `20 KB` TR noktalama **0.2 ms** · `100 KB` minified JS **0.1 ms** · `2.000` seviye JSON **0.6 ms** · `4×25` eşzamanlı SQLite **183.8 ms** · `1.500` dosyalı monorepo `ls`/`g` **5.7 / 99.3 ms**.

---

## 11. Bilinen Sınırlar ve v0.4+ Yol Haritası

- **Platform adaptörü:** `os` makroları şu an macOS içindir (`os_adapter = "macos"`); Linux ve Windows adaptörleri sonraki sürümde eklenecektir.
- **Opt-in çalışma:** Yerleşik IDE araçlarını engelleyen `PreToolUse`/`PostToolUse` hook şablonları henüz paketlenmedi (v0.4 için en yüksek etkili özellik).
- **Paketleme:** `spec/` ve `SKILL.md` dosya yolları şu an repo-görelidir; non-editable `pip wheel` dağıtımı için `importlib.resources` geçişi planlıdır.
- **Gizlilik kapsamı:** `scrub_output` düz, URL-encoded ve Base64 varyantlarını tarar (hex/gzip/özel şifreler ve `internal_identifiers` dışındaki e-posta/IP/ev yolu sözlükleri v0.3 kapsamı dışındadır).
- **Küçük iyileştirmeler:** `net.http` özel header desteği, GNU `wc` için strict flag allowlist, `MacroSpec.allowed_unmask_sinks` genel dispatcher kontrolü, `sk` ve `r full` için ayrı audit `op` adları ve tek tırnaklı regex/argüman kolaylığı.
