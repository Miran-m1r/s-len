from __future__ import annotations

import base64
import os
import sqlite3
import stat
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import keyring
import keyring.errors
import pytest

from tokdsl.config import load_config
from tokdsl.masker import Masker, is_env_file, is_env_template, shannon_entropy, strip_ansi
from tokdsl.vault import (
    AliasRecord,
    UnknownAliasError,
    UnmaskDeniedError,
    Vault,
    load_or_create_master_key,
)


def test_master_key_file_fallback_and_strict_mode(tmp_path: Path):
    kf = tmp_path / "master.key"
    k1 = load_or_create_master_key(kf, use_keychain=False)
    k2 = load_or_create_master_key(kf, use_keychain=False)
    assert len(k1) == 32 and k1 == k2
    if sys.platform != "win32":
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600
        os.chmod(kf, 0o644)
        with pytest.raises(PermissionError):
            load_or_create_master_key(kf, use_keychain=False)
        os.chmod(kf, 0o640)
        with pytest.raises(PermissionError):
            load_or_create_master_key(kf, use_keychain=False)
        os.chmod(kf, 0o700)
        with pytest.raises(PermissionError):
            load_or_create_master_key(kf, use_keychain=False)
    sym = tmp_path / "link.key"
    sym.symlink_to(kf)
    with pytest.raises(PermissionError):
        load_or_create_master_key(sym, use_keychain=False)


def test_master_key_creates_private_parent_dir_and_rejects_bad_length(tmp_path: Path):
    nested_dir = tmp_path / "cfg"
    kf = nested_dir / "master.key"
    key = load_or_create_master_key(kf, use_keychain=False)
    assert len(key) == 32
    if sys.platform != "win32":
        assert stat.S_IMODE(nested_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600

    sym_dir = tmp_path / "cfg_link"
    sym_dir.symlink_to(nested_dir)
    with pytest.raises(PermissionError):
        load_or_create_master_key(sym_dir / "master.key", use_keychain=False)

    bad_kf = tmp_path / "bad.key"
    bad_kf.write_bytes(b"short")
    os.chmod(bad_kf, 0o600)
    with pytest.raises(ValueError):
        load_or_create_master_key(bad_kf, use_keychain=False)


def test_master_key_keychain_and_fallback_on_keyring_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    store: dict[tuple[str, str], str] = {}

    def fake_get(service: str, account: str) -> str | None:
        return store.get((service, account))

    def fake_set(service: str, account: str, value: str) -> None:
        store[(service, account)] = value

    monkeypatch.setattr(keyring, "get_password", fake_get)
    monkeypatch.setattr(keyring, "set_password", fake_set)

    kf = tmp_path / "unused.key"
    k1 = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    k2 = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    assert len(k1) == 32 and k1 == k2
    assert not kf.exists()

    # Corrupted keychain entry fails closed without exposing raw entry text.
    bad_entry = "not-valid-base64-secret-material!!!"
    store[("tokdsl-test", "master_key")] = bad_entry
    with pytest.raises(ValueError) as exc:
        load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    assert bad_entry not in str(exc.value)

    # Valid keychain entry with wrong decoded length also fails closed.
    wrong_len = base64.b64encode(b"\xaa" * 16).decode("ascii")
    store[("tokdsl-test", "master_key")] = wrong_len
    with pytest.raises(ValueError) as exc:
        load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    assert wrong_len not in str(exc.value)

    # KeyringError on set_password also falls back cleanly to 0o600 key_file.
    kf2 = tmp_path / "set_fail.key"

    def none_get(service: str, account: str) -> str | None:
        return None

    def fail_set(service: str, account: str, value: str) -> None:
        raise keyring.errors.KeyringError("keychain write denied")

    monkeypatch.setattr(keyring, "get_password", none_get)
    monkeypatch.setattr(keyring, "set_password", fail_set)
    fb_key2 = load_or_create_master_key(kf2, use_keychain=True, service="tokdsl-test")
    assert len(fb_key2) == 32
    if sys.platform != "win32":
        assert stat.S_IMODE(kf2.stat().st_mode) == 0o600

    # KeyringError on get_password falls back cleanly to 0o600 key_file.
    def fail_get(service: str, account: str) -> str | None:
        raise keyring.errors.KeyringError("keychain locked")

    monkeypatch.setattr(keyring, "get_password", fail_get)
    fb_key = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    assert len(fb_key) == 32
    assert kf.exists()
    if sys.platform != "win32":
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    assert load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test") == fb_key


def test_vault_deterministic_aliasing_and_aead_at_rest(tmp_path: Path):
    vp = tmp_path / "vault.sqlite"
    key = b"\x01" * 32
    v1 = Vault(vp, key)
    secret = "sk-proj-superSecretValue12345"
    a1 = v1.mask_value(secret, "secret", origin_path="/repo/.env", origin_key="OPENAI_API_KEY")
    v2 = Vault(vp, key)
    a2 = v2.mask_value(secret, "secret", origin_path="/repo/.env", origin_key="OPENAI_API_KEY")
    assert a1 == a2
    assert a1.startswith("$")
    assert not any(ch.isdigit() for ch in a1)  # anti-split_digits
    assert secret.encode() not in vp.read_bytes()  # encrypted at rest
    if sys.platform != "win32":
        assert stat.S_IMODE(vp.stat().st_mode) == 0o600
    assert v2.has_alias(a1) is True
    assert v2.has_alias("$zzzz") is False
    assert v2.all_secrets() == [(a1, secret)]


def test_vault_rejects_symlink_and_permissive_mode_and_bad_key(tmp_path: Path):
    vp = tmp_path / "vault.sqlite"
    key = b"\x04" * 32
    with pytest.raises(ValueError):
        Vault(vp, b"too-short")

    v = Vault(vp, key)
    a = v.mask_value("s-value", "secret", origin_path="/repo/.env")
    assert v.has_alias(a)

    if sys.platform != "win32":
        for bad_mode in (0o644, 0o640, 0o700):
            os.chmod(vp, bad_mode)
            with pytest.raises(PermissionError):
                Vault(vp, key)
            with pytest.raises(PermissionError):
                v.has_alias(a)
        os.chmod(vp, 0o600)

    sym = tmp_path / "vault_link.sqlite"
    sym.symlink_to(vp)
    with pytest.raises(PermissionError):
        Vault(sym, key)


def test_vault_sink_provenance_enforced(tmp_path: Path):
    v = Vault(tmp_path / "vault.sqlite", b"\x02" * 32)
    a = v.mask_value(
        "ghp_secret999999",
        "secret",
        origin_path="/repo/.env",
        origin_key="GH_TOKEN",
        allowed_sinks=("env:GH_TOKEN",),
    )
    assert v.resolve_alias(a, sink="file:/repo/.env") == "ghp_secret999999"
    assert v.resolve_alias(a, sink="env:GH_TOKEN") == "ghp_secret999999"
    with pytest.raises(UnmaskDeniedError) as exc:
        v.resolve_alias(a, sink="clipboard:write")
    assert exc.value.alias == a
    assert exc.value.sink == "clipboard:write"
    assert exc.value.reason
    assert isinstance(exc.value.preview, str)
    assert "ghp_secret999999" not in str(exc.value)
    assert "ghp_secret999999" not in exc.value.preview
    with pytest.raises(UnmaskDeniedError):
        v.resolve_alias(a, sink="open:url")
    with pytest.raises(UnknownAliasError):
        v.resolve_alias("zzunknown", sink="file:/repo/.env")


def test_vault_idempotent_sink_update_and_collision_growth(tmp_path: Path):
    vp = tmp_path / "vault.sqlite"
    v = Vault(vp, b"\x05" * 32)
    a1 = v.mask_value(
        "shared-secret-value",
        "secret",
        origin_path="/repo/.env",
        origin_key="API_KEY",
        allowed_sinks=("env:API_KEY",),
    )
    a2 = v.mask_value(
        "shared-secret-value",
        "secret",
        origin_path="/repo/.env.local",
        origin_key="BACKUP_API_KEY",
        allowed_sinks=("env:BACKUP_API_KEY",),
    )
    assert a1 == a2
    assert v.resolve_alias(a1, sink="file:/repo/.env") == "shared-secret-value"
    assert v.resolve_alias(a1, sink="file:/repo/.env.local") == "shared-secret-value"
    assert v.resolve_alias(a1, sink="env:API_KEY") == "shared-secret-value"
    assert v.resolve_alias(a1, sink="env:BACKUP_API_KEY") == "shared-secret-value"

    # Verify deterministic alias growth under forced small alphabet never uses digits.
    tiny_spec = {
        "alias_prefix": "$",
        "alias_alphabet": "ab",
        "alias_min_len": 2,
    }
    vp2 = tmp_path / "tiny.sqlite"
    vt = Vault(vp2, b"\x06" * 32, tokens_spec=tiny_spec)
    aliases = [vt.mask_value(f"secret-{i}", "secret") for i in range(12)]
    assert len(set(aliases)) == 12
    assert all(a.startswith("$") and not any(ch.isdigit() for ch in a) for a in aliases)
    assert any(len(a) > 3 for a in aliases)  # grew past prefix + min_len=2


def test_vault_aead_aad_prevents_row_swap(tmp_path: Path):
    vp = tmp_path / "vault.sqlite"
    v = Vault(vp, b"\x07" * 32)
    a1 = v.mask_value("first-secret", "secret", origin_path="/repo/.env")
    a2 = v.mask_value("second-secret", "secret", origin_path="/repo/.env")

    with sqlite3.connect(vp) as conn:
        n1, c1 = conn.execute(
            "SELECT nonce, ciphertext FROM entries WHERE alias = ?", (a1,)
        ).fetchone()
        n2, c2 = conn.execute(
            "SELECT nonce, ciphertext FROM entries WHERE alias = ?", (a2,)
        ).fetchone()
        conn.execute(
            "UPDATE entries SET nonce = ?, ciphertext = ? WHERE alias = ?", (n2, c2, a1)
        )
        conn.execute(
            "UPDATE entries SET nonce = ?, ciphertext = ? WHERE alias = ?", (n1, c1, a2)
        )

    with pytest.raises(ValueError):
        v.resolve_alias(a1, sink="file:/repo/.env")


def test_find_aliases_in_text_boundaries_and_custom_spec(tmp_path: Path):
    v = Vault(tmp_path / "vault.sqlite", b"\x08" * 32)
    text = (
        'key=$ab "$ab" $ab/x ($cd) $ab\n'
        "$abc $ab1 $ab_foo foo$ab $$ab $HOME $a ab key=ab normal_ident"
    )
    found = v.find_aliases_in_text(text)
    assert found == ["$ab", "$cd", "$abc"]
    assert "$ab" in v.find_aliases_in_text("key=$ab")
    assert "$ab" in v.find_aliases_in_text('"$ab"')
    assert "$ab" in v.find_aliases_in_text("$ab/x")
    assert v.find_aliases_in_text("$abc") == ["$abc"]
    assert v.find_aliases_in_text("ab abc normal_id key=ab") == []

    custom = Vault(
        tmp_path / "custom.sqlite",
        b"\x09" * 32,
        tokens_spec={"alias_prefix": "@", "alias_alphabet": "xyz", "alias_min_len": 2},
    )
    assert custom.find_aliases_in_text("ref=@xy and $xy and @x and @xya") == ["@xy"]


def test_alias_record_dataclass():
    rec = AliasRecord(
        alias="$ab",
        category="secret",
        value="val",
        origin_path="/repo/.env",
        origin_key="KEY",
        allowed_sinks=("env:KEY",),
    )
    assert rec.alias == "$ab"
    assert rec.allowed_sinks == ("env:KEY",)


def test_keychain_reuses_existing_fallback_key_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    kf = tmp_path / "master.key"
    fallback_key = load_or_create_master_key(kf, use_keychain=False)

    store: dict[tuple[str, str], str] = {}

    def fake_get(service: str, account: str) -> str | None:
        return store.get((service, account))

    def fake_set(service: str, account: str, value: str) -> None:
        store[(service, account)] = value

    monkeypatch.setattr(keyring, "get_password", fake_get)
    monkeypatch.setattr(keyring, "set_password", fake_set)

    reused = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-reuse")
    assert reused == fallback_key
    assert base64.b64decode(store[("tokdsl-reuse", "master_key")], validate=True) == fallback_key

    # Even if migrating into Keychain raises KeyringError, still returns the existing key.
    store.clear()

    def fail_set(service: str, account: str, value: str) -> None:
        raise keyring.errors.KeyringError("keychain write denied")

    monkeypatch.setattr(keyring, "set_password", fail_set)
    reused_no_migrate = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-reuse")
    assert reused_no_migrate == fallback_key


def test_concurrent_master_key_init_converges_single_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    kf = tmp_path / "race.key"
    workers = 8
    file_barrier = threading.Barrier(workers)

    def load_file_worker(_: int) -> bytes:
        file_barrier.wait()
        return load_or_create_master_key(kf, use_keychain=False)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        file_keys = list(pool.map(load_file_worker, range(workers)))

    assert len(set(file_keys)) == 1
    assert len(file_keys[0]) == 32
    if sys.platform != "win32":
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    assert list(tmp_path.glob(f".{kf.name}.*.tmp")) == []

    kc_kf = tmp_path / "kc_race.key"
    store: dict[tuple[str, str], str] = {}
    store_lock = threading.Lock()
    set_calls = 0

    def fake_get(service: str, account: str) -> str | None:
        with store_lock:
            return store.get((service, account))

    def fake_set(service: str, account: str, value: str) -> None:
        nonlocal set_calls
        time.sleep(0.02)
        with store_lock:
            set_calls += 1
            store[(service, account)] = value

    monkeypatch.setattr(keyring, "get_password", fake_get)
    monkeypatch.setattr(keyring, "set_password", fake_set)

    kc_barrier = threading.Barrier(workers)

    def load_kc_worker(_: int) -> bytes:
        kc_barrier.wait()
        return load_or_create_master_key(kc_kf, use_keychain=True, service="tokdsl-race")

    with ThreadPoolExecutor(max_workers=workers) as pool:
        kc_keys = list(pool.map(load_kc_worker, range(workers)))

    assert len(set(kc_keys)) == 1
    assert len(kc_keys[0]) == 32
    assert set_calls == 1
    assert base64.b64decode(store[("tokdsl-race", "master_key")], validate=True) == kc_keys[0]


def test_empty_origin_path_does_not_authorize_empty_file_sink(tmp_path: Path):
    v = Vault(tmp_path / "vault.sqlite", b"\x0a" * 32)
    alias = v.mask_value("secret-empty-origin", "secret", origin_path="", origin_key="")
    with pytest.raises(UnmaskDeniedError):
        v.resolve_alias(alias, sink="file:")


def test_vault_value_hmac_mismatch_rejected(tmp_path: Path):
    vp = tmp_path / "vault.sqlite"
    v = Vault(vp, b"\x0b" * 32)
    a1 = v.mask_value("alpha-secret", "secret", origin_path="/repo/.env")
    a2 = v.mask_value("beta-secret", "secret", origin_path="/repo/.env")

    with sqlite3.connect(vp) as conn:
        h1 = conn.execute(
            "SELECT value_hmac FROM entries WHERE alias = ?", (a1,)
        ).fetchone()[0]
        h2 = conn.execute(
            "SELECT value_hmac FROM entries WHERE alias = ?", (a2,)
        ).fetchone()[0]
        conn.execute(
            "UPDATE entries SET value_hmac = ? WHERE alias = ?", ("tmp-swap", a1)
        )
        conn.execute(
            "UPDATE entries SET value_hmac = ? WHERE alias = ?", (h1, a2)
        )
        conn.execute(
            "UPDATE entries SET value_hmac = ? WHERE alias = ?", (h2, a1)
        )

    with pytest.raises(ValueError):
        v.mask_value("alpha-secret", "secret", origin_path="/repo/.env")


def test_keyring_error_fallback_holds_lock_across_concurrent_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    kf = tmp_path / "cross.key"
    store: dict[tuple[str, str], str] = {}
    store_lock = threading.Lock()
    entered_failing_set = threading.Event()
    caller2_started = threading.Event()
    set_attempts = 0
    caller1_key: list[bytes] = []
    caller2_key: list[bytes] = []

    def fake_get(service: str, account: str) -> str | None:
        with store_lock:
            return store.get((service, account))

    def flaky_set(service: str, account: str, value: str) -> None:
        nonlocal set_attempts
        with store_lock:
            set_attempts += 1
            attempt = set_attempts
        if attempt == 1:
            entered_failing_set.set()
            caller2_started.wait(timeout=2.0)
            # Keep the lock held briefly after caller 2 invokes load_or_create_master_key
            # so caller 2 is queued on the lock before the first set_password raises.
            time.sleep(0.05)
            raise keyring.errors.KeyringError("keychain write denied")
        with store_lock:
            store[(service, account)] = value

    monkeypatch.setattr(keyring, "get_password", fake_get)
    monkeypatch.setattr(keyring, "set_password", flaky_set)

    def run_caller1() -> None:
        caller1_key.append(
            load_or_create_master_key(kf, use_keychain=True, service="tokdsl-cross")
        )

    def run_caller2() -> None:
        assert entered_failing_set.wait(timeout=2.0)
        caller2_started.set()
        caller2_key.append(
            load_or_create_master_key(kf, use_keychain=True, service="tokdsl-cross")
        )

    t1 = threading.Thread(target=run_caller1)
    t2 = threading.Thread(target=run_caller2)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not t1.is_alive() and not t2.is_alive()
    assert len(caller1_key) == 1 and len(caller2_key) == 1
    assert caller1_key[0] == caller2_key[0]
    assert kf.read_bytes() == caller1_key[0]
    if sys.platform != "win32":
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    assert base64.b64decode(store[("tokdsl-cross", "master_key")], validate=True) == caller1_key[0]


def test_env_smart_mode_preserves_port_and_strips_ansi(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x03" * 32)
    m = Masker(v, cfg)
    raw = "\x1b[32mPORT=3000\x1b[0m\nDEBUG=true\nNODE_ENV=development\nLOG_LEVEL=info\nOPENAI_API_KEY=sk-proj-abcDEF1234567890\nDB_PASS=hunter2secret\n"
    out = m.mask_text(raw, source_path=tmp_path / ".env")
    assert "PORT=3000" in out
    assert "DEBUG=true" in out
    assert "NODE_ENV=development" in out
    assert "LOG_LEVEL=info" in out
    assert "\x1b[" not in out
    assert "sk-proj-abcDEF1234567890" not in out
    assert "hunter2secret" not in out
    # Line numbers / unrelated "3000" must never be scrubbed
    assert "line 3000" in m.scrub_output("error at line 3000")


def test_env_template_exempt_unless_real_secret(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x04" * 32)
    m = Masker(v, cfg)
    tpl = "OPENAI_API_KEY=your_key_here\nDB_URL=postgres://user:pass@localhost/db\nREAL=ghp_1234567890abcdef1234567890abcdef1234\n"
    out = m.mask_text(tpl, source_path=tmp_path / ".env.example")
    assert "your_key_here" in out
    assert "ghp_1234567890abcdef1234567890abcdef1234" not in out


def test_scrub_encoded_variants(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x05" * 32)
    m = Masker(v, cfg)
    secret = "s3cr+/et=Token!99"
    alias = v.mask_value(secret, "secret", origin_path=str(tmp_path / ".env"), origin_key="API_TOKEN")
    b64 = base64.b64encode(secret.encode()).decode()
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode().rstrip("=")
    quoted = urllib.parse.quote(secret, safe="")
    scrubbed = m.scrub_output(f"raw={secret} q={quoted} b={b64} u={b64_url}")
    for needle in (secret, quoted, b64, b64_url):
        assert needle not in scrubbed
    assert alias in scrubbed


def test_env_helpers_and_entropy():
    assert strip_ansi("\x1b[31merr\x1b[0m \x1b]0;title\x07ok") == "err ok"
    assert is_env_file(Path("/repo/.env")) is True
    assert is_env_file(Path("/repo/.env.local")) is True
    assert is_env_file(Path("/repo/.env.production")) is True
    assert is_env_file(Path("/repo/.env.example")) is False
    assert is_env_file(Path("/repo/.env.template")) is False
    assert is_env_file(Path("/repo/.env.sample")) is False
    assert is_env_file(Path("/repo/config.toml")) is False
    assert is_env_template(Path("/repo/.env.example")) is True
    assert is_env_template(Path("/repo/.env.template")) is True
    assert is_env_template(Path("/repo/.env.sample")) is True
    assert is_env_template(Path("/repo/.env.local.example")) is True
    assert is_env_template(Path("/repo/.env.example.local")) is False
    assert is_env_template(Path("/repo/.env")) is False
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("aB3$xY9!pQ2@mN7#") >= 3.5


def test_env_strict_mode_and_key_overrides(tmp_path: Path):
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        'strict_all_env_values = true\n'
        'always_mask_keys = ["CUSTOM_FLAG"]\n'
        'never_mask_keys = ["PUBLIC_MODE", "CUSTOM_FLAG"]\n',
        encoding="utf-8",
    )
    cfg = load_config(config_path=cfg_path, state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x0c" * 32)
    m = Masker(v, cfg)
    env_path = tmp_path / ".env"
    raw = (
        'export APP_HOST="internal.local" # host comment\n'
        "PORT=3000\n"
        "EMPTY=\n"
        "QUOTED_EMPTY=\"\"\n"
        "PUBLIC_MODE=development\n"
        "CUSTOM_FLAG=keepme\n"
        "SINGLE='s-val'\n"
    )
    out = m.mask_text(raw, source_path=env_path)
    assert 'export APP_HOST="$' in out and '" # host comment' in out
    assert "internal.local" not in out
    assert "PORT=3000" not in out
    assert "EMPTY=\n" in out
    assert 'QUOTED_EMPTY=""\n' in out
    assert "PUBLIC_MODE=development" in out
    assert "CUSTOM_FLAG=keepme" in out
    assert "SINGLE='$" in out and "s-val" not in out
    # Verify origin_path is normalized via resolve() and authorizes file sink.
    port_alias = v.mask_value("3000", "secret")
    assert v.resolve_alias(port_alias, sink=f"file:{env_path.resolve()}") == "3000"
    with pytest.raises(UnmaskDeniedError):
        v.resolve_alias(port_alias, sink="clipboard:write")

    # Smart mode respects always_mask_keys, never_mask_keys, and high entropy values.
    smart_cfg_path = tmp_path / "smart.toml"
    smart_cfg_path.write_text(
        'strict_all_env_values = false\n'
        'always_mask_keys = ["TENANT_SLUG"]\n'
        'never_mask_keys = ["MY_TOKEN"]\n',
        encoding="utf-8",
    )
    smart_cfg = load_config(
        config_path=smart_cfg_path, state_dir=tmp_path / "smart_state", cli_roots=[tmp_path]
    )
    v2 = Vault(tmp_path / "smart_vault.sqlite", b"\x0d" * 32)
    m2 = Masker(v2, smart_cfg)
    raw2 = (
        "TENANT_SLUG=acme\n"
        "MY_TOKEN=local-dev-label\n"
        "OPAQUE_VALUE=aB3xY9pQ2mN7kR4wZ8\n"
        "PORT=3000\n"
    )
    out2 = m2.mask_text(raw2, source_path=env_path)
    assert "acme" not in out2
    assert "MY_TOKEN=local-dev-label" in out2
    assert "aB3xY9pQ2mN7kR4wZ8" not in out2
    assert "PORT=3000" in out2


def test_known_credential_regexes_and_pem_multiline(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x0e" * 32)
    m = Masker(v, cfg)
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
        "-----END RSA PRIVATE KEY-----"
    )
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    text = (
        f"key=sk-proj-abcDEF1234567890\n"
        f"gh=ghp_1234567890abcdef1234567890abcdef1234\n"
        f"aws=AKIAIOSFODNN7EXAMPLE\n"
        f"jwt={jwt}\n"
        f"hdr=Authorization: Bearer superSecretBearerToken123\n"
        f"db=postgres://admin:s3cr3t@localhost:5432/app\n"
        f"redis=redis://:redispass123@localhost:6379/0\n"
        f"{pem}\n"
    )
    out = m.mask_text(text, source_path=tmp_path / ".env.example")
    for secret in (
        "sk-proj-abcDEF1234567890",
        "ghp_1234567890abcdef1234567890abcdef1234",
        "AKIAIOSFODNN7EXAMPLE",
        jwt,
        "superSecretBearerToken123",
        "admin:s3cr3t",
        ":redispass123",
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M",
        "BEGIN RSA PRIVATE KEY",
    ):
        assert secret not in out
    assert "Authorization: Bearer $" in out
    assert "postgres://$" in out and "@localhost:5432/app" in out
    assert "redis://$" in out and "@localhost:6379/0" in out

    # Multi-line quoted PEM in .env preserves quotes and records origin_key.
    env_pem = f'TLS_KEY="{pem}"\n'
    env_path = tmp_path / ".env"
    env_out = m.mask_text(env_pem, source_path=env_path)
    assert env_out.startswith('TLS_KEY="$') and env_out.endswith('"\n')
    alias = env_out.split('"')[1]
    assert v.resolve_alias(alias, sink=f"file:{env_path.resolve()}") == pem

    # Multi-line double-quoted value with escaped quote and trailing backslash scans linearly.
    esc_val = 'line1\\"q\nline2\\\\'
    esc_out = m.mask_text(f'CERT_SECRET="{esc_val}" # end\n', source_path=env_path)
    assert esc_out.startswith('CERT_SECRET="$') and esc_out.endswith('" # end\n')
    esc_alias = esc_out.split('"')[1]
    assert v.resolve_alias(esc_alias, sink=f"file:{env_path.resolve()}") == esc_val

    # Already-masked Bearer alias must not be double-masked; template prose stays intact.
    assert m.mask_text(f"Bearer {alias}") == f"Bearer {alias}"
    assert "task-description-long-value" in m.mask_text("task-description-long-value")

    # Trailing periods (single and repeated) after Bearer tokens stay outside; internal dots stay in.
    for suffix in (".", "..", "..."):
        plain_bearer = m.mask_text(f"Authorization: Bearer superSecretToken123{suffix}")
        assert "superSecretToken123" not in plain_bearer
        assert plain_bearer.startswith("Authorization: Bearer $") and plain_bearer.endswith(suffix)

        jwt_bearer = m.mask_text(f"Authorization: Bearer {jwt}{suffix}")
        assert jwt not in jwt_bearer
        assert jwt_bearer.startswith("Authorization: Bearer $") and jwt_bearer.endswith(suffix)

    internal_dots = m.mask_text("Authorization: Bearer abcd..efgh")
    assert "abcd..efgh" not in internal_dots and ".." not in internal_dots

    tpl_bearer = m.mask_text(
        "HDR=Bearer myBearerSecret99.\n",
        source_path=tmp_path / ".env.example",
    )
    assert "myBearerSecret99" not in tpl_bearer
    assert tpl_bearer.startswith("HDR=Bearer $") and tpl_bearer.endswith(".\n")


def test_internal_identifiers_word_boundary_masking(tmp_path: Path):
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text('internal_identifiers = ["AcmeCorp", "ProjectZephyr"]\n', encoding="utf-8")
    cfg = load_config(config_path=cfg_path, state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x0f" * 32)
    m = Masker(v, cfg)
    out = m.mask_text("AcmeCorp builds ProjectZephyr; NotAcmeCorp or AcmeCorp2 stays.")
    assert "NotAcmeCorp" in out
    assert "AcmeCorp2" in out
    assert "ProjectZephyr" not in out
    assert out.startswith("$")
    # Alias prefix protects previously emitted alias tokens.
    existing_alias = v.mask_value("AcmeCorp", "identifier")
    assert existing_alias in out


def test_scrub_output_longest_first_and_unvaulted_regex(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x10" * 32)
    m = Masker(v, cfg)
    short_sec = "alphaSecret"
    long_sec = "alphaSecretExtended99"
    short_alias = v.mask_value(short_sec, "secret")
    long_alias = v.mask_value(long_sec, "secret")
    # Secret whose UTF-8 bytes yield '+', '/', and '=' in standard Base64 (and '-', '_' in URL-safe).
    b64_sec = "ab>cd?ef"
    b64_alias = v.mask_value(b64_sec, "secret")
    b64_std = base64.b64encode(b64_sec.encode()).decode()
    b64_std_stripped = b64_std.rstrip("=")
    b64_url = base64.urlsafe_b64encode(b64_sec.encode()).decode()
    b64_url_stripped = b64_url.rstrip("=")
    assert "+" in b64_std and "/" in b64_std and b64_std.endswith("=")
    assert "-" in b64_url and "_" in b64_url

    raw = (
        f"\x1b[33m{long_sec}\x1b[0m {short_sec} "
        f"{b64_std} {b64_std_stripped} {b64_url} {b64_url_stripped} "
        f"new=ghp_000011112222333344445555666677778888 line 3000 ok=true"
    )
    scrubbed = m.scrub_output(raw)
    assert "\x1b[" not in scrubbed
    assert long_sec not in scrubbed and short_sec not in scrubbed
    assert long_alias in scrubbed and short_alias in scrubbed
    for variant in (b64_std, b64_std_stripped, b64_url, b64_url_stripped):
        assert variant not in scrubbed
    assert b64_alias in scrubbed
    assert "ghp_000011112222333344445555666677778888" not in scrubbed
    assert f"{long_alias} {short_alias}" in scrubbed
    assert f"{b64_alias} {b64_alias} {b64_alias} {b64_alias}" in scrubbed
    assert "line 3000 ok=true" in scrubbed
    # Re-scrubbing stays stable and does not double-mask aliases.
    assert m.scrub_output(scrubbed) == scrubbed
    # Short secrets (< 4 chars) only scrub verbatim, not base64 variants.
    tiny_alias = v.mask_value("abc", "secret")
    tiny_b64 = base64.b64encode(b"abc").decode()  # "YWJj"
    assert m.scrub_output(f"v=abc b={tiny_b64}") == f"v={tiny_alias} b={tiny_b64}"

    # Re-scrubbing must preserve valid aliases even when another secret matches the alias suffix.
    suffix = long_alias[len(v.alias_prefix) :]
    suffix_alias = v.mask_value(suffix, "secret")
    assert m.scrub_output(f"{long_alias} {suffix}") == f"{long_alias} {suffix_alias}"
    assert m.scrub_output(m.scrub_output(f"{long_alias} {suffix}")) == f"{long_alias} {suffix_alias}"

    # Explicit alias/suffix collision check using literal "zh" vs "$zh".
    vt = Vault(
        tmp_path / "tiny_alias.sqlite",
        b"\x11" * 32,
        tokens_spec={"alias_prefix": "$", "alias_alphabet": "zh", "alias_min_len": 2},
    )
    mt = Masker(vt, cfg)
    zh_holder = next(
        a for i in range(100) if (a := vt.mask_value(f"seed-{i}", "secret")) == "$zh"
    )
    zh_secret_alias = vt.mask_value("zh", "secret")
    assert mt.scrub_output(f"{zh_holder} zh") == f"{zh_holder} {zh_secret_alias}"
    assert mt.scrub_output(f"{zh_holder} {zh_secret_alias}") == f"{zh_holder} {zh_secret_alias}"


def test_env_symlink_and_vertical_separators_masked(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x12" * 32)
    m = Masker(v, cfg)

    env_file = tmp_path / ".env"
    env_file.write_text("SECRET_VAL=hunter2\n", encoding="utf-8")
    link_to_env = tmp_path / "settings.txt"
    link_to_env.symlink_to(env_file)
    out = m.mask_text("SECRET_VAL=hunter2\n", source_path=link_to_env)
    assert "hunter2" not in out
    assert out.startswith("SECRET_VAL=$")
    alias = out.strip().split("=", 1)[1]
    assert v.resolve_alias(alias, sink=f"file:{env_file.resolve()}") == "hunter2"

    # A symlink named .env pointing to .env.example still fails closed as an env file.
    tpl_file = tmp_path / ".env.example"
    tpl_file.write_text("SECRET_VAL=placeholder\n", encoding="utf-8")
    env_link_to_tpl = tmp_path / "sub" / ".env"
    env_link_to_tpl.parent.mkdir()
    env_link_to_tpl.symlink_to(tpl_file)
    assert "placeholder" not in m.mask_text("SECRET_VAL=placeholder\n", source_path=env_link_to_tpl)

    # Vertical Unicode/control separators stay inside unquoted .env values and are masked.
    for sep in ("\x0b", "\x0c", "\x85", "\u2028"):
        raw = f"SECRET_VAL=part1{sep}part2\n"
        masked = m.mask_text(raw, source_path=env_file)
        assert "part1" not in masked and "part2" not in masked
        assert sep not in masked


def test_scrub_url_creds_does_not_double_wrap_existing_alias(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x13" * 32)
    m = Masker(v, cfg)
    pw_alias = v.mask_value("s3cr3tPw", "secret", origin_path=str(tmp_path / ".env"))

    scrubbed = m.scrub_output("connecting to postgres://app:s3cr3tPw@localhost:5432/mydb")
    assert scrubbed == f"connecting to postgres://app:{pw_alias}@localhost:5432/mydb"
    assert v.all_secrets() == [(pw_alias, "s3cr3tPw")]

    # If pwd contains extra characters around the alias, the credential pair is still masked.
    extra = m.scrub_output(f"postgres://app:pass{pw_alias}@localhost:5432/mydb")
    assert f"app:pass{pw_alias}" not in extra
    assert "pass" not in extra
    assert len(v.all_secrets()) == 2


def test_url_creds_prefixed_diff_flag_digit_dot_and_at_in_password(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x14" * 32)
    m = Masker(v, cfg)

    cases = [
        ("-postgres://app:secret@localhost/db", "-postgres://$", "@localhost/db", "secret"),
        ("+postgres://app:newsecret@localhost/db", "+postgres://$", "@localhost/db", "newsecret"),
        ("--http://admin:hunter2@example.com", "--http://$", "@example.com", "hunter2"),
        ("1http://admin:hunter2@example.com", "1http://$", "@example.com", "hunter2"),
        (".http://admin:hunter2@example.com", ".http://$", "@example.com", "hunter2"),
        ("postgres://app:p@ssw0rd@localhost/db", "postgres://$", "@localhost/db", "p@ssw0rd"),
        ("postgres://a://b:nestedpw@localhost/db", "postgres://a://$", "@localhost/db", "nestedpw"),
    ]
    for raw, expected_prefix, expected_suffix, secret in cases:
        masked = m.mask_text(raw)
        assert secret not in masked
        assert masked.startswith(expected_prefix) and masked.endswith(expected_suffix)
        scrubbed = m.scrub_output(raw)
        assert secret not in scrubbed
        assert scrubbed.startswith(expected_prefix) and scrubbed.endswith(expected_suffix)

    # .env.example also detects prefixed credential URLs via _matches_known_credential.
    tpl = "OLD=-postgres://app:secret@localhost/db\nNEW=+postgres://app:newsecret@localhost/db\n"
    tpl_out = m.mask_text(tpl, source_path=tmp_path / ".env.example")
    assert "secret" not in tpl_out and "newsecret" not in tpl_out
    assert "OLD=-postgres://$" in tpl_out
    assert "NEW=+postgres://$" in tpl_out

    # Existing alias in password stays preserved even with a diff prefix.
    pw_alias = v.mask_value("diffPw", "secret", origin_path=str(tmp_path / ".env"))
    assert (
        m.scrub_output("+postgres://app:diffPw@localhost/db")
        == f"+postgres://app:{pw_alias}@localhost/db"
    )

    # Non-letter scheme prefix with no ASCII letter is ignored; empty password stays untouched.
    assert m.mask_text("123://app:secret@localhost/db") == "123://app:secret@localhost/db"
    assert m.mask_text("postgres://app:@localhost/db") == "postgres://app:@localhost/db"


def test_pem_and_url_scanners_linear_time_and_label_matching(tmp_path: Path):
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[tmp_path])
    v = Vault(tmp_path / "vault.sqlite", b"\x15" * 32)
    m = Masker(v, cfg)

    pem_worst = "-----BEGIN PRIVATE KEY-----" * 2000 + "-----END "
    t0 = time.perf_counter()
    assert m.mask_text(pem_worst) == pem_worst
    assert time.perf_counter() - t0 < 0.1

    url_worst = "postgres://a:" + "b" * 10000
    t0 = time.perf_counter()
    assert m.mask_text(url_worst) == url_worst
    assert time.perf_counter() - t0 < 0.1

    # Repeated BEGIN headers with one matching END masks in linear time without hang.
    pem_single_end = "-----BEGIN PRIVATE KEY-----" * 2000 + "-----END PRIVATE KEY-----"
    t0 = time.perf_counter()
    masked_pem = m.mask_text(pem_single_end)
    assert time.perf_counter() - t0 < 0.1
    assert masked_pem.startswith("$") and "BEGIN PRIVATE KEY" not in masked_pem

    # Mismatched END label does not close a PRIVATE KEY block.
    mismatched = "-----BEGIN RSA PRIVATE KEY-----\nbody\n-----END EC PRIVATE KEY-----"
    assert m.mask_text(mismatched) == mismatched

    # Leading invalid BEGIN header does not swallow a following valid PEM block.
    valid_pem = "-----BEGIN PRIVATE KEY-----\nsecretkeybody\n-----END PRIVATE KEY-----"
    prefixed_pem = f"-----BEGIN {valid_pem}"
    masked_prefixed = m.mask_text(prefixed_pem)
    assert "secretkeybody" not in masked_prefixed
    assert masked_prefixed.startswith("-----BEGIN $")

    # PGP PRIVATE KEY BLOCK label is still matched when END matches.
    pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\npgpkeybody\n-----END PGP PRIVATE KEY BLOCK-----"
    masked_pgp = m.mask_text(pgp)
    assert "pgpkeybody" not in masked_pgp and masked_pgp.startswith("$")

