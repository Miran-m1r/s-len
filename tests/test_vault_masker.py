from __future__ import annotations

import base64
import os
import sqlite3
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import keyring
import keyring.errors
import pytest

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
    assert stat.S_IMODE(kf2.stat().st_mode) == 0o600

    # KeyringError on get_password falls back cleanly to 0o600 key_file.
    def fail_get(service: str, account: str) -> str | None:
        raise keyring.errors.KeyringError("keychain locked")

    monkeypatch.setattr(keyring, "get_password", fail_get)
    fb_key = load_or_create_master_key(kf, use_keychain=True, service="tokdsl-test")
    assert len(fb_key) == 32
    assert kf.exists()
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
    assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    assert base64.b64decode(store[("tokdsl-cross", "master_key")], validate=True) == caller1_key[0]
