import concurrent.futures
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from tokdsl.config import load_config
from tokdsl.session import SessionStore, _index_to_slice_id


def test_load_config_explicit_roots_only(tmp_path: Path):
    cfg_file = tmp_path / "config.toml"
    root = tmp_path / "repo"
    root.mkdir()
    cfg_file.write_text(f'trusted_roots = ["{root.as_posix()}"]\nstrict_all_env_values = true\n')
    cfg = load_config(config_path=cfg_file, state_dir=tmp_path / "state")
    assert cfg.trusted_roots == (root.resolve(),)
    assert cfg.strict_all_env_values is True
    assert "echo" in cfg.safe_raw_cmds


def test_session_defs_slices_and_permissions(tmp_path: Path):
    sdir = tmp_path / "sessions"
    store = SessionStore(sdir, "sess_1")
    store.set_def("p", "/app/src/auth")
    assert store.get_def("p") == "/app/src/auth"
    sid = store.save_slice("L1\nL2\nL3\nL4")
    assert sid.isalpha() and sid.islower()
    assert store.get_slice(sid, 2, 3) == "L2\nL3"
    store.reset_defs()
    assert store.get_def("p") is None
    if sys.platform != "win32":
        assert stat.S_IMODE(sdir.stat().st_mode) == 0o700
        assert stat.S_IMODE((sdir / "sess_1.sqlite").stat().st_mode) == 0o600


def test_concurrent_session_access_and_ttl_prune(tmp_path: Path):
    sdir = tmp_path / "sessions"

    def worker(i: int) -> str:
        s = SessionStore(sdir, "shared", ttl_seconds=60)
        s.set_def(f"k{i}", f"val{i}")
        return s.save_slice(f"line-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        sids = list(ex.map(worker, range(20)))
    assert len(set(sids)) == 20
    s = SessionStore(sdir, "shared", ttl_seconds=60)
    assert len(s.list_defs()) == 20
    old = sdir / "expired.sqlite"
    old.write_bytes(b"")
    past = time.time() - 120
    os.utime(old, (past, past))
    assert s.prune_expired() == 1
    assert not old.exists()


def test_session_id_rejects_traversal(tmp_path: Path):
    with pytest.raises(ValueError):
        SessionStore(tmp_path / "sessions", "../evil")


def test_load_config_cli_roots_and_symlink_rejection(tmp_path: Path):
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    root_a = tmp_path / "repo_a"
    root_b = tmp_path / "repo_b"
    root_a.mkdir()
    root_b.mkdir()
    cfg_file = cfg_dir / "config.toml"
    cfg_file.write_text(f'trusted_roots = ["{root_a.as_posix()}"]\n')

    cfg = load_config(
        config_path=cfg_file,
        cli_roots=[root_b, root_a],
        state_dir=tmp_path / "state",
    )
    assert cfg.trusted_roots == (root_b.resolve(), root_a.resolve())
    assert cfg.config_dir == cfg_dir.resolve()
    assert cfg.key_file == cfg_dir.resolve() / "master.key"
    assert cfg.state_dir == (tmp_path / "state").resolve()
    assert cfg.vault_path == (tmp_path / "state").resolve() / "vault.sqlite"
    assert cfg.audit_path == (tmp_path / "state").resolve() / "audit.jsonl"
    assert cfg.session_dir == (tmp_path / "state").resolve() / "sessions"
    assert cfg.session_ttl_seconds == 86400

    # Symlinked config file is rejected.
    cfg_link = cfg_dir / "link.toml"
    cfg_link.symlink_to(cfg_file)
    with pytest.raises(ValueError, match="symlink"):
        load_config(config_path=cfg_link, state_dir=tmp_path / "state")

    # Symlinked key file is rejected.
    real_key = tmp_path / "other.key"
    real_key.write_bytes(b"0" * 32)
    (cfg_dir / "master.key").symlink_to(real_key)
    with pytest.raises(ValueError, match="symlink"):
        load_config(config_path=cfg_file, state_dir=tmp_path / "state")


def test_load_config_defaults_without_implicit_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.chdir(tmp_path)

    cfg = load_config()
    assert cfg.trusted_roots == ()
    assert cfg.strict_all_env_values is False
    assert cfg.safe_raw_cmds == ("echo", "pwd", "which", "uname", "date", "wc")
    assert cfg.config_dir == (fake_home / ".config" / "tokdsl").resolve()
    assert cfg.state_dir == (fake_home / ".local" / "state" / "tokdsl").resolve()


def test_load_config_validates_types(tmp_path: Path):
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text("session_ttl_seconds = true\n")
    with pytest.raises(ValueError, match="session_ttl_seconds"):
        load_config(config_path=cfg_file, state_dir=tmp_path / "state")

    cfg_file.write_text('trusted_roots = "/tmp"\n')
    with pytest.raises(ValueError, match="trusted_roots"):
        load_config(config_path=cfg_file, state_dir=tmp_path / "state")

    with pytest.raises(FileNotFoundError):
        load_config(config_path=tmp_path / "missing.toml", state_dir=tmp_path / "state")


def test_load_config_example_toml_parses(tmp_path: Path):
    example_path = Path(__file__).resolve().parents[1] / "spec" / "config.example.toml"
    cfg = load_config(config_path=example_path, state_dir=tmp_path / "state")
    assert isinstance(cfg.trusted_roots, tuple)
    assert "echo" in cfg.safe_raw_cmds


def test_session_slice_id_rollover_and_ranges(tmp_path: Path):
    assert _index_to_slice_id(0) == "a"
    assert _index_to_slice_id(25) == "z"
    assert _index_to_slice_id(26) == "aa"
    assert _index_to_slice_id(27) == "ab"
    assert _index_to_slice_id(51) == "az"
    assert _index_to_slice_id(52) == "ba"
    assert _index_to_slice_id(701) == "zz"
    assert _index_to_slice_id(702) == "aaa"

    store = SessionStore(tmp_path / "sessions", "sess_ranges")
    store.set_def("x", "1")
    sid1 = store.save_slice("A\nB\nC\n")
    assert sid1 == "a"
    assert store.get_slice(sid1) == "A\nB\nC"
    assert store.get_slice(sid1, 2) == "B\nC"
    assert store.get_slice(sid1, 2, 10) == "B\nC"
    assert store.get_slice(sid1, 5) == ""
    assert store.get_slice("missing") is None
    store.reset_defs()
    assert store.get_slice(sid1, 1, 1) == "A"
    with pytest.raises(ValueError):
        store.get_slice(sid1, 0)
    with pytest.raises(ValueError):
        store.get_slice(sid1, 3, 2)


def test_session_id_rejects_newline_and_symlink(tmp_path: Path):
    sdir = tmp_path / "sessions"
    with pytest.raises(ValueError):
        SessionStore(sdir, "sess_1\n")

    sdir.mkdir(mode=0o700)
    target = tmp_path / "outside.sqlite"
    target.write_bytes(b"")
    (sdir / "sym.sqlite").symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        SessionStore(sdir, "sym")


def test_session_prune_cleans_sidecars_and_skips_active(tmp_path: Path):
    sdir = tmp_path / "sessions"
    store = SessionStore(sdir, "active", ttl_seconds=60)
    store.set_def("k", "v")
    old_time = time.time() - 120

    # Make active look old — prune_expired must still skip self.
    os.utime(sdir / "active.sqlite", (old_time, old_time))

    stale_db = sdir / "stale.sqlite"
    stale_wal = sdir / "stale.sqlite-wal"
    stale_shm = sdir / "stale.sqlite-shm"
    stale_lock = sdir / "stale.lock"
    for p in (stale_db, stale_wal, stale_shm, stale_lock):
        p.write_bytes(b"")
        os.utime(p, (old_time, old_time))

    # Old main DB with a fresh WAL file must not be pruned.
    fresh_wal_db = sdir / "wal_active.sqlite"
    fresh_wal_sidecar = sdir / "wal_active.sqlite-wal"
    fresh_wal_db.write_bytes(b"")
    os.utime(fresh_wal_db, (old_time, old_time))
    fresh_wal_sidecar.write_bytes(b"wal")

    assert store.prune_expired() == 1
    assert (sdir / "active.sqlite").exists()
    assert fresh_wal_db.exists()
    assert fresh_wal_sidecar.exists()
    assert not stale_db.exists()
    assert not stale_wal.exists()
    assert not stale_shm.exists()
    assert not stale_lock.exists()


def test_load_config_rejects_empty_root_and_unknown_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cfg_file = tmp_path / "config.toml"

    for bad_root in ("", "   "):
        cfg_file.write_text(f'trusted_roots = ["{bad_root}"]\n')
        with pytest.raises(ValueError, match="trusted_roots"):
            load_config(config_path=cfg_file, state_dir=tmp_path / "state")

    cfg_file.write_text("trusted_roots = []\n")
    with pytest.raises(ValueError, match="CLI root"):
        load_config(config_path=cfg_file, cli_roots=[Path("   ")], state_dir=tmp_path / "state")

    # Explicit Path(".") via CLI stays allowed (not rejected as empty).
    monkeypatch.chdir(tmp_path)
    cfg = load_config(config_path=cfg_file, cli_roots=[Path(".")], state_dir=tmp_path / "state")
    assert cfg.trusted_roots == (tmp_path.resolve(),)

    cfg_file.write_text("trusted_roots = []\nbogus_option = true\n")
    with pytest.raises(ValueError, match="bogus_option"):
        load_config(config_path=cfg_file, state_dir=tmp_path / "state")


def test_prune_skips_symlink_lock_and_samefile_case_collision(tmp_path: Path):
    sdir = tmp_path / "sessions"
    store = SessionStore(sdir, "Active", ttl_seconds=60)
    store.set_def("k", "v")
    old_time = time.time() - 120
    os.utime(sdir / "Active.sqlite", (old_time, old_time))

    # Hardlink alias shares the same inode as Active.sqlite (and simulates APFS case alias
    # regardless of host filesystem case sensitivity).
    alias_db = sdir / "alias.sqlite"
    os.link(sdir / "Active.sqlite", alias_db)

    # Regular-target symlinked lock file: must NOT fall back to unlocked pruning.
    sym_db = sdir / "sym_target.sqlite"
    sym_db.write_bytes(b"")
    os.utime(sym_db, (old_time, old_time))
    target_file = tmp_path / "real.lock"
    target_file.write_bytes(b"keep")
    (sdir / "sym_target.lock").symlink_to(target_file)

    # Dangling symlinked lock file: must also be skipped, never treated as missing.
    dangling_db = sdir / "sym_dangling.sqlite"
    dangling_db.write_bytes(b"")
    os.utime(dangling_db, (old_time, old_time))
    (sdir / "sym_dangling.lock").symlink_to(tmp_path / "nonexistent.lock")

    assert store.prune_expired() == 0
    assert (sdir / "Active.sqlite").exists()
    assert alias_db.exists()
    assert sym_db.exists()
    assert target_file.exists()
    assert dangling_db.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX fcntl/inode race test")
def test_locked_retries_after_lock_unlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import fcntl

    sdir = tmp_path / "sessions"
    store = SessionStore(sdir, "race")
    real_flock = fcntl.flock
    attempts = 0
    observed_inodes: list[int] = []

    def flaky_flock(fd: int, operation: int) -> None:
        nonlocal attempts
        real_flock(fd, operation)
        if operation == fcntl.LOCK_EX:
            attempts += 1
            observed_inodes.append(os.fstat(fd).st_ino)
            if attempts == 1:
                # Simulate prune_expired() unlinking and another process recreating lock_path.
                store.lock_path.unlink()
                replacement_fd = os.open(
                    store.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
                )
                os.close(replacement_fd)

    monkeypatch.setattr(fcntl, "flock", flaky_flock)
    with store._locked():
        current_ino = os.lstat(store.lock_path).st_ino
        assert attempts == 2
        assert observed_inodes[1] == current_ino
        assert observed_inodes[0] != observed_inodes[1]
