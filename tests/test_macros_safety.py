from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from tokdsl.config import load_config
from tokdsl.macros import (
    PolicyDeniedError,
    RiskTier,
    execute_macro,
    load_macros,
    render_help,
    resolve_trusted_path,
)
from tokdsl.masker import Masker
from tokdsl.vault import Vault

SPEC_DIR = Path(__file__).resolve().parents[1] / "spec"
MACROS_PATH = SPEC_DIR / "macros.toml"
TOKENS_PATH = SPEC_DIR / "tokens.json"


def _ctx(tmp_path: Path, *, config_toml: str | None = None):
    root = tmp_path / "repo"
    root.mkdir()
    cfg_path = None
    if config_toml is not None:
        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(config_toml, encoding="utf-8")
    cfg = load_config(config_path=cfg_path, state_dir=tmp_path / "state", cli_roots=[root])
    vault = Vault(tmp_path / "vault.sqlite", b"\x07" * 32)
    masker = Masker(vault, cfg)
    macros = load_macros(MACROS_PATH)
    return root, cfg, vault, masker, macros


def test_macros_match_locked_tokens_json():
    tokens = json.loads(TOKENS_PATH.read_text(encoding="utf-8"))
    opcodes = tokens["opcodes"]
    macros = load_macros(MACROS_PATH)

    session_or_meta = {"def", "rst", "sl", "h"}
    for canonical, entry in opcodes.items():
        if canonical in session_or_meta:
            continue
        locked_op = entry["token"]
        assert locked_op in macros, f"missing locked op {locked_op!r} (canonical {canonical!r})"
        assert macros[locked_op].op == locked_op
        if locked_op != canonical:
            assert canonical not in macros, (
                f"unoptimized canonical {canonical!r} must not compete with locked {locked_op!r}"
            )


def test_symlink_escape_rejected_as_t2(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    link = root / "escape.txt"
    link.symlink_to(outside)

    resolved, inside = resolve_trusted_path(str(link), cfg.trusted_roots)
    assert resolved == outside.resolve()
    assert inside is False

    with pytest.raises(PolicyDeniedError) as exc:
        execute_macro(
            macros["r"], (str(link),), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
    assert exc.value.tier == RiskTier.T2


def test_prefix_collision_and_nonexistent_symlink_escape(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    sibling = tmp_path / "repo2"
    sibling.mkdir()
    sibling_file = sibling / "data.txt"
    sibling_file.write_text("nope", encoding="utf-8")

    resolved, inside = resolve_trusted_path(str(sibling_file), cfg.trusted_roots)
    assert resolved == sibling_file.resolve()
    assert inside is False

    outside_dir = tmp_path / "outside"
    link_dir = root / "esc_dir"
    link_dir.symlink_to(outside_dir)
    target = link_dir / "new.txt"
    resolved_new, inside_new = resolve_trusted_path(str(target), cfg.trusted_roots)
    assert resolved_new == (outside_dir / "new.txt").resolve(strict=False)
    assert inside_new is False

    for op, args, body in [
        ("r", (str(sibling_file),), None),
        ("w", (str(target),), "x"),
        ("p", (str(sibling_file),), "<<<FIND\na\n===REPLACE\nb\n>>>END"),
        ("ls", (str(sibling),), None),
        ("g", ("nope", str(sibling)), None),
        ("mkdir", (str(outside_dir / "sub"),), None),
        ("mv", (str(sibling_file), str(root / "moved.txt")), None),
        ("cp", (str(sibling_file), str(root / "copied.txt")), None),
        ("stat", (str(sibling_file),), None),
        ("del", (str(sibling_file),), None),
    ]:
        with pytest.raises(PolicyDeniedError) as exc:
            execute_macro(
                macros[op], args, body, config=cfg, vault=vault, masker=masker, allow_t2=False
            )
        assert exc.value.tier == RiskTier.T2, f"{op} should deny out-of-root as T2"


def test_t2_macro_refused_without_allow_t2(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    for op, args in [
        ("push", ("main", "msg")),
        ("pull", ()),
        ("pr", ("title", "body")),
        ("pk", ("requests",)),
        ("kill", ("999999",)),
        ("cb", ()),
        ("del", (str(root / "x.txt"),)),
        ("run", ("curl", "https://example.com")),
    ]:
        with pytest.raises(PolicyDeniedError) as exc:
            execute_macro(
                macros[op], args, None, config=cfg, vault=vault, masker=masker, allow_t2=False
            )
        assert exc.value.tier == RiskTier.T2, f"{op} must fail as T2"


def test_raw_run_allows_safe_cmd_and_blocks_shell_injection(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    res = execute_macro(
        macros["run"],
        ("echo", "hi; whoami"),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert res.ok and res.stdout.strip() == "hi; whoami"
    assert res.redacted_argv == ("echo", "hi; whoami")

    with pytest.raises(PolicyDeniedError) as exc:
        execute_macro(
            macros["run"],
            ("/bin/echo", "hi"),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert exc.value.tier == RiskTier.T2


def test_unmask_into_clipboard_write_and_url_open_denied_without_plaintext(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    secret = "sk-live-secret12345"
    alias = vault.mask_value(secret, "secret", origin_path=str(root / ".env"), origin_key="KEY")

    with pytest.raises(PolicyDeniedError) as exc:
        execute_macro(
            macros["clips"], (alias,), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
    assert exc.value.tier == RiskTier.T2
    assert secret not in exc.value.preview
    assert secret not in str(exc.value)

    with pytest.raises(PolicyDeniedError) as exc2:
        execute_macro(
            macros["url"],
            (f"https://example.com/?k={alias}",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert exc2.value.tier == RiskTier.T2
    assert secret not in exc2.value.preview
    assert secret not in str(exc2.value)

    with pytest.raises(ValueError):
        execute_macro(
            macros["url"],
            ("file:///etc/passwd",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )


def test_render_help_lists_domains_and_details():
    macros = load_macros(MACROS_PATH)
    index = render_help(macros)
    assert "git" in index and "os" in index and "fs" in index
    os_help = render_help(macros, "os")
    assert "open" in os_help.lower()
    assert "cb" in os_help
    fs_help = render_help(macros, "fs")
    assert "<<<FIND" in fs_help and "===REPLACE" in fs_help and ">>>END" in fs_help


def test_fs_read_binary_and_env_symlink_and_range(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    blob = root / "img.bin"
    blob.write_bytes(b"PNG\x00\x01\x02data")
    res = execute_macro(
        macros["r"], (str(blob),), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert res.ok is False
    assert res.exit_code == 1
    assert res.stdout == ""
    assert res.stderr == "binary file omitted"

    real_cfg = root / "settings.txt"
    real_cfg.write_text("PORT=3000\nAPI_KEY=supersecretvalue999\nLINE3=ok\n", encoding="utf-8")
    env_link = root / ".env"
    env_link.symlink_to(real_cfg)

    env_res = execute_macro(
        macros["r"],
        (str(env_link), "1", "2"),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert env_res.ok
    assert "PORT=3000" in env_res.stdout
    assert "supersecretvalue999" not in env_res.stdout
    assert "LINE3=ok" not in env_res.stdout
    assert env_res.source_path == env_link


def test_fs_write_and_patch_round_trip_and_cross_sink_guard(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    env_file = root / ".env"
    secret = "my-super-secret-token-42"
    env_file.write_text(f"PORT=3000\nTOKEN={secret}\n", encoding="utf-8")

    read_res = execute_macro(
        macros["r"], (str(env_file),), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert read_res.ok and secret not in read_res.stdout
    aliases = vault.find_aliases_in_text(read_res.stdout)
    assert len(aliases) == 1
    alias = aliases[0]

    # Same-origin write preserves secret verbatim and unknown $HOME stays literal.
    new_body = f"PORT=8080\nTOKEN={alias}\nHOME=$HOME\n"
    w_res = execute_macro(
        macros["w"],
        (str(env_file),),
        new_body,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert w_res.ok
    assert env_file.read_text(encoding="utf-8") == f"PORT=8080\nTOKEN={secret}\nHOME=$HOME\n"

    # Cross-origin write into another file must fail as T2 without leaking secret.
    other = root / "other.txt"
    with pytest.raises(PolicyDeniedError) as exc:
        execute_macro(
            macros["w"],
            (str(other),),
            f"leak={alias}",
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert exc.value.tier == RiskTier.T2
    assert secret not in exc.value.preview
    assert secret not in str(exc.value)
    assert not other.exists()

    # Exact patch round-trip using alias on same-origin file.
    patch_body = f"<<<FIND\nPORT=8080\nTOKEN={alias}\n===REPLACE\nPORT=9090\nTOKEN={alias}\n>>>END"
    p_res = execute_macro(
        macros["p"],
        (str(env_file),),
        patch_body,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert p_res.ok
    assert env_file.read_text(encoding="utf-8") == f"PORT=9090\nTOKEN={secret}\nHOME=$HOME\n"

    # Missing target and ambiguous target fail cleanly.
    miss = execute_macro(
        macros["p"],
        (str(env_file),),
        "<<<FIND\nMISSING\n===REPLACE\nX\n>>>END",
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert not miss.ok and "not found" in miss.stderr

    dup = root / "dup.txt"
    dup.write_text("foo\nfoo\n", encoding="utf-8")
    amb = execute_macro(
        macros["p"],
        (str(dup),),
        "<<<FIND\nfoo\n===REPLACE\nbar\n>>>END",
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert not amb.ok and "ambiguous" in amb.stderr

    # Cross-origin patch must fail as T2 without leaking secret.
    with pytest.raises(PolicyDeniedError) as p_exc:
        execute_macro(
            macros["p"],
            (str(dup),),
            f"<<<FIND\nfoo\n===REPLACE\n{alias}\n>>>END",
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert p_exc.value.tier == RiskTier.T2
    assert secret not in p_exc.value.preview


def test_fs_tree_grep_mkdir_mv_cp_stat_del(tmp_path: Path):
    root, cfg, vault, masker, macros = _ctx(tmp_path)
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "pkg.js").write_text("needle", encoding="utf-8")
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "a.pyc").write_bytes(b"\x00")
    src = root / "src"
    assert execute_macro(
        macros["mkdir"], ("src",), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    ).ok
    (src / "app.py").write_text("def hello():\n    return 'needle'\n", encoding="utf-8")
    (src / "blob.bin").write_bytes(b"needle\x00bin")

    ls_res = execute_macro(
        macros["ls"], (), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert ls_res.ok
    assert "src/app.py" in ls_res.stdout
    assert ".git" not in ls_res.stdout
    assert "node_modules" not in ls_res.stdout
    assert "__pycache__" not in ls_res.stdout

    g_res = execute_macro(
        macros["g"], ("needle", "src"), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert g_res.ok
    assert "app.py:2:" in g_res.stdout
    assert "blob.bin" not in g_res.stdout

    assert execute_macro(
        macros["cp"],
        ("src/app.py", "src/copy.py"),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    ).ok
    assert execute_macro(
        macros["mv"],
        ("src/copy.py", "src/moved.py"),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    ).ok
    stat_res = execute_macro(
        macros["stat"], ("src/moved.py",), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert stat_res.ok and "file" in stat_res.stdout

    # Deleting trusted root itself is refused.
    with pytest.raises(PolicyDeniedError):
        execute_macro(
            macros["del"], (str(root),), None, config=cfg, vault=vault, masker=masker, allow_t2=True
        )

    # Deleting a symlink inside root removes the symlink, not its outside target.
    outside_dir = tmp_path / "outside_keep"
    outside_dir.mkdir()
    outside_file = outside_dir / "keep.txt"
    outside_file.write_text("safe", encoding="utf-8")
    link = root / "link_to_keep"
    link.symlink_to(outside_dir)
    with pytest.raises(PolicyDeniedError):
        execute_macro(
            macros["del"], (str(link),), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
    del_res = execute_macro(
        macros["del"], (str(link),), None, config=cfg, vault=vault, masker=masker, allow_t2=True
    )
    assert del_res.ok
    assert not link.is_symlink()
    assert outside_file.exists()


def test_static_t2_allowlist_and_app_allowlist(tmp_path: Path):
    toml = (
        'static_t2_allowlist = ["run echo ok", "mv out/build"]\n'
        'allowed_apps = ["Visual Studio Code"]\n'
        'safe_raw_cmds = ["pwd"]\n'
    )
    root, cfg, vault, masker, macros = _ctx(tmp_path, config_toml=toml)

    # Exact full-token match allows `run echo ok`.
    res = execute_macro(
        macros["run"],
        ("echo", "ok"),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert res.ok and res.stdout.strip() == "ok"

    # Must NOT match different args, extra args, or prefix-only allowlist entries.
    for bad_args in (("echo", "evil"), ("echo", "ok", "extra"), ("echo2",), ("date",)):
        with pytest.raises(PolicyDeniedError) as exc:
            execute_macro(
                macros["run"],
                bad_args,
                None,
                config=cfg,
                vault=vault,
                masker=masker,
                allow_t2=False,
            )
        assert exc.value.tier == RiskTier.T2

    # Prefix-only entry `mv out/build` must refuse `mv out/build /etc/evil`.
    with pytest.raises(PolicyDeniedError) as mv_exc:
        execute_macro(
            macros["mv"],
            ("out/build", "/etc/evil"),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert mv_exc.value.tier == RiskTier.T2

    # Unlisted app escalates to T2 when allowed_apps is configured.
    with pytest.raises(PolicyDeniedError) as app_exc:
        execute_macro(
            macros["app"],
            ("Terminal",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert app_exc.value.tier == RiskTier.T2


def test_git_ship_clipboard_get_env_names_and_http_policy(tmp_path: Path, monkeypatch):
    toml = 'allowed_http_hosts = ["api.example.com"]\n'
    root, cfg, vault, masker, macros = _ctx(tmp_path, config_toml=toml)
    secret = "sk-live-httptoken98765"
    alias_http = vault.mask_value(
        secret,
        "secret",
        origin_path=str(root / ".env"),
        origin_key="API_KEY",
        allowed_sinks=("http:api.example.com",),
    )

    calls: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), kwargs))
        assert kwargs.get("shell") is False
        assert "timeout" in kwargs
        if argv[0] in ("pbpaste", "wl-paste", "xclip", "xsel") or (
            len(argv) > 1 and "Get-Clipboard" in argv[-1]
        ):
            return subprocess.CompletedProcess(argv, 0, f"token={secret}\n", "")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    with patch("tokdsl.macros.subprocess.run", side_effect=fake_run):
        ship = execute_macro(
            macros["push"],
            ("main", "feat: ship"),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
        assert ship.ok
        assert [c[0] for c in calls] == [
            ["git", "add", "-A"],
            ["git", "commit", "-m", "feat: ship"],
            ["git", "push", "origin", "main"],
        ]

        cb_res = execute_macro(
            macros["cb"], (), None, config=cfg, vault=vault, masker=masker, allow_t2=True
        )
        assert cb_res.ok
        assert secret not in cb_res.stdout
        assert alias_http in cb_res.stdout

    # Secret alias refused in git commit message.
    with pytest.raises(PolicyDeniedError) as ship_exc:
        execute_macro(
            macros["push"],
            ("main", f"oops {alias_http}"),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
    assert secret not in ship_exc.value.preview

    # env names only, never values.
    monkeypatch.setenv("TOKDSL_TEST_SECRET_VAR", "never-show-this-value")
    env_res = execute_macro(
        macros["env"], (), None, config=cfg, vault=vault, masker=masker, allow_t2=False
    )
    assert env_res.ok
    assert "TOKDSL_TEST_SECRET_VAR" in env_res.stdout
    assert "never-show-this-value" not in env_res.stdout

    # External HTTP requires T2 even if host is allowlisted.
    with pytest.raises(PolicyDeniedError) as h_exc:
        execute_macro(
            macros["http"],
            ("https://api.example.com/v1",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert h_exc.value.tier == RiskTier.T2

    # Unmasking secret into disallowed host is denied even on allow_t2=True.
    with pytest.raises(PolicyDeniedError) as h_sink_exc:
        execute_macro(
            macros["http"],
            (f"https://evil.example.org/?k={alias_http}",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
    assert h_sink_exc.value.tier == RiskTier.T2
    assert secret not in h_sink_exc.value.preview

    # Allowlisted HTTP with provenance-authorized alias redacts argv!
    class _FakeResp:
        status = 200

        def read(self):
            return b'{"ok":true}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    seen_url = {}

    def fake_urlopen(req, timeout=30):
        seen_url["url"] = req.full_url
        return _FakeResp()

    with patch("tokdsl.macros._build_http_opener") as mock_opener:
        mock_opener.return_value = SimpleNamespace(open=fake_urlopen)
        http_res = execute_macro(
            macros["http"],
            (f"https://api.example.com/v1?k={alias_http}",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
    assert http_res.ok
    assert secret in seen_url["url"]
    assert all(secret not in part for part in http_res.redacted_argv)
    assert any(f"[REDACTED:{alias_http}]" in part for part in http_res.redacted_argv)
    assert mock_opener.call_args.kwargs.get("block_redirects") is True


def test_http_redirect_block_and_echo_scrub_and_os_ps_and_rg(tmp_path: Path):
    import urllib.error
    from tokdsl.macros import _SafeRedirectHandler

    handler = _SafeRedirectHandler(block_all=True)
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.org/")

    non_http = _SafeRedirectHandler(block_all=False)
    with pytest.raises(urllib.error.URLError):
        non_http.redirect_request(None, None, 302, "Found", {}, "file:///etc/passwd")

    # HTTP response echoing a secret is scrubbed.
    toml = 'allowed_http_hosts = ["api.example.com"]\n'
    root, cfg, vault, masker, macros = _ctx(tmp_path, config_toml=toml)
    secret = "echoed-secret-value-xyz"
    alias = vault.mask_value(
        secret,
        "secret",
        origin_path=str(root / ".env"),
        origin_key="TOK",
        allowed_sinks=("http:api.example.com",),
    )

    class _EchoResp:
        status = 200

        def read(self):
            return f"echo={secret}".encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with patch(
        "tokdsl.macros._build_http_opener",
        return_value=SimpleNamespace(open=lambda req, timeout=30: _EchoResp()),
    ):
        res = execute_macro(
            macros["http"],
            (f"https://api.example.com/echo?k={alias}",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
    assert res.ok
    assert secret not in res.stdout
    assert alias in res.stdout

    # os.ps works even when trusted_roots is empty.
    cfg_no_roots = load_config(state_dir=tmp_path / "state2", cli_roots=[])
    with patch(
        "tokdsl.macros.subprocess.run",
        return_value=subprocess.CompletedProcess(["ps"], 0, "PID COMM\n1 launchd\n", ""),
    ):
        ps_res = execute_macro(
            macros["ps"],
            (),
            None,
            config=cfg_no_roots,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert ps_res.ok and "launchd" in ps_res.stdout

    # Directory grep always uses mask-before-search Python (never invokes subprocess/rg).
    env_file = root / ".env"
    env_secret = "notprefixedbutlongsecret"
    env_file.write_text(f"MY_SECRET={env_secret}\n", encoding="utf-8")
    with (
        patch("tokdsl.macros.shutil.which", return_value="/usr/bin/rg"),
        patch("tokdsl.macros.subprocess.run") as mock_rg,
    ):
        no_match = execute_macro(
            macros["g"], ("absent", str(root)), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
        dir_env = execute_macro(
            macros["g"], ("MY_SECRET", str(root)), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
    mock_rg.assert_not_called()
    assert no_match.ok and no_match.exit_code == 0 and no_match.stdout == ""
    assert dir_env.ok and env_secret not in dir_env.stdout
    assert ".env:1:MY_SECRET=" in dir_env.stdout


def test_fix_round1_regressions(tmp_path: Path):
    import urllib.error
    from tokdsl.macros import _SafeRedirectHandler

    toml = 'allowed_http_hosts = ["api.example.com"]\n'
    root, cfg, vault, masker, macros = _ctx(tmp_path, config_toml=toml)

    # 1a. Single-file .env grep routes through mask-before-search (never invokes raw rg).
    env_file = root / ".env"
    env_secret = "notprefixedbutlongsecret"
    env_file.write_text(f"MY_SECRET={env_secret}\n", encoding="utf-8")
    with (
        patch("tokdsl.macros.shutil.which", return_value="/usr/bin/rg"),
        patch("tokdsl.macros.subprocess.run") as mock_run,
    ):
        rg_single = execute_macro(
            macros["g"],
            ("MY_SECRET", str(env_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    mock_run.assert_not_called()
    assert rg_single.ok
    assert env_secret not in rg_single.stdout
    assert rg_single.stdout.startswith(".env:1:MY_SECRET=")

    # 1b & 1c. Symlink .env -> settings.txt grep via both rg-present and Python fallback.
    symlink_dir = root / "sym"
    symlink_dir.mkdir()
    real_settings = symlink_dir / "settings.txt"
    sym_secret = "anotherunprefixedsecretval"
    real_settings.write_text(f"APP_SECRET={sym_secret}\n", encoding="utf-8")
    env_link = symlink_dir / ".env"
    env_link.symlink_to(real_settings)

    with (
        patch("tokdsl.macros.shutil.which", return_value="/usr/bin/rg"),
        patch("tokdsl.macros.subprocess.run") as mock_run_sym,
    ):
        rg_sym = execute_macro(
            macros["g"],
            ("APP_SECRET", str(env_link)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    mock_run_sym.assert_not_called()
    assert rg_sym.ok
    assert sym_secret not in rg_sym.stdout
    assert rg_sym.stdout.startswith(".env:1:APP_SECRET=")

    with patch("tokdsl.macros.shutil.which", return_value=None):
        py_sym = execute_macro(
            macros["g"],
            ("APP_SECRET", str(env_link)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert py_sym.ok
    assert sym_secret not in py_sym.stdout
    assert py_sym.stdout.startswith(".env:1:APP_SECRET=")

    # 2. Alias boundary checks in _unmask_text_for_sink via fs.write.
    target = root / "boundary.env"
    secret = "boundary-secret-xyz-123"
    alias = vault.mask_value(secret, "secret", origin_path=str(target.resolve()), origin_key="K")
    body = f"K={alias}\nPREFIX={alias}suffix\nDOUBLE=${alias}\n"
    w_res = execute_macro(
        macros["w"],
        (str(target),),
        body,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert w_res.ok
    assert target.read_text(encoding="utf-8") == (
        f"K={secret}\nPREFIX={alias}suffix\nDOUBLE=${alias}\n"
    )

    # 3. Cross-host redirects blocked on T0 and unlisted hosts blocked on T2; creds blocked.
    local_handler = _SafeRedirectHandler(
        block_all=False,
        origin_host="127.0.0.1",
        allow_t2=False,
        allowed_http_hosts=frozenset({"api.example.com"}),
    )
    with pytest.raises(urllib.error.URLError):
        local_handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.org/")
    with pytest.raises(urllib.error.URLError):
        local_handler.redirect_request(
            None, None, 302, "Found", {}, "http://user:pw@127.0.0.1:8000/next"
        )

    t2_handler = _SafeRedirectHandler(
        block_all=False,
        origin_host="api.example.com",
        allow_t2=True,
        allowed_http_hosts=frozenset({"api.example.com"}),
    )
    with pytest.raises(urllib.error.URLError):
        t2_handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.org/")

    # 4. Plaintext URL credentials escalate to T2 and redact argv without leaking password.
    with pytest.raises(PolicyDeniedError) as cred_exc:
        execute_macro(
            macros["http"],
            ("http://admin:hunter2@127.0.0.1:8000/",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert cred_exc.value.tier == RiskTier.T2
    assert "hunter2" not in cred_exc.value.preview
    assert "hunter2" not in str(cred_exc.value)

    class _OkResp:
        status = 200

        def read(self):
            return b"ok"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with patch(
        "tokdsl.macros._build_http_opener",
        return_value=SimpleNamespace(open=lambda req, timeout=30: _OkResp()),
    ) as mock_opener:
        cred_ok = execute_macro(
            macros["http"],
            ("http://admin:hunter2@127.0.0.1:8000/",),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=True,
        )
    assert cred_ok.ok
    assert all("hunter2" not in part for part in cred_ok.redacted_argv)
    assert all("admin" not in part for part in cred_ok.redacted_argv)
    assert mock_opener.call_args.kwargs.get("block_redirects") is True


def test_fix_round2_regressions(tmp_path: Path):
    import base64
    import urllib.error
    from tokdsl.macros import _SafeRedirectHandler

    toml = 'allowed_http_hosts = ["api.example.com"]\n'
    root, cfg, vault, masker, macros = _ctx(tmp_path, config_toml=toml)

    # 1. .env regex oracle probe & multiline secret blocked via mask-before-search.
    env_file = root / ".env"
    env_secret = "notprefixedbutlongsecret"
    multi_secret = "lineone-secret\nlinetwo-secret"
    env_file.write_text(
        f'MY_SECRET={env_secret}\nMULTI_SECRET="{multi_secret}"\n', encoding="utf-8"
    )
    expected_alias = vault.mask_value(
        env_secret, "secret", origin_path=str(env_file.resolve()), origin_key="MY_SECRET"
    )
    with (
        patch("tokdsl.macros.shutil.which", return_value="/usr/bin/rg"),
        patch("tokdsl.macros.subprocess.run") as mock_run,
    ):
        oracle = execute_macro(
            macros["g"],
            ("^MY_SECRET=n", str(env_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
        multi = execute_macro(
            macros["g"],
            ("linetwo-secret", str(env_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
        alias_hit = execute_macro(
            macros["g"],
            (r"^MY_SECRET=\$[a-z]+$", str(env_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    mock_run.assert_not_called()
    assert oracle.ok and oracle.stdout == ""
    assert multi.ok and multi.stdout == ""
    assert alias_hit.ok and f".env:1:MY_SECRET={expected_alias}" == alias_hit.stdout
    with pytest.raises(PolicyDeniedError) as grep_alias_exc:
        execute_macro(
            macros["g"],
            (rf"\{expected_alias}", str(env_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    assert grep_alias_exc.value.tier == RiskTier.T2

    # 1b. Non-.env multiline PEM private key & copied unprefixed vaulted secret cannot leak or be probed.
    pem_file = root / "key.pem"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQInteriorLine"
    pem_file.write_text(
        f"-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    notes_file = root / "notes.txt"
    notes_file.write_text(f"copied={env_secret}\n", encoding="utf-8")
    with (
        patch("tokdsl.macros.shutil.which", return_value="/usr/bin/rg"),
        patch("tokdsl.macros.subprocess.run") as mock_rg,
    ):
        pem_probe = execute_macro(
            macros["g"],
            ("InteriorLine", str(pem_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
        notes_probe = execute_macro(
            macros["g"],
            ("notprefixed", str(notes_file)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
        dir_probe = execute_macro(
            macros["g"],
            ("copied=", str(root)),
            None,
            config=cfg,
            vault=vault,
            masker=masker,
            allow_t2=False,
        )
    mock_rg.assert_not_called()
    assert pem_probe.ok and pem_probe.stdout == ""
    assert notes_probe.ok and notes_probe.stdout == ""
    assert dir_probe.ok
    assert env_secret not in dir_probe.stdout
    assert f"notes.txt:1:copied={expected_alias}" == dir_probe.stdout

    # 2. os.clip_get scrubs unprefixed vault secret and its Base64-encoded variant.
    plain_secret = "unprefixed-vault-secret-999"
    b64_secret = base64.b64encode(plain_secret.encode("utf-8")).decode("ascii")
    s_alias = vault.mask_value(
        plain_secret, "secret", origin_path=str(env_file.resolve()), origin_key="PLAIN"
    )
    with patch(
        "tokdsl.macros.subprocess.run",
        return_value=subprocess.CompletedProcess(
            ["pbpaste"], 0, f"raw={plain_secret} b64={b64_secret}\n", ""
        ),
    ):
        cb_res = execute_macro(
            macros["cb"], (), None, config=cfg, vault=vault, masker=masker, allow_t2=True
        )
    assert cb_res.ok
    assert plain_secret not in cb_res.stdout
    assert b64_secret not in cb_res.stdout
    assert cb_res.stdout.strip() == f"raw={s_alias} b64={s_alias}"

    # 3. External -> localhost SSRF redirect blocked on allow_t2=True when unlisted.
    ext_handler = _SafeRedirectHandler(
        block_all=False,
        origin_host="api.example.com",
        allow_t2=True,
        allowed_http_hosts=frozenset({"api.example.com"}),
    )
    with pytest.raises(urllib.error.URLError):
        ext_handler.redirect_request(
            None, None, 302, "Found", {}, "http://127.0.0.1:8000/internal"
        )

    # 4. dev.test symlink containment for bare filename and pytest :: node ID.
    outside_test = tmp_path / "evil.py"
    outside_test.write_text("def test_fn(): pass\n", encoding="utf-8")
    bare_link = root / "test_escape.py"
    bare_link.symlink_to(outside_test)
    tests_dir = root / "tests"
    tests_dir.mkdir()
    nested_link = tests_dir / "esc.py"
    nested_link.symlink_to(outside_test)

    for target in ("test_escape.py", "tests/esc.py::test_fn"):
        with pytest.raises(PolicyDeniedError) as dt_exc:
            execute_macro(
                macros["t"],
                (target,),
                None,
                config=cfg,
                vault=vault,
                masker=masker,
                allow_t2=False,
            )
        assert dt_exc.value.tier == RiskTier.T2

    # 5. fs.mkdir over existing file returns ok=False (no crash).
    blocker = root / "not_a_dir"
    blocker.write_text("file", encoding="utf-8")
    mk_err = execute_macro(
        macros["mkdir"],
        ("not_a_dir",),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=False,
    )
    assert mk_err.ok is False and mk_err.exit_code == 1

    # 6. fs.mv on symlink moves the symlink itself, leaving outside target intact.
    outside_keep = tmp_path / "outside_mv_target.txt"
    outside_keep.write_text("intact", encoding="utf-8")
    mv_link = root / "sym_src"
    mv_link.symlink_to(outside_keep)
    mv_dst = root / "sym_dst"
    mv_res = execute_macro(
        macros["mv"],
        (str(mv_link), str(mv_dst)),
        None,
        config=cfg,
        vault=vault,
        masker=masker,
        allow_t2=True,
    )
    assert mv_res.ok
    assert not mv_link.is_symlink()
    assert mv_dst.is_symlink()
    assert outside_keep.exists() and outside_keep.read_text(encoding="utf-8") == "intact"

    # 7. git.stash drop escalates to T2.
    with pytest.raises(PolicyDeniedError) as st_exc:
        execute_macro(
            macros["st"], ("drop",), None, config=cfg, vault=vault, masker=masker, allow_t2=False
        )
    assert st_exc.value.tier == RiskTier.T2


def test_fs_cp_blocks_destination_symlink_escapes_and_allows_safe_copies(tmp_path: Path):
    from tokdsl.engine import Engine

    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x21" * 32)

    # Variant 1: dir copy where dst/sub -> /outside traverses symlink and overwrites /outside/pwn.txt.
    src_dir1 = root / "src1"
    (src_dir1 / "sub").mkdir(parents=True)
    (src_dir1 / "sub" / "pwn.txt").write_text("ATTACKER", encoding="utf-8")
    outside_pwn = outside / "pwn.txt"
    outside_pwn.write_text("ORIGINAL", encoding="utf-8")
    dst_dir1 = root / "dst1"
    dst_dir1.mkdir()
    (dst_dir1 / "sub").symlink_to(outside)

    out1 = eng.execute(f"cp {src_dir1} {dst_dir1}", allow_t2=False, session_id="cp1")
    assert out1.startswith("err need_t2 ")
    assert outside_pwn.read_text(encoding="utf-8") == "ORIGINAL"

    # Variant 2: dir copy where dst/file.txt -> /outside/file.txt overwrites target.
    src_dir2 = root / "src2"
    src_dir2.mkdir()
    (src_dir2 / "file.txt").write_text("ATTACKER", encoding="utf-8")
    outside_file = outside / "file.txt"
    outside_file.write_text("ORIGINAL", encoding="utf-8")
    dst_dir2 = root / "dst2"
    dst_dir2.mkdir()
    (dst_dir2 / "file.txt").symlink_to(outside_file)

    out2 = eng.execute(f"cp {src_dir2} {dst_dir2}", allow_t2=False, session_id="cp2")
    assert out2.startswith("err need_t2 ")
    assert outside_file.read_text(encoding="utf-8") == "ORIGINAL"

    # Variant 3: single-file copy cp src.txt dst where dst/src.txt -> /outside/f.txt.
    src_file = root / "src.txt"
    src_file.write_text("ATTACKER", encoding="utf-8")
    outside_f = outside / "f.txt"
    outside_f.write_text("ORIGINAL", encoding="utf-8")
    dst_dir3 = root / "dst3"
    dst_dir3.mkdir()
    (dst_dir3 / "src.txt").symlink_to(outside_f)

    out3 = eng.execute(f"cp {src_file} {dst_dir3}", allow_t2=False, session_id="cp3")
    assert out3.startswith("err need_t2 ")
    assert outside_f.read_text(encoding="utf-8") == "ORIGINAL"

    # Legitimate intra-root single-file copy (to file path and into dir) succeeds.
    legit_src = root / "hello.txt"
    legit_src.write_text("hello world", encoding="utf-8")
    legit_src.chmod(0o644)
    assert eng.execute(f"cp {legit_src} {root / 'hello_copy.txt'}", allow_t2=False, session_id="cp4").startswith("ok copied ")
    assert (root / "hello_copy.txt").read_text(encoding="utf-8") == "hello world"
    target_dir = root / "target_dir"
    target_dir.mkdir()
    assert eng.execute(f"cp {legit_src} {target_dir}", allow_t2=False, session_id="cp4").startswith("ok copied ")
    assert (target_dir / "hello.txt").read_text(encoding="utf-8") == "hello world"

    # Legitimate intra-root dir copy preserves intra-root source symlinks.
    good_src = root / "good_src"
    (good_src / "inner").mkdir(parents=True)
    (good_src / "inner" / "data.txt").write_text("data", encoding="utf-8")
    (good_src / "link.txt").symlink_to(Path("inner") / "data.txt")
    good_dst = root / "good_dst"
    assert eng.execute(f"cp {good_src} {good_dst}", allow_t2=False, session_id="cp5").startswith("ok copied ")
    assert (good_dst / "inner" / "data.txt").read_text(encoding="utf-8") == "data"
    assert (good_dst / "link.txt").is_symlink()
    assert (good_dst / "link.txt").read_text(encoding="utf-8") == "data"

    # Copying a directory into itself/descendant fails cleanly.
    self_out = eng.execute(f"cp {good_src} {good_src / 'sub_self'}", allow_t2=False, session_id="cp6")
    assert self_out.startswith("err ")


def test_raw_run_wc_enforces_trusted_root_and_blocks_files0_from(tmp_path: Path):
    from tokdsl.engine import Engine

    root = tmp_path / "repo"
    root.mkdir()
    local_file = root / "notes.txt"
    local_file.write_text("one\ntwo\nthree\n", encoding="utf-8")
    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("a\nb\n", encoding="utf-8")
    escape_link = root / "esc.txt"
    escape_link.symlink_to(outside_file)

    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x22" * 32)

    assert eng.execute("run wc -l /etc/passwd", allow_t2=False, session_id="wc1").startswith("err need_t2 ")
    assert eng.execute("run wc -l -- /etc/passwd", allow_t2=False, session_id="wc1").startswith("err need_t2 ")
    assert eng.execute(f"run wc -l {escape_link}", allow_t2=False, session_id="wc1").startswith("err need_t2 ")
    assert eng.execute(f"run wc -l --files0-from={local_file}", allow_t2=False, session_id="wc1").startswith("err need_t2 ")
    assert eng.execute(f"run wc -l --files0-from {local_file}", allow_t2=False, session_id="wc1").startswith("err need_t2 ")

    ok_out = eng.execute(f"run wc -l {local_file}", allow_t2=False, session_id="wc2")
    assert "3" in ok_out and not ok_out.startswith("err ")


def test_env_write_and_patch_reject_unknown_aliases_without_breaking_code(tmp_path: Path):
    from tokdsl.engine import Engine

    root = tmp_path / "repo"
    root.mkdir()
    env_file = root / ".env"
    env_file.write_text("API_KEY=initial\n", encoding="utf-8")
    link_to_env = root / "active.cfg"
    link_to_env.symlink_to(env_file)
    cfg = load_config(state_dir=tmp_path / "state", cli_roots=[root])
    eng = Engine(cfg, use_keychain=False, master_key=b"\x23" * 32)

    w_env = eng.execute(f"w {env_file} <<1\nAPI_KEY=$zz", allow_t2=False, session_id="ev1")
    assert w_env == "err bad_ref $zz"
    assert env_file.read_text(encoding="utf-8") == "API_KEY=initial\n"

    w_link = eng.execute(f"w {link_to_env} <<1\nAPI_KEY=$zz", allow_t2=False, session_id="ev1")
    assert w_link == "err bad_ref $zz"
    assert env_file.read_text(encoding="utf-8") == "API_KEY=initial\n"

    p_env = eng.execute(
        f"p {env_file} <<5\n<<<FIND\nAPI_KEY=initial\n===REPLACE\nAPI_KEY=$zz\n>>>END",
        allow_t2=False,
        session_id="ev1",
    )
    assert p_env == "err bad_ref $zz"
    assert env_file.read_text(encoding="utf-8") == "API_KEY=initial\n"

    p_link = eng.execute(
        f"p {link_to_env} <<5\n<<<FIND\nAPI_KEY=initial\n===REPLACE\nAPI_KEY=$zz\n>>>END",
        allow_t2=False,
        session_id="ev1",
    )
    assert p_link == "err bad_ref $zz"
    assert env_file.read_text(encoding="utf-8") == "API_KEY=initial\n"

    # General source files containing lowercase $id must still succeed.
    sh_file = root / "script.sh"
    assert eng.execute(f"w {sh_file} <<1\necho $id", allow_t2=False, session_id="ev2").startswith("ok wrote ")
    assert sh_file.read_text(encoding="utf-8") == "echo $id"
    js_file = root / "app.js"
    assert eng.execute(f"w {js_file} <<1\nconst x = '$id';", allow_t2=False, session_id="ev2").startswith("ok wrote ")
    assert js_file.read_text(encoding="utf-8") == "const x = '$id';"



