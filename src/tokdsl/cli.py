"""Command-line entry point for tokdsl."""

from __future__ import annotations

import argparse
import collections
import contextlib
import importlib
import os
import re
import stat
import sys
from pathlib import Path

from tokdsl._compat import (
    O_BINARY,
    O_NOFOLLOW,
    O_NONBLOCK,
    fchmod_safe,
    is_symlink_loop_error,
)
from tokdsl.config import Config, load_config
from tokdsl.engine import Engine
from tokdsl.mcp_server import serve_stdio
from tokdsl.session import SessionStore

_SESSION_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CLI_VERSION = "0.6.0"


def _use_keychain() -> bool:
    return os.environ.get("TOKDSL_NO_KEYCHAIN") != "1"


def _add_config_args(
    parser: argparse.ArgumentParser,
    *,
    with_roots: bool = False,
    with_session: bool = False,
    default_session: str | None = "default",
) -> None:
    if with_roots:
        parser.add_argument("--root", action="append", default=[], dest="roots", metavar="PATH")
    parser.add_argument("--config", default=None, metavar="PATH")
    if with_session:
        parser.add_argument("--session", default=default_session, metavar="ID")


def _load_cfg(args: argparse.Namespace) -> Config:
    roots = [Path(p) for p in args.roots] if getattr(args, "roots", None) else None
    config_path = Path(args.config) if args.config else None
    return load_config(config_path=config_path, cli_roots=roots)


def _build_engine(args: argparse.Namespace) -> Engine:
    return Engine(_load_cfg(args), use_keychain=_use_keychain())


def _write_line_output(text: str) -> None:
    if not text:
        return
    sys.stdout.write(text if text.endswith("\n") else f"{text}\n")
    sys.stdout.flush()


def _validate_session_id(session_id: str | None, *, allow_none: bool = False) -> None:
    if session_id is None and allow_none:
        return
    if session_id is None or _SESSION_ID_RE.fullmatch(session_id) is None:
        raise ValueError(f"Invalid session_id: {session_id!r}")


def _cmd_mcp(args: argparse.Namespace) -> int:
    _validate_session_id(args.session, allow_none=True)
    with contextlib.redirect_stdout(sys.stderr):
        engine = _build_engine(args)
    serve_stdio(engine, session_id=args.session)
    return 0


def _cmd_exec(args: argparse.Namespace) -> int:
    _validate_session_id(args.session)
    script = sys.stdin.read() if (args.script is None or args.script == "-") else args.script
    engine = _build_engine(args)
    out = engine.execute(script, allow_t2=args.t2, session_id=args.session)
    _write_line_output(out)
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    _validate_session_id(args.session)
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("wrap requires a command after --", file=sys.stderr)
        return 2
    engine = _build_engine(args)
    out = engine.wrap_command(cmd, session_id=args.session, compressor=args.compressor)
    _write_line_output(out)
    return 0


def _cmd_mask(args: argparse.Namespace) -> int:
    text = sys.stdin.read()
    engine = _build_engine(args)
    source = Path(args.source) if args.source else None
    sys.stdout.write(engine.mask_stdin(text, source_path=source))
    sys.stdout.flush()
    return 0


def _cmd_compact(args: argparse.Namespace) -> int:
    _validate_session_id(args.session)
    text = sys.stdin.read()
    engine = _build_engine(args)
    source = Path(args.source) if args.source else None
    compacted = engine.compact(
        text,
        session_id=args.session,
        max_section_lines=args.max_lines,
        source_path=source,
    )
    if args.stats:
        from tokdsl.tokenizer_bench import load_scorers

        scorers = load_scorers(use_hf=False)
        parts: list[str] = []
        for name in ("o200k_base", "ctok_4.7"):
            fn = scorers.get(name)
            if fn is None:
                continue
            r_tok = fn(text)
            c_tok = fn(compacted)
            pct = ((r_tok - c_tok) / r_tok * 100.0) if r_tok > 0 else 0.0
            parts.append(f"{name}: {r_tok} -> {c_tok} ({-pct:+.1f}%)")
        if parts:
            print("compact " + " | ".join(parts), file=sys.stderr)
    _write_line_output(compacted)
    return 0


def _cmd_trim(args: argparse.Namespace) -> int:
    from tokdsl.fluff import trim_assistant_fluff, trim_input

    raw = sys.stdin.read()
    out = raw
    if args.mode in ("in", "both"):
        out = trim_input(out, lang=args.lang)
    if args.mode in ("out", "both"):
        out = trim_assistant_fluff(out, lang=args.lang)
    if args.stats:
        from tokdsl.tokenizer_bench import load_scorers

        scorers = load_scorers(use_hf=False)
        parts: list[str] = []
        for name in ("o200k_base", "ctok_4.7"):
            fn = scorers.get(name)
            if fn is None:
                continue
            r_tok = fn(raw)
            c_tok = fn(out)
            pct = ((r_tok - c_tok) / r_tok * 100.0) if r_tok > 0 else 0.0
            parts.append(f"{name}: {r_tok} -> {c_tok} ({-pct:+.1f}%)")
        if parts:
            print("trim " + " | ".join(parts), file=sys.stderr)
    _write_line_output(out)
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    import json

    from tokdsl.hooks import (
        deny_malformed_hook,
        evaluate_cursor_hook,
        evaluate_pre_tool_use,
        process_post_tool_use,
    )

    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        print(f"s-len hook: invalid JSON payload ignored ({exc})", file=sys.stderr)
        if args.fail_closed and args.phase in ("pre", "cursor-pre"):
            sys.stdout.write(json.dumps(deny_malformed_hook(args.phase)) + "\n")
            sys.stdout.flush()
            return 0
        return 0
    if args.phase == "pre":
        reply = evaluate_pre_tool_use(payload)
    elif args.phase == "cursor-pre":
        reply = evaluate_cursor_hook(payload)
    else:
        engine = _build_engine(args)
        reply = process_post_tool_use(payload, engine)
    if reply is not None:
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


def _load_json_object_safe(path: Path, label: str) -> dict:
    import json

    if path.parent.is_symlink():
        raise PermissionError(f"{label} dir must not be a symlink: {path.parent}")
    if path.is_symlink():
        raise PermissionError(f"{label} file must not be a symlink: {path}")
    if not path.exists():
        return {}
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_BINARY)
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise PermissionError(f"{label} file must not be a symlink: {path}") from exc
        raise
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise PermissionError(f"{label} file must be a regular file: {path}")
        raw_text = fh.read()
    try:
        loaded = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return loaded


def _write_text_atomic_private(path: Path, text: str) -> None:
    import secrets

    if path.parent.is_symlink():
        raise PermissionError(f"Output dir must not be a symlink: {path.parent}")
    if path.is_symlink():
        raise PermissionError(f"Output file must not be a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | O_NOFOLLOW | O_BINARY, 0o600)
    try:
        fchmod_safe(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write creating {tmp_path}")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        if path.is_symlink():
            raise PermissionError(f"Output file must not be a symlink: {path}")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _cmd_init(args: argparse.Namespace) -> int:
    import json

    from tokdsl.hooks import (
        build_antigravity_mcp_config,
        build_claude_settings,
        build_cursor_hooks_config,
        build_cursor_mcp_config,
    )

    root = Path(args.root).expanduser().resolve() if args.root else Path.cwd().resolve()
    if not args.dry_run and not root.is_dir():
        raise FileNotFoundError(f"Root directory does not exist: {root}")
    targets: list[tuple[Path, str, str]] = []

    if args.target == "claude":
        settings_path = (
            Path.home() / ".claude" / "settings.json"
            if args.global_scope
            else root / ".claude" / "settings.json"
        )
        existing = _load_json_object_safe(settings_path, "Claude settings")
        merged = build_claude_settings(existing, root=root, command=args.command)
        targets.append((settings_path, json.dumps(merged, indent=2) + "\n", "claude"))
    elif args.target == "cursor":
        base_dir = Path.home() / ".cursor" if args.global_scope else root / ".cursor"
        mcp_path = base_dir / "mcp.json"
        hooks_path = base_dir / "hooks.json"
        mcp_merged = build_cursor_mcp_config(
            _load_json_object_safe(mcp_path, "Cursor MCP"), root=root, command=args.command
        )
        hooks_merged = build_cursor_hooks_config(
            _load_json_object_safe(hooks_path, "Cursor hooks"), root=root, command=args.command
        )
        targets.append((mcp_path, json.dumps(mcp_merged, indent=2) + "\n", "cursor mcp"))
        targets.append((hooks_path, json.dumps(hooks_merged, indent=2) + "\n", "cursor hooks"))
    elif args.target == "antigravity":
        mcp_path = (
            Path.home() / ".gemini" / "antigravity" / "mcp_config.json"
            if args.global_scope
            else root / ".antigravity" / "mcp.json"
        )
        merged = build_antigravity_mcp_config(
            _load_json_object_safe(mcp_path, "Antigravity MCP"), root=root, command=args.command
        )
        targets.append((mcp_path, json.dumps(merged, indent=2) + "\n", "antigravity"))
    else:
        print(f"unsupported init target: {args.target}", file=sys.stderr)
        return 2

    if args.dry_run:
        if len(targets) == 1:
            sys.stdout.write(targets[0][1])
        else:
            bundle = {str(path): json.loads(content) for path, content, _ in targets}
            sys.stdout.write(json.dumps(bundle, indent=2) + "\n")
        sys.stdout.flush()
        return 0

    if args.target == "antigravity" and args.print_rule:
        from tokdsl.resources import read_resource_text

        sys.stdout.write(
            "# S-len Antigravity Rule (paste into your agent rules)\n"
            "Route repo reads, edits, tests, git, and shell commands through `mcp__s-len__x` "
            "(ask user before `mcp__s-len__x2`). Never read `.env`/keys directly.\n\n"
            + read_resource_text("SKILL.md")
            + "\n"
            + read_resource_text("TERSE.md")
        )
        sys.stdout.flush()
        return 0

    for path, content, label in targets:
        _write_text_atomic_private(path, content)
        print(f"ok init {label} -> {path}")
    return 0


def _cmd_setup(args: argparse.Namespace) -> int:
    import json

    from tokdsl.hooks import (
        build_antigravity_mcp_config,
        build_claude_settings,
        build_cursor_hooks_config,
        build_cursor_mcp_config,
    )
    from tokdsl.onboarding import (
        default_config_path,
        detect_ides,
        ensure_private_config_dir,
        format_setup_summary,
        ide_config_targets,
        render_default_config,
    )

    root = Path(args.root).expanduser().resolve() if args.root else Path.cwd().resolve()
    if not args.dry_run and not root.is_dir():
        raise FileNotFoundError(f"Root directory does not exist: {root}")

    ides = list(dict.fromkeys(args.ides)) if args.ides else detect_ides(root)
    cfg_file = default_config_path()
    cfg_action = "skipped"
    if not args.no_config:
        if cfg_file.exists():
            cfg_action = "exists"
        elif args.dry_run:
            cfg_action = "would-create"
        else:
            if cfg_file.parent.is_symlink() or cfg_file.is_symlink():
                raise PermissionError(f"Config path must not be a symlink: {cfg_file}")
            ensure_private_config_dir(cfg_file)
            _write_text_atomic_private(cfg_file, render_default_config(root))
            cfg_action = "created"

    written: list[dict[str, str]] = []
    for ide in ides:
        paths = ide_config_targets(ide, root=root, global_scope=args.global_scope)
        if ide == "claude":
            merged = build_claude_settings(
                _load_json_object_safe(paths[0], "Claude settings"),
                root=root,
                command=args.command,
            )
            pairs = [(paths[0], json.dumps(merged, indent=2) + "\n", "claude")]
        elif ide == "cursor":
            mcp_m = build_cursor_mcp_config(
                _load_json_object_safe(paths[0], "Cursor MCP"),
                root=root,
                command=args.command,
            )
            hooks_m = build_cursor_hooks_config(
                _load_json_object_safe(paths[1], "Cursor hooks"),
                root=root,
                command=args.command,
            )
            pairs = [
                (paths[0], json.dumps(mcp_m, indent=2) + "\n", "cursor mcp"),
                (paths[1], json.dumps(hooks_m, indent=2) + "\n", "cursor hooks"),
            ]
        else:
            merged = build_antigravity_mcp_config(
                _load_json_object_safe(paths[0], "Antigravity MCP"),
                root=root,
                command=args.command,
            )
            pairs = [(paths[0], json.dumps(merged, indent=2) + "\n", "antigravity")]
        for path, content, label in pairs:
            if not args.dry_run:
                _write_text_atomic_private(path, content)
            written.append({"label": label, "path": str(path)})

    result = {
        "root": str(root),
        "dry_run": bool(args.dry_run),
        "config_path": str(cfg_file),
        "config_action": cfg_action,
        "ides": ides,
        "written": written,
    }
    if args.json:
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    else:
        sys.stdout.write(format_setup_summary(result) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    import json

    from tokdsl.onboarding import format_doctor_text, run_doctor

    root = Path(args.root).expanduser().resolve() if args.root else Path.cwd().resolve()
    cfg_path = Path(args.config).expanduser() if args.config else None
    report = run_doctor(root=root, config_path=cfg_path)
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(format_doctor_text(report) + "\n")
    sys.stdout.flush()
    return 0 if report["healthy"] else 1


def _cmd_stats(args: argparse.Namespace) -> int:
    import json

    from tokdsl.stats import compute_stats_from_audit, format_stats_text

    cfg = _load_cfg(args)
    summary = compute_stats_from_audit(
        cfg.audit_path, since_days=args.since, rate_per_million=args.rate
    )
    if args.json:
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        sys.stdout.write(format_stats_text(summary) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    from tokdsl.stats import (
        compute_stats_from_audit,
        render_dashboard_html,
        serve_dashboard,
    )

    cfg = _load_cfg(args)
    summary = compute_stats_from_audit(
        cfg.audit_path, since_days=args.since, rate_per_million=args.rate
    )
    html_body = render_dashboard_html(summary)
    if args.output:
        out_path = Path(args.output).expanduser()
        _write_text_atomic_private(out_path, html_body)
        print(f"ok ui -> {out_path}")
        return 0
    if not (0 <= args.port <= 65535):
        raise ValueError(f"--port must be between 0 and 65535 (got {args.port})")
    return serve_dashboard(html_body, port=args.port, open_browser=not args.no_open)


def _cmd_audit(args: argparse.Namespace) -> int:
    if args.tail <= 0:
        print("--tail must be a positive integer", file=sys.stderr)
        return 2
    cfg = _load_cfg(args)
    if cfg.audit_path.is_symlink():
        raise PermissionError(f"Audit log must not be a symlink: {cfg.audit_path}")
    if not cfg.audit_path.exists():
        return 0
    try:
        fd = os.open(
            cfg.audit_path,
            os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK,
        )
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise PermissionError(f"Audit log must not be a symlink: {cfg.audit_path}") from exc
        raise
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise PermissionError(f"Audit log must be a regular file: {cfg.audit_path}")
        tail_lines = collections.deque(fh, maxlen=args.tail)
    for line in tail_lines:
        sys.stdout.write(line if line.endswith("\n") else f"{line}\n")
    sys.stdout.flush()
    return 0


def _cmd_reset(args: argparse.Namespace) -> int:
    session_id = args.session
    if _SESSION_ID_RE.fullmatch(session_id) is None:
        raise ValueError(f"Invalid session_id: {session_id!r}")
    cfg = _load_cfg(args)
    if cfg.session_dir.is_symlink():
        raise PermissionError(f"session_dir must not be a symlink: {cfg.session_dir}")
    db_path = cfg.session_dir / f"{session_id}.sqlite"
    if db_path.exists() or db_path.is_symlink():
        SessionStore(cfg.session_dir, session_id, ttl_seconds=cfg.session_ttl_seconds).reset_defs()
    sys.stdout.write(f"ok rst {session_id}\n")
    sys.stdout.flush()
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    try:
        benchmark = importlib.import_module("tokdsl.benchmark")
    except ModuleNotFoundError as exc:
        if exc.name == "tokdsl.benchmark":
            print("tokdsl.benchmark is not yet available", file=sys.stderr)
            return 2
        raise
    entry = getattr(benchmark, "main", None)
    if callable(entry):
        bench_argv: list[str] = []
        if args.json:
            bench_argv.append("--json")
        if args.fixtures is not None:
            bench_argv.append(f"--fixtures={args.fixtures}")
        if args.mcp_prefix is not None:
            bench_argv.append(f"--mcp-prefix={args.mcp_prefix}")
        rc = entry(bench_argv)
        return 0 if rc is None else int(rc)
    print("tokdsl.benchmark has no main() entry point", file=sys.stderr)
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="s-len", description="S-len (Small Language) CLI")
    parser.add_argument("--version", action="version", version=f"%(prog)s {_CLI_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_mcp = sub.add_parser("mcp", help="Run stdio MCP server")
    _add_config_args(p_mcp, with_roots=True, with_session=True, default_session=None)
    p_mcp.set_defaults(func=_cmd_mcp)

    p_exec = sub.add_parser("exec", help="Execute a DSL script or stdin")
    p_exec.add_argument("--t2", action="store_true", help="Allow T2 operations")
    _add_config_args(p_exec, with_roots=True, with_session=True, default_session="default")
    p_exec.add_argument("script", nargs="?", default=None, help="DSL script or '-' for stdin")
    p_exec.set_defaults(func=_cmd_exec)

    p_wrap = sub.add_parser("wrap", help="Run command with scrubbing and compression")
    p_wrap.add_argument("--compressor", default="auto", metavar="NAME")
    _add_config_args(p_wrap, with_roots=True, with_session=True, default_session="default")
    p_wrap.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after --")
    p_wrap.set_defaults(func=_cmd_wrap)

    p_compact = sub.add_parser(
        "compact",
        help="Deterministically compact long transcripts/tool logs read from stdin",
    )
    p_compact.add_argument("--source", default=None, metavar="PATH", help="Source path for .env masking")
    p_compact.add_argument("--max-lines", type=int, default=40, metavar="N")
    p_compact.add_argument("--stats", action="store_true", help="Print token stats to stderr")
    _add_config_args(p_compact, with_roots=True, with_session=True, default_session="default")
    p_compact.set_defaults(func=_cmd_compact)

    p_trim = sub.add_parser(
        "trim",
        help="Strip EN/TR politeness/filler wrappers from stdin without losing meaning",
    )
    p_trim.add_argument("--lang", choices=("auto", "en", "tr"), default="auto")
    p_trim.add_argument("--mode", choices=("in", "out", "both"), default="in")
    p_trim.add_argument("--stats", action="store_true", help="Print token stats to stderr")
    p_trim.set_defaults(func=_cmd_trim)

    p_hook = sub.add_parser("hook", help="Claude Code / Cursor hook handler")
    p_hook.add_argument("phase", choices=("pre", "post", "cursor-pre"))
    p_hook.add_argument(
        "--fail-closed",
        action="store_true",
        help="Deny pre/cursor-pre hook calls on malformed JSON stdin",
    )
    _add_config_args(p_hook, with_roots=True)
    p_hook.set_defaults(func=_cmd_hook)

    p_init = sub.add_parser("init", help="Generate IDE MCP + hybrid hook configuration")
    p_init.add_argument("target", choices=("claude", "cursor", "antigravity"))
    p_init.add_argument("--root", default=None, metavar="PATH")
    p_init.add_argument("--global", dest="global_scope", action="store_true")
    p_init.add_argument("--command", default="s-len", metavar="CMD")
    p_init.add_argument("--dry-run", action="store_true")
    p_init.add_argument(
        "--print-rule",
        action="store_true",
        help="Print ready-to-paste Antigravity agent rule snippet (SKILL.md + TERSE.md)",
    )
    p_init.set_defaults(func=_cmd_init)

    p_setup = sub.add_parser(
        "setup",
        help="One-command setup: create config.toml and wire detected IDEs",
    )
    p_setup.add_argument("--root", default=None, metavar="PATH")
    p_setup.add_argument(
        "--ide",
        action="append",
        choices=("claude", "cursor", "antigravity"),
        default=None,
        dest="ides",
        help="Explicit IDE target (repeat to configure multiple; auto-detects if omitted)",
    )
    p_setup.add_argument("--global", dest="global_scope", action="store_true")
    p_setup.add_argument("--command", default="s-len", metavar="CMD")
    p_setup.add_argument("--no-config", action="store_true", help="Skip creating config.toml")
    p_setup.add_argument("--dry-run", action="store_true")
    p_setup.add_argument("--json", action="store_true")
    p_setup.set_defaults(func=_cmd_setup)

    p_doctor = sub.add_parser(
        "doctor",
        help="Verify Python, CLI, bundled resources, config, key permissions, and IDE wiring",
    )
    p_doctor.add_argument("--root", default=None, metavar="PATH")
    p_doctor.add_argument("--config", default=None, metavar="PATH")
    p_doctor.add_argument("--json", action="store_true")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_stats = sub.add_parser("stats", help="Summarize token savings from audit.jsonl")
    p_stats.add_argument("--since", type=int, default=None, metavar="DAYS")
    p_stats.add_argument("--rate", type=float, default=3.0, metavar="USD_PER_1M")
    p_stats.add_argument("--json", action="store_true", help="Emit JSON summary")
    _add_config_args(p_stats)
    p_stats.set_defaults(func=_cmd_stats)

    p_ui = sub.add_parser("ui", help="Serve or export local HTML token-savings dashboard")
    p_ui.add_argument("--since", type=int, default=None, metavar="DAYS")
    p_ui.add_argument("--rate", type=float, default=3.0, metavar="USD_PER_1M")
    p_ui.add_argument("--port", type=int, default=0, metavar="PORT")
    p_ui.add_argument("--output", default=None, metavar="PATH", help="Write static HTML instead of serving")
    p_ui.add_argument("--no-open", action="store_true", help="Do not launch browser automatically")
    _add_config_args(p_ui)
    p_ui.set_defaults(func=_cmd_ui)

    p_mask = sub.add_parser("mask", help="Mask secrets read from stdin")
    p_mask.add_argument("--source", default=None, metavar="PATH")
    _add_config_args(p_mask, with_roots=True)
    p_mask.set_defaults(func=_cmd_mask)

    p_audit = sub.add_parser("audit", help="Print recent audit log entries")
    p_audit.add_argument("--tail", type=int, default=20, metavar="N")
    _add_config_args(p_audit)
    p_audit.set_defaults(func=_cmd_audit)

    p_reset = sub.add_parser("reset", help="Reset session def bindings")
    _add_config_args(p_reset, with_session=True, default_session="default")
    p_reset.set_defaults(func=_cmd_reset)

    p_bench = sub.add_parser("bench", help="Run offline benchmark suite")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON report")
    p_bench.add_argument("--fixtures", default=None, metavar="PATH", help="Fixtures directory")
    p_bench.add_argument(
        "--mcp-prefix",
        default=None,
        metavar="PREFIX",
        help="Simulated MCP tool-name prefix",
    )
    p_bench.set_defaults(func=_cmd_bench)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested subcommand."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, PermissionError, FileNotFoundError, OSError) as exc:
        print(f"tokdsl: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
