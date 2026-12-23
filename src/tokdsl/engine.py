"""Central DSL execution engine connecting parser, session, vault, masker, macros, compressors, and audit."""

from __future__ import annotations

import difflib
import hashlib
import re
import subprocess
from pathlib import Path

import tiktoken

from tokdsl.audit import AuditLogger, _ensure_private_dir
from tokdsl.compactor import compact_context
from tokdsl.compressors import compress_output
from tokdsl.config import Config
from tokdsl.macros import (
    MacroSpec,
    PolicyDeniedError,
    execute_macro,
    load_macros,
    render_help,
)
from tokdsl.masker import Masker
from tokdsl.parser import Directive, ParseError, expand_defs, parse_script
from tokdsl.resources import resource_path
from tokdsl.session import SessionStore, prune_expired_sessions
from tokdsl.skeleton import extract_skeleton
from tokdsl.vault import UnknownAliasError, Vault, load_or_create_master_key

_READ_CACHE_MIN_CHARS = 160

_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r")
_DEFAULT_MACROS_PATH = resource_path("macros.toml")
_DEFAULT_WRAP_TIMEOUT = 30
_BAD_OP_HINTS: dict[str, str] = {
    "fs": "no prefix; use r/w/p/g/ls/del",
    "fs:": "no prefix; use r/w/p/g/ls/del",
    "git": "no prefix; use gs/gd/log/br/gc/push",
    "git:": "no prefix; use gs/gd/log/br/gc/push",
    "dev": "no prefix; use t/b/lint",
    "dev:": "no prefix; use t/b/lint",
    "gh": "no prefix; use prs/pr",
    "gh:": "no prefix; use prs/pr",
    "os": "no prefix; use app/url/cb/clips/rv/ps/port/kill",
    "os:": "no prefix; use app/url/cb/clips/rv/ps/port/kill",
    "net": "no prefix; use http",
    "net:": "no prefix; use http",
    "raw": "no prefix; use run <cmd>",
    "raw:": "no prefix; use run <cmd>",
    "status": "use gs",
    "diff": "use gd",
    "cat": "use r <path>",
    "grep": "use g <pat> [path]",
    "pytest": "use t [path]",
    "python": "use t [path] for tests",
    "python3": "use t [path] for tests",
    "sed": "use r <path> [start] [end]",
    "npm": "use b/t/lint/pk",
    "head": "use r <path> 1 <n>",
    "tail": "use r <path>",
    "x": "omit x; pass op directly",
    "x2": "omit x2; pass op directly",
}


def _bad_op_hint(op: str) -> str | None:
    if op.startswith("!"):
        return "omit !; use tokdsl op"
    hint = _BAD_OP_HINTS.get(op)
    if hint is not None:
        return hint
    if "." in op:
        prefix = op.split(".", 1)[0]
        if prefix in _BAD_OP_HINTS:
            return _BAD_OP_HINTS[prefix]
    return None
# Unknown-alias rejection is kept narrow here because source files (.sh, .js, .php)
# and commit/PR/regex text legitimately contain tokens like $id/$el/$vm/$tx;
# fs.write/fs.patch enforce strict rejection specifically for .env targets in macros.py.
_CHECK_UNKNOWN_ALIAS_MACRO_IDS: frozenset[str] = frozenset(
    {
        "os.clip_set",
        "os.url_open",
        "os.app_open",
        "net.http",
    }
)


def _combine_streams(stdout: str, stderr: str) -> str:
    if stdout and stderr:
        sep = "" if stdout.endswith("\n") else "\n"
        return f"{stdout}{sep}{stderr}"
    return stdout or stderr


def _parse_pos_int(raw: str, label: str) -> int:
    if not raw or not raw.isdigit():
        raise ValueError(f"{label} must be a positive integer")
    val = int(raw)
    if val < 1:
        raise ValueError(f"{label} must be >= 1")
    return val


def _split_lines_strict(text: str) -> list[str]:
    if not text:
        return []
    lines = _LINE_BREAK_RE.split(text)
    if text.endswith(("\r\n", "\n", "\r")):
        lines.pop()
    return lines


def _join_outputs(outputs: list[str]) -> str:
    if not outputs:
        return ""
    if len(outputs) == 1:
        return outputs[0]
    acc = outputs[0]
    for part in outputs[1:]:
        if not part:
            continue
        if not acc:
            acc = part
        elif acc.endswith("\n"):
            acc += part
        else:
            acc += "\n" + part
    return acc


class Engine:
    """Orchestrate parsing, session state, privacy masking, macro execution, compression, and auditing."""

    def __init__(
        self,
        config: Config,
        *,
        macros_path: Path | None = None,
        use_keychain: bool = True,
        master_key: bytes | None = None,
    ) -> None:
        self.config = config
        default_cfg_dir = (Path.home() / ".config" / "tokdsl").resolve(strict=False)
        is_dedicated_cfg = (
            config.config_dir.name == "tokdsl" or config.config_dir == default_cfg_dir
        )
        _ensure_private_dir(config.config_dir, "Config", chmod_existing=is_dedicated_cfg)
        _ensure_private_dir(config.state_dir, "State", chmod_existing=True)

        if master_key is not None:
            key = master_key
        else:
            key = load_or_create_master_key(config.key_file, use_keychain=use_keychain)

        self.vault = Vault(config.vault_path, key)
        self.masker = Masker(self.vault, config)
        resolved_macros_path = Path(macros_path) if macros_path is not None else _DEFAULT_MACROS_PATH
        self.macros = load_macros(resolved_macros_path)
        self.audit = AuditLogger(config.audit_path)
        self._encoder = tiktoken.get_encoding("o200k_base")

        if config.session_dir.exists() or config.session_dir.is_symlink():
            prune_expired_sessions(config.session_dir, config.session_ttl_seconds)

    def _count_tokens(self, text: str) -> int:
        if not text:
            return 0
        return len(self._encoder.encode(text, disallowed_special=()))

    def _scrub_argv(self, argv: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(self.masker.scrub_output(part) for part in argv)

    def _find_unknown_alias(self, texts: tuple[str, ...]) -> str | None:
        for text in texts:
            for tok in self.vault.find_aliases_in_text(text):
                if not self.vault.has_alias(tok):
                    return tok
        return None

    def _audit_entry(
        self,
        *,
        session_id: str,
        tool: str,
        op: str,
        redacted_argv: tuple[str, ...],
        tier: str,
        exit_code: int,
        raw_text: str,
        out_text: str,
    ) -> None:
        self.audit.log(
            session_id=session_id,
            tool=tool,
            op=self.masker.scrub_output(op),
            redacted_argv=self._scrub_argv(redacted_argv),
            tier=tier,
            exit_code=exit_code,
            raw_tokens=self._count_tokens(raw_text),
            compressed_tokens=self._count_tokens(out_text),
        )

    def _execute_meta(
        self,
        directive: Directive,
        args: tuple[str, ...],
        session: SessionStore,
        *,
        session_id: str,
        tool_name: str,
    ) -> str | None:
        op = directive.op
        if op == "def":
            if directive.body is not None or len(args) != 2:
                out = f"err bad_line:{directive.line_no} def requires <alias> <value>"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            alias, value = args
            if not alias:
                out = f"err bad_line:{directive.line_no} empty def alias"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            session.set_def(alias, value)
            out = f"ok def {self.masker.scrub_output(alias)}"
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=op,
                redacted_argv=(alias, value),
                tier="T0",
                exit_code=0,
                raw_text=out,
                out_text=out,
            )
            return out

        if op == "rst":
            if directive.body is not None or args:
                out = f"err bad_line:{directive.line_no} rst takes no arguments"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            session.reset_defs()
            out = "ok rst"
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=op,
                redacted_argv=(),
                tier="T0",
                exit_code=0,
                raw_text=out,
                out_text=out,
            )
            return out

        if op == "sl":
            if directive.body is not None or len(args) not in (1, 2, 3):
                out = f"err bad_line:{directive.line_no} sl requires <id> [start] [end]"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            slice_id = args[0]
            try:
                start = _parse_pos_int(args[1], "start") if len(args) >= 2 else 1
                end = _parse_pos_int(args[2], "end") if len(args) == 3 else None
                if end is not None and end < start:
                    raise ValueError("end must be >= start")
            except ValueError as exc:
                out = f"err bad_line:{directive.line_no} {self.masker.scrub_output(str(exc))}"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=args,
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            content = session.get_slice(slice_id)
            if content is None:
                out = f"err bad_ref {self.masker.scrub_output(slice_id)}"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=args,
                    tier="T0",
                    exit_code=1,
                    raw_text=out,
                    out_text=out,
                )
                return out
            scrubbed_full = self.masker.scrub_output(content)
            scrubbed = "\n".join(_split_lines_strict(scrubbed_full)[start - 1 : end])
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=op,
                redacted_argv=args,
                tier="T0",
                exit_code=0,
                raw_text=scrubbed,
                out_text=scrubbed,
            )
            return scrubbed

        if op == "h":
            if directive.body is not None or len(args) > 1:
                out = f"err bad_line:{directive.line_no} h accepts at most 1 domain"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out
            topic = args[0] if args else None
            out = self.masker.scrub_output(self.help(topic))
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=op,
                redacted_argv=args,
                tier="T0",
                exit_code=0,
                raw_text=out,
                out_text=out,
            )
            return out

        return None

    def _execute_macro_directive(
        self,
        spec: MacroSpec,
        directive: Directive,
        args: tuple[str, ...],
        session: SessionStore,
        *,
        allow_t2: bool,
        session_id: str,
        tool_name: str,
    ) -> str:
        if spec.id in _CHECK_UNKNOWN_ALIAS_MACRO_IDS:
            texts = (*args, directive.body) if directive.body is not None else args
            unknown_alias = self._find_unknown_alias(texts)
            if unknown_alias is not None:
                out = f"err bad_ref {unknown_alias}"
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=spec.op,
                    redacted_argv=(spec.op, unknown_alias),
                    tier=spec.risk_tier.value,
                    exit_code=2,
                    raw_text=out,
                    out_text=out,
                )
                return out

        try:
            result = execute_macro(
                spec,
                args,
                directive.body,
                config=self.config,
                vault=self.vault,
                masker=self.masker,
                allow_t2=allow_t2,
            )
        except PolicyDeniedError as exc:
            kind = exc.code
            preview = self.masker.scrub_output(exc.preview or spec.op)
            if kind == "need_t2":
                out = f"err need_t2 (ask user before x2): {preview}"
            else:
                out = f"err {kind} {preview}"
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=spec.op,
                redacted_argv=(preview,),
                tier=exc.tier.value,
                exit_code=126,
                raw_text=out,
                out_text=out,
            )
            return out
        except UnknownAliasError as exc:
            alias = self.masker.scrub_output(str(exc.args[0]) if exc.args else "")
            out = f"err bad_ref {alias}"
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=spec.op,
                redacted_argv=(spec.op,),
                tier=spec.risk_tier.value,
                exit_code=2,
                raw_text=out,
                out_text=out,
            )
            return out
        except ValueError as exc:
            msg = self.masker.scrub_output(str(exc))
            out = f"err bad_line:{directive.line_no} {msg}"
            self._audit_entry(
                session_id=session_id,
                tool=tool_name,
                op=spec.op,
                redacted_argv=(spec.op,),
                tier=spec.risk_tier.value,
                exit_code=2,
                raw_text=out,
                out_text=out,
            )
            return out

        if result.already_masked:
            scrubbed_stdout = result.stdout
            scrubbed_stderr = result.stderr
        else:
            scrubbed_stdout = self.masker.mask_text(
                self.masker.scrub_output(result.stdout), source_path=None
            )
            scrubbed_stderr = self.masker.mask_text(
                self.masker.scrub_output(result.stderr), source_path=None
            )
        raw_combined = _combine_streams(scrubbed_stdout, scrubbed_stderr)
        if result.compressor == "raw" and not result.ok and not scrubbed_stdout and scrubbed_stderr:
            compressed = f"err {result.exit_code} {scrubbed_stderr.strip()}"
        else:
            compressed = compress_output(
                raw_combined,
                result.compressor,
                session=session,
                trusted_roots=self.config.trusted_roots,
                exit_code=result.exit_code,
            )
            if not result.ok and not compressed:
                compressed = f"err {result.exit_code}"

        if spec.id == "fs.read" and result.ok and result.source_path is not None:
            compressed = self._apply_read_cache(
                session=session,
                raw_path=args[0],
                source_path=result.source_path,
                masked_text=compressed,
                is_whole_file=(len(args) == 1),
                force_full=(getattr(directive, "_force_full", False)),
                skeleton_mode=(getattr(directive, "_skeleton", False)),
            )

        self._audit_entry(
            session_id=session_id,
            tool=tool_name,
            op=spec.op,
            redacted_argv=result.redacted_argv,
            tier=result.tier.value,
            exit_code=result.exit_code,
            raw_text=raw_combined,
            out_text=compressed,
        )
        return compressed

    def _apply_read_cache(
        self,
        *,
        session: SessionStore,
        raw_path: str,
        source_path: Path,
        masked_text: str,
        is_whole_file: bool,
        force_full: bool,
        skeleton_mode: bool,
    ) -> str:
        if not is_whole_file:
            return masked_text
        cache_key = str(source_path.resolve())
        digest = hashlib.sha256(masked_text.encode("utf-8")).hexdigest()
        line_count = len(_split_lines_strict(masked_text))
        prev = session.get_read_cache(cache_key)

        if skeleton_mode:
            if prev is not None and prev["sha256"] == digest:
                return f"unchanged {raw_path} ({line_count}L, slice:{prev['slice_id']}; r {raw_path} full)"
            slice_id = session.save_slice(masked_text)
            skel, was_skel = extract_skeleton(masked_text, raw_path)
            session.set_read_cache(
                cache_key,
                digest,
                line_count,
                slice_id,
                masked_text,
                saw_full=(not was_skel),
            )
            if was_skel:
                if prev is not None and isinstance(prev["masked_text"], str):
                    prev_skel, prev_was = extract_skeleton(prev["masked_text"], raw_path)
                    if prev_was:
                        diff_lines = list(
                            difflib.unified_diff(
                                _split_lines_strict(prev_skel),
                                _split_lines_strict(skel),
                                fromfile=f"a/{raw_path}",
                                tofile=f"b/{raw_path}",
                                lineterm="",
                                n=1,
                            )
                        )
                        diff_text = "\n".join(diff_lines)
                        if diff_text and len(diff_text) < int(len(skel) * 0.6):
                            return f"changed {raw_path} (skeleton {prev['line_count']}L->{line_count}L, slice:{slice_id})\n{diff_text}"
                return f"{skel}\n[full {line_count}L -> slice:{slice_id}; r {raw_path} full]"
            return masked_text

        if force_full or len(masked_text) <= _READ_CACHE_MIN_CHARS:
            slice_id = str(prev["slice_id"]) if (prev is not None and prev["sha256"] == digest) else session.save_slice(masked_text)
            session.set_read_cache(cache_key, digest, line_count, slice_id, masked_text, saw_full=True)
            return masked_text

        if prev is not None and prev["sha256"] == digest and prev.get("saw_full", False):
            return f"unchanged {raw_path} ({line_count}L, slice:{prev['slice_id']}; r {raw_path} full)"

        prev_saw_full = bool(prev is not None and prev.get("saw_full", False))
        slice_id = (
            str(prev["slice_id"])
            if (prev is not None and prev["sha256"] == digest)
            else session.save_slice(masked_text)
        )
        session.set_read_cache(cache_key, digest, line_count, slice_id, masked_text, saw_full=True)

        if prev is not None and prev["sha256"] != digest and prev_saw_full and isinstance(prev["masked_text"], str):
            diff_lines = list(
                difflib.unified_diff(
                    _split_lines_strict(prev["masked_text"]),
                    _split_lines_strict(masked_text),
                    fromfile=f"a/{raw_path}",
                    tofile=f"b/{raw_path}",
                    lineterm="",
                    n=1,
                )
            )
            diff_text = "\n".join(diff_lines)
            if diff_text and len(diff_text) < int(len(masked_text) * 0.6):
                return f"changed {raw_path} ({prev['line_count']}L->{line_count}L, slice:{slice_id})\n{diff_text}"

        return masked_text

    def execute(
        self,
        script: str,
        *,
        allow_t2: bool = False,
        session_id: str = "default",
    ) -> str:
        """Parse and execute a multi-line DSL script against a persistent session."""
        tool_name = "x2" if allow_t2 else "x"
        session = SessionStore(
            self.config.session_dir,
            session_id,
            ttl_seconds=self.config.session_ttl_seconds,
        )
        # Always pass session=None so intra-script def/rst take effect immediately
        # and each directive expands exactly once against live session defs.
        items = parse_script(script, session=None)
        outputs: list[str] = []

        for item in items:
            if isinstance(item, ParseError):
                msg = self.masker.scrub_output(item.message)
                out = f"err bad_line:{item.line_no} {msg}"
                outputs.append(out)
                raw_safe = self.masker.scrub_output(item.raw)
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op="parse",
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text=raw_safe,
                    out_text=out,
                )
                continue

            defs = session.list_defs()
            if item.op == "def":
                expanded_args = (
                    (item.args[0], *expand_defs(item.args[1:], defs)) if item.args else ()
                )
            else:
                expanded_args = expand_defs(item.args, defs)

            meta_out = self._execute_meta(
                item,
                expanded_args,
                session,
                session_id=session_id,
                tool_name=tool_name,
            )
            if meta_out is not None:
                outputs.append(meta_out)
                continue

            if item.op == "sk":
                read_spec = self.macros.get("r")
                if read_spec is None or item.body is not None or len(expanded_args) != 1:
                    out = f"err bad_line:{item.line_no} sk requires <path>"
                    outputs.append(out)
                    self._audit_entry(
                        session_id=session_id,
                        tool=tool_name,
                        op="sk",
                        redacted_argv=(),
                        tier="T0",
                        exit_code=2,
                        raw_text=out,
                        out_text=out,
                    )
                    continue
                skel_dir = Directive(item.line_no, "r", expanded_args, None)
                object.__setattr__(skel_dir, "_skeleton", True)
                object.__setattr__(skel_dir, "_force_full", False)
                outputs.append(
                    self._execute_macro_directive(
                        read_spec,
                        skel_dir,
                        expanded_args,
                        session,
                        allow_t2=allow_t2,
                        session_id=session_id,
                        tool_name=tool_name,
                    )
                )
                continue

            if item.op == "r" and len(expanded_args) == 2 and expanded_args[1] == "full":
                read_spec = self.macros.get("r")
                if read_spec is not None:
                    full_dir = Directive(item.line_no, "r", (expanded_args[0],), None)
                    object.__setattr__(full_dir, "_force_full", True)
                    object.__setattr__(full_dir, "_skeleton", False)
                    outputs.append(
                        self._execute_macro_directive(
                            read_spec,
                            full_dir,
                            (expanded_args[0],),
                            session,
                            allow_t2=allow_t2,
                            session_id=session_id,
                            tool_name=tool_name,
                        )
                    )
                    continue

            spec = self.macros.get(item.op)
            if spec is None:
                safe_op = self.masker.scrub_output(item.op)
                hint = _bad_op_hint(safe_op)
                out = f"err bad_op {safe_op} ({hint})" if hint else f"err bad_op {safe_op}"
                outputs.append(out)
                self._audit_entry(
                    session_id=session_id,
                    tool=tool_name,
                    op=safe_op,
                    redacted_argv=(),
                    tier="T0",
                    exit_code=2,
                    raw_text="",
                    out_text=out,
                )
                continue

            outputs.append(
                self._execute_macro_directive(
                    spec,
                    item,
                    expanded_args,
                    session,
                    allow_t2=allow_t2,
                    session_id=session_id,
                    tool_name=tool_name,
                )
            )

        return _join_outputs(outputs)

    def help(self, topic: str | None = None) -> str:
        """Render macro help index or signatures for a specific domain."""
        return render_help(self.macros, topic)

    def wrap_command(
        self,
        argv: list[str],
        *,
        session_id: str = "default",
        compressor: str = "auto",
    ) -> str:
        """Execute a local CLI command with shell=False, scrubbing, compression, and auditing."""
        if not argv or not all(isinstance(part, str) for part in argv):
            raise ValueError("argv must be a non-empty list of strings")
        if any("\x00" in part for part in argv):
            raise ValueError("argv must not contain null bytes")
        compress_output("", compressor)

        session = SessionStore(
            self.config.session_dir,
            session_id,
            ttl_seconds=self.config.session_ttl_seconds,
        )
        cwd = self.config.trusted_roots[0] if self.config.trusted_roots else None
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                cwd=str(cwd) if cwd is not None else None,
                timeout=_DEFAULT_WRAP_TIMEOUT,
            )
            exit_code = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except FileNotFoundError:
            exit_code = 127
            stdout = ""
            stderr = f"command not found: {argv[0]}"
        except subprocess.TimeoutExpired:
            exit_code = 124
            stdout = ""
            stderr = f"command timed out after {_DEFAULT_WRAP_TIMEOUT}s"
        except OSError as exc:
            exit_code = 126
            stdout = ""
            stderr = str(exc.strerror or exc)

        scrubbed_stdout = self.masker.mask_text(
            self.masker.scrub_output(stdout), source_path=None
        )
        scrubbed_stderr = self.masker.mask_text(
            self.masker.scrub_output(stderr), source_path=None
        )
        raw_combined = _combine_streams(scrubbed_stdout, scrubbed_stderr)
        compressed = compress_output(
            raw_combined,
            compressor,
            session=session,
            trusted_roots=self.config.trusted_roots,
            exit_code=exit_code,
        )
        if exit_code != 0 and not compressed:
            compressed = f"err {exit_code}"

        self._audit_entry(
            session_id=session_id,
            tool="wrap",
            op="wrap",
            redacted_argv=tuple(argv),
            tier="T1",
            exit_code=exit_code,
            raw_text=raw_combined,
            out_text=compressed,
        )
        return compressed

    def compact(
        self,
        text: str,
        *,
        session_id: str = "default",
        max_section_lines: int = 40,
        source_path: Path | None = None,
    ) -> str:
        """Mask, scrub, and deterministically compact a long transcript or tool history."""
        session = SessionStore(
            self.config.session_dir,
            session_id,
            ttl_seconds=self.config.session_ttl_seconds,
        )
        # Mask first so newly discovered secrets are vaulted before scrub_output scans encoded copies.
        safe = self.masker.scrub_output(self.masker.mask_text(text, source_path=source_path))
        compacted = compact_context(
            safe,
            session=session,
            trusted_roots=self.config.trusted_roots,
            max_section_lines=max_section_lines,
        )
        self._audit_entry(
            session_id=session_id,
            tool="compact",
            op="compact",
            redacted_argv=(),
            tier="T0",
            exit_code=0,
            raw_text=safe,
            out_text=compacted,
        )
        return compacted

    def mask_stdin(self, text: str, *, source_path: Path | None = None) -> str:
        """Mask secrets in raw stdin text and scrub vaulted/encoded leaks."""
        return self.masker.scrub_output(self.masker.mask_text(text, source_path=source_path))
