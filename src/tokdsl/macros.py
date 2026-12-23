"""Declarative macro registry, macOS/Linux/Windows OS adapters, and T0/T1/T2 safety gate."""

from __future__ import annotations

import errno
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from tokdsl._compat import (
    O_BINARY,
    O_NOFOLLOW,
    O_NONBLOCK,
    fchmod_safe,
    is_symlink_loop_error,
)
from tokdsl.config import Config
from tokdsl.masker import Masker, is_env_file
from tokdsl.vault import UnknownAliasError, UnmaskDeniedError, Vault

PATCH_FIND_MARKER = "<<<FIND"
PATCH_REPLACE_MARKER = "===REPLACE"
PATCH_END_MARKER = ">>>END"

_BINARY_SNIFF_BYTES = 8192
_TREE_SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"})
_TREE_MAX_DEPTH = 4
_TREE_MAX_ENTRIES = 500
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]+$")
_VALID_RISK_TIERS = frozenset({"T0", "T1", "T2"})
_VALID_ARG_TYPES = frozenset({"str", "path", "int", "port", "pid", "enum", "url"})
_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})


class RiskTier(str, Enum):
    """Risk classification for macro execution."""

    T0 = "T0"
    T1 = "T1"
    T2 = "T2"


class PolicyDeniedError(PermissionError):
    """Raised when macro execution violates T2 gating, root containment, or sink policy."""

    def __init__(
        self,
        tier: RiskTier,
        preview: str,
        reason: str,
        *,
        code: str = "need_t2",
    ) -> None:
        self.tier = tier
        self.preview = preview
        self.reason = reason
        self.code = code
        message = f"{tier.value} denied: {reason}"
        if preview:
            message = f"{message} ({preview})"
        super().__init__(message)


@dataclass(frozen=True)
class MacroSpec:
    """Declarative specification loaded from spec/macros.toml."""

    id: str
    op: str
    domain: str
    summary: str
    args: tuple[dict[str, Any], ...]
    handler: str | None
    argv: tuple[str, ...] | None
    os_adapter: str | None
    risk_tier: RiskTier
    output_compressor: str
    allowed_unmask_sinks: tuple[str, ...]
    core: bool


@dataclass(frozen=True)
class MacroResult:
    """Result returned by executing a macro."""

    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    redacted_argv: tuple[str, ...]
    tier: RiskTier
    compressor: str
    source_path: Path | None = None
    already_masked: bool = False


@dataclass(frozen=True)
class _ExecCtx:
    spec: MacroSpec
    raw_args: tuple[str, ...]
    parsed_args: tuple[Any, ...]
    body: str | None
    config: Config
    vault: Vault
    masker: Masker
    allow_t2: bool
    timeout: int


def _validate_macro_table(raw: dict[str, Any], index: int) -> tuple[MacroSpec, tuple[str, ...]]:
    if not isinstance(raw, dict):
        raise ValueError(f"macro[{index}] must be a TOML table")
    for key in ("id", "op", "domain", "summary", "risk_tier", "output_compressor"):
        val = raw.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"macro[{index}].{key} must be a non-empty string")
    core = raw.get("core")
    if not isinstance(core, bool):
        raise ValueError(f"macro[{index}].core must be a boolean")
    tier_raw = raw["risk_tier"]
    if tier_raw not in _VALID_RISK_TIERS:
        raise ValueError(f"macro[{index}].risk_tier must be one of T0, T1, T2")

    handler = raw.get("handler")
    if handler is not None and (not isinstance(handler, str) or not handler.strip()):
        raise ValueError(f"macro[{index}].handler must be a non-empty string")

    argv_raw = raw.get("argv")
    argv: tuple[str, ...] | None = None
    if argv_raw is not None:
        if (
            not isinstance(argv_raw, list)
            or not argv_raw
            or not all(isinstance(part, str) for part in argv_raw)
        ):
            raise ValueError(f"macro[{index}].argv must be a non-empty list of strings")
        argv = tuple(argv_raw)

    if handler is None and argv is None:
        raise ValueError(f"macro[{index}] must define either handler or argv")

    os_adapter = raw.get("os_adapter")
    if os_adapter is not None and (not isinstance(os_adapter, str) or not os_adapter.strip()):
        raise ValueError(f"macro[{index}].os_adapter must be a non-empty string")

    args_raw = raw.get("args", [])
    if not isinstance(args_raw, list):
        raise ValueError(f"macro[{index}].args must be a list of tables")
    args_list: list[dict[str, Any]] = []
    seen_optional = False
    for j, arg in enumerate(args_raw):
        if not isinstance(arg, dict):
            raise ValueError(f"macro[{index}].args[{j}] must be a table")
        name = arg.get("name")
        arg_type = arg.get("type")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"macro[{index}].args[{j}].name must be a non-empty string")
        if not isinstance(arg_type, str) or arg_type not in _VALID_ARG_TYPES:
            raise ValueError(f"macro[{index}].args[{j}].type unsupported: {arg_type!r}")
        required = arg.get("required", True)
        if not isinstance(required, bool):
            raise ValueError(f"macro[{index}].args[{j}].required must be a boolean")
        variadic = arg.get("variadic", False)
        if not isinstance(variadic, bool):
            raise ValueError(f"macro[{index}].args[{j}].variadic must be a boolean")
        if variadic and j != len(args_raw) - 1:
            raise ValueError(f"macro[{index}].args[{j}] variadic arg must be last")
        if not required:
            seen_optional = True
        elif seen_optional:
            raise ValueError(f"macro[{index}].args[{j}] required arg cannot follow optional arg")
        if arg_type == "enum":
            choices = arg.get("choices")
            if (
                not isinstance(choices, list)
                or not choices
                or not all(isinstance(c, str) for c in choices)
            ):
                raise ValueError(f"macro[{index}].args[{j}].choices must be a non-empty str list")
        args_list.append(dict(arg))

    sinks_raw = raw.get("allowed_unmask_sinks", [])
    if not isinstance(sinks_raw, list) or not all(isinstance(s, str) for s in sinks_raw):
        raise ValueError(f"macro[{index}].allowed_unmask_sinks must be a list of strings")

    aliases_raw = raw.get("aliases", [])
    if not isinstance(aliases_raw, list) or not all(isinstance(a, str) and a for a in aliases_raw):
        raise ValueError(f"macro[{index}].aliases must be a list of non-empty strings")

    spec = MacroSpec(
        id=raw["id"],
        op=raw["op"],
        domain=raw["domain"],
        summary=raw["summary"],
        args=tuple(args_list),
        handler=handler,
        argv=argv,
        os_adapter=os_adapter,
        risk_tier=RiskTier(tier_raw),
        output_compressor=raw["output_compressor"],
        allowed_unmask_sinks=tuple(sinks_raw),
        core=core,
    )
    return spec, tuple(aliases_raw)


def load_macros(path: Path) -> dict[str, MacroSpec]:
    """Load declarative macro specifications from TOML, keyed by locked op (and aliases)."""
    with Path(path).open("rb") as fh:
        data = tomllib.load(fh)
    raw_macros = data.get("macro")
    if not isinstance(raw_macros, list):
        raise ValueError(f"Expected [[macro]] list in {path}")
    registry: dict[str, MacroSpec] = {}
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_macros):
        spec, aliases = _validate_macro_table(entry, idx)
        if spec.id in seen_ids:
            raise ValueError(f"Duplicate macro id: {spec.id!r}")
        seen_ids.add(spec.id)
        for key in (spec.op, *aliases):
            if key in registry:
                raise ValueError(f"Duplicate macro op/alias {key!r} for {spec.id!r}")
            registry[key] = spec
    return registry


def resolve_trusted_path(raw_path: str, roots: tuple[Path, ...]) -> tuple[Path, bool]:
    """Resolve symlinks (strict=False) and check containment via Path.is_relative_to."""
    resolved = Path(raw_path).expanduser().resolve(strict=False)
    is_inside = any(
        resolved.is_relative_to(Path(root).expanduser().resolve(strict=False)) for root in roots
    )
    return resolved, is_inside


def _resolve_for_macro(raw_path: str, roots: tuple[Path, ...]) -> tuple[Path, Path, bool]:
    if "\x00" in raw_path:
        raise ValueError("path must not contain null bytes")
    expanded = Path(raw_path).expanduser()
    if not expanded.is_absolute() and roots:
        candidate = roots[0] / expanded
    else:
        candidate = expanded
    resolved, is_inside = resolve_trusted_path(str(candidate), roots)
    return candidate, resolved, is_inside


def _format_preview(op: str, args: tuple[str, ...]) -> str:
    return " ".join((op, *args)).strip()


def _is_statically_allowlisted(
    spec: MacroSpec,
    args: tuple[str, ...],
    allowlist: tuple[str, ...],
) -> bool:
    for raw_entry in allowlist:
        try:
            tokens = tuple(shlex.split(raw_entry.strip()))
        except ValueError:
            continue
        if not tokens:
            continue
        if tokens == (spec.op, *args) or tokens == (spec.id, *args):
            return True
    return False


def _require_t2(
    spec: MacroSpec,
    args: tuple[str, ...],
    config: Config,
    allow_t2: bool,
    *,
    preview: str | None = None,
    reason: str,
) -> RiskTier:
    safe_preview = preview if preview is not None else _format_preview(spec.op, args)
    if allow_t2 or _is_statically_allowlisted(spec, args, config.static_t2_allowlist):
        return RiskTier.T2
    raise PolicyDeniedError(RiskTier.T2, safe_preview, reason)


def _trusted_cwd(ctx: _ExecCtx) -> tuple[Path, RiskTier]:
    if ctx.config.trusted_roots:
        return ctx.config.trusted_roots[0], ctx.spec.risk_tier
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        reason="no trusted root configured",
    )
    return Path.cwd(), tier


def _parse_int_arg(value: str, spec: dict[str, Any]) -> int:
    if not value or not (value.isdigit() or (value.startswith("-") and value[1:].isdigit())):
        raise ValueError(f"argument '{spec['name']}' must be an integer")
    num = int(value)
    lo = spec.get("min")
    hi = spec.get("max")
    if lo is not None and num < lo:
        raise ValueError(f"argument '{spec['name']}' must be >= {lo}")
    if hi is not None and num > hi:
        raise ValueError(f"argument '{spec['name']}' must be <= {hi}")
    return num


def _validate_http_url(raw_url: str, name: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"argument '{name}' must be an http or https URL")
    return raw_url


def _validate_typed_args(spec: MacroSpec, raw_args: tuple[str, ...]) -> tuple[Any, ...]:
    parsed: list[Any] = []
    for tok in raw_args:
        if "\x00" in tok:
            raise ValueError("macro argument must not contain null bytes")

    arg_specs = spec.args
    has_variadic = bool(arg_specs and arg_specs[-1].get("variadic", False))
    min_required = sum(1 for a in arg_specs if a.get("required", True))
    if len(raw_args) < min_required:
        raise ValueError(
            f"macro '{spec.op}' requires at least {min_required} arg(s), got {len(raw_args)}"
        )
    if not has_variadic and len(raw_args) > len(arg_specs):
        raise ValueError(
            f"macro '{spec.op}' accepts at most {len(arg_specs)} arg(s), got {len(raw_args)}"
        )

    for idx, arg_spec in enumerate(arg_specs):
        if arg_spec.get("variadic", False):
            for tok in raw_args[idx:]:
                parsed.append(_coerce_arg(tok, arg_spec))
            break
        if idx >= len(raw_args):
            parsed.append(None)
            continue
        parsed.append(_coerce_arg(raw_args[idx], arg_spec))
    return tuple(parsed)


def _coerce_arg(value: str, arg_spec: dict[str, Any]) -> Any:
    arg_type = arg_spec["type"]
    name = arg_spec["name"]
    if arg_type == "path":
        if not value:
            raise ValueError(f"argument '{name}' must be a non-empty path")
        return value
    if arg_type == "str":
        return value
    if arg_type == "int":
        return _parse_int_arg(value, arg_spec)
    if arg_type == "port":
        return _parse_int_arg(value, {**arg_spec, "min": 1, "max": 65535})
    if arg_type == "pid":
        return _parse_int_arg(value, {**arg_spec, "min": 1})
    if arg_type == "enum":
        if value not in arg_spec["choices"]:
            choices = ", ".join(arg_spec["choices"])
            raise ValueError(f"argument '{name}' must be one of: {choices}")
        return value
    if arg_type == "url":
        return _validate_http_url(value, name)
    raise ValueError(f"unsupported arg type: {arg_type!r}")


def _known_aliases_in_text(text: str, vault: Vault) -> list[str]:
    return [tok for tok in vault.find_aliases_in_text(text) if vault.has_alias(tok)]


def _refuse_secret_aliases(
    texts: tuple[str, ...],
    vault: Vault,
    *,
    sink: str,
    preview: str,
) -> None:
    found: list[str] = []
    for text in texts:
        for alias in _known_aliases_in_text(text, vault):
            if alias not in found:
                found.append(alias)
    if found:
        joined = ", ".join(found)
        raise PolicyDeniedError(
            RiskTier.T2,
            preview=f"{preview} [aliases={joined}]",
            reason=f"secret unmasking refused for sink {sink!r}",
            code="sink_denied",
        )


def _assert_sink_allowed(spec: MacroSpec | None, sink: str, preview: str) -> None:
    """Enforce declarative MacroSpec.allowed_unmask_sinks generically."""
    if spec is None:
        return
    allowed = spec.allowed_unmask_sinks
    if not allowed:
        raise PolicyDeniedError(
            RiskTier.T2,
            preview=preview,
            reason=f"macro {spec.op!r} declares no allowed_unmask_sinks for {sink!r}",
            code="sink_denied",
        )
    if sink.startswith("file:") and "file:origin" in allowed:
        return
    if sink.startswith("http:") and "http:host" in allowed:
        return
    if sink in allowed:
        return
    raise PolicyDeniedError(
        RiskTier.T2,
        preview=preview,
        reason=f"sink {sink!r} not in allowed_unmask_sinks for macro {spec.op!r}",
        code="sink_denied",
    )


def _unmask_text_for_sink(
    text: str,
    vault: Vault,
    *,
    sink: str,
    preview: str,
    spec: MacroSpec | None = None,
) -> tuple[str, list[tuple[str, str]]]:
    aliases = _known_aliases_in_text(text, vault)
    if not aliases:
        return text, []
    _assert_sink_allowed(spec, sink, preview)
    resolved_pairs: list[tuple[str, str]] = []
    mapping: dict[str, str] = {}
    for alias in aliases:
        try:
            secret_value = vault.resolve_alias(alias, sink=sink)
        except UnmaskDeniedError as exc:
            meta = f" ({exc.preview})" if exc.preview else ""
            raise PolicyDeniedError(
                RiskTier.T2,
                preview=f"{preview} [alias={alias}]",
                reason=f"cross-sink unmask denied for {alias} at {sink!r}{meta}",
                code="sink_denied",
            ) from exc
        mapping[alias] = secret_value
        resolved_pairs.append((alias, secret_value))

    escaped_prefix = re.escape(vault.alias_prefix)
    alternatives = "|".join(re.escape(a) for a in sorted(mapping, key=len, reverse=True))
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_])(?<!{escaped_prefix})(?:{alternatives})(?![A-Za-z0-9_])"
    )
    unmasked = pattern.sub(lambda m: mapping[m.group(0)], text)
    return unmasked, resolved_pairs


def _redact_argv(argv: tuple[str, ...], resolved_pairs: list[tuple[str, str]]) -> tuple[str, ...]:
    if not resolved_pairs:
        return argv
    ordered = sorted(
        ((val, f"[REDACTED:{alias}]") for alias, val in resolved_pairs if val),
        key=lambda item: len(item[0]),
        reverse=True,
    )
    redacted: list[str] = []
    for part in argv:
        cur = part
        for secret_val, placeholder in ordered:
            cur = cur.replace(secret_val, placeholder)
        redacted.append(cur)
    return tuple(redacted)


def _run_argv(
    argv: list[str],
    *,
    cwd: Path | None,
    timeout: int,
    tier: RiskTier,
    compressor: str,
    stdin_text: str | None = None,
    resolved_pairs: list[tuple[str, str]] | None = None,
    redacted_override: tuple[str, ...] | None = None,
    masker: Masker | None = None,
    extra_env: dict[str, str] | None = None,
) -> MacroResult:
    redacted = (
        redacted_override
        if redacted_override is not None
        else _redact_argv(tuple(argv), resolved_pairs or [])
    )
    run_env = None
    if extra_env:
        run_env = os.environ.copy()
        run_env.update(extra_env)
    try:
        proc = subprocess.run(
            argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=timeout,
            cwd=str(cwd) if cwd is not None else None,
            env=run_env,
        )
    except FileNotFoundError:
        return MacroResult(
            ok=False,
            exit_code=127,
            stdout="",
            stderr=f"command not found: {argv[0]}",
            redacted_argv=redacted,
            tier=tier,
            compressor=compressor,
        )
    except subprocess.TimeoutExpired:
        return MacroResult(
            ok=False,
            exit_code=124,
            stdout="",
            stderr=f"command timed out after {timeout}s",
            redacted_argv=redacted,
            tier=tier,
            compressor=compressor,
        )
    stdout = proc.stdout
    stderr = proc.stderr
    already_masked = False
    if masker is not None:
        stdout = masker.mask_text(masker.scrub_output(stdout), source_path=None)
        stderr = masker.mask_text(masker.scrub_output(stderr), source_path=None)
        already_masked = True
    return MacroResult(
        ok=proc.returncode == 0,
        exit_code=proc.returncode,
        stdout=stdout,
        stderr=stderr,
        redacted_argv=redacted,
        tier=tier,
        compressor=compressor,
        already_masked=already_masked,
    )


def _read_regular_file_bytes(resolved: Path) -> tuple[bytes | None, str | None]:
    """Read a regular file without following a leaf symlink; sniff null bytes in first 8192B."""
    flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY
    try:
        fd = os.open(resolved, flags)
    except FileNotFoundError:
        return None, "file not found"
    except IsADirectoryError:
        return None, "not a regular file"
    except OSError as exc:
        if is_symlink_loop_error(exc):
            return None, "refused symlink race"
        return None, str(exc.strerror or exc)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        head_chunks: list[bytes] = []
        head_len = 0
        while head_len < _BINARY_SNIFF_BYTES:
            chunk = os.read(fd, _BINARY_SNIFF_BYTES - head_len)
            if not chunk:
                break
            head_chunks.append(chunk)
            head_len += len(chunk)
        head = b"".join(head_chunks)
        if b"\x00" in head:
            return None, "binary file omitted"
        chunks = [head]
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), None
    finally:
        os.close(fd)


def _write_no_symlink(resolved: Path, data: bytes, *, create: bool = True) -> None:
    if create:
        resolved.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY
    if create:
        flags |= os.O_CREAT
    fd = os.open(resolved, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(resolved))
        os.ftruncate(fd, 0)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {resolved}")
            written += n
    finally:
        os.close(fd)


def _parse_patch_body(body: str) -> tuple[str, str] | str:
    lines = body.split("\n")
    if len(lines) < 3 or lines[0] != PATCH_FIND_MARKER or lines[-1] != PATCH_END_MARKER:
        return (
            f"invalid patch body: expected {PATCH_FIND_MARKER} / "
            f"{PATCH_REPLACE_MARKER} / {PATCH_END_MARKER}"
        )
    sep_indices = [i for i in range(1, len(lines) - 1) if lines[i] == PATCH_REPLACE_MARKER]
    if len(sep_indices) != 1:
        return f"invalid patch body: expected exactly one {PATCH_REPLACE_MARKER} marker"
    sep = sep_indices[0]
    old = "\n".join(lines[1:sep])
    new = "\n".join(lines[sep + 1 : -1])
    if not old:
        return "invalid patch body: empty FIND block"
    return old, new


def _require_safe_ref(value: str, label: str) -> str:
    if not value or value.startswith("-") or ".." in value or not _SAFE_REF_RE.fullmatch(value):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def _reject_leading_dash(value: str, label: str) -> str:
    if not value or value.startswith("-"):
        raise ValueError(f"invalid {label}: must not start with '-'")
    return value


def _check_os_adapter(spec: MacroSpec) -> None:
    if spec.os_adapter is None:
        return
    if spec.os_adapter in ("macos", "host"):
        if sys.platform == "darwin" or sys.platform.startswith("linux") or sys.platform == "win32":
            return
        raise PolicyDeniedError(
            RiskTier.T2,
            preview=spec.op,
            reason=f"os adapter supports macOS, Linux, and Windows (got {sys.platform!r})",
        )
    if spec.os_adapter == "linux" and sys.platform.startswith("linux"):
        return
    if spec.os_adapter == "windows" and sys.platform == "win32":
        return
    raise PolicyDeniedError(
        RiskTier.T2,
        preview=spec.op,
        reason=f"unsupported os_adapter: {spec.os_adapter!r}",
    )


def _linux_clip_get_argv() -> list[str]:
    if shutil.which("wl-paste"):
        return ["wl-paste", "--no-newline"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--output"]
    return ["xclip", "-selection", "clipboard", "-o"]


def _linux_clip_set_argv() -> list[str]:
    if shutil.which("wl-copy"):
        return ["wl-copy"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard", "-i"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"]
    return ["xclip", "-selection", "clipboard", "-i"]


def _check_fs_path(ctx: _ExecCtx, raw_path: str) -> tuple[Path, Path, RiskTier]:
    candidate, resolved, inside = _resolve_for_macro(raw_path, ctx.config.trusted_roots)
    tier = ctx.spec.risk_tier
    if not inside:
        tier = _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=f"{ctx.spec.op} {raw_path}",
            reason="path outside trusted roots",
        )
    return candidate, resolved, tier


# ---------------------------------------------------------------------------
# fs handlers
# ---------------------------------------------------------------------------


def _handle_fs_read(ctx: _ExecCtx) -> MacroResult:
    raw_path, start, end = ctx.parsed_args
    candidate, resolved, tier = _check_fs_path(ctx, raw_path)
    redacted = (ctx.spec.op, raw_path)
    if start is not None and end is not None and end < start:
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr="invalid line range: end < start",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    data, err = _read_regular_file_bytes(resolved)
    if data is None:
        msg = err or "read failed"
        if msg == "file not found":
            msg = f"file not found: {raw_path}"
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=msg,
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    text = data.decode("utf-8", errors="replace")
    # Mask before slicing so a range cannot expose half of a multi-line secret.
    masked = ctx.masker.mask_text(text, source_path=candidate)
    if start is not None or end is not None:
        lines = masked.splitlines(keepends=True)
        lo = (start - 1) if start is not None else 0
        hi = end if end is not None else len(lines)
        masked = "".join(lines[lo:hi])
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=masked,
        stderr="",
        redacted_argv=redacted,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _check_env_unknown_aliases(
    candidate: Path,
    resolved: Path,
    texts: tuple[str, ...],
    vault: Vault,
) -> None:
    # Scope strict unknown-alias rejection to .env files only; general source files
    # (.sh, .js, .php, etc.) legitimately contain lowercase tokens like $id, $el, $vm, $tx.
    if not (is_env_file(candidate) or is_env_file(resolved)):
        return
    for text in texts:
        for tok in vault.find_aliases_in_text(text):
            if not vault.has_alias(tok):
                raise UnknownAliasError(tok)


def _handle_fs_write(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    candidate, resolved, tier = _check_fs_path(ctx, raw_path)
    redacted = (ctx.spec.op, raw_path)
    if ctx.body is None:
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr="write requires verbatim body",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    _check_env_unknown_aliases(candidate, resolved, (ctx.body,), ctx.vault)
    content, _ = _unmask_text_for_sink(
        ctx.body,
        ctx.vault,
        sink=f"file:{resolved}",
        preview=f"{ctx.spec.op} {raw_path}",
        spec=ctx.spec,
    )
    payload = content.encode("utf-8")
    try:
        _write_no_symlink(resolved, payload)
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"wrote {len(payload)}B {raw_path}",
        stderr="",
        redacted_argv=redacted,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _handle_fs_patch(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    candidate, resolved, tier = _check_fs_path(ctx, raw_path)
    redacted = (ctx.spec.op, raw_path)
    if ctx.body is None:
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr="patch requires body:\np <path>\n<<<FIND\nold\n===REPLACE\nnew\n>>>END",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    parsed_patch = _parse_patch_body(ctx.body)
    if isinstance(parsed_patch, str):
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr=parsed_patch,
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    old_raw, new_raw = parsed_patch
    _check_env_unknown_aliases(candidate, resolved, (old_raw, new_raw), ctx.vault)
    sink = f"file:{resolved}"
    preview = f"{ctx.spec.op} {raw_path}"
    old_text, _ = _unmask_text_for_sink(old_raw, ctx.vault, sink=sink, preview=preview, spec=ctx.spec)
    new_text, _ = _unmask_text_for_sink(new_raw, ctx.vault, sink=sink, preview=preview, spec=ctx.spec)

    data, err = _read_regular_file_bytes(resolved)
    if data is None:
        msg = f"file not found: {raw_path}" if err == "file not found" else (err or "read failed")
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=msg,
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    try:
        current = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr="non-utf8 file omitted",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    count = current.count(old_text)
    if count == 0:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr="patch target not found",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    if count > 1:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=f"patch target ambiguous ({count} matches)",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    updated = current.replace(old_text, new_text, 1).encode("utf-8")
    try:
        _write_no_symlink(resolved, updated, create=False)
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"patched {raw_path}",
        stderr="",
        redacted_argv=redacted,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _handle_fs_tree(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    target = raw_path if raw_path is not None else "."
    candidate, resolved, tier = _check_fs_path(ctx, target)
    redacted = (ctx.spec.op, target)
    if not resolved.exists():
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=f"path not found: {target}",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    if resolved.is_file():
        return MacroResult(
            ok=True,
            exit_code=0,
            stdout=resolved.name,
            stderr="",
            redacted_argv=redacted,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    entries: list[str] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        rel_dir = Path(dirpath).relative_to(resolved)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        dirnames[:] = sorted(d for d in dirnames if d not in _TREE_SKIP_DIRS)
        if depth >= _TREE_MAX_DEPTH:
            dirnames[:] = []
        for name in sorted(dirnames):
            entries.append((rel_dir / name).as_posix() + "/")
            if len(entries) >= _TREE_MAX_ENTRIES:
                truncated = True
                break
        if truncated:
            break
        for name in sorted(filenames):
            entries.append((rel_dir / name).as_posix())
            if len(entries) >= _TREE_MAX_ENTRIES:
                truncated = True
                break
        if truncated:
            break
    if truncated:
        entries.append("... (truncated)")
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout="\n".join(entries),
        stderr="",
        redacted_argv=redacted,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _grep_files_python(
    file_entries: list[tuple[Path, Path, bool]],
    base_dir: Path,
    regex: re.Pattern[str],
    masker: Masker,
) -> list[str]:
    matches: list[str] = []
    for file_candidate, file_resolved, is_explicit_target in file_entries:
        if not is_explicit_target and file_candidate.is_symlink():
            continue
        data, err = _read_regular_file_bytes(file_resolved)
        if data is None or err is not None:
            continue
        # Mask first so .env provenance/smart-mode apply, then scrub any already-vaulted
        # unprefixed secrets copied into non-.env files or templates.
        masked = masker.mask_text(
            data.decode("utf-8", errors="replace"),
            source_path=file_candidate,
        )
        text = masker.scrub_output(masked)
        rel = (
            file_candidate.name
            if is_explicit_target
            else file_resolved.relative_to(base_dir).as_posix()
        )
        for lineno, line in enumerate(text.splitlines(), 1):
            if regex.search(line):
                matches.append(f"{rel}:{lineno}:{line}")
    return matches


def _collect_dir_files(base_dir: Path) -> list[tuple[Path, Path, bool]]:
    entries: list[tuple[Path, Path, bool]] = []
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _TREE_SKIP_DIRS)
        for name in sorted(filenames):
            entry = Path(dirpath) / name
            entries.append((entry, entry, False))
    return entries


def _handle_fs_grep(ctx: _ExecCtx) -> MacroResult:
    pattern, raw_path = ctx.parsed_args
    target = raw_path if raw_path is not None else "."
    candidate, resolved, tier = _check_fs_path(ctx, target)
    _refuse_secret_aliases((pattern,), ctx.vault, sink="fs:grep", preview=f"{ctx.spec.op} <pattern>")

    try:
        regex = re.compile(pattern)
    except re.error as exc:
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr=f"invalid regex: {exc}",
            redacted_argv=(ctx.spec.op, pattern, target),
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    if resolved.is_file():
        file_entries = [(candidate, resolved, True)]
    elif resolved.is_dir():
        file_entries = _collect_dir_files(resolved)
    else:
        file_entries = []
    matches = _grep_files_python(file_entries, resolved, regex, ctx.masker)
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout="\n".join(matches),
        stderr="",
        redacted_argv=(ctx.spec.op, pattern, target),
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _handle_fs_mkdir(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    candidate, resolved, tier = _check_fs_path(ctx, raw_path)
    try:
        resolved.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=(ctx.spec.op, raw_path),
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"mkdir {raw_path}",
        stderr="",
        redacted_argv=(ctx.spec.op, raw_path),
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _handle_fs_mv(ctx: _ExecCtx) -> MacroResult:
    src_raw, dst_raw = ctx.parsed_args
    src_candidate, src_resolved, src_tier = _check_fs_path(ctx, src_raw)
    _, dst_resolved, dst_tier = _check_fs_path(ctx, dst_raw)
    tier = RiskTier.T2 if RiskTier.T2 in (src_tier, dst_tier) else ctx.spec.risk_tier
    move_src = src_candidate if src_candidate.is_symlink() else src_resolved
    try:
        shutil.move(str(move_src), str(dst_resolved))
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=(ctx.spec.op, src_raw, dst_raw),
            tier=tier,
            compressor=ctx.spec.output_compressor,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"moved {src_raw} -> {dst_raw}",
        stderr="",
        redacted_argv=(ctx.spec.op, src_raw, dst_raw),
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _reject_dst_symlink(path: Path, ctx: _ExecCtx, *, preview: str) -> None:
    if not ctx.allow_t2:
        _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=preview,
            reason=f"destination symlink refused: {path}",
        )
    raise OSError(errno.ELOOP, "refused destination symlink", str(path))


def _check_no_dst_symlink_components(candidate: Path, ctx: _ExecCtx, *, preview: str) -> None:
    # Check only components beneath the trusted root so OS-level symlinks (e.g. macOS /var -> /private/var) are allowed.
    for root in ctx.config.trusted_roots:
        root_raw = Path(root).expanduser()
        root_res = root_raw.resolve(strict=False)
        for base in (root_raw, root_res):
            if candidate.is_relative_to(base):
                cur = root_res
                for part in candidate.relative_to(base).parts:
                    if part == ".":
                        continue
                    if part == "..":
                        cur = cur.parent
                        continue
                    cur = cur / part
                    if cur.is_symlink():
                        _reject_dst_symlink(cur, ctx, preview=preview)
                return
    if candidate.is_symlink():
        _reject_dst_symlink(candidate, ctx, preview=preview)


def _check_dst_target(path: Path, ctx: _ExecCtx, *, preview: str) -> None:
    if path.is_symlink():
        _reject_dst_symlink(path, ctx, preview=preview)
    _, inside = resolve_trusted_path(str(path), ctx.config.trusted_roots)
    if not inside:
        _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=preview,
            reason="destination path outside trusted roots",
        )


def _check_symlink_target(dst_link: Path, link_target: str, ctx: _ExecCtx, *, preview: str) -> None:
    effective = Path(link_target) if os.path.isabs(link_target) else (dst_link.parent / link_target)
    _, inside = resolve_trusted_path(str(effective), ctx.config.trusted_roots)
    if not inside:
        _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=preview,
            reason="source symlink target outside trusted roots",
        )


def _mkdir_no_symlink(path: Path, ctx: _ExecCtx, *, preview: str) -> None:
    if path.is_symlink():
        _reject_dst_symlink(path, ctx, preview=preview)
    if path.exists():
        if not path.is_dir():
            raise OSError(errno.ENOTDIR, "destination exists and is not a directory", str(path))
        return
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        if cur.is_symlink():
            _reject_dst_symlink(cur, ctx, preview=preview)
        missing.append(cur)
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    for directory in reversed(missing):
        _check_dst_target(directory, ctx, preview=preview)
        directory.mkdir(exist_ok=True)


def _copy_file_no_symlink(src: Path, dst: Path) -> None:
    read_flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY
    src_fd = os.open(src, read_flags)
    try:
        src_st = os.fstat(src_fd)
        if not stat.S_ISREG(src_st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(src))
        write_flags = os.O_WRONLY | os.O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_BINARY
        dst_fd = os.open(dst, write_flags, 0o600)
        try:
            dst_st = os.fstat(dst_fd)
            if not stat.S_ISREG(dst_st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file", str(dst))
            if (src_st.st_dev, src_st.st_ino) == (dst_st.st_dev, dst_st.st_ino):
                raise OSError(errno.EINVAL, "source and destination are the same file", str(dst))
            os.ftruncate(dst_fd, 0)
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    break
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    n = os.write(dst_fd, view[written:])
                    if n <= 0:
                        raise OSError(f"short write to {dst}")
                    written += n
            fchmod_safe(dst_fd, stat.S_IMODE(src_st.st_mode))
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def _copy_dir_no_symlink(
    src_resolved: Path,
    dst_resolved: Path,
    ctx: _ExecCtx,
    *,
    preview: str,
) -> None:
    if dst_resolved == src_resolved or dst_resolved.is_relative_to(src_resolved):
        raise OSError(errno.EINVAL, "cannot copy directory into itself", str(dst_resolved))
    _check_dst_target(dst_resolved, ctx, preview=preview)
    dirs_to_create: list[Path] = [dst_resolved]
    files_to_copy: list[tuple[Path, Path]] = []
    symlinks_to_create: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(src_resolved, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src_resolved)
        cur_dst = dst_resolved if str(rel_dir) == "." else (dst_resolved / rel_dir)
        if str(rel_dir) != ".":
            _check_dst_target(cur_dst, ctx, preview=preview)
            if cur_dst.exists() and not cur_dst.is_dir():
                raise OSError(errno.ENOTDIR, "destination exists and is not a directory", str(cur_dst))
            dirs_to_create.append(cur_dst)

        next_dirnames: list[str] = []
        for name in sorted(dirnames):
            src_child = Path(dirpath) / name
            dst_child = cur_dst / name
            _check_dst_target(dst_child, ctx, preview=preview)
            if src_child.is_symlink():
                link_target = os.readlink(src_child)
                _check_symlink_target(dst_child, link_target, ctx, preview=preview)
                symlinks_to_create.append((link_target, dst_child))
            else:
                next_dirnames.append(name)
        dirnames[:] = next_dirnames

        for name in sorted(filenames):
            src_child = Path(dirpath) / name
            dst_child = cur_dst / name
            _check_dst_target(dst_child, ctx, preview=preview)
            if src_child.is_symlink():
                link_target = os.readlink(src_child)
                _check_symlink_target(dst_child, link_target, ctx, preview=preview)
                symlinks_to_create.append((link_target, dst_child))
            else:
                files_to_copy.append((src_child, dst_child))

    for directory in dirs_to_create:
        _mkdir_no_symlink(directory, ctx, preview=preview)
    for src_file, dst_file in files_to_copy:
        _check_dst_target(dst_file, ctx, preview=preview)
        _copy_file_no_symlink(src_file, dst_file)
    for link_target, dst_link in symlinks_to_create:
        _check_dst_target(dst_link, ctx, preview=preview)
        os.symlink(link_target, dst_link)


def _handle_fs_cp(ctx: _ExecCtx) -> MacroResult:
    src_raw, dst_raw = ctx.parsed_args
    _, src_resolved, src_tier = _check_fs_path(ctx, src_raw)
    dst_candidate, dst_resolved, dst_tier = _check_fs_path(ctx, dst_raw)
    tier = RiskTier.T2 if RiskTier.T2 in (src_tier, dst_tier) else ctx.spec.risk_tier
    preview = f"{ctx.spec.op} {src_raw} {dst_raw}"
    _check_no_dst_symlink_components(dst_candidate, ctx, preview=preview)
    try:
        if src_resolved.is_dir():
            _copy_dir_no_symlink(src_resolved, dst_resolved, ctx, preview=preview)
        else:
            eff_dst = (dst_resolved / src_resolved.name) if dst_resolved.is_dir() else dst_resolved
            _check_dst_target(eff_dst, ctx, preview=preview)
            _mkdir_no_symlink(eff_dst.parent, ctx, preview=preview)
            _copy_file_no_symlink(src_resolved, eff_dst)
    except PolicyDeniedError:
        raise
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=(ctx.spec.op, src_raw, dst_raw),
            tier=tier,
            compressor=ctx.spec.output_compressor,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"copied {src_raw} -> {dst_raw}",
        stderr="",
        redacted_argv=(ctx.spec.op, src_raw, dst_raw),
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_fs_stat(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    candidate, resolved, tier = _check_fs_path(ctx, raw_path)
    try:
        st = os.lstat(candidate) if candidate.is_symlink() else os.stat(resolved)
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=(ctx.spec.op, raw_path),
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    if stat.S_ISLNK(st.st_mode):
        kind = "symlink"
    elif stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISREG(st.st_mode):
        kind = "file"
    else:
        kind = "other"
    mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
    mode = oct(stat.S_IMODE(st.st_mode))
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"{kind} {st.st_size}B {mode} {mtime} {raw_path}",
        stderr="",
        redacted_argv=(ctx.spec.op, raw_path),
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


def _handle_fs_rm(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    candidate, resolved, inside = _resolve_for_macro(raw_path, ctx.config.trusted_roots)
    reason = "delete is T2" if inside else "delete outside trusted roots is T2"
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        preview=f"{ctx.spec.op} {raw_path}",
        reason=reason,
    )
    resolved_roots = {Path(r).expanduser().resolve(strict=False) for r in ctx.config.trusted_roots}
    target_for_root_check = candidate.parent.resolve(strict=False) / candidate.name
    if resolved == Path("/") or target_for_root_check in resolved_roots or resolved in resolved_roots:
        if not candidate.is_symlink():
            raise PolicyDeniedError(
                RiskTier.T2,
                preview=f"{ctx.spec.op} {raw_path}",
                reason="refusing to delete filesystem root or trusted root",
            )
    try:
        if candidate.is_symlink():
            # Unlink the symlink itself instead of deleting its target.
            candidate.unlink()
        elif resolved.is_dir():
            shutil.rmtree(resolved)
        elif resolved.exists():
            resolved.unlink()
        else:
            return MacroResult(
                ok=False,
                exit_code=1,
                stdout="",
                stderr=f"path not found: {raw_path}",
                redacted_argv=(ctx.spec.op, raw_path),
                tier=tier,
                compressor=ctx.spec.output_compressor,
                source_path=candidate,
            )
    except OSError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=str(exc.strerror or exc),
            redacted_argv=(ctx.spec.op, raw_path),
            tier=tier,
            compressor=ctx.spec.output_compressor,
            source_path=candidate,
        )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=f"deleted {raw_path}",
        stderr="",
        redacted_argv=(ctx.spec.op, raw_path),
        tier=tier,
        compressor=ctx.spec.output_compressor,
        source_path=candidate,
    )


# ---------------------------------------------------------------------------
# git / gh handlers
# ---------------------------------------------------------------------------


def _handle_git_diff(ctx: _ExecCtx) -> MacroResult:
    (ref,) = ctx.parsed_args
    cwd, tier = _trusted_cwd(ctx)
    argv = ["git", "diff"]
    if ref is not None:
        argv.append(_reject_leading_dash(ref, "ref"))
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


def _handle_git_log(ctx: _ExecCtx) -> MacroResult:
    (count,) = ctx.parsed_args
    cwd, tier = _trusted_cwd(ctx)
    limit = count if count is not None else 10
    return _run_argv(
        ["git", "log", "--oneline", f"-n{limit}"],
        cwd=cwd,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_git_commit(ctx: _ExecCtx) -> MacroResult:
    (message,) = ctx.parsed_args
    _refuse_secret_aliases((message,), ctx.vault, sink="git:commit", preview=f"{ctx.spec.op} <msg>")
    cwd, tier = _trusted_cwd(ctx)
    return _run_argv(
        ["git", "commit", "-m", message],
        cwd=cwd,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_git_stash(ctx: _ExecCtx) -> MacroResult:
    (action,) = ctx.parsed_args
    chosen = action if action is not None else "push"
    cwd, tier = _trusted_cwd(ctx)
    if chosen == "drop":
        tier = _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=f"{ctx.spec.op} drop",
            reason="git stash drop is destructive (T2)",
        )
    return _run_argv(
        ["git", "stash", chosen],
        cwd=cwd,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_git_ship(ctx: _ExecCtx) -> MacroResult:
    branch, message = ctx.parsed_args
    safe_branch = _require_safe_ref(branch, "branch")
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        preview=f"{ctx.spec.op} {safe_branch}",
        reason="git ship (add+commit+push) is T2",
    )
    _refuse_secret_aliases((message,), ctx.vault, sink="git:ship", preview=f"{ctx.spec.op} {safe_branch}")
    cwd, _ = _trusted_cwd(ctx)
    steps = [
        ["git", "add", "-A"],
        ["git", "commit", "-m", message],
        ["git", "push", "origin", safe_branch],
    ]
    out_parts: list[str] = []
    err_parts: list[str] = []
    for step in steps:
        res = _run_argv(
            step,
            cwd=cwd,
            timeout=ctx.timeout,
            tier=tier,
            compressor=ctx.spec.output_compressor,
        )
        if res.stdout:
            out_parts.append(res.stdout.rstrip("\n"))
        if res.stderr:
            err_parts.append(res.stderr.rstrip("\n"))
        if not res.ok:
            return MacroResult(
                ok=False,
                exit_code=res.exit_code,
                stdout="\n".join(out_parts),
                stderr="\n".join(err_parts),
                redacted_argv=res.redacted_argv,
                tier=tier,
                compressor=ctx.spec.output_compressor,
            )
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout="\n".join(out_parts),
        stderr="\n".join(err_parts),
        redacted_argv=("git", "push", "origin", safe_branch),
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_git_pull(ctx: _ExecCtx) -> MacroResult:
    remote, branch = ctx.parsed_args
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        reason="git pull is T2",
    )
    cwd, _ = _trusted_cwd(ctx)
    argv = ["git", "pull", "--", _require_safe_ref(remote or "origin", "remote")]
    if branch is not None:
        argv.append(_require_safe_ref(branch, "branch"))
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


def _handle_gh_pr_create(ctx: _ExecCtx) -> MacroResult:
    title, pr_body_arg = ctx.parsed_args
    pr_body = ctx.body if ctx.body is not None else (pr_body_arg or "")
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        preview=f"{ctx.spec.op} <title>",
        reason="creating a pull request is T2",
    )
    _refuse_secret_aliases((title, pr_body), ctx.vault, sink="gh:pr_create", preview=f"{ctx.spec.op}")
    cwd, _ = _trusted_cwd(ctx)
    return _run_argv(
        ["gh", "pr", "create", "--title", title, "--body", pr_body],
        cwd=cwd,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


# ---------------------------------------------------------------------------
# dev handlers
# ---------------------------------------------------------------------------


def _detect_js_test_cmd(cwd: Path) -> list[str]:
    pkg_json = cwd / "package.json"
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ["npm", "test"]
    deps = {
        **(data.get("dependencies") or {}),
        **(data.get("devDependencies") or {}),
    }
    if "vitest" in deps:
        return ["npx", "vitest", "run"]
    if "jest" in deps:
        return ["npx", "jest"]
    return ["npm", "test"]


def _handle_dev_test(ctx: _ExecCtx) -> MacroResult:
    (target,) = ctx.parsed_args
    cwd, tier = _trusted_cwd(ctx)
    if (cwd / "Cargo.toml").exists():
        argv = ["cargo", "test"]
    elif (cwd / "go.mod").exists():
        argv = ["go", "test", "./..."] if target is None else ["go", "test"]
    elif (cwd / "package.json").exists():
        argv = _detect_js_test_cmd(cwd)
    else:
        argv = [sys.executable, "-m", "pytest"]
    if target is not None:
        safe_target = _reject_leading_dash(target, "target")
        file_part = safe_target.split("::", 1)[0]
        if file_part and (
            "/" in file_part
            or file_part.startswith(".")
            or (cwd / file_part).is_symlink()
            or (cwd / file_part).exists()
        ):
            _, _, inside = _resolve_for_macro(file_part, ctx.config.trusted_roots)
            if not inside:
                tier = _require_t2(
                    ctx.spec,
                    ctx.raw_args,
                    ctx.config,
                    ctx.allow_t2,
                    preview=f"{ctx.spec.op} {safe_target}",
                    reason="test target outside trusted roots",
                )
        argv.append(safe_target)
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


def _handle_dev_build(ctx: _ExecCtx) -> MacroResult:
    cwd, tier = _trusted_cwd(ctx)
    if (cwd / "Cargo.toml").exists():
        argv = ["cargo", "build"]
    elif (cwd / "go.mod").exists():
        argv = ["go", "build", "./..."]
    elif (cwd / "package.json").exists():
        argv = ["npm", "run", "build"]
    elif (cwd / "pyproject.toml").exists():
        argv = [sys.executable, "-m", "build"]
    else:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr="no build tool detected",
            redacted_argv=(ctx.spec.op,),
            tier=tier,
            compressor=ctx.spec.output_compressor,
        )
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


def _handle_dev_lint(ctx: _ExecCtx) -> MacroResult:
    cwd, tier = _trusted_cwd(ctx)
    if (cwd / "Cargo.toml").exists():
        argv = ["cargo", "clippy"]
    elif (cwd / "go.mod").exists():
        argv = ["go", "vet", "./..."]
    elif (cwd / "package.json").exists():
        argv = ["npm", "run", "lint"]
    elif shutil.which("ruff") is not None:
        argv = ["ruff", "check", "."]
    else:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr="no linter detected",
            redacted_argv=(ctx.spec.op,),
            tier=tier,
            compressor=ctx.spec.output_compressor,
        )
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


def _handle_dev_pkg_add(ctx: _ExecCtx) -> MacroResult:
    (package,) = ctx.parsed_args
    safe_pkg = _reject_leading_dash(package, "package")
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        preview=f"{ctx.spec.op} {safe_pkg}",
        reason="installing packages is T2",
    )
    cwd, _ = _trusted_cwd(ctx)
    if (cwd / "Cargo.toml").exists():
        argv = ["cargo", "add", safe_pkg]
    elif (cwd / "go.mod").exists():
        argv = ["go", "get", safe_pkg]
    elif (cwd / "package.json").exists():
        argv = ["npm", "install", safe_pkg]
    else:
        argv = [sys.executable, "-m", "pip", "install", safe_pkg]
    return _run_argv(argv, cwd=cwd, timeout=ctx.timeout, tier=tier, compressor=ctx.spec.output_compressor)


# ---------------------------------------------------------------------------
# os handlers (macOS / Linux / Windows adapters)
# ---------------------------------------------------------------------------


def _win32_powershell_exe() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell"


def _build_os_app_open_argv(safe_name: str, *, platform: str = sys.platform) -> tuple[list[str], dict[str, str] | None]:
    if platform == "darwin":
        return ["open", "-a", safe_name], None
    if platform == "win32":
        return (
            [
                _win32_powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:SLEN_TARGET",
            ],
            {"SLEN_TARGET": safe_name},
        )
    if "/" not in safe_name and ":" not in safe_name:
        resolved_bin = shutil.which(safe_name)
        if resolved_bin:
            return [resolved_bin], None
    return ["xdg-open", safe_name], None


def _build_os_url_open_argv(target_url: str, *, platform: str = sys.platform) -> tuple[list[str], dict[str, str] | None]:
    if platform == "darwin":
        return ["open", "--", target_url], None
    if platform == "win32":
        return (
            [
                _win32_powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:SLEN_TARGET",
            ],
            {"SLEN_TARGET": target_url},
        )
    return ["xdg-open", target_url], None


def _filter_netstat_port(output: str, port_num: int) -> str:
    """Filter ``netstat -ano -p TCP`` rows to LISTENING sockets matching ``port_num``."""
    target_suffix = f":{port_num}"
    matched: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        if parts[0].upper() != "TCP":
            continue
        if parts[3].upper() != "LISTENING":
            continue
        if parts[1].endswith(target_suffix):
            matched.append(line)
    return "\n".join(matched)


def _build_os_reveal_argv(resolved: Path, *, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["open", "-R", "--", str(resolved)]
    if platform == "win32":
        return ["explorer.exe", f'/select,"{resolved}"']
    return ["xdg-open", str(resolved.parent)]


def _build_os_ps_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        return ["tasklist", "/FO", "TABLE", "/NH"]
    return ["ps", "-eo", "pid,ppid,pcpu,pmem,comm"]


def _build_os_port_argv(port_num: int, *, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin or shutil.which("netstat") is None:
            return [
                ps_bin or "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    f"Get-NetTCPConnection -LocalPort {port_num} -State Listen "
                    "-ErrorAction SilentlyContinue | "
                    "Select-Object LocalAddress,LocalPort,OwningProcess"
                ),
            ]
        return ["netstat", "-ano", "-p", "TCP"]
    if platform.startswith("linux") and not shutil.which("lsof") and shutil.which("ss"):
        return ["ss", "-ltnp", f"sport = :{port_num}"]
    return ["lsof", f"-iTCP:{port_num}", "-sTCP:LISTEN", "-n", "-P"]


def _build_os_kill_argv(pid: int, signal_name: str, *, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        argv = ["taskkill", "/PID", str(pid)]
        if signal_name == "KILL":
            argv.insert(1, "/F")
        return argv
    return ["kill", f"-{signal_name}", str(pid)]


def _build_os_clip_get_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["pbpaste"]
    if platform == "win32":
        return [
            _win32_powershell_exe(),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw",
        ]
    return _linux_clip_get_argv()


def _build_os_clip_set_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["pbcopy"]
    if platform == "win32":
        return [
            _win32_powershell_exe(),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            (
                "[Console]::InputEncoding=[Text.Encoding]::UTF8; "
                "$v=[Console]::In.ReadToEnd(); "
                "if ($v.Length -eq 0) { Set-Clipboard -Value $null } else { Set-Clipboard -Value $v }"
            ),
        ]
    return _linux_clip_set_argv()


def _handle_os_app_open(ctx: _ExecCtx) -> MacroResult:
    (name,) = ctx.parsed_args
    safe_name = _reject_leading_dash(name, "app")
    _refuse_secret_aliases((safe_name,), ctx.vault, sink="os:app_open", preview=f"{ctx.spec.op} {safe_name}")
    tier = ctx.spec.risk_tier
    if ctx.config.allowed_apps and safe_name not in ctx.config.allowed_apps:
        tier = _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=f"{ctx.spec.op} {safe_name}",
            reason=f"app {safe_name!r} not in allowed_apps",
        )
    if sys.platform == "win32" and "://" in safe_name:
        raise ValueError("use 'url' op for URLs instead of 'app'")
    argv, extra_env = _build_os_app_open_argv(safe_name)
    return _run_argv(
        argv,
        cwd=None,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        extra_env=extra_env,
    )


def _handle_os_url_open(ctx: _ExecCtx) -> MacroResult:
    (target_url,) = ctx.parsed_args
    _refuse_secret_aliases((target_url,), ctx.vault, sink="os:url_open", preview=f"{ctx.spec.op} <url>")
    argv, extra_env = _build_os_url_open_argv(target_url)
    return _run_argv(
        argv,
        cwd=None,
        timeout=ctx.timeout,
        tier=ctx.spec.risk_tier,
        compressor=ctx.spec.output_compressor,
        extra_env=extra_env,
    )


def _handle_os_reveal(ctx: _ExecCtx) -> MacroResult:
    (raw_path,) = ctx.parsed_args
    _, resolved, tier = _check_fs_path(ctx, raw_path)
    res = _run_argv(
        _build_os_reveal_argv(resolved),
        cwd=None,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )
    # explorer.exe famously returns exit code 1 even when opening succeeds.
    if sys.platform == "win32" and res.exit_code == 1 and not res.stderr and resolved.exists():
        return MacroResult(
            ok=True,
            exit_code=0,
            stdout=res.stdout or f"revealed {resolved}",
            stderr="",
            redacted_argv=res.redacted_argv,
            tier=res.tier,
            compressor=res.compressor,
            already_masked=res.already_masked,
        )
    return res


def _handle_os_ps(ctx: _ExecCtx) -> MacroResult:
    return _run_argv(
        _build_os_ps_argv(),
        cwd=None,
        timeout=ctx.timeout,
        tier=ctx.spec.risk_tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_os_port(ctx: _ExecCtx) -> MacroResult:
    (port_num,) = ctx.parsed_args
    argv = _build_os_port_argv(port_num)
    res = _run_argv(
        argv,
        cwd=None,
        timeout=ctx.timeout,
        tier=ctx.spec.risk_tier,
        compressor=ctx.spec.output_compressor,
    )
    if argv and argv[0].lower().endswith(("netstat", "netstat.exe")) and res.ok:
        filtered = _filter_netstat_port(res.stdout, port_num)
        return MacroResult(
            ok=True,
            exit_code=0,
            stdout=filtered,
            stderr=res.stderr,
            redacted_argv=res.redacted_argv,
            tier=res.tier,
            compressor=res.compressor,
            already_masked=res.already_masked,
        )
    return res


def _handle_os_kill(ctx: _ExecCtx) -> MacroResult:
    pid, sig = ctx.parsed_args
    signal_name = sig if sig is not None else "TERM"
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        preview=f"{ctx.spec.op} {pid} {signal_name}",
        reason="killing a process is T2",
    )
    return _run_argv(
        _build_os_kill_argv(pid, signal_name),
        cwd=None,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
    )


def _handle_os_clip_get(ctx: _ExecCtx) -> MacroResult:
    tier = _require_t2(
        ctx.spec,
        ctx.raw_args,
        ctx.config,
        ctx.allow_t2,
        reason="clipboard read is T2",
    )
    return _run_argv(
        _build_os_clip_get_argv(),
        cwd=None,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        masker=ctx.masker,
    )


def _handle_os_clip_set(ctx: _ExecCtx) -> MacroResult:
    (text_arg,) = ctx.parsed_args
    payload = ctx.body if ctx.body is not None else text_arg
    if payload is None:
        return MacroResult(
            ok=False,
            exit_code=2,
            stdout="",
            stderr="clips requires text argument or body",
            redacted_argv=(ctx.spec.op,),
            tier=ctx.spec.risk_tier,
            compressor=ctx.spec.output_compressor,
        )
    _refuse_secret_aliases((payload,), ctx.vault, sink="os:clip_set", preview=f"{ctx.spec.op} <text>")
    res = _run_argv(
        _build_os_clip_set_argv(),
        cwd=None,
        timeout=ctx.timeout,
        tier=ctx.spec.risk_tier,
        compressor=ctx.spec.output_compressor,
        stdin_text=payload,
    )
    if res.ok and not res.stdout:
        return MacroResult(
            ok=True,
            exit_code=0,
            stdout=f"clipboard set ({len(payload.encode('utf-8'))}B)",
            stderr=res.stderr,
            redacted_argv=res.redacted_argv,
            tier=res.tier,
            compressor=res.compressor,
        )
    return res


def _handle_os_env_names(ctx: _ExecCtx) -> MacroResult:
    names = "\n".join(sorted(os.environ))
    return MacroResult(
        ok=True,
        exit_code=0,
        stdout=names,
        stderr="",
        redacted_argv=(ctx.spec.op,),
        tier=ctx.spec.risk_tier,
        compressor=ctx.spec.output_compressor,
    )


# ---------------------------------------------------------------------------
# net / raw handlers
# ---------------------------------------------------------------------------


def _redact_url_creds(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is None and parsed.password is None:
        return url
    hostport = parsed.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"[REDACTED]@{hostport}", parsed.path, parsed.query, parsed.fragment)
    )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse unsafe, credentialed, cross-host/T2-bypassing, or authenticated redirects."""

    def __init__(
        self,
        *,
        block_all: bool = False,
        origin_host: str = "",
        allow_t2: bool = False,
        allowed_http_hosts: frozenset[str] = frozenset(),
    ) -> None:
        self._block_all = block_all
        self._origin_host = origin_host.lower()
        self._allow_t2 = allow_t2
        self._allowed_http_hosts = frozenset(h.lower() for h in allowed_http_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self._block_all:
            raise urllib.error.URLError("refused redirect for authenticated request")
        parsed = urllib.parse.urlsplit(newurl)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise urllib.error.URLError(f"refused redirect to scheme {scheme!r}")
        if parsed.username is not None or parsed.password is not None:
            raise urllib.error.URLError("refused redirect with embedded credentials")
        target_host = (parsed.hostname or "").lower()
        if not target_host:
            raise urllib.error.URLError("refused redirect without target host")
        if target_host != self._origin_host:
            if not self._allow_t2:
                raise urllib.error.URLError(
                    f"refused cross-host redirect to {target_host!r} without T2"
                )
            if not self._allowed_http_hosts or target_host not in self._allowed_http_hosts:
                raise urllib.error.URLError(
                    f"refused redirect to unlisted host {target_host!r}"
                )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_http_opener(
    *,
    block_redirects: bool = False,
    origin_host: str = "",
    allow_t2: bool = False,
    allowed_http_hosts: frozenset[str] = frozenset(),
) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _SafeRedirectHandler(
            block_all=block_redirects,
            origin_host=origin_host,
            allow_t2=allow_t2,
            allowed_http_hosts=allowed_http_hosts,
        )
    )


_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})


def _split_http_headers(body_raw: str | None) -> tuple[list[tuple[str, str]], str | None]:
    """Parse optional <<<HEADERS ... >>>END_HEADERS block at start of net.http body."""
    if body_raw is None or not body_raw.startswith("<<<HEADERS\n"):
        return [], body_raw
    end_marker = "\n>>>END_HEADERS"
    idx = body_raw.find(end_marker)
    if idx == -1:
        raise ValueError("unclosed <<<HEADERS block (missing >>>END_HEADERS)")
    header_block = body_raw[len("<<<HEADERS\n") : idx]
    rest = body_raw[idx + len(end_marker) :]
    if rest.startswith("\n"):
        rest = rest[1:]
    headers: list[tuple[str, str]] = []
    seen_lower: set[str] = set()
    for line in header_block.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError(f"invalid HTTP header line: {line!r}")
        k, v = line.split(":", 1)
        name = k.strip()
        if not _HTTP_HEADER_NAME_RE.fullmatch(name):
            raise ValueError(f"invalid HTTP header name: {name!r}")
        low = name.lower()
        if low in _HTTP_FORBIDDEN_HEADERS:
            raise ValueError(f"HTTP header override forbidden: {name!r}")
        if low in seen_lower:
            raise ValueError(f"duplicate HTTP header: {name!r}")
        val = v.strip()
        if any(ch in val for ch in "\r\n\x00"):
            raise ValueError(f"invalid control character in HTTP header {name!r}")
        seen_lower.add(low)
        headers.append((name, val))
    return headers, (rest if rest else None)


def _handle_net_http(ctx: _ExecCtx) -> MacroResult:
    raw_url, method_arg = ctx.parsed_args
    method = (method_arg or "GET").upper()
    if method not in _HTTP_METHODS:
        raise ValueError(f"unsupported HTTP method: {method!r}")
    parsed = urllib.parse.urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    is_local = host in _LOCAL_HOSTS
    has_url_creds = parsed.username is not None or parsed.password is not None
    allowed_hosts = frozenset(h.lower() for h in ctx.config.allowed_http_hosts)
    allowed_headers = frozenset(h.lower() for h in getattr(ctx.config, "allowed_http_headers", ()))

    parsed_headers, body_raw = _split_http_headers(ctx.body)
    safe_preview = f"{ctx.spec.op} {method} {host or '<host>'}"
    for hdr_name, _ in parsed_headers:
        if hdr_name.lower() not in allowed_headers:
            raise PolicyDeniedError(
                RiskTier.T2,
                preview=safe_preview,
                reason=f"HTTP header {hdr_name!r} not in allowed_http_headers",
                code="sink_denied",
            )

    has_secret_alias = bool(
        _known_aliases_in_text(raw_url, ctx.vault)
        or (body_raw is not None and _known_aliases_in_text(body_raw, ctx.vault))
        or any(_known_aliases_in_text(v, ctx.vault) for _, v in parsed_headers)
    )

    tier = RiskTier.T0
    if (
        not is_local
        or method != "GET"
        or has_secret_alias
        or has_url_creds
        or body_raw is not None
        or parsed_headers
    ):
        tier = _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=safe_preview,
            reason="external, write, or authenticated HTTP request is T2",
        )
        if not is_local and allowed_hosts and host not in allowed_hosts:
            raise PolicyDeniedError(
                RiskTier.T2,
                preview=safe_preview,
                reason=f"host {host!r} not in allowed_http_hosts",
            )

    resolved_pairs: list[tuple[str, str]] = []
    final_url = raw_url
    final_body = body_raw
    final_headers: dict[str, str] = {}
    if has_secret_alias:
        if host not in allowed_hosts:
            raise PolicyDeniedError(
                RiskTier.T2,
                preview=safe_preview,
                reason=f"unmasking refused: host {host!r} not in allowed_http_hosts",
                code="sink_denied",
            )
        sink = f"http:{host}"
        final_url, url_pairs = _unmask_text_for_sink(
            raw_url, ctx.vault, sink=sink, preview=safe_preview, spec=ctx.spec
        )
        resolved_pairs.extend(url_pairs)
        if body_raw is not None:
            final_body, body_pairs = _unmask_text_for_sink(
                body_raw, ctx.vault, sink=sink, preview=safe_preview, spec=ctx.spec
            )
            resolved_pairs.extend(body_pairs)
        for hdr_name, hdr_val in parsed_headers:
            unmasked_val, hpairs = _unmask_text_for_sink(
                hdr_val, ctx.vault, sink=sink, preview=safe_preview, spec=ctx.spec
            )
            final_headers[hdr_name] = unmasked_val
            resolved_pairs.extend(hpairs)
    else:
        for hdr_name, hdr_val in parsed_headers:
            final_headers[hdr_name] = hdr_val

    redacted_argv = _redact_argv((ctx.spec.op, method, _redact_url_creds(final_url)), resolved_pairs)
    data = final_body.encode("utf-8") if final_body is not None else None
    req = urllib.request.Request(final_url, data=data, headers=final_headers, method=method)
    block_redirects = bool(resolved_pairs or has_url_creds)
    if block_redirects:
        opener = _build_http_opener(block_redirects=True)
    else:
        opener = _build_http_opener(
            origin_host=host,
            allow_t2=ctx.allow_t2,
            allowed_http_hosts=allowed_hosts,
        )
    try:
        with opener.open(req, timeout=ctx.timeout) as resp:
            status = getattr(resp, "status", 200)
            payload = ctx.masker.mask_text(
                ctx.masker.scrub_output(resp.read().decode("utf-8", errors="replace")),
                source_path=None,
            )
        return MacroResult(
            ok=200 <= status < 400,
            exit_code=0 if 200 <= status < 400 else status,
            stdout=payload,
            stderr="" if 200 <= status < 400 else f"HTTP {status}",
            redacted_argv=redacted_argv,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            already_masked=True,
        )
    except urllib.error.HTTPError as exc:
        err_body = (
            ctx.masker.mask_text(
                ctx.masker.scrub_output(exc.read().decode("utf-8", errors="replace")),
                source_path=None,
            )
            if exc.fp is not None
            else ""
        )
        return MacroResult(
            ok=False,
            exit_code=exc.code,
            stdout=err_body,
            stderr=ctx.masker.mask_text(
                ctx.masker.scrub_output(f"HTTP {exc.code}: {exc.reason}"),
                source_path=None,
            ),
            redacted_argv=redacted_argv,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            already_masked=True,
        )
    except urllib.error.URLError as exc:
        return MacroResult(
            ok=False,
            exit_code=1,
            stdout="",
            stderr=ctx.masker.mask_text(
                ctx.masker.scrub_output(str(exc.reason)),
                source_path=None,
            ),
            redacted_argv=redacted_argv,
            tier=tier,
            compressor=ctx.spec.output_compressor,
            already_masked=True,
        )


_WC_SAFE_LONG_FLAGS = frozenset({"--lines", "--words", "--chars", "--bytes", "--max-line-length"})
_WC_SAFE_SHORT_RE = re.compile(r"^-[Lclmw]+$")


def _check_wc_args(ctx: _ExecCtx, rest: list[str], tier: RiskTier) -> RiskTier:
    end_of_options = False
    for arg in rest:
        if not end_of_options:
            if arg == "--":
                end_of_options = True
                continue
            if arg.startswith("-") and arg != "-":
                if arg in _WC_SAFE_LONG_FLAGS or _WC_SAFE_SHORT_RE.fullmatch(arg):
                    continue
                # Strict allowlist blocks GNU abbreviations (--f/--fi/--fil/--file/--files0-from).
                return _require_t2(
                    ctx.spec,
                    ctx.raw_args,
                    ctx.config,
                    ctx.allow_t2,
                    preview=f"{ctx.spec.op} wc {arg}",
                    reason=f"wc flag {arg!r} not in safe allowlist",
                )
        if arg == "-":
            continue
        _, _, inside = _resolve_for_macro(arg, ctx.config.trusted_roots)
        if not inside:
            return _require_t2(
                ctx.spec,
                ctx.raw_args,
                ctx.config,
                ctx.allow_t2,
                preview=f"{ctx.spec.op} wc {arg}",
                reason="wc path outside trusted roots",
            )
    return tier


def _handle_raw_run(ctx: _ExecCtx) -> MacroResult:
    cmd = ctx.parsed_args[0]
    rest = list(ctx.parsed_args[1:])
    if not cmd:
        raise ValueError("run command must not be empty")
    _refuse_secret_aliases(tuple(ctx.raw_args), ctx.vault, sink="raw:run", preview=f"{ctx.spec.op} {cmd}")
    tier = ctx.spec.risk_tier
    is_safe = "/" not in cmd and "\\" not in cmd and cmd in ctx.config.safe_raw_cmds
    if not is_safe:
        tier = _require_t2(
            ctx.spec,
            ctx.raw_args,
            ctx.config,
            ctx.allow_t2,
            preview=f"{ctx.spec.op} {cmd}",
            reason=f"command {cmd!r} not in safe_raw_cmds",
        )
    elif cmd == "wc":
        tier = _check_wc_args(ctx, rest, tier)
    cwd = ctx.config.trusted_roots[0] if ctx.config.trusted_roots else None
    return _run_argv(
        [cmd, *rest],
        cwd=cwd,
        timeout=ctx.timeout,
        tier=tier,
        compressor=ctx.spec.output_compressor,
        masker=ctx.masker,
    )


_HANDLERS: dict[str, Callable[[_ExecCtx], MacroResult]] = {
    "fs_read": _handle_fs_read,
    "fs_write": _handle_fs_write,
    "fs_patch": _handle_fs_patch,
    "fs_grep": _handle_fs_grep,
    "fs_tree": _handle_fs_tree,
    "fs_mkdir": _handle_fs_mkdir,
    "fs_mv": _handle_fs_mv,
    "fs_cp": _handle_fs_cp,
    "fs_stat": _handle_fs_stat,
    "fs_rm": _handle_fs_rm,
    "git_diff": _handle_git_diff,
    "git_log": _handle_git_log,
    "git_commit": _handle_git_commit,
    "git_stash": _handle_git_stash,
    "git_ship": _handle_git_ship,
    "git_pull": _handle_git_pull,
    "gh_pr_create": _handle_gh_pr_create,
    "dev_test": _handle_dev_test,
    "dev_build": _handle_dev_build,
    "dev_lint": _handle_dev_lint,
    "dev_pkg_add": _handle_dev_pkg_add,
    "os_app_open": _handle_os_app_open,
    "os_url_open": _handle_os_url_open,
    "os_reveal": _handle_os_reveal,
    "os_ps": _handle_os_ps,
    "os_port": _handle_os_port,
    "os_kill": _handle_os_kill,
    "os_clip_get": _handle_os_clip_get,
    "os_clip_set": _handle_os_clip_set,
    "os_env_names": _handle_os_env_names,
    "net_http": _handle_net_http,
    "raw_run": _handle_raw_run,
}


def execute_macro(
    spec: MacroSpec,
    args: tuple[str, ...],
    body: str | None,
    *,
    config: Config,
    vault: Vault,
    masker: Masker,
    allow_t2: bool,
    timeout: int = 30,
) -> MacroResult:
    """Validate arguments, enforce T0/T1/T2 & sink safety policy, and execute a macro."""
    _check_os_adapter(spec)
    parsed_args = _validate_typed_args(spec, args)
    ctx = _ExecCtx(
        spec=spec,
        raw_args=args,
        parsed_args=parsed_args,
        body=body,
        config=config,
        vault=vault,
        masker=masker,
        allow_t2=allow_t2,
        timeout=timeout,
    )
    if spec.handler is not None:
        handler = _HANDLERS.get(spec.handler)
        if handler is None:
            raise ValueError(f"unknown macro handler: {spec.handler!r}")
        return handler(ctx)

    assert spec.argv is not None
    tier = spec.risk_tier
    if tier == RiskTier.T2:
        tier = _require_t2(
            spec,
            args,
            config,
            allow_t2,
            reason=f"macro {spec.op!r} is T2",
        )
    cwd = None if spec.domain == "os" else _trusted_cwd(ctx)[0]
    return _run_argv(
        list(spec.argv),
        cwd=cwd,
        timeout=timeout,
        tier=tier,
        compressor=spec.output_compressor,
    )


def _format_signature(spec: MacroSpec) -> str:
    parts = [spec.op]
    for arg in spec.args:
        name = arg["name"]
        if arg.get("variadic", False):
            parts.append(f"[{name}...]")
        elif arg.get("required", True):
            parts.append(f"<{name}>")
        else:
            parts.append(f"[{name}]")
    return " ".join(parts)


def render_help(macros: dict[str, MacroSpec], domain: str | None = None) -> str:
    """Render compact help index or 1-line-per-macro signatures for a domain."""
    unique: list[MacroSpec] = []
    seen_ids: set[str] = set()
    for spec in macros.values():
        if spec.id in seen_ids:
            continue
        seen_ids.add(spec.id)
        unique.append(spec)

    if domain is None:
        by_domain: dict[str, list[str]] = {}
        for spec in unique:
            by_domain.setdefault(spec.domain, []).append(spec.op)
        lines = ["domains (use h <domain> for signatures):"]
        for dom in sorted(by_domain):
            ops = " ".join(by_domain[dom])
            lines.append(f"{dom}: {ops}")
        return "\n".join(lines)

    dom_key = domain.strip().lower()
    selected = [spec for spec in unique if spec.domain.lower() == dom_key]
    if not selected:
        available = ", ".join(sorted({spec.domain for spec in unique}))
        return f"unknown domain '{domain}'. available: {available}"
    lines = [
        f"{_format_signature(spec)} [{spec.risk_tier.value}] - {spec.summary}"
        for spec in selected
    ]
    if dom_key == "fs":
        lines.append(
            f"patch body: {PATCH_FIND_MARKER} / <old> / {PATCH_REPLACE_MARKER} / <new> / {PATCH_END_MARKER}"
        )
    return "\n".join(lines)
