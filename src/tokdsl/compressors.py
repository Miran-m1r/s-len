"""Output compressors for diffs, tracebacks, test runs, builds, logs, and status."""

from __future__ import annotations

import re
import sysconfig
from pathlib import Path

from tokdsl.masker import strip_ansi
from tokdsl.session import SessionStore

_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r")
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)

_DIFF_HEADER_RE = re.compile(
    r'^diff --git (?:"(a/[^"]+)"|(a/\S+))\s+(?:"(b/[^"]+)"|(b/\S+))\s*$'
)
_DIFF_INDEX_RE = re.compile(r"^index [0-9a-fA-F]+\.\.[0-9a-fA-F]+(?: \d+)?\s*$")

_PY_FRAME_RE = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<fn>.+))?\s*$'
)
_JS_FRAME_PAREN_RE = re.compile(
    r"^\s+at\s+(?P<fn>.+?)\s+\((?P<path>.+?):(?P<line>\d+):(?P<col>\d+)\)\s*$"
)
_JS_FRAME_BARE_RE = re.compile(
    r"^\s+at\s+(?P<path>.+?):(?P<line>\d+):(?P<col>\d+)\s*$"
)

_LIB_PATH_SUBSTRINGS: tuple[str, ...] = (
    "/.venv/",
    "/venv/",
    "/site-packages/",
    "/dist-packages/",
    "/node_modules/",
    "/__pypackages__/",
    "/conda/envs/",
    "/.pyenv/versions/",
    "\\.venv\\",
    "\\site-packages\\",
    "\\node_modules\\",
)
_LIB_PATH_PREFIXES: tuple[str, ...] = (
    ".venv/",
    "venv/",
    "node_modules/",
    ".pyenv/versions/",
    "<frozen ",
)
_STDLIB_PATH_RE = re.compile(
    r"/(?:usr|opt|lib|lib64|Library|System)(?:/[^/]+)*/"
    r"(?:python\d+\.\d+|Python\.framework|Cellar/python[^/]*)/"
)

_PYTEST_PASS_RE = re.compile(r"^\S+::.+\s+PASSED(?:\s+\[\s*\d+%\])?\s*$")
_PYTEST_DOTS_PASS_RE = re.compile(r"^\S+\.py\s+[.s]+(?:\s+\[\s*\d+%\])?\s*$")
_PYTEST_BOILERPLATE_RE = re.compile(
    r"^(?:platform |rootdir:|configfile:|plugins:|cachedir:|collected \d+ items?)"
)
_PYTEST_FAIL_SECTION_RE = re.compile(r"^=+\s*(?:FAILURES|ERRORS|short test summary info)\s*=+$")
_PYTEST_SUMMARY_RE = re.compile(
    r"^=+\s*(?:\d+\s+(?:failed|passed|skipped|error|errors|warning|warnings|xfailed|xpassed|deselected).*?)\s*=+$"
)

_JEST_PASS_RE = re.compile(r"^\s*(?:PASS|✓|✔)\s+.+$")
_JEST_FAIL_RE = re.compile(r"^\s*(?:FAIL|✕|×|✗|●)\s+")
_JEST_SUMMARY_RE = re.compile(
    r"^\s*(?:Test Suites|Test Files|Tests|Snapshots|Time|Duration|Ran all test suites)\b"
)

_CARGO_PASS_RE = re.compile(r"^\s*test\s+\S+\s+\.\.\.\s+ok\s*$")
_CARGO_FAIL_SECTION_RE = re.compile(r"^\s*failures:\s*$")
_CARGO_SUMMARY_RE = re.compile(r"^\s*test result:\s+")

_GO_RUN_RE = re.compile(r"^\s*=== RUN\s+")
_GO_PASS_RE = re.compile(r"^\s*---\s+PASS:\s+")
_GO_FAIL_RE = re.compile(r"^\s*---\s+FAIL:\s+")
_GO_SUMMARY_RE = re.compile(r"^(?:(?:ok *\t|FAIL\t)\S+|(?:PASS|FAIL)\s*$)")

_BUILD_TSC_RE = re.compile(
    r"^(?P<file>[^\s()]+)\((?P<line>\d+),(?P<col>\d+)\):\s*(?P<rest>(?:error|warning)\b.*)$"
)
_BUILD_COLON_RE = re.compile(
    r"^(?P<file>[^\s:()]+\.[A-Za-z0-9]+):(?P<line>\d+)(?::(?P<col>\d+))?:\s*(?P<rest>.+)$"
)
_BUILD_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"(?:Compiling|Downloading|Downloaded|Checking|Blocking|Fresh|Collecting|"
    r"Using cached|Requirement already satisfied|Successfully installed)\s+"
    r"|(?:transforming|rendering chunks|computing gzip size|building for|"
    r"modules transformed|Creating an optimized production build|webpack \d)\b"
    r"|\[\d+/\d+\]\s+"
    r"|\d+%\|"
    r"|━+"
    r")"
)
_BUILD_KEEP_GUARD_RE = re.compile(r"\b(?:error|warning|failed|panicked)\b", re.IGNORECASE)

_COMPRESSOR_ALIASES: dict[str, str] = {
    "log": "dedup",
    "line": "ok_line",
}
_OK_LINE_MAX_CHARS = 120
_ERR_LINE_MAX_CHARS = 240


def _split_lines(text: str) -> list[str]:
    """Split lines strictly on CRLF, LF, or CR without Unicode separator drift."""
    if not text:
        return []
    lines = _LINE_BREAK_RE.split(text)
    if text.endswith(("\r\n", "\n", "\r")):
        lines.pop()
    return lines


def _normalize_roots(trusted_roots: tuple[Path, ...]) -> tuple[str, ...]:
    candidates: set[str] = set()
    for root in trusted_roots:
        raw_root = str(root).rstrip("/")
        if raw_root.startswith("/") and len(raw_root) > 1:
            candidates.add(raw_root)
        try:
            resolved_root = str(root.resolve()).rstrip("/")
        except OSError:
            resolved_root = ""
        if resolved_root.startswith("/") and len(resolved_root) > 1:
            candidates.add(resolved_root)
    return tuple(sorted(candidates, key=len, reverse=True))


def _fold_roots(text: str, roots: tuple[str, ...]) -> str:
    if not roots:
        return text
    pattern = re.compile(
        r"(?<![A-Za-z0-9_./\\-])(?:"
        + "|".join(re.escape(root) for root in roots)
        + r")/(?=[^\s\"'()\[\]{}<>,;:])"
    )
    return pattern.sub("", text)


def _fold_timestamps(text: str) -> str:
    return _ISO_TS_RE.sub(r"\1", text)


def _dedup_lines(lines: list[str]) -> list[str]:
    if not lines:
        return []
    out: list[str] = []
    prev = lines[0]
    count = 1
    for line in lines[1:]:
        if line == prev:
            count += 1
        else:
            out.append(f"{prev} [x{count}]" if count > 1 and prev != "" else prev)
            prev = line
            count = 1
    out.append(f"{prev} [x{count}]" if count > 1 and prev != "" else prev)
    return out


def _stdlib_prefixes() -> tuple[str, ...]:
    prefixes: list[str] = []
    for key in ("stdlib", "platstdlib"):
        path = sysconfig.get_path(key)
        if path:
            normalized = path.rstrip("/") + "/"
            if normalized not in prefixes:
                prefixes.append(normalized)
    return tuple(prefixes)


_STDLIB_PREFIXES = _stdlib_prefixes()


def _is_lib_frame(path: str, *, from_root: bool, lang: str) -> bool:
    check = path.removeprefix("file://")
    if check.startswith(_LIB_PATH_PREFIXES):
        return True
    if lang == "js" and (
        check.startswith("node:") or (not from_root and check.startswith("internal/"))
    ):
        return True
    if any(marker in check for marker in _LIB_PATH_SUBSTRINGS):
        return True
    if any(check.startswith(prefix) for prefix in _STDLIB_PREFIXES):
        return True
    return _STDLIB_PATH_RE.search(check) is not None


def _slice_marker(label: str, session: SessionStore | None, content: str) -> str:
    if session is None:
        return f"[{label} omitted]"
    slice_id = session.save_slice(content)
    return f"[{label} -> slice:{slice_id}]"


def _flush_hunk_lines(hunk_lines: list[str]) -> tuple[list[str], bool]:
    if not hunk_lines:
        return [], False
    change_indices = [
        idx for idx, line in enumerate(hunk_lines) if line.startswith(("+", "-", "\\"))
    ]
    if not change_indices:
        return hunk_lines[:1], len(hunk_lines) > 1

    out: list[str] = []
    truncated = False
    idx = 0
    n = len(hunk_lines)
    while idx < n:
        if hunk_lines[idx].startswith(" "):
            end = idx
            while end < n and hunk_lines[end].startswith(" "):
                end += 1
            run = hunk_lines[idx:end]
            is_leading = idx == 0
            is_trailing = end == n
            if is_leading:
                if len(run) > 1:
                    truncated = True
                out.extend(run[-1:])
            elif is_trailing:
                if len(run) > 1:
                    truncated = True
                out.extend(run[:1])
            else:
                if len(run) > 1:
                    truncated = True
                out.extend(run[:1])
            idx = end
        else:
            out.append(hunk_lines[idx])
            idx += 1
    return out, truncated


def _compress_diff(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    if not any(line.startswith(("diff --git ", "@@ ", "--- ", "+++ ")) for line in lines):
        return _fold_roots(raw, roots)

    out: list[str] = []
    hunk_lines: list[str] = []
    in_hunk = False
    truncated = False
    current_headers: set[str] = set()

    def _flush_hunk() -> None:
        nonlocal truncated, hunk_lines
        if hunk_lines:
            kept, was_truncated = _flush_hunk_lines(hunk_lines)
            out.extend(kept)
            if was_truncated:
                truncated = True
            hunk_lines = []

    for line in lines:
        header_match = _DIFF_HEADER_RE.match(line)
        if header_match is not None:
            _flush_hunk()
            in_hunk = False
            old_path = header_match.group(1) or header_match.group(2)
            new_path = header_match.group(3) or header_match.group(4)
            current_headers = {old_path, new_path}
            out.append(_fold_roots(line, roots))
            continue

        if _DIFF_INDEX_RE.match(line):
            _flush_hunk()
            in_hunk = False
            truncated = True
            continue

        if line.startswith("@@ "):
            _flush_hunk()
            in_hunk = True
            out.append(line)
            continue

        if not in_hunk and line.startswith(("--- ", "+++ ")):
            header_path = line[4:].strip()
            if header_path != "/dev/null" and header_path in current_headers:
                truncated = True
                continue
            out.append(_fold_roots(line, roots))
            continue

        if in_hunk:
            if line.startswith((" ", "+", "-", "\\")):
                hunk_lines.append(line)
                continue
            _flush_hunk()
            in_hunk = False

        out.append(_fold_roots(line, roots))

    _flush_hunk()
    if truncated:
        out.append(_slice_marker("full", session, raw))
    return "\n".join(out)


def _compress_traceback(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    out: list[str] = []
    lib_lines: list[str] = []
    lib_count = 0
    in_py_frame = False
    py_frame_is_lib = False

    def _flush_lib() -> None:
        nonlocal lib_lines, lib_count
        if lib_count:
            noun = "lib frame" if lib_count == 1 else "lib frames"
            out.append(f"  {_slice_marker(f'{lib_count} {noun}', session, '\n'.join(lib_lines))}")
            lib_lines = []
            lib_count = 0

    for line in lines:
        py_match = _PY_FRAME_RE.match(line)
        if py_match is not None:
            path = py_match.group("path")
            lineno = py_match.group("line")
            fn = py_match.group("fn")
            folded = _fold_roots(path, roots)
            raw_stripped = path.removeprefix("file://")
            check_path = _fold_roots(raw_stripped, roots)
            was_folded = check_path != raw_stripped
            in_py_frame = True
            if _is_lib_frame(check_path, from_root=was_folded, lang="python"):
                py_frame_is_lib = True
                lib_lines.append(line)
                lib_count += 1
            else:
                _flush_lib()
                py_frame_is_lib = False
                suffix = f" in {fn}" if fn else ""
                out.append(f"  {folded}:{lineno}{suffix}")
            continue

        if in_py_frame and (line.startswith("    ") or line.startswith("\t")):
            if py_frame_is_lib:
                lib_lines.append(line)
            else:
                out.append(line)
            continue

        in_py_frame = False
        py_frame_is_lib = False

        js_match = _JS_FRAME_PAREN_RE.match(line)
        if js_match is not None:
            path = js_match.group("path")
            raw_stripped = path.removeprefix("file://")
            check_path = _fold_roots(raw_stripped, roots)
            was_folded = check_path != raw_stripped
            if _is_lib_frame(check_path, from_root=was_folded, lang="js"):
                lib_lines.append(line)
                lib_count += 1
            else:
                _flush_lib()
                fn = js_match.group("fn")
                folded = _fold_roots(path, roots)
                out.append(f"  at {fn} ({folded}:{js_match.group('line')}:{js_match.group('col')})")
            continue

        js_bare = _JS_FRAME_BARE_RE.match(line)
        if js_bare is not None:
            path = js_bare.group("path")
            raw_stripped = path.removeprefix("file://")
            check_path = _fold_roots(raw_stripped, roots)
            was_folded = check_path != raw_stripped
            if _is_lib_frame(check_path, from_root=was_folded, lang="js"):
                lib_lines.append(line)
                lib_count += 1
            else:
                _flush_lib()
                folded = _fold_roots(path, roots)
                out.append(f"  at {folded}:{js_bare.group('line')}:{js_bare.group('col')}")
            continue

        _flush_lib()
        out.append(_fold_roots(line, roots))

    _flush_lib()
    return "\n".join(out)


def _compress_test(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    out: list[str] = []
    omitted: list[str] = []
    go_buffer: list[str] | None = None
    in_pytest_failure = False
    in_cargo_failure = False
    in_jest_failure = False

    for line in lines:
        if go_buffer is None and _PYTEST_SUMMARY_RE.match(line):
            in_pytest_failure = False
            out.append(_fold_roots(line, roots))
            continue

        if go_buffer is None and _CARGO_SUMMARY_RE.match(line):
            in_cargo_failure = False
            out.append(_fold_roots(line, roots))
            continue

        if go_buffer is None and _JEST_SUMMARY_RE.match(line):
            in_jest_failure = False
            out.append(_fold_roots(line, roots))
            continue

        if go_buffer is None and _PYTEST_FAIL_SECTION_RE.match(line):
            in_pytest_failure = True
            out.append(_fold_roots(line, roots))
            continue

        if go_buffer is None and _CARGO_FAIL_SECTION_RE.match(line):
            in_cargo_failure = True
            out.append(_fold_roots(line, roots))
            continue

        if in_pytest_failure or in_cargo_failure:
            out.append(_fold_roots(line, roots))
            continue

        if _GO_SUMMARY_RE.match(line):
            in_jest_failure = False
            if go_buffer is not None:
                out.extend(_fold_roots(item, roots) for item in go_buffer)
                go_buffer = None
            out.append(_fold_roots(line, roots))
            continue

        if _GO_RUN_RE.match(line):
            in_jest_failure = False
            if go_buffer is not None:
                out.extend(_fold_roots(item, roots) for item in go_buffer)
            go_buffer = [line]
            continue

        if go_buffer is not None:
            go_buffer.append(line)
            if _GO_PASS_RE.match(line):
                omitted.extend(go_buffer)
                go_buffer = None
                continue
            if _GO_FAIL_RE.match(line) or line.startswith("panic:"):
                out.extend(_fold_roots(item, roots) for item in go_buffer)
                go_buffer = None
                continue
            continue

        if _JEST_FAIL_RE.match(line):
            in_jest_failure = True
            out.append(_fold_roots(line, roots))
            continue

        if in_jest_failure:
            if _JEST_PASS_RE.match(line):
                in_jest_failure = False
                omitted.append(line)
            else:
                out.append(_fold_roots(line, roots))
            continue

        if (
            _PYTEST_PASS_RE.match(line)
            or _PYTEST_DOTS_PASS_RE.match(line)
            or _PYTEST_BOILERPLATE_RE.match(line)
            or _JEST_PASS_RE.match(line)
            or _CARGO_PASS_RE.match(line)
            or _GO_PASS_RE.match(line)
        ):
            omitted.append(line)
            continue

        out.append(_fold_roots(line, roots))

    if go_buffer is not None:
        out.extend(_fold_roots(item, roots) for item in go_buffer)

    if omitted:
        noun = "line" if len(omitted) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted)))
    return "\n".join(out)


def _compress_build(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    grouped: dict[str, list[str]] = {}
    other_lines: list[str] = []
    omitted: list[str] = []
    last_file_key: str | None = None

    for line in lines:
        tsc_match = _BUILD_TSC_RE.match(line)
        if tsc_match is not None:
            file_key = _fold_roots(tsc_match.group("file"), roots)
            loc = f"{tsc_match.group('line')}:{tsc_match.group('col')}"
            rest = _fold_roots(tsc_match.group("rest"), roots)
            grouped.setdefault(file_key, []).append(f"  {loc}: {rest}")
            last_file_key = file_key
            continue

        colon_match = _BUILD_COLON_RE.match(line)
        if colon_match is not None:
            file_key = _fold_roots(colon_match.group("file"), roots)
            col = colon_match.group("col")
            loc = f"{colon_match.group('line')}:{col}" if col else colon_match.group("line")
            rest = _fold_roots(colon_match.group("rest"), roots)
            grouped.setdefault(file_key, []).append(f"  {loc}: {rest}")
            last_file_key = file_key
            continue

        if _BUILD_NOISE_RE.match(line) and not _BUILD_KEEP_GUARD_RE.search(line):
            last_file_key = None
            omitted.append(line)
            continue

        if line.strip():
            if last_file_key is not None and line.startswith((" ", "\t")):
                grouped[last_file_key].append(f"  {_fold_roots(line, roots)}")
            else:
                last_file_key = None
                other_lines.append(_fold_timestamps(_fold_roots(line, roots)))
        else:
            last_file_key = None

    out: list[str] = []
    for file_key, entries in grouped.items():
        out.append(f"{file_key}:")
        out.extend(entries)
    out.extend(_dedup_lines(other_lines))
    if omitted:
        noun = "line" if len(omitted) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted)))
    return "\n".join(out)


def _compress_status(raw: str, *, roots: tuple[str, ...]) -> str:
    folded = _fold_timestamps(_fold_roots(raw, roots))
    lines = [line.rstrip() for line in _split_lines(folded) if line.strip()]
    return "\n".join(_dedup_lines(lines))


def _compress_dedup(raw: str, *, roots: tuple[str, ...]) -> str:
    folded = _fold_timestamps(_fold_roots(raw, roots))
    return "\n".join(_dedup_lines(_split_lines(folded)))


def _compress_ok_line(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
    exit_code: int,
) -> str:
    folded = _fold_timestamps(_fold_roots(raw, roots))
    lines = [line.strip() for line in _split_lines(folded) if line.strip()]
    if exit_code == 0:
        if not lines:
            return "ok"
        first = lines[0]
        truncated = len(lines) > 1 or len(first) > _OK_LINE_MAX_CHARS
        if len(first) > _OK_LINE_MAX_CHARS:
            first = first[: _OK_LINE_MAX_CHARS - 3] + "..."
        result = first if first == "ok" or first.startswith("ok ") else f"ok {first}"
        if truncated:
            if session is not None:
                result = f"{result} {_slice_marker('full', session, raw)}"
            elif len(lines) > 1:
                extra = len(lines) - 1
                noun = "line" if extra == 1 else "lines"
                result = f"{result} [+{extra} {noun} omitted]"
            else:
                result = f"{result} [truncated]"
        return result

    if not lines:
        return f"err {exit_code}"
    summary = "; ".join(_dedup_lines(lines))
    if len(summary) > _ERR_LINE_MAX_CHARS:
        summary = summary[: _ERR_LINE_MAX_CHARS - 3] + "..."
        if session is not None:
            return f"err {exit_code} {summary} {_slice_marker('full', session, raw)}"
        return f"err {exit_code} {summary} [truncated]"
    return f"err {exit_code} {summary}"


def compress_output(
    text: str,
    compressor: str,
    *,
    session: SessionStore | None = None,
    trusted_roots: tuple[Path, ...] = (),
    exit_code: int = 0,
) -> str:
    """Strip ANSI codes and compress command output using the named strategy."""
    raw = strip_ansi(text)
    name = _COMPRESSOR_ALIASES.get(compressor, compressor)
    if name == "raw":
        return raw

    roots = _normalize_roots(trusted_roots)
    if name == "diff":
        return _compress_diff(raw, session=session, roots=roots)
    if name == "traceback":
        return _compress_traceback(raw, session=session, roots=roots)
    if name == "test":
        return _compress_test(raw, session=session, roots=roots)
    if name == "build":
        return _compress_build(raw, session=session, roots=roots)
    if name == "status":
        return _compress_status(raw, roots=roots)
    if name == "dedup":
        return _compress_dedup(raw, roots=roots)
    if name == "ok_line":
        return _compress_ok_line(raw, session=session, roots=roots, exit_code=exit_code)
    raise ValueError(f"Unknown compressor: {compressor!r}")
