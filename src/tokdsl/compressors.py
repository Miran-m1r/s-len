"""Output compressors for diffs, tracebacks, test runs, builds, logs, and status."""

from __future__ import annotations

import json
import re
import sysconfig
from pathlib import Path

from tokdsl.masker import strip_ansi
from tokdsl.session import SessionStore

_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r")
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)
_SPACE_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2} (\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_LONG_HEX_RE = re.compile(r"(?<!\$)\b(?:sha256:)?[0-9a-f]{32,64}\b")
_LS_LINE_RE = re.compile(
    r"^(?P<mode>[dlcbps-][rwxstST-]{9}[@+]?)\s+\d+\s+\S+\s+\S+\s+(?P<size>\d+(?:\.\d+)?[KMGT]?)\s+"
    r"(?P<date>[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]+)\s+(?P<name>.+)$"
)
_DIAG_LINE_RE = re.compile(
    r"^(?P<file>[^\s:()]+)(?::(?P<line>\d+)(?::(?P<col>\d+))?|\((?P<tline>\d+),(?P<tcol>\d+)\)):\s*(?P<rest>.+)$"
)
_DIAG_CARET_RE = re.compile(r"^[\s|^~]+$")
_DIAG_SUMMARY_RE = re.compile(r"^(?:Found \d+ error|All checks passed|Success: no issues found)")
_PKG_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"(?:Collecting|Downloading|Downloaded|Using cached|Requirement already satisfied|"
    r"Installing collected packages|Preparing metadata|Building wheel|Created wheel|"
    r"Stored in directory|Getting requirements to build|Running setup\.py|"
    r"Compiling|Checking|Blocking|Fresh|Fetching|Resolving|Extracting|Linking)\b"
    r"|(?:npm (?:WARN|notice)|added \d+ packages|up to date in|found 0 vulnerabilities|"
    r"Run `npm audit`|Progress:|Packages:|Done in \d)\b"
    r"|━+|\d+%\|"
    r")"
)
_CONTAINER_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"Step \d+/\d+ :|---> |Sending build context to Docker daemon|"
    r"#\d+ \[|CACHED$|exporting to image|exporting layers|writing image sha256:|"
    r"naming to |resolve image config|DONE \d+\.\d+s|\[stage-\d"
    r")"
)
_TABLE_BORDER_RE = re.compile(r"^\s*[+|][-+|= ]{3,}[+|]\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*-{5,}\s*$")
_AUTO_MAX_LINES = 60
_AUTO_HEAD_LINES = 20
_AUTO_TAIL_LINES = 10
_JSON_MAX_ROWS = 20

_DIFF_HEADER_RE = re.compile(
    r'^diff --git (?:"(a/[^"]+)"|(a/\S+))\s+(?:"(b/[^"]+)"|(b/\S+))\s*$'
)
_DIFF_INDEX_RE = re.compile(r"^index [0-9a-fA-F]+\.\.[0-9a-fA-F]+(?: \d+)?\s*$")
_LOCKFILE_BASENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
    }
)
_GENERATED_SUFFIXES: tuple[str, ...] = (".min.js", ".min.css", ".map", ".svg")


def _is_generated_diff_path(path: str) -> bool:
    rel = path.removeprefix("a/").removeprefix("b/")
    base = rel.rsplit("/", 1)[-1]
    return base in _LOCKFILE_BASENAMES or base.endswith(_GENERATED_SUFFIXES)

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
        for variant in (root,):
            raw_posix = variant.as_posix().rstrip("/")
            if raw_posix and len(raw_posix) > 1 and (
                raw_posix.startswith("/") or (len(raw_posix) > 2 and raw_posix[1] == ":")
            ):
                candidates.add(raw_posix)
            raw_native = str(variant).rstrip("/\\")
            if raw_native and len(raw_native) > 1 and (
                raw_native.startswith(("/", "\\")) or (len(raw_native) > 2 and raw_native[1] == ":")
            ):
                candidates.add(raw_native)
        try:
            resolved = root.resolve()
        except OSError:
            continue
        res_posix = resolved.as_posix().rstrip("/")
        if res_posix and len(res_posix) > 1 and (
            res_posix.startswith("/") or (len(res_posix) > 2 and res_posix[1] == ":")
        ):
            candidates.add(res_posix)
        res_native = str(resolved).rstrip("/\\")
        if res_native and len(res_native) > 1 and (
            res_native.startswith(("/", "\\")) or (len(res_native) > 2 and res_native[1] == ":")
        ):
            candidates.add(res_native)
    return tuple(sorted(candidates, key=len, reverse=True))


def _fold_roots(text: str, roots: tuple[str, ...]) -> str:
    if not roots:
        return text
    pattern = re.compile(
        r"(?<![A-Za-z0-9_./\\-])(?:"
        + "|".join(re.escape(root) for root in roots)
        + r")[/\\](?=[^\s\"'()\[\]{}<>,;:])"
    )
    return pattern.sub("", text)


def _fold_timestamps(text: str) -> str:
    return _SPACE_TS_RE.sub(r"\1", _ISO_TS_RE.sub(r"\1", text))


def _fold_ids(text: str) -> str:
    """Fold UUIDs and 32-64 char hex digests (e.g. sha256) without touching `$xx` aliases."""
    return _LONG_HEX_RE.sub("<hex>", _UUID_RE.sub("<uuid>", text))


def _fold_pytest_banners(text: str) -> str:
    """Strip long >=5-char pytest `=`/`_` banner padding in O(n) time without corrupting pure dividers."""
    out: list[str] = []
    for line in _split_lines(text):
        left = line.lstrip("=_")
        prefix_len = len(line) - len(left)
        right = line.rstrip("=_")
        suffix_len = len(line) - len(right)
        if prefix_len >= 5 and suffix_len >= 5 and prefix_len < len(line):
            inner = line[prefix_len : len(line) - suffix_len].strip()
            if inner and inner.strip("=_"):
                out.append(inner)
                continue
        if prefix_len >= 5 and not left.strip():
            # Pure divider line of `=` or `_` chars -> omit safely.
            continue
        out.append(line)
    return "\n".join(out)


def _archive_middle(
    lines: list[str],
    *,
    session: SessionStore | None,
    max_lines: int = _AUTO_MAX_LINES,
    head_n: int = _AUTO_HEAD_LINES,
    tail_n: int = _AUTO_TAIL_LINES,
) -> list[str]:
    if len(lines) <= max_lines:
        return lines
    omitted = lines[head_n : len(lines) - tail_n]
    noun = "line" if len(omitted) == 1 else "lines"
    marker = _slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted))
    return [*lines[:head_n], marker, *lines[-tail_n:]]


def _compress_json(raw: str, *, session: SessionStore | None) -> str | None:
    stripped = raw.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None

    if (
        isinstance(data, list)
        and len(data) >= 3
        and all(isinstance(item, dict) for item in data)
    ):
        cols = list(data[0].keys())
        if cols and all(list(item.keys()) == cols for item in data):
            all_rows = [json.dumps([item[c] for c in cols], separators=(",", ":"), ensure_ascii=False) for item in data]
            header = f"cols={json.dumps(cols, separators=(',', ':'), ensure_ascii=False)} ({len(data)} rows)"
            if len(all_rows) > _JSON_MAX_ROWS:
                omitted = all_rows[12:-3]
                noun = "row" if len(omitted) == 1 else "rows"
                marker = _slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted))
                body = [*all_rows[:12], marker, *all_rows[-3:]]
            else:
                body = all_rows
            return "\n".join([header, *body])

    return json.dumps(data, separators=(",", ":"), ensure_ascii=False)


def _compress_listing(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...] = (),
) -> str:
    lines = _split_lines(raw)
    out: list[str] = []
    for line in lines:
        if line.startswith("total ") and line[6:].strip().isdigit():
            continue
        m = _LS_LINE_RE.match(line)
        if m is not None:
            ftype = m.group("mode")[0]
            prefix = "d " if ftype == "d" else ("l " if ftype == "l" else "")
            name = _fold_roots(m.group("name"), roots)
            out.append(f"{prefix}{name} ({m.group('size')})")
        elif line.strip():
            out.append(_fold_roots(line.rstrip(), roots))
    return "\n".join(_archive_middle(out, session=session, max_lines=40, head_n=25, tail_n=10))


def _compress_table(raw: str, *, session: SessionStore | None, roots: tuple[str, ...]) -> str:
    lines = _split_lines(raw)
    out: list[str] = []
    for line in lines:
        if _TABLE_BORDER_RE.match(line) or _TABLE_SEP_RE.match(line):
            continue
        if not line.strip():
            continue
        folded = _fold_ids(_fold_timestamps(_fold_roots(line.strip(), roots)))
        if "|" in folded:
            cells = [c.strip() for c in folded.strip("|").split("|")]
            if any(c == "" for c in cells):
                out.append(" | ".join(cells))
            else:
                out.append(" ".join(cells))
        else:
            out.append(re.sub(r"\s{2,}", " ", folded))
    deduped = _dedup_lines(out)
    return "\n".join(_archive_middle(deduped, session=session, max_lines=35, head_n=20, tail_n=10))


def _compress_package_install(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    kept: list[str] = []
    omitted: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if _PKG_NOISE_RE.match(line) and not _BUILD_KEEP_GUARD_RE.search(line):
            omitted.append(line)
            continue
        kept.append(_fold_ids(_fold_timestamps(_fold_roots(stripped, roots))))
    out = _dedup_lines(kept)
    if omitted:
        noun = "line" if len(omitted) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted)))
    return "\n".join(out)


def _compress_container(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    kept: list[str] = []
    omitted: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        if _CONTAINER_NOISE_RE.match(line) and not _BUILD_KEEP_GUARD_RE.search(line):
            omitted.append(line)
            continue
        cleaned = _fold_ids(_fold_timestamps(_fold_roots(line.rstrip(), roots)))
        kept.append(cleaned)
    out = _archive_middle(_dedup_lines(kept), session=session, max_lines=50, head_n=20, tail_n=10)
    if omitted:
        noun = "line" if len(omitted) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted)))
    return "\n".join(out)


def _compress_diagnostics(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    lines = _split_lines(raw)
    grouped: dict[str, list[str]] = {}
    tail: list[str] = []
    omitted: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if _DIAG_CARET_RE.match(stripped):
            omitted.append(line)
            continue
        m = _DIAG_LINE_RE.match(line)
        if m is not None and not _DIAG_SUMMARY_RE.match(line):
            path = _fold_roots(m.group("file"), roots)
            lineno = m.group("line") or m.group("tline")
            col = m.group("col") or m.group("tcol")
            loc = f"{lineno}:{col}" if col else lineno
            rest = _fold_ids(_fold_timestamps(_fold_roots(m.group("rest").strip(), roots)))
            grouped.setdefault(path, []).append(f"  {loc}: {rest}")
            continue
        tail.append(_fold_ids(_fold_timestamps(_fold_roots(stripped, roots))))
    out: list[str] = []
    for path, entries in grouped.items():
        out.append(f"{path}:")
        out.extend(_dedup_lines(entries))
    out.extend(_dedup_lines(tail))
    if omitted:
        noun = "line" if len(omitted) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted)} {noun}", session, "\n".join(omitted)))
    return "\n".join(_archive_middle(out, session=session, max_lines=60, head_n=35, tail_n=15))


def _detect_auto_compressor(raw: str) -> str:
    lines = _split_lines(raw)
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return "dedup"
    joined = "\n".join(non_empty[:120])

    if "diff --git " in joined or (
        any(ln.startswith("--- ") for ln in non_empty[:40])
        and any(ln.startswith("+++ ") for ln in non_empty[:40])
        and any(ln.startswith("@@ ") for ln in non_empty[:60])
    ):
        return "diff"

    stripped = raw.strip()
    if stripped[0] in "{[":
        try:
            json.loads(stripped)
            return "json"
        except (json.JSONDecodeError, RecursionError, ValueError):
            pass

    if any(
        _PYTEST_FAIL_SECTION_RE.match(ln)
        or _PYTEST_SUMMARY_RE.match(ln)
        or _CARGO_SUMMARY_RE.match(ln)
        or _GO_RUN_RE.match(ln)
        or _JEST_SUMMARY_RE.match(ln)
        or ln.startswith("test session starts")
        for ln in non_empty
    ) or sum(1 for ln in non_empty if _PYTEST_PASS_RE.match(ln) or _CARGO_PASS_RE.match(ln)) >= 2:
        return "test"

    if "Traceback (most recent call last):" in joined or sum(
        1 for ln in non_empty if _JS_FRAME_PAREN_RE.match(ln) or _JS_FRAME_BARE_RE.match(ln)
    ) >= 2:
        return "traceback"

    if sum(1 for ln in non_empty if _PKG_NOISE_RE.match(ln)) >= 2:
        return "pkg"

    if (
        sum(1 for ln in non_empty if _CONTAINER_NOISE_RE.match(ln)) >= 2
        or non_empty[0].startswith(("CONTAINER ID", "IMAGE ID"))
    ):
        return "container"

    if sum(1 for ln in non_empty if _LS_LINE_RE.match(ln)) >= 3:
        return "listing"

    if sum(1 for ln in non_empty if _DIAG_LINE_RE.match(ln)) >= 2 or any(
        _DIAG_SUMMARY_RE.match(ln) for ln in non_empty
    ):
        return "diagnostics"

    if sum(1 for ln in non_empty if _TABLE_BORDER_RE.match(ln)) >= 2 or (
        len(non_empty) >= 3
        and sum(1 for ln in non_empty if len(re.split(r"\s{2,}|\|", ln.strip())) >= 3) >= 3
        and (
            non_empty[0].startswith(("NAME", "PID", "USER", "PROTO", "ID", "NAMESPACE", "+"))
            or any(ln.count("|") >= 2 for ln in non_empty[:5])
        )
    ):
        return "table"

    return "dedup"


def _compress_auto(
    raw: str,
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
) -> str:
    kind = _detect_auto_compressor(raw)
    if kind == "diff":
        return _compress_diff(raw, session=session, roots=roots)
    if kind == "json":
        res = _compress_json(raw, session=session)
        if res is not None:
            return res
    if kind == "test":
        return _fold_pytest_banners(_compress_test(raw, session=session, roots=roots))
    if kind == "traceback":
        return _compress_traceback(raw, session=session, roots=roots)
    if kind == "pkg":
        return _compress_package_install(raw, session=session, roots=roots)
    if kind == "container":
        return _compress_container(raw, session=session, roots=roots)
    if kind == "listing":
        return _compress_listing(raw, session=session, roots=roots)
    if kind == "diagnostics":
        return _compress_diagnostics(raw, session=session, roots=roots)
    if kind == "table":
        return _compress_table(raw, session=session, roots=roots)

    folded = _fold_ids(_fold_timestamps(_fold_roots(raw, roots)))
    lines = _dedup_lines(_split_lines(folded))
    return "\n".join(_archive_middle(lines, session=session))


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
    skip_section: list[str] | None = None
    skip_adds = 0
    skip_dels = 0
    skip_path = ""

    def _flush_skip() -> None:
        nonlocal skip_section, skip_adds, skip_dels, skip_path, truncated
        if skip_section is not None:
            marker = _slice_marker(
                f"lockfile/gen +{skip_adds}/-{skip_dels}",
                session,
                "\n".join(skip_section),
            )
            out.append(f"  {skip_path}: {marker}")
            skip_section = None
            skip_adds = 0
            skip_dels = 0
            skip_path = ""
            truncated = True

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
            _flush_skip()
            in_hunk = False
            old_path = header_match.group(1) or header_match.group(2)
            new_path = header_match.group(3) or header_match.group(4)
            current_headers = {old_path, new_path}
            out.append(_fold_roots(line, roots))
            if _is_generated_diff_path(new_path) and _is_generated_diff_path(old_path):
                skip_section = [line]
                skip_adds = 0
                skip_dels = 0
                skip_path = new_path.removeprefix("b/")
            continue

        if skip_section is not None:
            skip_section.append(line)
            if line.startswith("+") and not line.startswith("+++ "):
                skip_adds += 1
            elif line.startswith("-") and not line.startswith("--- "):
                skip_dels += 1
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
    _flush_skip()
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
    if name == "auto":
        return _compress_auto(raw, session=session, roots=roots)
    if name == "json":
        res = _compress_json(raw, session=session)
        return res if res is not None else _compress_dedup(raw, roots=roots)
    if name == "listing":
        return _compress_listing(raw, session=session, roots=roots)
    if name == "table":
        return _compress_table(raw, session=session, roots=roots)
    if name == "pkg":
        return _compress_package_install(raw, session=session, roots=roots)
    if name == "container":
        return _compress_container(raw, session=session, roots=roots)
    if name == "diagnostics":
        return _compress_diagnostics(raw, session=session, roots=roots)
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
