"""Self-synchronizing line-oriented DSL parser with counted verbatim blocks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tokdsl.session import SessionStore

_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r")
_VERBATIM_RE = re.compile(r"<<([0-9]+)")
_HEREDOC_TAG_RE = re.compile(r"<<(?:'([A-Za-z_][A-Za-z0-9_-]*)'|([A-Za-z_][A-Za-z0-9_-]*))")


@dataclass(frozen=True)
class Directive:
    """Single parsed DSL directive with optional verbatim body."""

    line_no: int
    op: str
    args: tuple[str, ...]
    body: str | None = None


@dataclass(frozen=True)
class ParseError:
    """Per-line parse error emitted without discarding prior valid directives."""

    line_no: int
    message: str
    raw: str


def _split_lines_strict(text: str) -> list[str]:
    """Split strictly on CRLF, LF, or CR without splitting Unicode line separators."""
    if not text:
        return []
    lines = _LINE_BREAK_RE.split(text)
    if text.endswith(("\n", "\r")):
        lines.pop()
    return lines


def _tokenize_line(line: str) -> list[tuple[str, bool]] | str:
    """Tokenize one line manually, returning (token, was_quoted) pairs or an error message."""
    tokens: list[tuple[str, bool]] = []
    i = 0
    n = len(line)

    while i < n:
        while i < n and line[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break

        if line[i] == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                ch = line[i]
                if ch == "\\":
                    if i + 1 >= n:
                        return "unclosed quote"
                    nxt = line[i + 1]
                    if nxt in ('"', "\\"):
                        chars.append(nxt)
                    else:
                        chars.append("\\")
                        chars.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    closed = True
                    break
                chars.append(ch)
                i += 1
            if not closed:
                return "unclosed quote"
            if i < n and line[i] not in (" ", "\t"):
                return "expected space after closing quote"
            tokens.append(("".join(chars), True))
        else:
            start = i
            while i < n and line[i] not in (" ", "\t"):
                if line[i] == '"':
                    return "unexpected quote in unquoted token"
                i += 1
            tokens.append((line[start:i], False))

    return tokens


def _expand_token(tok: str, defs: dict[str, str]) -> str:
    if tok in defs and tok != "":
        return defs[tok]
    slash = tok.rfind("/")
    while slash > 0:
        prefix = tok[:slash]
        if prefix in defs:
            return defs[prefix].rstrip("/") + tok[slash:]
        slash = tok.rfind("/", 0, slash)
    return tok


def expand_defs(args: tuple[str, ...], defs: dict[str, str]) -> tuple[str, ...]:
    """Substitute exact alias matches or longest `<alias>/...` prefixes in a single pass."""
    if not defs or not args:
        return args
    return tuple(_expand_token(tok, defs) for tok in args)


def parse_script(
    script: str,
    session: SessionStore | None = None,
) -> list[Directive | ParseError]:
    """Parse a multi-line DSL script into directives and per-line parse errors.

    `def` directives are returned unapplied so the caller can commit them
    transactionally. Existing session definitions (if provided) are read once
    and substituted into directive arguments only, never into `def` alias names
    or verbatim `<<N` bodies.
    """
    lines = _split_lines_strict(script)
    items: list[Directive | ParseError] = []
    defs: dict[str, str] | None = None
    idx = 0
    total_lines = len(lines)

    while idx < total_lines:
        raw = lines[idx]
        line_no = idx + 1
        stripped = raw.strip(" \t")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        tokens = _tokenize_line(raw)
        if isinstance(tokens, str):
            items.append(ParseError(line_no, tokens, raw))
            idx += 1
            continue

        op = tokens[0][0]
        body: str | None = None
        last_text, last_quoted = tokens[-1]
        match = None if last_quoted else _VERBATIM_RE.fullmatch(last_text)

        heredoc_match = (
            _HEREDOC_TAG_RE.fullmatch(last_text)
            if (match is None and not last_quoted and len(tokens) >= 2 and op in ("w", "p", "http"))
            else None
        )

        if heredoc_match is not None:
            tag = heredoc_match.group(1) or heredoc_match.group(2)
            end_idx: int | None = None
            for scan in range(idx + 1, total_lines):
                if lines[scan] == tag:
                    end_idx = scan
                    break
            if end_idx is None:
                items.append(
                    ParseError(
                        line_no,
                        f"truncated verbatim block: missing closing '{tag}' line (use <<EOF...EOF or integer <<2)",
                        raw,
                    )
                )
                break
            body = "\n".join(lines[idx + 1 : end_idx])
            raw_args = tuple(tok for tok, _ in tokens[1:-1])
            idx = end_idx + 1
        elif (
            match is None
            and op == "p"
            and len(tokens) >= 2
            and idx + 1 < total_lines
            and lines[idx + 1].strip(" \t") == "<<<FIND"
        ):
            end_idx = None
            for scan in range(idx + 1, total_lines):
                if lines[scan].strip(" \t") == ">>>END":
                    end_idx = scan
                    break
            if end_idx is None:
                items.append(
                    ParseError(
                        line_no,
                        "truncated patch block: missing closing '>>>END' line",
                        raw,
                    )
                )
                break
            body = "\n".join(lines[idx + 1 : end_idx + 1])
            raw_args = tuple(tok for tok, _ in tokens[1:])
            idx = end_idx + 1
        elif match is not None:
            if len(tokens) == 1:
                items.append(
                    ParseError(line_no, "missing opcode before verbatim block", raw)
                )
                idx += 1
                continue

            count_digits = match.group(1).lstrip("0")
            expected_display = count_digits or "0"
            actual = total_lines - (idx + 1)
            if len(count_digits) > len(str(actual)):
                count: int | None = None
            else:
                count = int(count_digits) if count_digits else 0

            if count is None or count > actual:
                items.append(
                    ParseError(
                        line_no,
                        f"truncated verbatim block: expected {expected_display} lines, got {actual}",
                        raw,
                    )
                )
                break

            body = "\n".join(lines[idx + 1 : idx + 1 + count])
            raw_args = tuple(tok for tok, _ in tokens[1:-1])
            idx += 1 + count
        else:
            raw_args = tuple(tok for tok, _ in tokens[1:])
            idx += 1

        if defs is None:
            defs = session.list_defs() if session is not None else {}

        if defs and raw_args:
            if op == "def":
                args = (raw_args[0], *expand_defs(raw_args[1:], defs))
            else:
                args = expand_defs(raw_args, defs)
        else:
            args = raw_args

        items.append(Directive(line_no, op, args, body))

    return items
