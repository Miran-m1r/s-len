"""Zero-API-cost deterministic context and transcript compaction for S-len."""

from __future__ import annotations

import re

from tokdsl.compressors import (
    _fold_ids,
    _fold_roots,
    _fold_timestamps,
    _normalize_roots,
    _slice_marker,
    _split_lines,
    compress_output,
)
from tokdsl.fluff import trim_assistant_fluff
from tokdsl.masker import strip_ansi
from tokdsl.session import SessionStore

_FENCE_OPEN_RE = re.compile(r"^```[^\n`]*\s*$")
_FENCE_CLOSE_RE = re.compile(r"^```\s*$")
_MUST_KEEP_RE = re.compile(
    r"(?:"
    r"\$[a-z]{2,32}(?![A-Za-z0-9_])"
    r"|@[a-z][A-Za-z0-9_]*"
    r"|\berr\s+"
    r"|\bslice:[A-Za-z0-9_-]+"
    r"|\b[A-Za-z0-9_./-]+\.[A-Za-z0-9]+:\d+"
    r"|\b(?:ERROR|FAILED|FAILURE|WARNING|PANIC|Exception|Traceback)\b"
    r"|^\s*#{1,6}\s+"
    r")"
)
_ENVELOPE_NOISE_RE = re.compile(
    r"^\s*(?:[-=_*]{4,}|\[(?:tool|system|assistant|debug)\s+meta[^\]]*\]|Request ID:\s*\S+|Duration:\s*[\d.]+m?s)\s*$",
    re.IGNORECASE,
)


def _compact_paragraph(
    lines: list[str],
    *,
    session: SessionStore | None,
    roots: tuple[str, ...],
    max_section_lines: int,
) -> str:
    processed: list[str] = []
    for idx, line in enumerate(lines):
        if _ENVELOPE_NOISE_RE.match(line) and not _MUST_KEEP_RE.search(line):
            continue
        if _MUST_KEEP_RE.search(line):
            cleaned_fluff = line
        else:
            cleaned_fluff = trim_assistant_fluff(line, strip_open_prefix=(idx == 0))
            if not cleaned_fluff.strip():
                continue
        cleaned = _fold_ids(_fold_timestamps(_fold_roots(cleaned_fluff.rstrip(), roots)))
        processed.append(cleaned)

    if not processed:
        return ""

    # Deduplicate consecutive or repeated identical non-empty lines while preserving order.
    deduped: list[str] = []
    counts: dict[str, int] = {}
    i = 0
    while i < len(processed):
        cur = processed[i]
        run = 1
        while i + run < len(processed) and processed[i + run] == cur:
            run += 1
        if run > 1 and cur.strip():
            deduped.append(f"{cur} [x{run}]")
        else:
            deduped.append(cur)
        i += run

    # Also fold repeated standalone non-must-keep lines across the paragraph.
    if len(deduped) > 6:
        folded: list[str] = []
        for ln in deduped:
            key = ln.strip()
            if not key or _MUST_KEEP_RE.search(ln):
                folded.append(ln)
                continue
            counts[key] = counts.get(key, 0) + 1
            if counts[key] == 1:
                folded.append(ln)
        deduped = folded

    if len(deduped) <= max_section_lines:
        return "\n".join(deduped)

    # Reserve at least 1 line for the slice marker so head and tail never overlap.
    budget = max(2, max_section_lines - 1)
    head_n = min(10, max(1, (budget * 2) // 3))
    tail_n = min(6, max(1, budget - head_n))
    if head_n + tail_n >= len(deduped):
        head_n = max(1, len(deduped) // 2)
        tail_n = max(1, len(deduped) - head_n - 1)
    head = deduped[:head_n]
    tail = deduped[-tail_n:]
    middle = deduped[head_n : len(deduped) - tail_n]

    kept_mid: list[str] = []
    omitted_mid: list[str] = []
    for ln in middle:
        if _MUST_KEEP_RE.search(ln):
            kept_mid.append(ln)
        else:
            omitted_mid.append(ln)

    out = list(head)
    out.extend(kept_mid)
    if omitted_mid:
        noun = "line" if len(omitted_mid) == 1 else "lines"
        out.append(_slice_marker(f"{len(omitted_mid)} {noun}", session, "\n".join(omitted_mid)))
    out.extend(tail)
    return "\n".join(out)


def compact_context(
    text: str,
    *,
    session: SessionStore | None = None,
    trusted_roots: tuple = (),
    max_section_lines: int = 40,
) -> str:
    """Compact long agent transcripts and tool histories deterministically.

    Preserves `$xx` opaque secret aliases, `@a` session aliases, `err ` codes,
    `slice:<id>` markers, headings, and `file:line` references while routing
    fenced command blocks through the universal `auto` compressor.
    """
    if max_section_lines < 4:
        raise ValueError("max_section_lines must be >= 4")
    raw = strip_ansi(text)
    if not raw.strip():
        return ""

    roots = _normalize_roots(trusted_roots)
    lines = _split_lines(raw)
    segments: list[str] = []
    seen_blocks: set[str] = set()

    idx = 0
    total = len(lines)
    para: list[str] = []

    def _flush_para() -> None:
        if not para:
            return
        block_text = "\n".join(para)
        compacted = _compact_paragraph(
            para,
            session=session,
            roots=roots,
            max_section_lines=max_section_lines,
        )
        para.clear()
        if not compacted:
            return
        if len(compacted) > 80 and not _MUST_KEEP_RE.search(block_text):
            if compacted in seen_blocks:
                return
            seen_blocks.add(compacted)
        segments.append(compacted)

    while idx < total:
        line = lines[idx]
        if _FENCE_OPEN_RE.match(line):
            _flush_para()
            fence_header = line.strip()
            end_idx: int | None = None
            for scan in range(idx + 1, total):
                if _FENCE_CLOSE_RE.match(lines[scan]):
                    end_idx = scan
                    break
            if end_idx is None:
                body_lines = lines[idx + 1 :]
                idx = total
            else:
                body_lines = lines[idx + 1 : end_idx]
                idx = end_idx + 1
            body = "\n".join(body_lines)
            compressed_body = compress_output(
                body,
                "auto",
                session=session,
                trusted_roots=trusted_roots,
            )
            if not compressed_body:
                continue
            fenced = f"{fence_header}\n{compressed_body}\n```"
            if len(compressed_body) > 80 and not _MUST_KEEP_RE.search(compressed_body):
                if fenced in seen_blocks:
                    continue
                seen_blocks.add(fenced)
            segments.append(fenced)
            continue

        if not line.strip():
            _flush_para()
            idx += 1
            continue

        para.append(line)
        idx += 1

    _flush_para()
    return "\n\n".join(segments)
