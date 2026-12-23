"""Rule-based EN/TR filler and politeness trimmer for S-len (zero API cost)."""

from __future__ import annotations

import re

_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_PROTECTED_RE = re.compile(
    r"(?:"
    r"\$[a-z]{2,32}(?![A-Za-z0-9_])"
    r"|@[a-z][A-Za-z0-9_]*"
    r"|\berr\s+"
    r"|\bslice:[A-Za-z0-9_-]+"
    r"|\b[A-Za-z0-9_./-]+\.[A-Za-z0-9]+:\d+"
    r"|https?://\S+"
    r")"
)
_NEGATION_TOKENS = frozenset(
    {
        "not",
        "no",
        "never",
        "none",
        "nothing",
        "without",
        "only",
        "except",
        "unless",
        "don't",
        "dont",
        "doesn't",
        "doesnt",
        "didn't",
        "didnt",
        "can't",
        "cant",
        "won't",
        "wont",
        "değil",
        "degil",
        "ama",
        "fakat",
        "ancak",
        "hariç",
        "haric",
        "sadece",
        "yalnız",
        "yalniz",
        "sakın",
        "sakin",
        "asla",
        "yok",
        "olmadan",
    }
)

# Leading politeness / preamble patterns (applied only to plain prose outside code/quotes).
_EN_IN_OPENERS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:(?:hi|hello|hey)(?:\s+there)?[,!.\s]+)?",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\s*(?:i\s+was\s+wondering\s+if\s+(?:you\s+could\s+)?|could\s+you\s+please\s+|can\s+you\s+please\s+|would\s+you\s+mind\s+|please\s+(?:can\s+you\s+|could\s+you\s+)?|could\s+you\s+|can\s+you\s+help\s+me\s+(?:to\s+)?|can\s+you\s+|help\s+me\s+(?:to\s+)?|i\s+need\s+you\s+to\s+|please\s+)",
        re.IGNORECASE,
    ),
)
_EN_IN_CLOSERS: tuple[str, ...] = (
    "thanks in advance",
    "thank you so much",
    "thank you in advance",
    "thank you very much",
    "thank you",
    "many thanks",
    "thanks a lot",
    "thanks",
    "if possible",
    "when you get a chance",
    "please",
)
_TR_IN_OPENERS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:(?:merhaba|selam|selamlar|merhabalar|günaydın|iyi\s+günler)[,!.\s]+)?",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\s*(?:(?:rica\s+etsem|mümkünse|lütfen|acaba|zahmet\s+olmazsa|eğer\s+mümkünse)[,!\s]+)+",
        re.IGNORECASE,
    ),
)
_TR_IN_CLOSERS: tuple[str, ...] = (
    "şimdiden çok teşekkür ederim",
    "şimdiden çok teşekkürler",
    "şimdiden teşekkür ederim",
    "şimdiden teşekkürler",
    "çok teşekkür ederim",
    "çok teşekkürler",
    "teşekkür ederim",
    "teşekkürler",
    "sağ olun",
    "sağolun",
    "sağ ol",
    "sağol",
    "kolay gelsin",
    "rica ederim",
    "mümkünse",
    "lütfen",
)
_TR_REQUEST_TAILS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\s+(?:yapabilir\s+misin(?:iz)?|edebilir\s+misin(?:iz)?)\s*\??$", re.IGNORECASE), ""),
)

# Assistant boilerplate openers / closers partitioned by language (for history compaction & output trimming).
_EN_OUT_OPEN_LINES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:great\s+question|good\s+question|that's\s+a\s+great\s+question|sure(?:\s+thing)?|certainly|of\s+course|absolutely|happy\s+to\s+help|i'?d\s+be\s+happy\s+to\s+help|here(?:'s|\s+is)\s+(?:a|the)\s+(?:quick\s+|short\s+|clear\s+)?(?:summary|answer|breakdown|explanation)|let\s+me\s+(?:explain|break\s+that\s+down|help\s+with\s+that))[!,.: ]*$",
        re.IGNORECASE,
    ),
)
_TR_OUT_OPEN_LINES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:harika\s+(?:bir\s+)?soru|güzel\s+soru|elbette|tabii(?:\s+ki)?|memnuniyetle\s+yardımcı\s+olurum|memnuniyetle)[!,.: ]*$",
        re.IGNORECASE,
    ),
)
_EN_OUT_CLOSE_LINES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:let\s+me\s+know\s+if\s+you\s+(?:have\s+any(?:\s+other)?\s+questions|need\s+anything\s+else|want\s+me\s+to\s+.+)|hope\s+this\s+helps|feel\s+free\s+to\s+ask(?:\s+.+)?|if\s+you\s+have\s+any\s+questions.*)[!.\s]*$",
        re.IGNORECASE,
    ),
)
_TR_OUT_CLOSE_LINES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:başka\s+(?:bir\s+)?(?:sorun(?:uz)?|isteğin(?:iz)?)\s+olursa.*|yardımcı\s+olabileceğim\s+başka.*|umarım\s+(?:yardımcı\s+olmuştur|işine\s+yarar))[!.\s]*$",
        re.IGNORECASE,
    ),
)
_EN_OUT_OPEN_PREFIX_RE = re.compile(
    r"^\s*(?:(?:great|good)\s+question[!.,\s]+|(?:sure|certainly|of\s+course|absolutely)[,!.\s]+|i'?d\s+be\s+happy\s+to\s+help[!.,\s]+)",
    re.IGNORECASE,
)
_TR_OUT_OPEN_PREFIX_RE = re.compile(
    r"^\s*(?:harika\s+(?:bir\s+)?soru[!.,\s]+|(?:elbette|tabii(?:\s+ki)?)[,!.\s]+)",
    re.IGNORECASE,
)


def _strip_closing_phrases(text: str, phrases: tuple[str, ...]) -> str:
    """Strip trailing boilerplate phrases in O(n) time without regex backtracking."""
    cur = text.rstrip()
    changed = True
    while changed and cur:
        changed = False
        trimmed = cur.rstrip(" \t.!?,")
        lowered = trimmed.replace("İ", "i").replace("I", "ı").lower()
        for phrase in phrases:
            if lowered.endswith(phrase):
                cut = len(trimmed) - len(phrase)
                if cut == 0 or trimmed[cut - 1] in " \t,!.":
                    cur = trimmed[:cut].rstrip(" \t,!")
                    changed = True
                    break
    return cur


def _negation_tokens(text: str) -> list[str]:
    folded = text.replace("İ", "i").replace("I", "ı").lower()
    words = re.findall(r"[a-zçğıöşü']+", folded)
    return [w for w in words if w in _NEGATION_TOKENS]


def _protected_hits(text: str) -> list[str]:
    return _PROTECTED_RE.findall(text)


def _safe_candidate(original: str, candidate: str) -> str:
    cleaned = re.sub(r"[ \t]{2,}", " ", candidate).strip()
    if len(cleaned) < 3:
        return original
    # Fail safe if any negation, constraint, secret alias, or file:line token disappeared.
    if _negation_tokens(original) != _negation_tokens(cleaned):
        return original
    if _protected_hits(original) != _protected_hits(cleaned):
        return original
    return cleaned


def _trim_prose_input(text: str, lang: str) -> str:
    if not text.strip():
        return text
    # Leave quoted literals untouched by skipping aggressive trim when unbalanced/quoted start.
    out = text.strip()
    if lang in ("auto", "en"):
        for pat in _EN_IN_OPENERS:
            out = pat.sub("", out, count=1)
        out = _strip_closing_phrases(out, _EN_IN_CLOSERS)
    if lang in ("auto", "tr"):
        for pat in _TR_IN_OPENERS:
            out = pat.sub("", out, count=1)
        out = _strip_closing_phrases(out, _TR_IN_CLOSERS)
        for pat, repl in _TR_REQUEST_TAILS:
            if pat.search(out):
                out = pat.sub(repl, out, count=1)
                break
    return _safe_candidate(text.strip(), out)


def trim_input(text: str, *, lang: str = "auto") -> str:
    """Strip harmless EN/TR politeness & filler wrappers while keeping code, quotes, negations, and refs."""
    if lang not in ("auto", "en", "tr"):
        raise ValueError(f"Invalid lang: {lang!r}")
    if not text or not text.strip():
        return text
    if text.lstrip().startswith('"'):
        return text
    if "```" not in text:
        return _trim_prose_input(text, lang)

    # Line-by-line fence tracking protects both closed and unclosed fenced code blocks.
    lines = text.splitlines(keepends=True)
    out_parts: list[str] = []
    prose_buf: list[str] = []
    in_fence = False
    for line in lines:
        if line.lstrip().startswith("```"):
            if not in_fence and prose_buf:
                prose_txt = "".join(prose_buf)
                out_parts.append(_trim_prose_input(prose_txt, lang) + ("\n" if prose_txt.endswith("\n") else ""))
                prose_buf.clear()
            in_fence = not in_fence
            out_parts.append(line)
            continue
        if in_fence:
            out_parts.append(line)
        else:
            prose_buf.append(line)
    if prose_buf:
        prose_txt = "".join(prose_buf)
        out_parts.append(_trim_prose_input(prose_txt, lang))
    return "".join(out_parts).strip()


def trim_assistant_fluff(
    text: str,
    *,
    lang: str = "auto",
    strip_open_prefix: bool = True,
) -> str:
    """Remove boilerplate assistant opener/closer filler outside code blocks and protected lines."""
    if lang not in ("auto", "en", "tr"):
        raise ValueError(f"Invalid lang: {lang!r}")
    if not text or not text.strip():
        return text

    open_lines: list[re.Pattern[str]] = []
    close_lines: list[re.Pattern[str]] = []
    prefix_pats: list[re.Pattern[str]] = []
    if lang in ("auto", "en"):
        open_lines.extend(_EN_OUT_OPEN_LINES)
        close_lines.extend(_EN_OUT_CLOSE_LINES)
        prefix_pats.append(_EN_OUT_OPEN_PREFIX_RE)
    if lang in ("auto", "tr"):
        open_lines.extend(_TR_OUT_OPEN_LINES)
        close_lines.extend(_TR_OUT_CLOSE_LINES)
        prefix_pats.append(_TR_OUT_OPEN_PREFIX_RE)

    lines = text.splitlines()
    kept: list[str] = []
    in_fence = False
    removed_any = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            kept.append(line)
            continue
        if in_fence or _PROTECTED_RE.search(line):
            kept.append(line)
            continue
        if any(pat.match(line) for pat in (*open_lines, *close_lines)):
            removed_any = True
            continue
        cleaned = line
        if strip_open_prefix and idx == 0:
            for ppat in prefix_pats:
                cleaned = ppat.sub("", cleaned, count=1)
        if cleaned != line:
            removed_any = True
        kept.append(_safe_candidate(line, cleaned) if cleaned != line else line)

    result = "\n".join(kept).strip()
    if removed_any:
        return result
    return result if result else text
