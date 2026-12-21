"""Offline cross-tokenizer verification spike for tokdsl v0.1."""

from __future__ import annotations

import importlib.metadata
import itertools
import json
import string
from pathlib import Path
from typing import Callable

import tiktoken

Scorer = Callable[[str], int]

ALIAS_ALPHABET = string.ascii_lowercase
ALIAS_PROBES = ["ab", "cd", "ef", "mn", "pr", "qz", "vx", "wt"]
ALL_LEN2_PAIRS = ["".join(pair) for pair in itertools.product(ALIAS_ALPHABET, repeat=2)]

PRIMARY_SCORER_ORDER = ("o200k_base", "ctok_4.7", "ctok_4.8", "single_digit_proxy")

CANDIDATE_PREFIXES = ["$", "@", "%", "#", "~", ":", "=", "_", "k", "s", "v", "k_", "§"]
COLLISION_FREE_SIGILS = ("$", "@")
PREFIX_REJECTION_REASONS: dict[str, str] = {
    "§": "non-ASCII character (rejected by tokenizer rule)",
    "k": "letter-only prefix collides with normal identifiers",
    "s": "letter-only prefix collides with normal identifiers (src, set, str, sys)",
    "v": "letter-only prefix collides with normal identifiers (var, val, vec)",
    "k_": "collides with snake_case identifiers",
    "_": "collides with private identifiers (_id, _db, _tmp)",
    "=": "collides with assignment syntax",
    ":": "collides with path:line, host:port, and URL syntax",
    "~": "collides with home directory ~/path",
    "%": "collides with URL-encoding (%20) and format specifiers",
    "#": "collides with comments, fragments, and markdown headings",
}

OPCODE_CANDIDATES: dict[str, list[str]] = {
    "r": ["r", "read", "rd", "cat"],
    "w": ["w", "write", "wr"],
    "p": ["p", "patch", "ed", "edit"],
    "g": ["g", "grep", "rg", "find"],
    "ls": ["ls", "tree", "dir"],
    "rm": ["rm", "del"],
    "def": ["def", "set", "let"],
    "rst": ["rst", "reset", "clr"],
    "sl": ["sl", "slice", "pg"],
    "gs": ["gs", "gst", "stat"],
    "gd": ["gd", "diff"],
    "gl": ["gl", "log"],
    "gb": ["gb", "br"],
    "gc": ["gc", "commit", "ci"],
    "gp": ["gp", "push"],
    "pull": ["pull", "pl"],
    "stash": ["stash", "st"],
    "prl": ["prl", "prs"],
    "prc": ["prc", "pr"],
    "tst": ["tst", "test", "t"],
    "bld": ["bld", "build", "b"],
    "lint": ["lint", "lt"],
    "pkg": ["pkg", "pk", "dep", "pack", "pm", "mod"],
    "ao": ["ao", "open", "app"],
    "ou": ["ou", "url"],
    "rv": ["rv", "rev", "reveal"],
    "ps": ["ps", "proc"],
    "port": ["port", "pt"],
    "kill": ["kill", "kl"],
    "clipg": ["clipg", "cg", "cget", "clip", "cb"],
    "clips": ["clips", "cs", "cset"],
    "envn": ["envn", "env"],
    "http": ["http", "req"],
    "run": ["run", "sh"],
    "h": ["h", "help"],
}

EXTRA_OPCODE_CANDIDATES = ["gr"]
TOOL_NAME_CANDIDATES = ["x", "x2", "h", "xc"]
SEPARATORS = [" ", ":", ";", "|", "->", "=>"]
DIGIT_VS_LETTER_SAMPLES = [
    "$ab",
    "$qz",
    "@ab",
    "§ab",
    "k_ab",
    "s_ab",
    "$12",
    "$34",
    "$1234",
    "$abcd",
    "s123456",
    "sabcd",
]
EXPENSIVE_TERMS = [
    "IndexOutOfBoundsException",
    "FileNotFoundError",
    "WaitMsBeforeAsync",
    "127.0.0.1",
    "2026-12-21T12:19:36Z",
    "550e8400-e29b-41d4-a716-446655440000",
    "sk-proj-abc123XYZ789012345",
    "__pycache__",
    "eslintrc",
    "configuration",
    "authentication",
    "implementation",
    "synchronization",
]

_HF_CANDIDATES = ("Qwen/Qwen2.5-0.5B", "Qwen/Qwen2.5-Coder-0.5B")
_last_hf_note = "not requested (use_hf=False)"


def _build_single_digit_proxy() -> tiktoken.Encoding:
    base = tiktoken.get_encoding("o200k_base")
    # Replace 1-3 digit chunking with single-digit splitting to approximate
    # Gemini split_digits=True and Qwen \p{N} behavior.
    pat = base._pat_str.replace(r"\p{N}{1,3}", r"\p{N}")
    return tiktoken.Encoding(
        name="single_digit_proxy",
        pat_str=pat,
        mergeable_ranks=base._mergeable_ranks,
        special_tokens=base._special_tokens,
    )


def _ctok_content_count(ctok_mod, pad_glyph: str, version: str, text: str) -> int:
    if not text:
        return 0
    tokens = ctok_mod.tokenize(text, version=version)
    idx = 0
    while idx < len(tokens) and tokens[idx] == pad_glyph:
        idx += 1
    return len(tokens) - idx


def _load_offline_hf_scorers() -> tuple[dict[str, Scorer], str]:
    try:
        from transformers import AutoTokenizer
    except Exception as exc:
        return {}, f"unavailable (transformers import failed: {type(exc).__name__})"

    loaded: dict[str, Scorer] = {}
    for model_id in _HF_CANDIDATES:
        try:
            tok = AutoTokenizer.from_pretrained(model_id, local_files_only=True)
        except Exception:
            continue
        key = f"hf:{model_id.split('/')[-1].lower()}"
        loaded[key] = lambda text, _tok=tok: len(_tok.encode(text, add_special_tokens=False))
    if not loaded:
        return {}, "unavailable (no cached non-gated open HF tokenizer found offline)"
    return loaded, f"loaded offline ({', '.join(loaded)})"


def load_scorers(use_hf: bool = False) -> dict[str, Scorer]:
    """Load offline token-count scorers across available tokenizer families."""
    global _last_hf_note

    cl100k = tiktoken.get_encoding("cl100k_base")
    o200k = tiktoken.get_encoding("o200k_base")
    o200k_harmony = tiktoken.get_encoding("o200k_harmony")
    sd_proxy = _build_single_digit_proxy()

    scorers: dict[str, Scorer] = {
        "cl100k_base": lambda text: len(cl100k.encode(text)),
        "o200k_base": lambda text: len(o200k.encode(text)),
        "o200k_harmony": lambda text: len(o200k_harmony.encode(text)),
        "single_digit_proxy": lambda text: len(sd_proxy.encode(text)),
    }

    try:
        import ctok
        from ctok.constants import PAD
    except ImportError:
        pass
    else:
        scorers["ctok_3"] = lambda text: _ctok_content_count(ctok, PAD, "3.0", text)
        scorers["ctok_4.7"] = lambda text: _ctok_content_count(ctok, PAD, "4.7", text)
        scorers["ctok_4.8"] = lambda text: _ctok_content_count(ctok, PAD, "4.8", text)

    if use_hf:
        hf_scorers, _last_hf_note = _load_offline_hf_scorers()
        scorers.update(hf_scorers)
    else:
        _last_hf_note = "not requested (use_hf=False)"

    return scorers


def scorer_notes() -> dict[str, str]:
    """Describe exactness vs approximation and availability for each scorer."""
    notes: dict[str, str] = {
        "cl100k_base": "exact (tiktoken cl100k_base, GPT-3.5/4 legacy)",
        "o200k_base": "exact (tiktoken o200k_base, GPT-4o/o-series)",
        "o200k_harmony": "exact (tiktoken o200k_harmony, Harmony-format o200k)",
        "single_digit_proxy": (
            "approximation (o200k_base regex with \\p{N}{1,3} replaced by \\p{N} "
            "to model Gemini split_digits=True and Qwen \\p{N})"
        ),
    }
    try:
        import ctok
    except ImportError:
        notes["ctok"] = "unavailable (ctok not installed in current Python environment)"
    else:
        version = importlib.metadata.version("ctok")
        v3_size = len(ctok.pieces("3.0"))
        v47_size = len(ctok.pieces("4.7"))
        notes["ctok"] = (
            f"available offline (ctok {version}); leading ⟨pad⟩ message-frame tokens stripped "
            "for content counts"
        )
        notes["ctok_3"] = (
            f"approximation (ctok {version} v3.0 reconstructed witness vocabulary, "
            f"{v3_size} pieces; Claude 3-4.6)"
        )
        notes["ctok_4.7"] = (
            f"approximation (ctok {version} v4.7 partial reconstructed witness vocabulary, "
            f"{v47_size} pieces; Claude 4.7; under-merges rare pairs so scores may be conservative)"
        )
        notes["ctok_4.8"] = (
            f"approximation (ctok {version} v4.8 reusing v4.7 {v47_size}-piece vocabulary "
            "with bow-less 6-token frame; Claude 4.8+)"
        )
    notes["hf"] = _last_hf_note
    return notes


def _primary_scorers(scorers: dict[str, Scorer]) -> list[str]:
    return [name for name in PRIMARY_SCORER_ORDER if name in scorers]


def score_candidates(candidates: list[str], scorers: dict[str, Scorer]) -> dict[str, dict[str, int]]:
    """Score each candidate string across all loaded scorers."""
    return {
        candidate: {name: fn(candidate) for name, fn in scorers.items()}
        for candidate in candidates
    }


def _ctok_sample_pairs() -> list[str]:
    # Deterministic uniform sample of 26 pairs covering every starting letter plus probes.
    diag = [ch + ch for ch in ALIAS_ALPHABET]
    return list(dict.fromkeys(ALIAS_PROBES + diag))


def _measure_prefix_stats(
    prefix: str,
    scorers: dict[str, Scorer],
    primary: list[str],
    context_prefix: str = "",
) -> tuple[dict[str, int], dict[str, float], int, float]:
    max_by_scorer: dict[str, int] = {}
    mean_by_scorer: dict[str, float] = {}
    ctok_pairs = _ctok_sample_pairs()

    for name, fn in scorers.items():
        pairs = ctok_pairs if name.startswith("ctok_") else ALL_LEN2_PAIRS
        base = fn(context_prefix.rstrip()) if context_prefix else 0
        counts = [fn(f"{context_prefix}{prefix}{pair}") - base for pair in pairs]
        max_by_scorer[name] = max(counts)
        mean_by_scorer[name] = round(sum(counts) / len(counts), 3)

    worst = max(max_by_scorer[name] for name in primary)
    mean_primary = round(sum(mean_by_scorer[name] for name in primary) / len(primary), 3)
    return max_by_scorer, mean_by_scorer, worst, mean_primary


def pick_best_alias_scheme(scorers: dict[str, Scorer]) -> dict[str, object]:
    """Select collision-free ASCII alias/ref prefixes minimizing worst-case token cost."""
    primary = _primary_scorers(scorers)
    prefix_comparison: dict[str, dict[str, object]] = {}

    for prefix in CANDIDATE_PREFIXES:
        max_by, mean_by, worst, mean_primary = _measure_prefix_stats(prefix, scorers, primary)
        ctx_max, ctx_mean, ctx_worst, ctx_mean_primary = _measure_prefix_stats(
            prefix, scorers, primary, context_prefix="r "
        )
        prefix_comparison[prefix] = {
            "is_ascii": prefix.isascii(),
            "collision_free_sigil": prefix in COLLISION_FREE_SIGILS,
            "rejection_reason": PREFIX_REJECTION_REASONS.get(prefix),
            "worst_case_len2": worst,
            "mean_primary_len2": mean_primary,
            "max_tokens_len2_by_scorer": max_by,
            "mean_tokens_len2_by_scorer": mean_by,
            "context_worst_case_len2": ctx_worst,
            "context_mean_primary_len2": ctx_mean_primary,
            "context_max_tokens_len2_by_scorer": ctx_max,
            "context_mean_tokens_len2_by_scorer": ctx_mean,
        }

    ranked = sorted(
        COLLISION_FREE_SIGILS,
        key=lambda p: (
            prefix_comparison[p]["context_worst_case_len2"],
            prefix_comparison[p]["context_mean_primary_len2"],
            prefix_comparison[p]["worst_case_len2"],
            prefix_comparison[p]["mean_primary_len2"],
        ),
    )
    alias_prefix, ref_prefix = ranked[0], ranked[1]

    probe_max_by: dict[str, int] = {}
    probe_mean_by: dict[str, float] = {}
    for name, fn in scorers.items():
        counts = [fn(f"{alias_prefix}{pair}") for pair in ALIAS_PROBES]
        probe_max_by[name] = max(counts)
        probe_mean_by[name] = round(sum(counts) / len(counts), 3)
    probe_worst = max(probe_max_by[name] for name in primary)

    chosen = prefix_comparison[alias_prefix]
    return {
        "alias_prefix": alias_prefix,
        "ref_prefix": ref_prefix,
        "alias_alphabet": ALIAS_ALPHABET,
        "alias_min_len": 2,
        "primary_scorers": primary,
        "max_tokens_len2": chosen["worst_case_len2"],
        "mean_tokens_len2": chosen["mean_primary_len2"],
        "max_tokens_len2_by_scorer": chosen["max_tokens_len2_by_scorer"],
        "mean_tokens_len2_by_scorer": chosen["mean_tokens_len2_by_scorer"],
        "context_max_tokens_len2_by_scorer": chosen["context_max_tokens_len2_by_scorer"],
        "context_mean_tokens_len2_by_scorer": chosen["context_mean_tokens_len2_by_scorer"],
        "probe_pairs": ALIAS_PROBES,
        "probe_max_tokens_len2": probe_worst,
        "probe_max_tokens_len2_by_scorer": probe_max_by,
        "probe_mean_tokens_len2_by_scorer": probe_mean_by,
        "digit_vs_letter": score_candidates(DIGIT_VS_LETTER_SAMPLES, scorers),
        "prefix_comparison": prefix_comparison,
    }


def _select_opcodes(
    scorers: dict[str, Scorer],
    primary: list[str],
) -> tuple[dict[str, dict[str, object]], dict[str, dict[str, int]]]:
    all_candidates = list(
        dict.fromkeys(
            cand
            for cands in OPCODE_CANDIDATES.values()
            for cand in cands
        )
    )
    all_candidates.extend(c for c in EXTRA_OPCODE_CANDIDATES if c not in all_candidates)
    scores_map = score_candidates(all_candidates, scorers)

    selected: dict[str, dict[str, object]] = {}
    used_tokens: set[str] = set()
    for op_id, cands in OPCODE_CANDIDATES.items():
        ascii_cands = [cand for cand in cands if cand.isascii()]
        if not ascii_cands:
            raise ValueError(f"No ASCII candidates for opcode {op_id!r}")

        def stats(cand: str) -> tuple[int, float]:
            s = scores_map[cand]
            worst = max(s[name] for name in primary)
            mean = sum(s[name] for name in primary) / len(primary)
            return worst, mean

        viable = [
            (
                stats(cand)[0],
                stats(cand)[1],
                0 if cand == op_id else 1,
                len(cand),
                cand,
            )
            for cand in ascii_cands
            if cand not in used_tokens and stats(cand)[0] <= 2
        ]
        if not viable:
            raise ValueError(
                f"Opcode {op_id!r} has no unused ASCII candidate <= 2 tokens across {primary}: "
                f"{ {c: scores_map[c] for c in ascii_cands} }"
            )
        worst, mean, _is_not_canon, _length, chosen = min(viable)
        used_tokens.add(chosen)

        selected[op_id] = {
            "token": chosen,
            "canonical": op_id,
            "replaced_due_to_cap": op_id.isascii() and stats(op_id)[0] > 2,
            "worst_case": worst,
            "mean_primary": round(mean, 3),
            "scores": scores_map[chosen],
        }

    return selected, scores_map


def _build_alias_prefix_note(alias_scheme: dict[str, object], primary: list[str]) -> str:
    comp = alias_scheme["prefix_comparison"]
    punct_sigils = ("$", "@", "%", "#", "_", ":", "=", "~")

    def sig(prefix: str) -> tuple[tuple[str, int, float], ...]:
        entry = comp[prefix]
        cmax = entry["context_max_tokens_len2_by_scorer"]
        cmean = entry["context_mean_tokens_len2_by_scorer"]
        return tuple((name, cmax[name], cmean[name]) for name in primary)

    def fmt(signature: tuple[tuple[str, int, float], ...]) -> str:
        return "; ".join(f"{name} max {mx} / mean {mn:.3f}" for name, mx, mn in signature)

    groups: dict[tuple[tuple[str, int, float], ...], list[str]] = {}
    for pfx in punct_sigils:
        if pfx in comp:
            groups.setdefault(sig(pfx), []).append(pfx)

    parts = [
        f"{', '.join(pfxs)} ({fmt(signature)})"
        for signature, pfxs in groups.items()
    ]
    return (
        "In DSL context ('r <pfx><xx>'), ASCII punctuation sigil groups scored: "
        + " | ".join(parts)
        + f". Selected '{alias_scheme['alias_prefix']}' for secret aliases and "
        + f"'{alias_scheme['ref_prefix']}' for LZ77 refs as collision-free ASCII sigils."
    )


def generate_token_matrix(output_path: Path, use_hf: bool = False) -> dict:
    """Measure candidates across scorers and write spec/tokens.json."""
    scorers = load_scorers(use_hf=use_hf)
    primary = _primary_scorers(scorers)
    notes = scorer_notes()
    opcodes, op_candidate_scores = _select_opcodes(scorers, primary)
    alias_scheme = pick_best_alias_scheme(scorers)
    tool_scores = score_candidates(TOOL_NAME_CANDIDATES, scorers)
    separator_scores = score_candidates(SEPARATORS, scorers)
    expensive_scores = score_candidates(EXPENSIVE_TERMS, scorers)

    replaced_for_cap = {
        op_id: entry["token"]
        for op_id, entry in opcodes.items()
        if entry["replaced_due_to_cap"]
    }
    replaced_for_cost = {
        op_id: entry["token"]
        for op_id, entry in opcodes.items()
        if entry["token"] != op_id and not entry["replaced_due_to_cap"]
    }
    all_replaced = {
        op_id: entry["token"]
        for op_id, entry in opcodes.items()
        if entry["token"] != op_id
    }
    if all_replaced:
        notes["opcode_replacements"] = (
            f"Minimized opcodes across primary scorers {primary}: {all_replaced} "
            f"(replaced for <=2 cap: {replaced_for_cap}; "
            f"replaced for lower worst-case/mean: {replaced_for_cost})"
        )
    notes["alias_prefix_note"] = _build_alias_prefix_note(alias_scheme, primary)

    matrix: dict[str, object] = {
        "scorers": list(scorers.keys()),
        "primary_scorers": primary,
        "notes": notes,
        "tool_names": {name: tool_scores[name] for name in ("x", "x2", "h")},
        "opcodes": opcodes,
        "alias_prefix": alias_scheme["alias_prefix"],
        "ref_prefix": alias_scheme["ref_prefix"],
        "alias_alphabet": alias_scheme["alias_alphabet"],
        "alias_min_len": alias_scheme["alias_min_len"],
        "alias_scheme": alias_scheme,
        "separators": separator_scores,
        "expensive_terms": expensive_scores,
        "candidate_scores": {
            "opcodes": op_candidate_scores,
            "tools": tool_scores,
            "prefixes": score_candidates(CANDIDATE_PREFIXES, scorers),
            "digit_vs_letter": alias_scheme["digit_vs_letter"],
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(matrix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return matrix
