import json
from pathlib import Path

from tokdsl.tokenizer_bench import (
    OPCODE_CANDIDATES,
    generate_token_matrix,
    load_scorers,
    pick_best_alias_scheme,
    score_candidates,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _assert_opcode_matrix_invariants(matrix: dict) -> None:
    primary = matrix["primary_scorers"]
    opcodes = matrix["opcodes"]
    cand_scores = matrix["candidate_scores"]["opcodes"]

    chosen_tokens = [entry["token"] for entry in opcodes.values()]
    assert len(chosen_tokens) == len(set(chosen_tokens)), "duplicate opcode tokens chosen"

    for op_id, entry in opcodes.items():
        token = entry["token"]
        assert token.isascii(), f"{op_id} chose non-ASCII token: {entry}"
        assert entry["worst_case"] <= 2, f"{op_id} exceeded 2 tokens: {entry}"
        for scorer_name in primary:
            assert entry["scores"][scorer_name] <= 2, (
                f"{op_id} ({token}) exceeded 2 tokens on {scorer_name}: {entry['scores']}"
            )

        chosen_key = (
            max(entry["scores"][name] for name in primary),
            sum(entry["scores"][name] for name in primary) / len(primary),
        )
        other_chosen = set(chosen_tokens) - {token}
        for cand in OPCODE_CANDIDATES[op_id]:
            if not cand.isascii() or cand in other_chosen:
                continue
            cs = cand_scores[cand]
            cand_key = (
                max(cs[name] for name in primary),
                sum(cs[name] for name in primary) / len(primary),
            )
            assert cand_key >= chosen_key, (
                f"{op_id} chose {token!r} {chosen_key} but unused {cand!r} is cheaper {cand_key}"
            )


def test_scorers_include_required_baselines():
    scorers = load_scorers(use_hf=False)
    for key in ("cl100k_base", "o200k_base", "o200k_harmony", "single_digit_proxy"):
        assert key in scorers
    assert scorers["single_digit_proxy"]("123456") >= 6
    assert scorers["o200k_base"]("123456") == 2
    assert scorers["o200k_base"]("<|endoftext|>") >= 1
    assert scorers["cl100k_base"]("<|endoftext|>") >= 1
    assert scorers["o200k_harmony"]("<|endoftext|>") >= 1
    assert scorers["single_digit_proxy"]("<|endoftext|>") >= 1


def test_score_candidates_and_alias_scheme():
    scorers = load_scorers(use_hf=False)
    scores = score_candidates(["def", "r", "read", "§ab", "$ab", "k_ab"], scorers)
    assert scores["def"]["o200k_base"] == 1
    alias = pick_best_alias_scheme(scorers)
    assert alias["alias_alphabet"] == "abcdefghijklmnopqrstuvwxyz"
    assert alias["alias_prefix"].isascii() and len(alias["alias_prefix"]) > 0
    assert alias["ref_prefix"].isascii() and len(alias["ref_prefix"]) > 0
    assert alias["alias_prefix"] != alias["ref_prefix"]
    # Across all 676 two-letter pairs, '$' hits max 3 tokens on o200k_base/single_digit_proxy
    # (10 rare pairs) and on ctok_4.7/4.8 (600/676 pairs; 76 common bigrams score 2).
    # Standalone '~' hits max 3 on ctok_4.8 and max 4 on ctok_4.7 (and max 4 in context on both).
    assert alias["max_tokens_len2"] <= 3
    assert alias["probe_max_tokens_len2_by_scorer"]["o200k_base"] <= 2
    assert alias["probe_max_tokens_len2_by_scorer"]["single_digit_proxy"] <= 2


def test_generate_token_matrix_enforces_core_opcode_cap(tmp_path: Path):
    out = tmp_path / "tokens.json"
    matrix = generate_token_matrix(out, use_hf=False)
    assert out.exists()
    for key in (
        "scorers",
        "notes",
        "tool_names",
        "opcodes",
        "alias_prefix",
        "ref_prefix",
        "alias_alphabet",
        "alias_min_len",
        "expensive_terms",
    ):
        assert key in matrix
    assert set(matrix["tool_names"].keys()) == {"x", "x2", "h"}
    if "ctok_4.8" in matrix["scorers"]:
        assert "ctok_4.8" in matrix["primary_scorers"]
    _assert_opcode_matrix_invariants(matrix)

    if "ctok_4.7" in matrix["scorers"]:
        assert matrix["opcodes"]["pkg"]["token"] != "pkg"
        assert matrix["opcodes"]["clipg"]["token"] != "clipg"
        assert matrix["opcodes"]["tst"]["token"] == "t"
        assert matrix["opcodes"]["bld"]["token"] == "b"
        assert matrix["opcodes"]["rm"]["token"] == "del"
        assert matrix["opcodes"]["envn"]["token"] == "env"


def test_committed_spec_tokens_json_matches_generator(tmp_path: Path):
    spec_path = REPO_ROOT / "spec" / "tokens.json"
    assert spec_path.exists()
    on_disk = json.loads(spec_path.read_text(encoding="utf-8"))
    _assert_opcode_matrix_invariants(on_disk)

    regenerated = generate_token_matrix(tmp_path / "regen.json", use_hf=False)
    if regenerated["scorers"] == on_disk["scorers"]:
        assert on_disk == regenerated
