from pathlib import Path
from tokdsl.tokenizer_bench import (
    generate_token_matrix,
    load_scorers,
    pick_best_alias_scheme,
    score_candidates,
)


def test_scorers_include_required_baselines():
    scorers = load_scorers(use_hf=False)
    for key in ("cl100k_base", "o200k_base", "o200k_harmony", "single_digit_proxy"):
        assert key in scorers
    assert scorers["single_digit_proxy"]("123456") >= 6
    assert scorers["o200k_base"]("123456") == 2


def test_score_candidates_and_alias_scheme():
    scorers = load_scorers(use_hf=False)
    scores = score_candidates(["def", "r", "read", "§ab", "$ab", "k_ab"], scorers)
    assert scores["def"]["o200k_base"] == 1
    alias = pick_best_alias_scheme(scorers)
    assert alias["alias_alphabet"] == "abcdefghijklmnopqrstuvwxyz"
    assert alias["alias_prefix"].isascii() and len(alias["alias_prefix"]) > 0
    assert alias["ref_prefix"].isascii() and len(alias["ref_prefix"]) > 0
    assert alias["alias_prefix"] != alias["ref_prefix"]
    assert alias["max_tokens_len2_by_scorer"]["o200k_base"] <= 3
    assert alias["max_tokens_len2_by_scorer"]["single_digit_proxy"] <= 3
    assert alias["probe_max_tokens_len2_by_scorer"]["o200k_base"] <= 2
    assert alias["probe_max_tokens_len2_by_scorer"]["single_digit_proxy"] <= 2
    # ctok 4.7 uses a 15,283-piece partial vocabulary where every non-empty ASCII
    # sigil + 2-letter alias scores 3 tokens; without ctok, probe max is <= 2.
    expected_probe_max = 3 if "ctok_4.7" in scorers else 2
    assert alias["probe_max_tokens_len2"] <= expected_probe_max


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
    for op_id, entry in matrix["opcodes"].items():
        assert entry["token"].isascii(), f"{op_id} chose non-ASCII token: {entry}"
        assert entry["worst_case"] <= 2, f"{op_id} exceeded 2 tokens: {entry}"
    # If ctok_4.7 is installed, pkg and clipg must fall back cleanly within <= 2.
    if "ctok_4.7" in matrix["scorers"]:
        assert matrix["opcodes"]["pkg"]["token"] != "pkg"
        assert matrix["opcodes"]["clipg"]["token"] != "clipg"
        assert matrix["opcodes"]["pkg"]["worst_case"] <= 2
        assert matrix["opcodes"]["clipg"]["worst_case"] <= 2
    else:
        assert matrix["opcodes"]["pkg"]["token"] == "pkg"
        assert matrix["opcodes"]["clipg"]["token"] == "clipg"
