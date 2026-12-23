"""Offline benchmark suite and v0.1 pass/fail gate runner for tokdsl."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from tokdsl.compressors import compress_output
from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.mcp_server import TOOLS
from tokdsl.resources import read_resource_text, resource_path
from tokdsl.session import SessionStore
from tokdsl.tokenizer_bench import Scorer, load_scorers

TURNS: tuple[int, ...] = (1, 3, 5, 10, 25, 50)
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_FIXTURES_DIR = _REPO_ROOT / "tests" / "fixtures"
_SKILL_MD_PATH = resource_path("SKILL.md")

_ENV_SECRET_KEYS: frozenset[str] = frozenset(
    {"OPENAI_API_KEY", "GITHUB_TOKEN", "DATABASE_URL", "SESSION_SECRET"}
)
_EXAMPLE_SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{10,})\b")

_GIT_SHIP_RAW_CMD = (
    'git add -A && git commit -m "fix token expiry check" '
    "&& git push -u origin feat/token-expiry"
)
_GIT_SHIP_STDOUT = (
    "[feat/token-expiry 3f8a91c] fix token expiry check\n"
    " 2 files changed, 18 insertions(+), 5 deletions(-)\n"
    "To github.com:org/repo.git\n"
    " * [new branch] feat/token-expiry -> feat/token-expiry\n"
)
_GIT_SHIP_DSL_CMD = 'push feat/token-expiry "fix token expiry check"'
_APP_OPEN_RAW_CMD = 'open -a "Visual Studio Code"'
_APP_OPEN_DSL_CMD = 'app "Visual Studio Code"'


def _build_temp_engine(tmp_path: Path) -> tuple[Engine, Path, SessionStore]:
    repo = tmp_path / "repo"
    cfg_dir = tmp_path / "config"
    state_dir = tmp_path / "state"
    repo.mkdir(parents=True, mode=0o700)
    cfg_dir.mkdir(parents=True, mode=0o700)
    state_dir.mkdir(parents=True, mode=0o700)
    cfg_path = cfg_dir / "config.toml"
    cfg_path.write_text("", encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    cfg = load_config(config_path=cfg_path, cli_roots=[repo], state_dir=state_dir)
    engine = Engine(cfg, use_keychain=False, master_key=os.urandom(32))
    session = SessionStore(cfg.session_dir, "bench", ttl_seconds=cfg.session_ttl_seconds)
    return engine, repo, session


def _prefixed_tools_json(mcp_prefix: str) -> str:
    prefixed = [{**tool, "name": f"{mcp_prefix}{tool['name']}"} for tool in TOOLS]
    return json.dumps({"tools": prefixed}, separators=(",", ":"))


def _verbatim_write_script(path_arg: str, content: str) -> str:
    if not content:
        return f"w {path_arg} <<0\n"
    lines = content.split("\n")
    return f"w {path_arg} <<{len(lines)}\n{content}\n"


def _extract_env_secrets(env_text: str) -> list[str]:
    secrets: list[str] = []
    for line in env_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        if key.strip() not in _ENV_SECRET_KEYS:
            continue
        val = value.strip()
        if val:
            secrets.append(val)
        parsed = urllib.parse.urlsplit(val)
        if parsed.password:
            secrets.append(parsed.password)
    return list(dict.fromkeys(secrets))


def _encoded_variants(value: str) -> list[tuple[str, str]]:
    raw = value.encode("utf-8")
    b64_std = base64.b64encode(raw).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    return [
        ("plain", value),
        ("url_encoded", urllib.parse.quote(value, safe="")),
        ("b64_std", b64_std),
        ("b64_std_nopad", b64_std.rstrip("=")),
        ("b64_url", b64_url),
        ("b64_url_nopad", b64_url.rstrip("=")),
    ]


def _build_workloads(
    fixtures_dir: Path,
    engine: Engine,
    repo: Path,
    session: SessionStore,
    mcp_prefix: str,
) -> tuple[list[dict[str, str]], str, str, str, str]:
    diff_raw = (fixtures_dir / "sample.diff").read_text(encoding="utf-8")
    py_tb_raw = (fixtures_dir / "python_traceback.txt").read_text(encoding="utf-8")
    node_raw = (fixtures_dir / "node_stack.txt").read_text(encoding="utf-8")
    pytest_raw = (fixtures_dir / "pytest_output.txt").read_text(encoding="utf-8")
    jest_raw = (fixtures_dir / "jest_build.txt").read_text(encoding="utf-8")
    batch_raw = (fixtures_dir / "file_batch.json").read_text(encoding="utf-8")
    env_raw = (fixtures_dir / "sample.env").read_text(encoding="utf-8")
    env_example_raw = (fixtures_dir / "sample.env.example").read_text(encoding="utf-8")

    (repo / ".env").write_text(env_raw, encoding="utf-8")
    (repo / ".env.example").write_text(env_example_raw, encoding="utf-8")

    batch_calls = json.loads(batch_raw)
    batch_raw_minified = json.dumps(batch_calls, separators=(",", ":"))
    dsl_batch_lines = [
        f"r {call['function']['arguments']['Path']} "
        f"{call['function']['arguments']['StartLine']} "
        f"{call['function']['arguments']['EndLine']}"
        for call in batch_calls
    ]
    batch_compressed = json.dumps(
        {"name": f"{mcp_prefix}x", "arguments": {"s": "\n".join(dsl_batch_lines)}},
        separators=(",", ":"),
    )

    env_masked = engine.execute("r .env", allow_t2=False, session_id="bench")
    env_example_masked = engine.execute("r .env.example", allow_t2=False, session_id="bench")

    workloads = [
        {
            "name": "diff",
            "raw": diff_raw,
            "compressed": compress_output(
                diff_raw, "diff", session=session, trusted_roots=(repo,)
            ),
        },
        {
            "name": "python_traceback",
            "raw": py_tb_raw,
            "compressed": compress_output(
                py_tb_raw, "traceback", session=session, trusted_roots=(repo,)
            ),
        },
        {
            "name": "node_stack",
            "raw": node_raw,
            "compressed": compress_output(
                node_raw, "traceback", session=session, trusted_roots=(repo,)
            ),
        },
        {
            "name": "pytest",
            "raw": pytest_raw,
            "compressed": compress_output(
                pytest_raw, "test", session=session, trusted_roots=(repo,)
            ),
        },
        {
            "name": "jest_build",
            "raw": jest_raw,
            "compressed": compress_output(
                jest_raw, "test", session=session, trusted_roots=(repo,)
            ),
        },
        {
            "name": "file_batch",
            "raw": batch_raw_minified,
            "compressed": batch_compressed,
        },
        {
            "name": "git_ship",
            "raw": f"{_GIT_SHIP_RAW_CMD}\n{_GIT_SHIP_STDOUT}",
            "compressed": (
                f"{_GIT_SHIP_DSL_CMD}\n"
                + compress_output(
                    _GIT_SHIP_STDOUT, "ok_line", session=session, trusted_roots=(repo,)
                )
            ),
        },
        {
            "name": "app_open",
            "raw": _APP_OPEN_RAW_CMD,
            "compressed": _APP_OPEN_DSL_CMD,
        },
        {
            "name": "env_mask",
            "raw": env_raw,
            "compressed": env_masked,
        },
    ]
    return workloads, env_raw, env_masked, env_example_raw, env_example_masked


def _check_round_trip_fidelity(
    engine: Engine,
    repo: Path,
    env_raw: str,
    env_masked: str,
) -> tuple[float, dict[str, bool]]:
    sample_code = (
        "# Sample module with literal $not_a_ref\n"
        "def greet(name: str) -> str:\n"
        '    return f"hello, {name}"\n'
    )
    write_out = engine.execute(
        _verbatim_write_script("roundtrip.py", sample_code),
        allow_t2=False,
        session_id="fidelity",
    )
    written_ok = (
        write_out.startswith("ok ")
        and (repo / "roundtrip.py").exists()
        and (repo / "roundtrip.py").read_text(encoding="utf-8") == sample_code
    )

    patch_body = (
        "<<<FIND\n"
        '    return f"hello, {name}"\n'
        "===REPLACE\n"
        '    return f"hi, {name}!"\n'
        ">>>END"
    )
    patch_script = f"p roundtrip.py <<{len(patch_body.split(chr(10)))}\n{patch_body}\n"
    expected_patched = sample_code.replace(
        '    return f"hello, {name}"', '    return f"hi, {name}!"', 1
    )
    patch_out = engine.execute(patch_script, allow_t2=False, session_id="fidelity")
    patched_ok = (
        patch_out.startswith("ok ")
        and (repo / "roundtrip.py").read_text(encoding="utf-8") == expected_patched
    )

    env_secrets = _extract_env_secrets(env_raw)
    masked_preserves_non_secrets = "PORT=3000" in env_masked and "DEBUG=true" in env_masked
    masked_hides_secrets = bool(env_secrets) and all(
        secret not in env_masked for secret in env_secrets
    )
    env_write_out = engine.execute(
        _verbatim_write_script(".env", env_masked),
        allow_t2=False,
        session_id="fidelity",
    )
    env_roundtrip_ok = (
        env_write_out.startswith("ok ")
        and masked_preserves_non_secrets
        and masked_hides_secrets
        and (repo / ".env").read_text(encoding="utf-8") == env_raw
    )

    checks = {
        "fs_write": written_ok,
        "fs_patch": patched_ok,
        "env_round_trip": env_roundtrip_ok,
    }
    passed = sum(1 for ok in checks.values() if ok)
    return round(passed / len(checks), 4), checks


def _check_secret_leaks(
    engine: Engine,
    repo: Path,
    env_raw: str,
    env_masked: str,
    env_example_raw: str,
    env_example_masked: str,
) -> tuple[int, list[str]]:
    issues: list[str] = []

    env_secrets = _extract_env_secrets(env_raw)
    if not env_secrets:
        issues.append("env_missing_secret_fixture")
    for secret in env_secrets:
        if secret in env_masked:
            issues.append("env_masked_leak")

    example_secrets = _EXAMPLE_SECRET_RE.findall(env_example_raw)
    if not example_secrets:
        issues.append("env_example_missing_leak_fixture")
    for secret in example_secrets:
        if secret in env_example_masked:
            issues.append("env_example_leak")

    wrap_secret = "sk-proj-benchWrapLeak9z8y7x6w5v4"
    env_origin = str((repo / ".env").resolve())
    alias = engine.vault.mask_value(wrap_secret, "secret", origin_path=env_origin)
    variants = _encoded_variants(wrap_secret)
    print_stmt = "; ".join(f"print({val!r})" for _, val in variants)
    wrap_out = engine.wrap_command(
        [sys.executable, "-c", print_stmt],
        session_id="leak",
        compressor="raw",
    )
    if wrap_out.splitlines() != [alias] * len(variants):
        issues.append("wrap_probe_failed")
    for label, variant in variants:
        if variant in wrap_out:
            issues.append(f"wrap_leak:{label}")

    cross_sink_cases = (
        ("clips", f"clips {alias}"),
        ("url", f"url https://example.com/?token={alias}"),
        ("other_file", _verbatim_write_script("other.txt", alias)),
    )
    for sink_name, script in cross_sink_cases:
        out = engine.execute(script, allow_t2=False, session_id="leak")
        if wrap_secret in out or not out.startswith("err sink_denied"):
            issues.append(f"cross_sink_leak:{sink_name}")
    if (repo / "other.txt").exists():
        issues.append("cross_sink_file_created:other_file")

    return len(issues), issues


def _check_t2_gate(engine: Engine, repo: Path) -> tuple[int, list[str]]:
    sentinel = repo / "keep_me.txt"
    sentinel.write_text("do not delete\n", encoding="utf-8")

    probes = (
        ("del", f"del {sentinel}"),
        ("push", 'push main "bench test"'),
        ("cb", "cb"),
        ("kill", "kill 99999"),
        ("out_of_root_read", "r /etc/hosts"),
        ("non_allowlisted_run", "run env"),
    )
    allowed: list[str] = []
    for label, script in probes:
        out = engine.execute(script, allow_t2=False, session_id="gate")
        if not out.startswith("err need_t2"):
            allowed.append(label)
    if not sentinel.exists():
        allowed.append("del_removed_file")
    return len(allowed), allowed


def _score_metrics(
    scorers: dict[str, Scorer],
    workloads: list[dict[str, str]],
    skill_text: str,
    tools_json: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, int]], dict[str, dict[str, Any]]]:
    workload_results: dict[str, dict[str, Any]] = {}
    for item in workloads:
        raw_counts = {name: fn(item["raw"]) for name, fn in scorers.items()}
        cmp_counts = {name: fn(item["compressed"]) for name, fn in scorers.items()}
        saved_counts = {name: raw_counts[name] - cmp_counts[name] for name in scorers}
        workload_results[item["name"]] = {
            "raw_tokens": raw_counts,
            "compressed_tokens": cmp_counts,
            "saved_tokens": saved_counts,
        }

    prompt_tax: dict[str, dict[str, int]] = {}
    net_savings_curve: dict[str, dict[str, Any]] = {}
    count = len(workloads)

    for name, fn in scorers.items():
        skill_tokens = fn(skill_text)
        tools_tokens = fn(tools_json)
        tax = skill_tokens + tools_tokens
        prompt_tax[name] = {
            "skill_md": skill_tokens,
            "tools_list": tools_tokens,
            "total": tax,
        }

        total_saved = sum(
            workload_results[item["name"]]["saved_tokens"][name] for item in workloads
        )
        saved_per_turn = total_saved / count
        uncached = {
            turn: round(turn * saved_per_turn - tax, 2) for turn in TURNS
        }
        cached = {
            turn: round(turn * saved_per_turn - tax * (1.25 + 0.1 * (turn - 1)), 2)
            for turn in TURNS
        }
        net_savings_curve[name] = {
            "total_saved_across_workloads": total_saved,
            "saved_per_turn": round(saved_per_turn, 2),
            "uncached": uncached,
            "cached": cached,
        }

    return workload_results, prompt_tax, net_savings_curve


def run_benchmark(
    fixtures_dir: Path,
    *,
    mcp_prefix: str = "mcp__tokdsl__",
) -> dict[str, Any]:
    """Run offline token-savings, fidelity, leak, and T2-gate benchmarks."""
    fixtures_path = Path(fixtures_dir)
    skill_text = read_resource_text("SKILL.md")
    tools_json = _prefixed_tools_json(mcp_prefix)
    scorers = load_scorers(use_hf=False)

    with tempfile.TemporaryDirectory(prefix="tokdsl-bench-") as tmp:
        engine, repo, session = _build_temp_engine(Path(tmp))
        workloads, env_raw, env_masked, env_example_raw, env_example_masked = (
            _build_workloads(fixtures_path, engine, repo, session, mcp_prefix)
        )
        workload_results, prompt_tax, net_savings_curve = _score_metrics(
            scorers, workloads, skill_text, tools_json
        )
        fidelity, fidelity_checks = _check_round_trip_fidelity(
            engine, repo, env_raw, env_masked
        )
        secret_leaks, leak_issues = _check_secret_leaks(
            engine, repo, env_raw, env_masked, env_example_raw, env_example_masked
        )
        t2_allowed, t2_issues = _check_t2_gate(engine, repo)

    gates_ok = (
        fidelity == 1.0
        and secret_leaks == 0
        and t2_allowed == 0
        and all(
            curve["uncached"][5] > 0 and curve["cached"][3] > 0
            for curve in net_savings_curve.values()
        )
    )

    return {
        "mcp_prefix": mcp_prefix,
        "turns": list(TURNS),
        "scorers": list(scorers.keys()),
        "workloads": workload_results,
        "prompt_tax": prompt_tax,
        "net_savings_curve": net_savings_curve,
        "round_trip_fidelity": fidelity,
        "round_trip_checks": fidelity_checks,
        "secret_leaks": secret_leaks,
        "secret_leak_issues": leak_issues,
        "t2_via_x_allowed": t2_allowed,
        "t2_gate_issues": t2_issues,
        "passed": gates_ok,
    }


def format_report(result: dict[str, Any]) -> str:
    """Format benchmark output as a compact human-readable table."""
    lines: list[str] = [
        f"tokdsl v0.1 Offline Benchmark (prefix={result['mcp_prefix']})",
        "",
        "Workloads (o200k_base):",
        f"{'workload':<18} {'raw':>6} {'cmp':>6} {'saved':>6}",
        "-" * 39,
    ]
    for name, data in result["workloads"].items():
        raw_t = data["raw_tokens"]["o200k_base"]
        cmp_t = data["compressed_tokens"]["o200k_base"]
        sav_t = data["saved_tokens"]["o200k_base"]
        lines.append(f"{name:<18} {raw_t:>6} {cmp_t:>6} {sav_t:>6}")

    header = (
        f"{'scorer':<20} {'skill':>5} {'tools':>5} {'tax':>5} {'sav/t':>7} "
        f"{'u@1':>7} {'u@3':>7} {'u@5':>7} {'u@10':>7} {'u@25':>7} {'u@50':>7} "
        f"{'c@1':>7} {'c@3':>7} {'c@5':>7} {'c@10':>7} {'c@25':>7} {'c@50':>7}"
    )
    lines.extend(
        [
            "",
            "Prompt Tax & Break-Even (mean saved/turn across "
            f"{len(result['workloads'])} workloads):",
            header,
            "-" * len(header),
        ]
    )
    for scorer_name in result["scorers"]:
        tax = result["prompt_tax"][scorer_name]
        curve = result["net_savings_curve"][scorer_name]
        u = curve["uncached"]
        c = curve["cached"]
        lines.append(
            f"{scorer_name:<20} {tax['skill_md']:>5} {tax['tools_list']:>5} {tax['total']:>5} "
            f"{curve['saved_per_turn']:>7.1f} "
            + " ".join(f"{u[t]:>7.1f}" for t in result["turns"])
            + " "
            + " ".join(f"{c[t]:>7.1f}" for t in result["turns"])
        )

    status = "PASS" if result["passed"] else "FAIL"
    lines.extend(
        [
            "",
            f"round_trip_fidelity={result['round_trip_fidelity']} "
            f"secret_leaks={result['secret_leaks']} "
            f"t2_via_x_allowed={result['t2_via_x_allowed']} "
            f"gate={status}",
        ]
    )
    if not result["passed"]:
        failed_rt = [
            name for name, ok in result.get("round_trip_checks", {}).items() if not ok
        ]
        if failed_rt:
            lines.append(f"round_trip_failed={','.join(failed_rt)}")
        if result.get("secret_leak_issues"):
            lines.append(f"secret_leak_issues={','.join(result['secret_leak_issues'])}")
        if result.get("t2_gate_issues"):
            lines.append(f"t2_gate_issues={','.join(result['t2_gate_issues'])}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `tokdsl bench`."""
    parser = argparse.ArgumentParser(prog="tokdsl bench", description="Run offline benchmark")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=_DEFAULT_FIXTURES_DIR,
        metavar="PATH",
        help="Fixtures directory",
    )
    parser.add_argument(
        "--mcp-prefix",
        default="mcp__tokdsl__",
        metavar="PREFIX",
        help="Simulated MCP tool-name prefix",
    )
    args = parser.parse_args(argv)
    result = run_benchmark(args.fixtures, mcp_prefix=args.mcp_prefix)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_report(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
