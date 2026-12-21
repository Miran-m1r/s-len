import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tokdsl import benchmark
from tokdsl.benchmark import TURNS, format_report, main, run_benchmark


def test_v01_benchmark_passes_all_spec_gates():
    res = run_benchmark(Path("tests/fixtures"), mcp_prefix="mcp__tokdsl__")
    assert res["round_trip_fidelity"] == 1.0
    assert res["secret_leaks"] == 0
    assert res["t2_via_x_allowed"] == 0
    for scorer_name in ("o200k_base", "cl100k_base", "single_digit_proxy"):
        curve = res["net_savings_curve"][scorer_name]
        assert curve["uncached"][5] > 0, f"{scorer_name} uncached turn-5 failed: {curve}"
        assert curve["cached"][3] > 0, f"{scorer_name} cached turn-3 failed: {curve}"
    report = format_report(res)
    assert "o200k_base" in report


def test_benchmark_reports_expected_structure_and_json_cli(capsys):
    res = run_benchmark(Path("tests/fixtures"), mcp_prefix="mcp__tokdsl__")
    assert res["turns"] == list(TURNS)
    assert res["mcp_prefix"] == "mcp__tokdsl__"

    expected_workloads = {
        "diff",
        "python_traceback",
        "node_stack",
        "pytest",
        "jest_build",
        "file_batch",
        "git_ship",
        "app_open",
        "env_mask",
    }
    assert expected_workloads.issubset(res["workloads"].keys())

    if importlib.util.find_spec("ctok") is not None:
        for name in ("ctok_3", "ctok_4.7", "ctok_4.8"):
            assert name in res["scorers"]
            assert name in res["prompt_tax"]
            assert name in res["net_savings_curve"]

    rc = main(["--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["round_trip_fidelity"] == 1.0
    assert payload["secret_leaks"] == 0
    assert payload["t2_via_x_allowed"] == 0
    assert "o200k_base" in payload["prompt_tax"]
    assert payload["prompt_tax"]["o200k_base"]["total"] == (
        payload["prompt_tax"]["o200k_base"]["skill_md"]
        + payload["prompt_tax"]["o200k_base"]["tools_list"]
    )


def test_benchmark_does_not_touch_real_user_home(tmp_path: Path, monkeypatch):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    res = run_benchmark(Path("tests/fixtures"), mcp_prefix="mcp__tokdsl__")
    assert res["secret_leaks"] == 0
    assert not (fake_home / ".config" / "tokdsl").exists()
    assert not (fake_home / ".local" / "state" / "tokdsl").exists()


def test_cli_bench_forwards_json_fixtures_and_mcp_prefix(tmp_path: Path):
    alt_fixtures = tmp_path / "alt_fixtures"
    shutil.copytree(Path("tests/fixtures"), alt_fixtures)
    env = {
        "PYTHONPATH": "src",
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tokdsl.cli",
            "bench",
            "--json",
            "--fixtures",
            str(alt_fixtures),
            "--mcp-prefix",
            "mcp__custom__",
        ],
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["mcp_prefix"] == "mcp__custom__"
    assert payload["passed"] is True
    assert payload["round_trip_fidelity"] == 1.0
    assert payload["secret_leaks"] == 0
    assert payload["t2_via_x_allowed"] == 0
    for scorer_name in payload["scorers"]:
        curve = payload["net_savings_curve"][scorer_name]
        assert curve["uncached"]["5"] > 0
        assert curve["cached"]["3"] > 0


def test_benchmark_gate_failure_path(monkeypatch, capsys):
    monkeypatch.setattr(
        benchmark,
        "_check_secret_leaks",
        lambda *_args, **_kwargs: (1, ["probe_failed"]),
    )
    res = run_benchmark(Path("tests/fixtures"), mcp_prefix="mcp__tokdsl__")
    assert res["passed"] is False
    report = format_report(res)
    assert "gate=FAIL" in report
    assert "probe_failed" in report
    rc = main(["--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["secret_leak_issues"] == ["probe_failed"]

