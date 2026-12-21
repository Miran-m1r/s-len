import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from tokdsl.config import load_config
from tokdsl.engine import Engine
from tokdsl.tokenizer_bench import load_scorers


def _subproc_env(home: Path) -> dict[str, str]:
    return {
        "PYTHONPATH": "src",
        "HOME": str(home),
        "TOKDSL_NO_KEYCHAIN": "1",
        "PATH": os.environ.get("PATH", ""),
    }


def _make_engine(tmp_path: Path) -> tuple[Engine, Path]:
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    cfg = load_config(cli_roots=[root], state_dir=tmp_path / "state")
    return Engine(cfg, use_keychain=False), root


def test_mcp_stdio_roundtrip_and_t2_refusal(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "hello.txt").write_text("hello world\n")
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "x", "arguments": {"s": f"r {root}/hello.txt"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "x", "arguments": {"s": f"del {root}/hello.txt"}},
        },
    ]
    payload = "\n".join(json.dumps(m) for m in msgs) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "mcp", "--root", str(root)],
        input=payload,
        text=True,
        capture_output=True,
        env=_subproc_env(tmp_path),
        timeout=15,
    )
    assert proc.returncode == 0
    replies = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(replies) == 4
    tools = [t["name"] for t in replies[1]["result"]["tools"]]
    assert tools == ["x", "x2", "h"]
    assert "hello world" in replies[2]["result"]["content"][0]["text"]
    assert "err need_t2" in replies[3]["result"]["content"][0]["text"]


def test_mcp_binary_read_safe_jsonrpc(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "bin.dat").write_bytes(b"\x89PNG\x00\xff\xfe\x00data")
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "x", "arguments": {"s": f"r {root}/bin.dat"}},
    }
    proc = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "mcp", "--root", str(root)],
        input=json.dumps(msg) + "\n",
        text=True,
        capture_output=True,
        env=_subproc_env(tmp_path),
        timeout=15,
    )
    assert proc.returncode == 0
    reply = json.loads(proc.stdout.strip())
    assert "binary" in reply["result"]["content"][0]["text"].lower()


def test_skill_md_within_token_budget():
    text = Path("SKILL.md").read_text()
    assert text.startswith("---\n")
    assert "name: tokdsl" in text
    scorers = load_scorers(use_hf=False)
    assert scorers["o200k_base"](text) <= 400
    if "ctok_4.7" in scorers:
        assert scorers["ctok_4.7"](text) <= 400


def test_mcp_protocol_errors_and_safe_loop(tmp_path: Path, monkeypatch):
    from tokdsl import mcp_server

    assert [t["name"] for t in mcp_server.TOOLS] == ["x", "x2", "h"]
    assert list(mcp_server.TOOLS[0]["inputSchema"]["properties"]) == ["s"]
    assert list(mcp_server.TOOLS[1]["inputSchema"]["properties"]) == ["s"]
    assert list(mcp_server.TOOLS[2]["inputSchema"]["properties"]) == ["topic"]

    engine, root = _make_engine(tmp_path)
    secret = "sk-proj-superSecretValue1234567890"
    alias = engine.vault.mask_value(secret, category="credential")

    assert mcp_server.handle_request(
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        engine,
        "sess1",
    ) is None
    assert mcp_server.handle_request(
        {"jsonrpc": "2.0", "method": "notifications/cancelled"},
        engine,
        "sess1",
    ) is None

    ping = mcp_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "ping"}, engine, "sess1")
    assert ping == {"jsonrpc": "2.0", "id": 1, "result": {}}

    bad_req = mcp_server.handle_request({"id": 2, "method": "ping"}, engine, "sess1")
    assert bad_req["error"]["code"] == -32600

    unknown_method = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 3, "method": "nope/method"}, engine, "sess1"
    )
    assert unknown_method["error"]["code"] == -32601

    unknown_tool = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rm", "arguments": {}}},
        engine,
        "sess1",
    )
    assert unknown_tool["error"]["code"] == -32602

    bad_params_cases = [
        {"name": "x", "arguments": {}},
        {"name": "x", "arguments": {"s": 123}},
        {"name": "x2", "arguments": {"s": "gs", "extra": "x"}},
        {"name": "h", "arguments": {"topic": 42}},
        {"name": "h", "arguments": {"bad": "x"}},
    ]
    for idx, params in enumerate(bad_params_cases, start=10):
        resp = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": params},
            engine,
            "sess1",
        )
        assert resp["error"]["code"] == -32602

    help_index = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "h", "arguments": {}}},
        engine,
        "sess1",
    )
    assert "fs:" in help_index["result"]["content"][0]["text"]
    help_fs = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "h", "arguments": {"topic": "fs"}}},
        engine,
        "sess1",
    )
    assert "del <path>" in help_fs["result"]["content"][0]["text"]

    # Unexpected exception in execute() must be caught, scrubbed, and keep loop alive.
    def _boom(*_a, **_kw):
        print("stray stdout noise")
        raise RuntimeError(f"boom {secret}")

    with patch.object(engine, "execute", side_effect=_boom):
        err_resp = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "x", "arguments": {"s": "gs"}}},
            engine,
            "sess1",
        )
    assert err_resp["result"]["isError"] is True
    err_text = err_resp["result"]["content"][0]["text"]
    assert secret not in err_text
    assert alias in err_text

    # serve_stdio handles malformed JSON, stray print to stdout, and still replies cleanly.
    target = root / "a.txt"
    target.write_text("ok\n")
    in_lines = "\n".join(
        [
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "x", "arguments": {"s": f"r {target}"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 31, "method": "ping"}),
        ]
    ) + "\n"
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    real_exec = engine.execute

    def _noisy_exec(script, **kwargs):
        print("must not corrupt stdout")
        return real_exec(script, **kwargs)

    monkeypatch.setattr(sys, "stdin", io.StringIO(in_lines))
    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)
    with patch.object(engine, "execute", side_effect=_noisy_exec):
        mcp_server.serve_stdio(engine)
    replies = [json.loads(line) for line in stdout_buf.getvalue().splitlines()]
    assert len(replies) == 3
    assert replies[0]["error"]["code"] == -32700
    assert replies[1]["result"]["content"][0]["text"].strip() == "ok"
    assert replies[2] == {"jsonrpc": "2.0", "id": 31, "result": {}}
    assert "must not corrupt stdout" in stderr_buf.getvalue()


def test_mcp_fresh_random_session_per_connection(tmp_path: Path, monkeypatch):
    from tokdsl import mcp_server

    engine, _ = _make_engine(tmp_path)
    seen: list[str] = []
    orig_exec = engine.execute

    def _spy(script, *, allow_t2=False, session_id="default"):
        seen.append(session_id)
        return orig_exec(script, allow_t2=allow_t2, session_id=session_id)

    line = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {"s": "rst"}}}
    ) + "\n"
    monkeypatch.setattr(engine, "execute", _spy)
    for _ in range(2):
        monkeypatch.setattr(sys, "stdin", io.StringIO(line))
        monkeypatch.setattr(sys, "stdout", io.StringIO())
        mcp_server.serve_stdio(engine)
    assert len(seen) == 2
    assert seen[0] != seen[1]


def test_cli_subcommands(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "note.txt"
    target.write_text("alpha\n")
    env = _subproc_env(tmp_path)

    # audit before any command exits cleanly with empty output
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "audit", "--tail", "5"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert p.stdout == ""

    # exec with script arg and session def
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "exec", "--root", str(root), "--session", "s1", f"def @r {target}\nr @r"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert "alpha" in p.stdout

    # exec reading from stdin via "-" and omitted arg
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "exec", "--root", str(root), "--session", "s1", "-"],
        input="r @r\n", text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert "alpha" in p.stdout

    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "exec", "--root", str(root), "--session", "s1"],
        input="r @r\n", text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert "alpha" in p.stdout

    # reset clears session defs
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "reset", "--session", "s1"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "exec", "--root", str(root), "--session", "s1", "r @r"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert "alpha" not in p.stdout
    assert "err " in p.stdout

    # exec --t2 allows deleting a file inside root
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "exec", "--t2", "--root", str(root), f"del {target}"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert not target.exists()

    # wrap with --compressor dedup and command flags
    p = subprocess.run(
        [
            sys.executable, "-m", "tokdsl.cli", "wrap",
            "--compressor", "dedup", "--root", str(root), "--",
            sys.executable, "-c", "print('dup'); print('dup'); print('dup')",
        ],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert "dup" in p.stdout
    assert "3" in p.stdout or "x3" in p.stdout

    # mask reads stdin and masks credentials without adding extra newline
    secret = "sk-proj-abc123XYZ789012345"
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "mask", "--root", str(root)],
        input=f"token={secret}", text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    assert secret not in p.stdout
    assert "$" in p.stdout
    assert not p.stdout.endswith("\n")

    # audit --tail 2 returns last 2 valid JSONL entries
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "audit", "--tail", "2"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    assert p.returncode == 0
    lines = [json.loads(line) for line in p.stdout.strip().splitlines()]
    assert len(lines) == 2
    assert lines[-1]["tool"] == "wrap"

    # bench fails cleanly with message when tokdsl.benchmark is absent
    p = subprocess.run(
        [sys.executable, "-m", "tokdsl.cli", "bench"],
        text=True, capture_output=True, env=env, timeout=15,
    )
    if not Path("src/tokdsl/benchmark.py").exists():
        assert p.returncode != 0
        assert "benchmark" in p.stderr.lower()
