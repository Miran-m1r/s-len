from pathlib import Path

import pytest

from tokdsl.compressors import compress_output
from tokdsl.session import SessionStore


def test_compress_diff_strips_metadata_and_keeps_changes(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s1")
    raw = (
        "diff --git a/src/a.py b/src/a.py\n"
        "index 4a2c1f0..9b8e3d1 100644\n"
        "--- a/src/a.py\n+++ b/src/a.py\n"
        "@@ -10,5 +10,5 @@ def f():\n"
        " a = 1\n b = 2\n-c = 3\n+c = 4\n d = 5\n"
    )
    out = compress_output(raw, "diff", session=s)
    assert "index 4a2c1f0" not in out
    assert "-c = 3" in out and "+c = 4" in out
    assert len(out) < len(raw)


def test_compress_python_traceback_collapses_lib_frames_with_slice(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s2")
    tb = (
        "Traceback (most recent call last):\n"
        '  File "/repo/src/auth.py", line 42, in verify\n'
        "    jwt.decode(tok)\n"
        '  File "/repo/.venv/lib/python3.12/site-packages/jwt/api.py", line 210, in decode\n'
        "    return self._decode()\n"
        '  File "/repo/.venv/lib/python3.12/site-packages/jwt/jws.py", line 90, in _decode\n'
        "    raise ExpiredSignatureError()\n"
        "ExpiredSignatureError: Signature has expired\n"
    )
    out = compress_output(tb, "traceback", session=s, trusted_roots=(Path("/repo"),))
    assert "ExpiredSignatureError" in out
    assert "src/auth.py:42" in out
    assert "2 lib frames" in out
    assert "slice:" in out


def test_compress_ansi_and_dedup():
    raw = "\x1b[33m2026-12-21T15:00:53.412Z warn retry\x1b[0m\n" * 4
    out = compress_output(raw, "dedup")
    assert "\x1b[" not in out
    assert "[x4]" in out
    assert "2026-12-21T15:00:53.412Z" not in out


def test_compress_raw_strips_ansi_without_mutating_content():
    raw = (
        "\x1b[32m2026-12-21T15:00:53.412Z\x1b[0m /repo/src/a.py\n"
        "pass\n"
        "pass\n"
        "before\x0bafter\u2028next"
    )
    out = compress_output(raw, "raw", trusted_roots=(Path("/repo"),))
    assert out == "2026-12-21T15:00:53.412Z /repo/src/a.py\npass\npass\nbefore\x0bafter\u2028next"


def test_compress_trusted_root_boundary_guard():
    raw = (
        "/repo/src/a.py\n"
        "/repo2/a.py\n"
        "/repo-extra/a.py\n"
        "/other/repo/a.py\n"
        "/repo/sub/b.py\n"
        "/repo/\n"
        "/etc/hosts\n"
    )
    out = compress_output(
        raw,
        "dedup",
        trusted_roots=(Path("/repo"), Path("/repo/sub"), Path("/")),
    )
    lines = out.splitlines()
    assert lines == [
        "src/a.py",
        "/repo2/a.py",
        "/repo-extra/a.py",
        "/other/repo/a.py",
        "b.py",
        "/repo/",
        "/etc/hosts",
    ]


def test_compress_line_splitting_strict_eol():
    raw = "alpha\x0bbeta\r\ngamma\u2028delta\repsilon\x0czeta\n"
    out = compress_output(raw, "dedup")
    assert out.split("\n") == [
        "alpha\x0bbeta",
        "gamma\u2028delta",
        "epsilon\x0czeta",
    ]


def test_compress_diff_context_limit_and_dev_null_and_slice_recovery(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_diff")
    raw = (
        "diff --git a/src/new.py b/src/new.py\n"
        "index 0000000..1111111 100644\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1,2 @@\n"
        '+TS = "2026-12-21T15:00:53.412Z"\n'
        "+x = 1\n"
        "diff --git a/src/a.py b/src/a.py\n"
        "index 4a2c1f0..9b8e3d1 100644\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,9 +1,9 @@\n"
        " c1\n"
        " c2\n"
        "-old1\n"
        "+new1\n"
        " m1\n"
        " m2\n"
        " m3\n"
        "-old2\n"
        "+new2\n"
        " t1\n"
        " t2\n"
    )
    out = compress_output(raw, "diff", session=s)
    assert "--- /dev/null" in out
    assert "+++ b/src/new.py" not in out
    assert '+TS = "2026-12-21T15:00:53.412Z"' in out
    assert "index 4a2c1f0" not in out
    assert "--- a/src/a.py" not in out
    assert "+++ b/src/a.py" not in out
    assert " c1\n" not in out
    assert " c2\n" in out
    assert " m2\n" not in out
    assert " t1\n" in out
    assert " t2\n" not in out
    assert "[full -> slice:a]" in out
    assert s.get_slice("a") == raw.rstrip("\n")


def test_compress_diff_non_diff_and_without_session():
    err = "fatal: ambiguous argument 'HEAD~99'"
    assert compress_output(err, "diff") == err

    raw = (
        "diff --git a/src/a.py b/src/a.py\n"
        "index 4a2c1f0..9b8e3d1 100644\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,3 +1,3 @@\n"
        " a\n-b\n+c\n"
    )
    out = compress_output(raw, "diff")
    assert "slice:" not in out
    assert "index 4a2c1f0" not in out


def test_compress_diff_rename_and_non_matching_headers(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_ren")
    raw = (
        "diff --git a/old.py b/new.py\n"
        "rename from old.py\n"
        "rename to new.py\n"
        "--- a/old.py\n"
        "+++ b/new.py\n"
        "--- a/other.py\n"
        "+++ b/other.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-x = 1\n"
        "+x = 2\n"
    )
    out = compress_output(raw, "diff", session=s)
    assert "rename from old.py" in out
    assert "rename to new.py" in out
    assert "--- a/old.py" not in out
    assert "+++ b/new.py" not in out
    assert "--- a/other.py" in out
    assert "+++ b/other.py" in out


def test_compress_js_traceback_collapses_node_modules_and_stdlib(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_js")
    tb = (
        "TypeError: Cannot read properties of undefined (reading 'id')\n"
        "    at getUser (/repo/src/user.ts:18:11)\n"
        "    at Layer.handle (/repo/node_modules/express/lib/router/layer.js:95:5)\n"
        "    at processTicksAndRejections (node:internal/process/task_queues:95:5)\n"
        "    at /repo/src/server.ts:44:7\n"
        "    at node:internal/modules/cjs/loader:1358:14\n"
    )
    out = compress_output(tb, "traceback", session=s, trusted_roots=(Path("/repo"),))
    assert "TypeError: Cannot read properties of undefined (reading 'id')" in out
    assert "at getUser (src/user.ts:18:11)" in out
    assert "at src/server.ts:44:7" in out
    assert "2 lib frames -> slice:a" in out
    assert "1 lib frame -> slice:b" in out
    assert "express/lib/router/layer.js" in s.get_slice("a")
    assert "node:internal/process/task_queues" in s.get_slice("a")
    assert "node:internal/modules/cjs/loader" in s.get_slice("b")


def test_compress_python_traceback_chained_and_frozen(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_py_chain")
    tb = (
        "Traceback (most recent call last):\n"
        '  File "<frozen importlib._bootstrap>", line 123, in _find_and_load\n'
        '  File "/repo/src/app.py", line 10, in main\n'
        "    run()\n"
        "    ^^^^^\n"
        "KeyError: 'cfg'\n"
        "\n"
        "During handling of the above exception, another exception occurred:\n"
        "\n"
        "Traceback (most recent call last):\n"
        '  File "/repo/src/cli.py", line 5, in entry\n'
        "    main()\n"
        '  File "/repo2/src/other.py", line 8, in wrap\n'
        "    entry()\n"
        "RuntimeError: failed\n"
    )
    out = compress_output(tb, "traceback", session=s, trusted_roots=(Path("/repo"),))
    assert "1 lib frame -> slice:a" in out
    assert "src/app.py:10" in out
    assert "^^^^^" in out
    assert "KeyError: 'cfg'" in out
    assert "During handling of the above exception" in out
    assert "src/cli.py:5" in out
    assert "/repo2/src/other.py:8" in out
    assert "RuntimeError: failed" in out
    assert "<frozen importlib._bootstrap>" in s.get_slice("a")


def test_compress_test_pytest_preserves_failure_assertions_and_timestamps(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_pytest")
    raw = (
        "platform darwin -- Python 3.12.4\n"
        "collected 3 items\n"
        "tests/test_a.py::test_one PASSED [ 33%]\n"
        "tests/test_a.py::test_two PASSED [ 66%]\n"
        "tests/test_a.py::test_param[a b] PASSED [ 80%]\n"
        "tests/test_a.py::test_three FAILED [100%]\n"
        "=== FAILURES ===\n"
        "___ test_three ___\n"
        "/repo/tests/test_a.py:12:\n"
        "E   AssertionError: assert '2026-12-21T15:00:53Z' == '2026-12-22T15:00:53Z'\n"
        "=== short test summary info ===\n"
        "FAILED tests/test_a.py::test_three - AssertionError\n"
        "=== 1 failed, 2 passed in 0.42s ===\n"
    )
    out = compress_output(raw, "test", session=s, trusted_roots=(Path("/repo"),))
    assert "test_one PASSED" not in out
    assert "test_two PASSED" not in out
    assert "test_param[a b] PASSED" not in out
    assert "tests/test_a.py:12:" in out
    assert "'2026-12-21T15:00:53Z' == '2026-12-22T15:00:53Z'" in out
    assert "1 failed, 2 passed in 0.42s" in out
    assert "-> slice:a" in out
    archived = s.get_slice("a")
    assert "tests/test_a.py::test_one PASSED" in archived
    assert "tests/test_a.py::test_two PASSED" in archived
    assert "tests/test_a.py::test_param[a b] PASSED" in archived


def test_compress_test_jest_cargo_go(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_multi")

    jest = (
        "PASS src/ok.test.ts\n"
        "  ✓ adds numbers (2 ms)\n"
        "FAIL src/bad.test.ts\n"
        "  ✕ parses token (5 ms)\n"
        "    Expected: 200\n"
        "    Received: 401\n"
        "Test Suites: 1 failed, 1 passed, 2 total\n"
        "Tests:       1 failed, 1 passed, 2 total\n"
    )
    out_jest = compress_output(jest, "test", session=s)
    assert "PASS src/ok.test.ts" not in out_jest
    assert "adds numbers" not in out_jest
    assert "Expected: 200" in out_jest
    assert "Received: 401" in out_jest
    assert "Test Suites: 1 failed, 1 passed, 2 total" in out_jest
    assert "slice:" in out_jest

    cargo = (
        "running 2 tests\n"
        "test math::add ... ok\n"
        "test auth::verify ... FAILED\n"
        "failures:\n"
        "---- auth::verify stdout ----\n"
        "thread 'auth::verify' panicked at src/auth.rs:42:9:\n"
        "assertion `left == right` failed\n"
        "  left: 403\n"
        " right: 200\n"
        "test result: FAILED. 1 passed; 1 failed; 0 ignored\n"
    )
    out_cargo = compress_output(cargo, "test", session=s)
    assert "test math::add ... ok" not in out_cargo
    assert "src/auth.rs:42:9" in out_cargo
    assert "left: 403" in out_cargo
    assert "right: 200" in out_cargo
    assert "test result: FAILED. 1 passed; 1 failed; 0 ignored" in out_cargo

    go = (
        "=== RUN   TestOk\n"
        "    ok_test.go:5: noisy pass log\n"
        "--- PASS: TestOk (0.00s)\n"
        "=== RUN   TestFail\n"
        "    fail_test.go:19: got 500 want 200\n"
        "--- FAIL: TestFail (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/app\t0.011s\n"
    )
    out_go = compress_output(go, "test", session=s)
    assert "noisy pass log" not in out_go
    assert "--- PASS: TestOk" not in out_go
    assert "fail_test.go:19: got 500 want 200" in out_go
    assert "--- FAIL: TestFail" in out_go
    assert "FAIL\tgithub.com/org/app\t0.011s" in out_go


def test_compress_test_go_multipackage_drops_passing_after_failure(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_go_mp")
    raw = (
        "=== RUN   TestFail1\n"
        "    pkg1_test.go:11: boom\n"
        "--- FAIL: TestFail1 (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/pkg1\t0.011s\n"
        "=== RUN   TestOk2\n"
        "    pkg2_test.go:7: noisy pass log 2\n"
        "--- PASS: TestOk2 (0.00s)\n"
        "PASS\n"
        "ok\tgithub.com/org/pkg2\t0.004s\n"
    )
    out = compress_output(raw, "test", session=s)
    assert "pkg1_test.go:11: boom" in out
    assert "--- FAIL: TestFail1" in out
    assert "FAIL\tgithub.com/org/pkg1\t0.011s" in out
    assert "TestOk2" not in out
    assert "noisy pass log 2" not in out
    assert "ok\tgithub.com/org/pkg2\t0.004s" in out
    assert "slice:" in out
    archived = s.get_slice("a")
    assert "TestOk2" in archived
    assert "noisy pass log 2" in archived


def test_compress_test_pytest_failure_preserves_embedded_go_lines_in_order():
    raw = (
        "=== FAILURES ===\n"
        "___ test_go_compressor_output ___\n"
        "=== RUN   TestX\n"
        "--- PASS: TestX (0.00s)\n"
        "PASS\n"
        "FAIL\n"
        "E   AssertionError: expected compressed output\n"
        "=== 1 failed in 0.10s ===\n"
    )
    out = compress_output(raw, "test")
    assert out == raw.rstrip("\n")


def test_compress_test_go_buffer_ignores_embedded_failure_headers(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_go_hdr")
    raw = (
        "=== RUN   TestPassWithMarker\n"
        "failures:\n"
        "=== FAILURES ===\n"
        "--- PASS: TestPassWithMarker (0.00s)\n"
        "=== RUN   TestFailWithMarker\n"
        "failures:\n"
        "    err_test.go:12: bad\n"
        "--- FAIL: TestFailWithMarker (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/pkg\t0.012s\n"
    )
    out = compress_output(raw, "test", session=s)
    assert "TestPassWithMarker" not in out
    assert "=== FAILURES ===" not in out
    assert out.startswith(
        "=== RUN   TestFailWithMarker\n"
        "failures:\n"
        "    err_test.go:12: bad\n"
        "--- FAIL: TestFailWithMarker (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/pkg\t0.012s\n"
    )
    assert "4 lines -> slice:a" in out
    archived = s.get_slice("a")
    assert "TestPassWithMarker" in archived
    assert "=== FAILURES ===" in archived


def test_compress_test_go_buffer_ignores_embedded_summaries(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_go_sum")
    raw = (
        "=== RUN   TestPassWithSummary\n"
        "    Time: 12ms\n"
        "=== 1 passed ===\n"
        "--- PASS: TestPassWithSummary (0.00s)\n"
        "=== RUN   TestFailWithSummary\n"
        "    Time: 12ms\n"
        "=== 1 passed ===\n"
        "    err_test.go:19: got 500 want 200\n"
        "--- FAIL: TestFailWithSummary (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/pkg\t0.012s\n"
    )
    out = compress_output(raw, "test", session=s)
    assert "TestPassWithSummary" not in out
    assert out.startswith(
        "=== RUN   TestFailWithSummary\n"
        "    Time: 12ms\n"
        "=== 1 passed ===\n"
        "    err_test.go:19: got 500 want 200\n"
        "--- FAIL: TestFailWithSummary (0.01s)\n"
        "FAIL\n"
        "FAIL\tgithub.com/org/pkg\t0.012s\n"
    )
    assert "4 lines -> slice:a" in out
    archived = s.get_slice("a")
    assert "TestPassWithSummary" in archived
    assert "    Time: 12ms" in archived
    assert "=== 1 passed ===" in archived


def test_compress_test_go_ok_spaces_tab_boundary():
    raw = (
        "=== RUN   TestOrphan\n"
        "    pkg_test.go:5: note\n"
        "ok  \tgithub.com/org/pkg\t0.004s\n"
        "=== FAILURES ===\n"
        "=== RUN   TestInsidePytest\n"
        "--- PASS: TestInsidePytest (0.00s)\n"
        "=== 1 failed in 0.10s ===\n"
    )
    out = compress_output(raw, "test")
    assert out == raw.rstrip("\n")


def test_compress_test_cargo_failure_ignores_pytest_summary():
    raw = (
        "running 2 tests\n"
        "test math::add ... ok\n"
        "test comp::keeps_pytest_summary ... FAILED\n"
        "failures:\n"
        "---- comp::keeps_pytest_summary stdout ----\n"
        "=== 1 failed in 0.10s ===\n"
        "=== RUN   TestInCargo\n"
        "--- PASS: TestInCargo (0.00s)\n"
        "PASS\n"
        "test result: FAILED. 1 passed; 1 failed; 0 ignored\n"
    )
    out = compress_output(raw, "test")
    assert "test math::add ... ok" not in out
    assert out.startswith(
        "running 2 tests\n"
        "test comp::keeps_pytest_summary ... FAILED\n"
        "failures:\n"
        "---- comp::keeps_pytest_summary stdout ----\n"
        "=== 1 failed in 0.10s ===\n"
        "=== RUN   TestInCargo\n"
        "--- PASS: TestInCargo (0.00s)\n"
        "PASS\n"
        "test result: FAILED. 1 passed; 1 failed; 0 ignored\n"
    )


def test_compress_traceback_folds_root_before_lib_detection(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_venv_root")
    tb = (
        "Traceback (most recent call last):\n"
        '  File "/tmp/venv/myrepo/src/app.py", line 15, in run\n'
        "    parse()\n"
        '  File "/tmp/venv/myrepo/.venv/lib/python3.12/site-packages/jwt/api.py", line 210, in decode\n'
        "    return self._decode()\n"
        '  File "/home/dev/.pyenv/versions/3.12.4/lib/python3.12/json/__init__.py", line 346, in loads\n'
        "    return _default_decoder.decode(s)\n"
        "ValueError: bad token\n"
    )
    out = compress_output(tb, "traceback", session=s, trusted_roots=(Path("/tmp/venv/myrepo"),))
    assert "src/app.py:15 in run" in out
    assert "2 lib frames -> slice:a" in out
    assert "ValueError: bad token" in out
    archived = s.get_slice("a")
    assert "jwt/api.py" in archived
    assert ".pyenv/versions/" in archived

    js_tb = (
        "Error: fail\n"
        "    at handler (file:///tmp/venv/myrepo/src/web.ts:10:2)\n"
        "    at run (/tmp/venv/myrepo/node_modules/pkg/index.js:4:1)\n"
    )
    out_js = compress_output(js_tb, "traceback", session=s, trusted_roots=(Path("/tmp/venv/myrepo"),))
    assert "at handler (file:///tmp/venv/myrepo/src/web.ts:10:2)" in out_js
    assert "1 lib frame -> slice:b" in out_js
    assert "node_modules/pkg/index.js" in s.get_slice("b")


def test_compress_traceback_internal_under_root_vs_bare_node_core(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_internal")
    py_tb = (
        "Traceback (most recent call last):\n"
        '  File "/repo/internal/auth.py", line 14, in check\n'
        "    verify()\n"
        '  File "/repo/.venv/lib/python3.12/site-packages/pkg/mod.py", line 8, in verify\n'
        "    raise ValueError()\n"
        "ValueError: bad\n"
    )
    out_py = compress_output(py_tb, "traceback", session=s, trusted_roots=(Path("/repo"),))
    assert "internal/auth.py:14 in check" in out_py
    assert "1 lib frame -> slice:a" in out_py
    assert "pkg/mod.py" in s.get_slice("a")

    js_tb = (
        "Error: boom\n"
        "    at handle (/repo/internal/web.ts:22:3)\n"
        "    at Module._load (internal/modules/cjs/loader.js:800:12)\n"
        "    at next (node:internal/process/task_queues:95:5)\n"
        "    at wrap (/repo/node_modules/express/index.js:5:1)\n"
    )
    out_js = compress_output(js_tb, "traceback", session=s, trusted_roots=(Path("/repo"),))
    assert "at handle (internal/web.ts:22:3)" in out_js
    assert "3 lib frames -> slice:b" in out_js
    archived_js = s.get_slice("b")
    assert "internal/modules/cjs/loader.js" in archived_js
    assert "node:internal/process/task_queues" in archived_js
    assert "node_modules/express/index.js" in archived_js


def test_compress_build_groups_errors_by_file_and_strips_progress(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_build")
    raw = (
        "   Compiling serde v1.0.200\n"
        "transforming (42) src/index.ts\n"
        "/repo/src/app.ts(12,5): error TS2322: Type 'string' is not assignable to 'number'.\n"
        "    Type 'string' has no property 'foo'.\n"
        "/repo/src/util.py:8:1: E501 line too long\n"
        "  ^\n"
        "/repo/src/app.ts(19,3): error TS2304: Cannot find name 'foo'.\n"
        "/repo2/other.py:4: error: keep full path\n"
        "Found 4 errors.\n"
    )
    out = compress_output(raw, "build", session=s, trusted_roots=(Path("/repo"),))
    assert "Compiling serde" not in out
    assert "transforming (42)" not in out
    assert (
        "src/app.ts:\n"
        "  12:5: error TS2322: Type 'string' is not assignable to 'number'.\n"
        "      Type 'string' has no property 'foo'.\n"
        "  19:3: error TS2304: Cannot find name 'foo'."
    ) in out
    assert "src/util.py:\n  8:1: E501 line too long\n    ^" in out
    assert "/repo2/other.py:\n  4: error: keep full path" in out
    assert "Found 4 errors." in out
    assert out.index("Type 'string' has no property 'foo'.") < out.index("Found 4 errors.")
    assert out.index("    ^") < out.index("Found 4 errors.")
    assert "2 lines -> slice:a" in out
    assert "Compiling serde" in s.get_slice("a")


def test_compress_status_ok_line_aliases_and_unknown(tmp_path: Path):
    s = SessionStore(tmp_path / "sess", "s_misc")

    status_raw = "\x1b[32m## main\x1b[0m\n\n M /repo/src/a.py\n M /repo/src/a.py\n"
    assert (
        compress_output(status_raw, "status", trusted_roots=(Path("/repo"),))
        == "## main\n M src/a.py [x2]"
    )

    assert compress_output("", "ok_line", exit_code=0) == "ok"
    assert compress_output("ok\n", "ok_line", exit_code=0) == "ok"
    assert compress_output("wrote src/a.py\n", "ok_line", exit_code=0) == "ok wrote src/a.py"
    multi = compress_output("line1\nline2\n", "ok_line", session=s, exit_code=0)
    assert multi.startswith("ok line1 [full -> slice:")
    assert "\n" not in multi
    assert s.get_slice("a") == "line1\nline2"
    assert compress_output("line1\nline2\n", "ok_line", exit_code=0) == "ok line1 [+1 line omitted]"
    assert (
        compress_output("line1\nline2\nline3\n", "ok_line", exit_code=0)
        == "ok line1 [+2 lines omitted]"
    )
    assert compress_output("y" * 150, "ok_line", exit_code=0).endswith("... [truncated]")

    err = compress_output("\x1b[31mboom\x1b[0m\n\x1b[31mboom\x1b[0m\n", "ok_line", exit_code=2)
    assert err == "err 2 boom [x2]"
    assert compress_output("", "ok_line", exit_code=1) == "err 1"

    long_err = compress_output("x" * 300, "ok_line", session=s, exit_code=1)
    assert long_err.startswith("err 1 ")
    assert "[full -> slice:" in long_err
    assert len(long_err) < 300
    assert compress_output("x" * 300, "ok_line", exit_code=1).endswith("... [truncated]")

    # Aliases matching spec/macros.toml
    log_raw = "\x1b[33m2026-12-21T15:00:53.412Z hi\x1b[0m\n" * 2
    assert compress_output(log_raw, "log") == compress_output(log_raw, "dedup")
    assert compress_output("done\n", "line", exit_code=0) == "ok done"

    with pytest.raises(ValueError, match="Unknown compressor"):
        compress_output("x", "nonexistent")
