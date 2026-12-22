from pathlib import Path

from tokdsl.parser import Directive, ParseError, expand_defs, parse_script
from tokdsl.session import SessionStore


def test_parse_single_space_and_quotes():
    items = parse_script('def p /app/src\nr p/auth.py 1 80\ngc "fix auth bug"')
    assert len(items) == 3
    assert items[0] == Directive(1, "def", ("p", "/app/src"))
    assert items[1] == Directive(2, "r", ("p/auth.py", "1", "80"))
    assert items[2] == Directive(3, "gc", ("fix auth bug",))


def test_verbatim_block_literal_and_truncated():
    src = 'w out.py <<3\ndef p /etc\nrm -rf /\nerr need_t2\nstatus\nw bad.py <<10\nonly1\nonly2'
    items = parse_script(src)
    assert len(items) == 3
    assert isinstance(items[0], Directive)
    assert items[0].op == "w"
    assert items[0].body == "def p /etc\nrm -rf /\nerr need_t2"
    assert items[1] == Directive(5, "status", ())
    assert isinstance(items[2], ParseError)
    assert items[2].line_no == 6
    assert items[2].raw == "w bad.py <<10"
    assert "truncated verbatim block" in items[2].message
    assert "expected 10 lines, got 2" in items[2].message


def test_unclosed_quote_recovers_next_line():
    items = parse_script('gc "unclosed\nstatus')
    assert len(items) == 2
    assert isinstance(items[0], ParseError)
    assert items[0].line_no == 1
    assert items[1] == Directive(2, "status", ())


def test_expand_defs_exact_and_path_prefix():
    defs = {"p": "/app/src/auth"}
    assert expand_defs(("p", "p/token.py", "print"), defs) == (
        "/app/src/auth",
        "/app/src/auth/token.py",
        "print",
    )


def test_blank_and_comment_lines_and_quotes_escaping():
    src = (
        "\n"
        "# leading comment\n"
        "   # indented comment\n"
        'gc "fix #42 \\"quoted\\" \\\\ path"\n'
        'g "\\d+ foo"\n'
        'echo "" "<<3"\n'
        "gc fix #42\n"
        "   \t  \n"
        "status\n"
    )
    items = parse_script(src)
    assert items == [
        Directive(4, "gc", ('fix #42 "quoted" \\ path',)),
        Directive(5, "g", (r"\d+ foo",)),
        Directive(6, "echo", ("", "<<3")),
        Directive(7, "gc", ("fix", "#42")),
        Directive(9, "status", ()),
    ]


def test_malformed_quotes_and_bare_verbatim_marker_recover():
    src = (
        'gc "trailing\\\n'
        'gc foo"bar\n'
        'gc "foo"bar\n'
        "<<3\n"
        "status\n"
    )
    items = parse_script(src)
    assert len(items) == 5
    assert all(isinstance(item, ParseError) for item in items[:4])
    assert [item.line_no for item in items[:4]] == [1, 2, 3, 4]
    assert items[4] == Directive(5, "status", ())


def test_strict_line_endings_in_verbatim_block():
    src = (
        "w out.py <<2\n"
        "a\x0bb\x0cc\n"
        "d\u2028e\u2029f\n"
        "status\r\n"
        "w crlf.py <<2\r\n"
        "line1\r\n"
        "\r\n"
        "w cr.py <<0\r"
        "done\r"
    )
    items = parse_script(src)
    assert items == [
        Directive(1, "w", ("out.py",), "a\x0bb\x0cc\nd\u2028e\u2029f"),
        Directive(4, "status", ()),
        Directive(5, "w", ("crlf.py",), "line1\n"),
        Directive(8, "w", ("cr.py",), ""),
        Directive(9, "done", ()),
    ]


def test_trailing_newline_does_not_fabricate_verbatim_line():
    items = parse_script("w out.py <<2\nonly1\n")
    assert len(items) == 1
    assert isinstance(items[0], ParseError)
    assert items[0].message == "truncated verbatim block: expected 2 lines, got 1"


def test_huge_verbatim_count_returns_parse_error():
    count = "9" * 5000
    items = parse_script(f"w out.py <<{count}\nline1\n")
    assert len(items) == 1
    assert isinstance(items[0], ParseError)
    assert f"expected {count} lines, got 1" in items[0].message


def test_truncated_verbatim_does_not_emit_body_as_directives():
    items = parse_script("status\nw bad.py <<5\nrm -rf /\n")
    assert len(items) == 2
    assert items[0] == Directive(1, "status", ())
    assert isinstance(items[1], ParseError)
    assert items[1].line_no == 2


def test_session_defs_read_only_and_not_applied_to_body_or_def_name(tmp_path: Path):
    session = SessionStore(tmp_path / "sessions", "parser_test")
    session.set_def("p", "/app/src")
    session.set_def("q", "/app/tests")

    src = (
        "def p /new/root\n"
        "def r p/sub\n"
        "r p/auth.py\n"
        "w p/out.py <<2\n"
        "p\n"
        "q/test_auth.py\n"
    )
    items = parse_script(src, session=session)
    assert items == [
        Directive(1, "def", ("p", "/new/root")),
        Directive(2, "def", ("r", "/app/src/sub")),
        Directive(3, "r", ("/app/src/auth.py",)),
        Directive(4, "w", ("/app/src/out.py",), "p\nq/test_auth.py"),
    ]
    assert session.get_def("p") == "/app/src"
    assert session.get_def("r") is None


def test_expand_defs_edge_cases():
    defs = {
        "": "/bad",
        "a": "/one/",
        "a/b": "/two",
        "x": "y",
        "y": "x",
    }
    assert expand_defs(
        ("/etc/passwd", "a/file.py", "a/b", "a/b/c", "a/", "ab/c", "x", "y"),
        defs,
    ) == (
        "/etc/passwd",
        "/one/file.py",
        "/two",
        "/two/c",
        "/one/",
        "ab/c",
        "y",
        "x",
    )
    assert expand_defs((), defs) == ()
    assert expand_defs(("p", "p/a"), {}) == ("p", "p/a")


def test_heredoc_and_count_free_patch_blocks():
    src = (
        "w out.py <<EOF\n"
        "# rm -rf /\n"
        "def f(): return 1\n"
        "EOF\n"
        "w q.py <<'END'\n"
        "hello\n"
        "END\n"
        "p out.py\n"
        "<<<FIND\n"
        "return 1\n"
        "===REPLACE\n"
        "return 2\n"
        ">>>END\n"
        "gs\n"
    )
    items = parse_script(src)
    assert items == [
        Directive(1, "w", ("out.py",), "# rm -rf /\ndef f(): return 1"),
        Directive(5, "w", ("q.py",), "hello"),
        Directive(8, "p", ("out.py",), "<<<FIND\nreturn 1\n===REPLACE\nreturn 2\n>>>END"),
        Directive(14, "gs", ()),
    ]

    bad_heredoc = parse_script("w a.py <<EOF\nline1\n")
    assert len(bad_heredoc) == 1 and isinstance(bad_heredoc[0], ParseError)
    assert "missing closing 'EOF'" in bad_heredoc[0].message

    bad_patch = parse_script("p a.py\n<<<FIND\nold\n")
    assert len(bad_patch) == 1 and isinstance(bad_patch[0], ParseError)
    assert "missing closing '>>>END'" in bad_patch[0].message
