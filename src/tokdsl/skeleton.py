"""Adaptive AST/signature skeleton extractor for S-len (zero external dependencies)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_JS_SIG_RE = re.compile(
    r"^(?P<indent>\s*)(?:export\s+(?:default\s+)?)?"
    r"(?:"
    r"(?:abstract\s+)?class\s+[A-Za-z_$][\w$]*"
    r"|interface\s+[A-Za-z_$][\w$]*"
    r"|type\s+[A-Za-z_$][\w$]*\s*="
    r"|enum\s+[A-Za-z_$][\w$]*"
    r"|(?:async\s+)?function\s*\*?\s*[A-Za-z_$][\w$]*\s*(?:<[^>]*>)?\s*\([^)]*\)(?:\s*:\s*[^{;]+)?"
    r"|const\s+[A-Za-z_$][\w$]*\s*(?::\s*[^\s=][^=]{0,120})?=\s*(?:async\s*)?\([^)]{0,160}\)\s*(?::\s*[^\s=][^=]{0,120})?=>"
    r")"
)
_JS_CONST_RE = re.compile(r"^(?:export\s+)?const\s+([A-Z][A-Z0-9_]{2,})\s*=\s*(.+?);?\s*$")
_DEFAULT_MIN_LINES = 80
_MAX_CONST_VALUE_CHARS = 60


def _first_doc_line(node: ast.AST) -> str | None:
    doc = ast.get_docstring(node, clean=True) if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) else None
    if not doc:
        return None
    first = doc.splitlines()[0].strip()
    return first[:80] + "..." if len(first) > 80 else first


def _format_py_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
    try:
        args = ast.unparse(node.args)
    except Exception:
        args = "..."
    ret = ""
    if node.returns is not None:
        try:
            ret = f" -> {ast.unparse(node.returns)}"
        except Exception:
            ret = ""
    return f"{prefix}{node.name}({args}){ret}"


def _extract_python_skeleton(text: str, display_path: str) -> str | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    src_lines = text.splitlines()
    imports: list[str] = []
    out: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or "."
            imports.append(mod)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", tgt.id):
                    try:
                        val = ast.unparse(node.value)
                    except Exception:
                        val = "..."
                    if len(val) > _MAX_CONST_VALUE_CHARS:
                        val = val[: _MAX_CONST_VALUE_CHARS - 3] + "..."
                    out.append(f"{tgt.id} = {val}  # L{node.lineno}")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", name) and node.value is not None:
                try:
                    val = ast.unparse(node.value)
                except Exception:
                    val = "..."
                if len(val) > _MAX_CONST_VALUE_CHARS:
                    val = val[: _MAX_CONST_VALUE_CHARS - 3] + "..."
                out.append(f"{name} = {val}  # L{node.lineno}")
        elif isinstance(node, ast.ClassDef):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            bases = ""
            if node.bases:
                try:
                    bases = f"({', '.join(ast.unparse(b) for b in node.bases)})"
                except Exception:
                    bases = "(...)"
            doc = _first_doc_line(node)
            doc_note = f"  # {doc}" if doc else ""
            out.append(f"class {node.name}{bases}:  # L{node.lineno}-L{end}{doc_note}")
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    mend = getattr(item, "end_lineno", item.lineno) or item.lineno
                    sig = _format_py_signature(item)
                    mdoc = _first_doc_line(item)
                    mdoc_note = f" | {mdoc}" if mdoc else ""
                    out.append(f"  {sig}:  # L{item.lineno}-L{mend}{mdoc_note}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            sig = _format_py_signature(node)
            doc = _first_doc_line(node)
            doc_note = f" | {doc}" if doc else ""
            out.append(f"{sig}:  # L{node.lineno}-L{end}{doc_note}")

    if not out:
        return None
    header = f"# skeleton {display_path} ({len(src_lines)}L; r {display_path} <start> <end>)"
    if imports:
        uniq = list(dict.fromkeys(imports))
        imp_str = ", ".join(uniq[:12]) + (f" (+{len(uniq)-12})" if len(uniq) > 12 else "")
        return "\n".join([header, f"imports: {imp_str}", *out])
    return "\n".join([header, *out])


def _extract_js_skeleton(text: str, display_path: str) -> str | None:
    lines = text.splitlines()
    hits: list[str] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.rstrip()
        if len(stripped) > 500:
            continue
        cm = _JS_CONST_RE.match(stripped)
        if cm:
            val = cm.group(2).strip()
            if len(val) > _MAX_CONST_VALUE_CHARS:
                val = val[: _MAX_CONST_VALUE_CHARS - 3] + "..."
            hits.append(f"const {cm.group(1)} = {val}  // L{idx}")
            continue
        if _JS_SIG_RE.match(stripped):
            sig = stripped.rstrip(" {").strip()
            if len(sig) > 110:
                sig = sig[:107] + "..."
            hits.append(f"{sig}  // L{idx}")
    if not hits:
        return None
    header = f"# skeleton {display_path} ({len(lines)}L; r {display_path} <start> <end>)"
    return "\n".join([header, *hits])


def extract_skeleton(
    text: str,
    path: str | Path,
    *,
    min_lines: int = _DEFAULT_MIN_LINES,
) -> tuple[str, bool]:
    """Return `(skeleton_or_full_text, was_skeletonized)`.

    Small files (`< min_lines`) always return full text to prevent wasteful re-reads.
    """
    lines = text.splitlines()
    if len(lines) < min_lines:
        return text, False
    p = Path(path)
    display = str(path)
    suffix = p.suffix.lower()
    if suffix in (".py", ".pyi"):
        skel = _extract_python_skeleton(text, display)
    elif suffix in _JS_EXTS:
        skel = _extract_js_skeleton(text, display)
    else:
        return text, False
    if skel is None or len(skel) >= int(len(text) * 0.85):
        return text, False
    return skel, True
