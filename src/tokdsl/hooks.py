"""Hybrid Claude Code / Cursor / Antigravity hook handlers and settings generators."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from tokdsl.compressors import compress_output
from tokdsl.masker import is_env_file

_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
_SECRET_PATH_RE = re.compile(
    r"(?:^|/)\.ssh/|/\.aws/credentials$|(?:^|/)\.aws/credentials$|(?:^|/)\.netrc$|"
    r"(?:^|/)id_rsa$|(?:^|/)id_ed25519$|(?:^|/)id_ecdsa$|(?:^|/)credentials\.json$",
    re.IGNORECASE,
)
_SECRET_EXTS = (".pem", ".key", ".p12", ".pfx")
_CMD_OPT_BIN_RE = r"(?:/(?:usr|opt|bin|sbin)(?:/[A-Za-z0-9._-]+)*/)?"
_BASH_SECRET_CMD_RE = re.compile(
    rf"\$env:(?!PATH\b|HOME\b|USERPROFILE\b|TEMP\b|TMP\b|PWD\b)[A-Za-z_][A-Za-z0-9_]*|"
    rf"(?:^|[;&|\n`]\s*|\$\(\s*|(?:cmd(?:\.exe)?\s+/c|(?:powershell|pwsh)(?:\.exe)?(?:\s+-[A-Za-z]+)*)\s+['\"]?)"
    rf"{_CMD_OPT_BIN_RE}(?:"
    r"printenv\b|"
    r"env(?:\s+-[A-Za-z0-9]+)*\s*(?:$|[|;&>\n`)])|"
    r"set\s*(?:$|[|;&>\n`)'\"])|"
    r"(?:gci|get-childitem|dir|ls|get-item|gi)\s+(?:-[A-Za-z]+\s+)*env:?|"
    r"(?:source|\.)\s+[^\n;|&`)]*\.env(?:\.[A-Za-z0-9_-]+)?(?=$|[\s/'\"\\`);|&`])|"
    r"(?:cat|head|tail|less|more|sed|awk|grep|rg|bat|strings|base64|xxd|od|cp|mv|scp|curl|"
    r"type|get-content|gc|select-string|sls|findstr|copy|move|xcopy|robocopy)\b[^\n;|&`)]*(?:"
    r"(?:^|[\s/'\"\\=])\.env(?:rc|\.[A-Za-z0-9_-]+)?(?=$|[\s/'\"\\`);|&`])|"
    r"\.(?:pem|key|p12|pfx)(?=$|[\s/'\"\\`);|&`])|"
    r"(?:~/|^|[\s/'\"\\=])\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.netrc))",
    re.IGNORECASE,
)
_SECONDARY_NON_TEMPLATE_SECRET_RE = re.compile(
    r"printenv\b|"
    r"(?:^|[;&|\n`]\s*)env(?:\s+-[A-Za-z0-9]+)*\s*(?:$|[|;&>\n`)])|"
    r"(?:^|[;&|\n`]\s*)set\s*(?:$|[|;&>\n`)'\"])|"
    r"(?:gci|get-childitem|dir|ls|get-item|gi)\s+(?:-[A-Za-z]+\s+)*env:?|"
    r"\$env:(?!PATH\b|HOME\b|USERPROFILE\b|TEMP\b|TMP\b|PWD\b)[A-Za-z_][A-Za-z0-9_]*|"
    r"\.(?:pem|key|p12|pfx)(?=$|[\s/'\"\\`);|&`])|"
    r"\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.netrc",
    re.IGNORECASE,
)
_ENV_REF_IN_CMD_RE = re.compile(
    r"(?:^|[\s/'\"\\=])(\.env(?:\.[A-Za-z0-9_-]+)?)(?=$|[\s/'\"\\`);|&`])", re.IGNORECASE
)


def _format_hook_cmd(command: str, subcmd: str, root_str: str, *, platform: str = sys.platform) -> str:
    argv = [command, "hook", subcmd, "--root", root_str]
    if platform == "win32":
        return subprocess.list2cmdline(argv)
    return " ".join(shlex.quote(part) for part in argv)


def _is_secret_path(raw_path: str) -> str | None:
    if not raw_path or not isinstance(raw_path, str):
        return None
    norm = raw_path.replace("\\", "/")
    expanded = os.path.expanduser(norm)
    p = Path(expanded)
    base_lower = p.name.lower()

    if base_lower.startswith(".env"):
        if any(base_lower.endswith(sfx) for sfx in _ENV_TEMPLATE_SUFFIXES):
            return None
        if is_env_file(p):
            return f"secret env file ({p.name})"

    low = expanded.lower()
    if any(low.endswith(ext) for ext in _SECRET_EXTS):
        return f"private key/certificate ({p.name})"
    if _SECRET_PATH_RE.search(expanded):
        return f"sensitive credential path ({p.name})"
    return None


def _is_template_only_env_cmd(cmd: str) -> bool:
    matches = _ENV_REF_IN_CMD_RE.findall(cmd)
    if not matches:
        return False
    return all(any(m.lower().endswith(sfx) for sfx in _ENV_TEMPLATE_SUFFIXES) for m in matches)


_INLINE_SCRIPT_SECRET_RE = re.compile(
    r"(?:"
    r"python3?\s+[^\n;|&]*-c\s+[^\n;|&]*(?:\.env|\.pem|\.ssh|id_rsa|id_ed25519|os\.environ)|"
    r"node\s+[^\n;|&]*-e\s+[^\n;|&]*(?:\.env|\.pem|\.ssh|id_rsa|id_ed25519|process\.env)|"
    r"(?:powershell|pwsh)(?:\.exe)?\s+[^\n;|&]*(?:-e(?:nc(?:odedcommand)?)?\s+|frombase64string)"
    r")",
    re.IGNORECASE,
)


def _deobfuscate_quotes(cmd: str) -> str:
    """Collapse trivial quote-concatenation like '.e\"\"nv' or ''.e''nv' for heuristic matching."""
    return cmd.replace('""', "").replace("''", "")


def _check_command_for_secret(cmd: str) -> str | None:
    if not isinstance(cmd, str):
        return None
    normalized = _deobfuscate_quotes(cmd)
    for candidate in (cmd, normalized):
        if _BASH_SECRET_CMD_RE.search(candidate):
            # Allow inspecting harmless .env.example / .env.sample / .env.template files only.
            if _is_template_only_env_cmd(candidate) and not _SECONDARY_NON_TEMPLATE_SECRET_RE.search(candidate):
                return None
            return "direct shell access to secret/env data"
        if _INLINE_SCRIPT_SECRET_RE.search(candidate):
            return "inline script access to secret/env data"
    return None


def deny_malformed_hook(phase: str) -> dict[str, Any]:
    """Build a fail-closed deny response when ``--fail-closed`` receives invalid JSON."""
    msg = "S-len blocked malformed hook payload (--fail-closed)."
    if phase == "cursor-pre":
        return {"permission": "deny", "user_message": msg, "agent_message": msg}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": msg,
        }
    }


def evaluate_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Return a Claude Code deny response for high-risk secret reads, else None (allow)."""
    if not isinstance(payload, dict):
        return None
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return None

    reason: str | None = None
    if tool_name in ("Read", "View", "read_file", "Grep", "grep_search"):
        for key in ("file_path", "path", "Path"):
            val = tool_input.get(key)
            if isinstance(val, str):
                hit = _is_secret_path(val)
                if hit is not None:
                    reason = hit
                    break
    elif tool_name in ("Bash", "bash", "run_command", "Shell"):
        cmd = tool_input.get("command") or tool_input.get("CommandLine") or ""
        if isinstance(cmd, str):
            reason = _check_command_for_secret(cmd)

    if reason is None:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"S-len blocked {reason}. Use mcp__s-len__x instead "
                "(e.g. 'r .env' or 'env' for variable names only) so secrets stay masked locally."
            ),
        }
    }


def evaluate_cursor_hook(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a native Cursor beforeShellExecution/beforeReadFile hook payload."""
    reason: str | None = None
    if isinstance(payload, dict):
        cmd = payload.get("command")
        if isinstance(cmd, str):
            reason = _check_command_for_secret(cmd)
        if reason is None:
            for key in ("file_path", "path"):
                val = payload.get(key)
                if isinstance(val, str):
                    hit = _is_secret_path(val)
                    if hit is not None:
                        reason = hit
                        break
    if reason is None:
        return {"permission": "allow"}
    msg = (
        f"S-len blocked {reason}. Use mcp__s-len__x instead "
        "(e.g. 'r .env' or 'env' for variable names only) so secrets stay masked locally."
    )
    return {
        "permission": "deny",
        "user_message": msg,
        "agent_message": msg,
    }


def _extract_response_text(tool_response: Any) -> str:
    if isinstance(tool_response, str):
        return tool_response
    if isinstance(tool_response, dict):
        parts: list[str] = []
        for key in ("stdout", "output", "content", "stderr"):
            val = tool_response.get(key)
            if isinstance(val, str) and val:
                parts.append(val)
        return "\n".join(parts)
    return ""


def process_post_tool_use(payload: dict[str, Any], engine: Any) -> dict[str, Any] | None:
    """Scrub and auto-compress noisy PostToolUse output, emitting compact context when worthwhile."""
    if not isinstance(payload, dict):
        return None
    tool_name = str(payload.get("tool_name") or "")
    if tool_name not in ("Bash", "bash", "run_command", "Shell"):
        return None
    raw = _extract_response_text(payload.get("tool_response"))
    if not raw or not raw.strip():
        return None

    masked = engine.masker.mask_text(raw, source_path=None)
    safe = engine.masker.scrub_output(masked)
    had_secret = (safe != raw) and (
        bool(engine.vault.find_aliases_in_text(safe))
        and not bool(engine.vault.find_aliases_in_text(raw))
        or "[REDACTED:" in safe
    )
    compressed = compress_output(
        safe,
        "auto",
        trusted_roots=engine.config.trusted_roots,
    )

    if not had_secret and not (len(raw) > 200 and len(compressed) < int(len(raw) * 0.8)):
        return None

    note = (
        "S-len masked secret(s) and compressed output (use mcp__s-len__x for future calls):\n"
        if had_secret
        else f"S-len compact summary ({len(raw)}B -> {len(compressed)}B):\n"
    )
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": note + compressed,
        }
    }


def build_claude_settings(
    existing: dict[str, Any],
    *,
    root: Path,
    command: str = "s-len",
    platform: str = sys.platform,
) -> dict[str, Any]:
    """Idempotently merge S-len MCP server and hybrid hooks into Claude Code settings.json."""
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    root_str = str(Path(root).expanduser().resolve())

    mcp = merged.get("mcpServers")
    if not isinstance(mcp, dict):
        mcp = {}
        merged["mcpServers"] = mcp
    mcp["s-len"] = {
        "command": command,
        "args": ["mcp", "--root", root_str],
    }

    hooks = merged.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        merged["hooks"] = hooks
    for event, subcmd, matcher in (
        ("PreToolUse", "pre", "Read|Bash|Grep"),
        ("PostToolUse", "post", "Bash"),
    ):
        entries = hooks.get(event)
        if not isinstance(entries, list):
            entries = []
            hooks[event] = entries
        hook_cmd = _format_hook_cmd(command, subcmd, root_str, platform=platform)
        already = any(
            isinstance(entry, dict)
            and any(
                isinstance(h, dict) and str(h.get("command", "")) == hook_cmd
                for h in (entry.get("hooks") if isinstance(entry.get("hooks"), list) else [])
            )
            for entry in entries
        )
        if not already:
            entries.append(
                {
                    "matcher": matcher,
                    "hooks": [{"type": "command", "command": hook_cmd}],
                }
            )
    return merged


def build_cursor_mcp_config(
    existing: dict[str, Any],
    *,
    root: Path,
    command: str = "s-len",
) -> dict[str, Any]:
    """Idempotently merge S-len stdio MCP server into Cursor .cursor/mcp.json."""
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    root_str = str(Path(root).expanduser().resolve())
    mcp = merged.get("mcpServers")
    if not isinstance(mcp, dict):
        mcp = {}
        merged["mcpServers"] = mcp
    mcp["s-len"] = {
        "command": command,
        "args": ["mcp", "--root", root_str],
    }
    return merged


def build_cursor_hooks_config(
    existing: dict[str, Any],
    *,
    root: Path,
    command: str = "s-len",
    platform: str = sys.platform,
) -> dict[str, Any]:
    """Idempotently merge S-len heuristic secret-read hooks into Cursor .cursor/hooks.json."""
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    root_str = str(Path(root).expanduser().resolve())
    if "version" not in merged:
        merged["version"] = 1
    hooks = merged.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        merged["hooks"] = hooks
    pre_cmd = _format_hook_cmd(command, "cursor-pre", root_str, platform=platform)
    for event in ("beforeShellExecution", "beforeReadFile"):
        entries = hooks.get(event)
        if not isinstance(entries, list):
            entries = []
            hooks[event] = entries
        if not any(isinstance(e, dict) and str(e.get("command", "")) == pre_cmd for e in entries):
            entries.append({"command": pre_cmd})
    return merged


def build_antigravity_mcp_config(
    existing: dict[str, Any],
    *,
    root: Path,
    command: str = "s-len",
) -> dict[str, Any]:
    """Idempotently merge S-len stdio MCP server into Antigravity MCP config JSON."""
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    root_str = str(Path(root).expanduser().resolve())
    mcp = merged.get("mcpServers")
    if not isinstance(mcp, dict):
        mcp = {}
        merged["mcpServers"] = mcp
    mcp["s-len"] = {
        "command": command,
        "args": ["mcp", "--root", root_str],
    }
    return merged
