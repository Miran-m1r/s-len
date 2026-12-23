"""Hybrid Claude Code PreToolUse / PostToolUse hook handlers and settings generator."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from typing import Any

from tokdsl.compressors import compress_output
from tokdsl.masker import is_env_file

_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
_SECRET_PATH_PARTS = (
    "/.ssh/",
    "/.aws/credentials",
    "/.netrc",
    "/id_rsa",
    "/id_ed25519",
    "/id_ecdsa",
    "/credentials.json",
)
_SECRET_EXTS = (".pem", ".key", ".p12", ".pfx")
_BASH_SECRET_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*|\$\()\s*(?:printenv\b|env\s*(?:$|[|;&>])|"
    r"(?:cat|head|tail|less|more|sed|awk|grep|rg|bat|strings|base64|xxd|od)\b[^\n;|&]*(?:"
    r"(?:^|[\s/'\"=])\.env(?:\.[A-Za-z0-9_-]+)?(?=$|[\s/'\"])|"
    r"\.(?:pem|key|p12|pfx)(?=$|[\s/'\"])|"
    r"~/\.ssh|/\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc))",
    re.IGNORECASE,
)
_ENV_REF_IN_CMD_RE = re.compile(r"(?:^|[\s/'\"=])(\.env(?:\.[A-Za-z0-9_-]+)?)(?=$|[\s/'\"])", re.IGNORECASE)
_MARKER = "s-len hook"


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
    for part in _SECRET_PATH_PARTS:
        if part in low or low.endswith(part.lstrip("/")):
            return f"sensitive credential path ({part.strip('/')})"
    return None


def _is_template_only_env_cmd(cmd: str) -> bool:
    matches = _ENV_REF_IN_CMD_RE.findall(cmd)
    if not matches:
        return False
    return all(any(m.lower().endswith(sfx) for sfx in _ENV_TEMPLATE_SUFFIXES) for m in matches)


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
    elif tool_name in ("Bash", "bash", "run_command"):
        cmd = tool_input.get("command") or tool_input.get("CommandLine") or ""
        if isinstance(cmd, str) and _BASH_SECRET_CMD_RE.search(cmd):
            # Allow inspecting harmless .env.example / .env.sample / .env.template files.
            if not (
                _is_template_only_env_cmd(cmd)
                and not re.search(r"printenv\b|(?:^|[;&|]\s*)env\s*(?:$|[|;&>])|\.pem|\.key|\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.netrc", cmd, re.IGNORECASE)
            ):
                reason = "direct shell access to secret/env data"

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
    if tool_name not in ("Bash", "bash", "run_command"):
        return None
    raw = _extract_response_text(payload.get("tool_response"))
    if not raw or not raw.strip():
        return None

    masked = engine.masker.mask_text(raw, source_path=None)
    safe = engine.masker.scrub_output(masked)
    had_secret = safe != raw and ("$" in safe)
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
) -> dict[str, Any]:
    """Idempotently merge S-len MCP server and hybrid hooks into Claude Code settings.json."""
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    root_str = str(Path(root).expanduser().resolve())

    mcp = merged.setdefault("mcpServers", {})
    mcp["s-len"] = {
        "command": command,
        "args": ["mcp", "--root", root_str],
    }

    hooks = merged.setdefault("hooks", {})
    for event, subcmd, matcher in (
        ("PreToolUse", "pre", "Read|Bash|Grep"),
        ("PostToolUse", "post", "Bash"),
    ):
        entries = hooks.setdefault(event, [])
        if not isinstance(entries, list):
            entries = []
            hooks[event] = entries
        hook_cmd = f"{shlex.quote(command)} hook {subcmd} --root {shlex.quote(root_str)}"
        already = any(
            isinstance(entry, dict)
            and any(
                isinstance(h, dict) and _MARKER in str(h.get("command", "")) and f"hook {subcmd}" in str(h.get("command", ""))
                for h in entry.get("hooks", [])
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
