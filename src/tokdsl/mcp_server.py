"""Zero-dependency JSON-RPC 2.0 stdio MCP server exposing x, x2, and h."""

from __future__ import annotations

import contextlib
import json
import math
import secrets
import sys
from typing import Any

from tokdsl.engine import Engine

_PROTOCOL_VERSION = "2024-11-05"
_SERVER_INFO = {"name": "tokdsl", "version": "0.1.0"}

_ERR_PARSE = -32700
_ERR_INVALID_REQUEST = -32600
_ERR_METHOD_NOT_FOUND = -32601
_ERR_INVALID_PARAMS = -32602
_ERR_INTERNAL = -32603

TOOLS: list[dict[str, Any]] = [
    {
        "name": "x",
        "description": "Run tokdsl (T0/T1)",
        "inputSchema": {
            "type": "object",
            "properties": {"s": {"type": "string"}},
            "required": ["s"],
        },
    },
    {
        "name": "x2",
        "description": "Run tokdsl (T2)",
        "inputSchema": {
            "type": "object",
            "properties": {"s": {"type": "string"}},
            "required": ["s"],
        },
    },
    {
        "name": "h",
        "description": "Help [domain]",
        "inputSchema": {
            "type": "object",
            "properties": {"topic": {"type": "string"}},
        },
    },
]


def _result(req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": payload}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _valid_id(value: Any) -> bool:
    if value is None or isinstance(value, (str, int)) and not isinstance(value, bool):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if is_error:
        payload["isError"] = True
    return payload


def _safe_scrub(engine: Engine, text: str, fallback: str = "redacted") -> str:
    try:
        return engine.masker.scrub_output(text)
    except Exception:
        return fallback


def _handle_tool_call(req_id: Any, params: Any, engine: Engine, session_id: str) -> dict[str, Any]:
    if not isinstance(params, dict):
        return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params")

    name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params")

    if name in ("x", "x2"):
        if set(arguments) != {"s"} or not isinstance(arguments["s"], str):
            return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params: expected {s: string}")
        try:
            text = engine.execute(arguments["s"], allow_t2=(name == "x2"), session_id=session_id)
        except Exception as exc:
            detail = _safe_scrub(engine, f"{type(exc).__name__}: {exc}", fallback=type(exc).__name__)
            return _result(req_id, _text_result(f"err internal {detail}", is_error=True))
        return _result(req_id, _text_result(text))

    if name == "h":
        topic = arguments.get("topic")
        if not (set(arguments) <= {"topic"} and (topic is None or isinstance(topic, str))):
            return _error(
                req_id,
                _ERR_INVALID_PARAMS,
                "Invalid params: expected {topic?: string}",
            )
        try:
            text = _safe_scrub(engine, engine.help(topic))
        except Exception as exc:
            detail = _safe_scrub(engine, f"{type(exc).__name__}: {exc}", fallback=type(exc).__name__)
            return _result(req_id, _text_result(f"err internal {detail}", is_error=True))
        return _result(req_id, _text_result(text))

    safe_name = _safe_scrub(engine, name, fallback="unknown")
    return _error(req_id, _ERR_INVALID_PARAMS, f"Unknown tool: {safe_name}")


def handle_request(req: dict, engine: Engine, session_id: str) -> dict | None:
    """Handle one parsed JSON-RPC 2.0 MCP message; return None for notifications."""
    if not isinstance(req, dict):
        return _error(None, _ERR_INVALID_REQUEST, "Invalid Request")

    raw_id = req.get("id")
    has_id = "id" in req
    req_id = raw_id if _valid_id(raw_id) else None
    method = req.get("method")

    if req.get("jsonrpc") != "2.0" or not isinstance(method, str) or (has_id and not _valid_id(raw_id)):
        return _error(req_id, _ERR_INVALID_REQUEST, "Invalid Request")

    if not has_id:
        return None

    params = req.get("params")
    if method == "initialize":
        if params is not None and not isinstance(params, dict):
            return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params")
        return _result(
            req_id,
            {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": _SERVER_INFO,
            },
        )

    if method == "ping":
        if params is not None and not isinstance(params, dict):
            return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params")
        return _result(req_id, {})

    if method == "tools/list":
        if params is not None and not isinstance(params, dict):
            return _error(req_id, _ERR_INVALID_PARAMS, "Invalid params")
        return _result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        return _handle_tool_call(req_id, params, engine, session_id)

    safe_method = _safe_scrub(engine, method, fallback="unknown")
    return _error(req_id, _ERR_METHOD_NOT_FOUND, f"Method not found: {safe_method}")


def _write_json(stream: Any, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n")
    stream.flush()


def serve_stdio(engine: Engine, session_id: str | None = None) -> None:
    """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdin/stdout."""
    active_session = session_id if session_id is not None else f"mcp-{secrets.token_hex(8)}"
    out = sys.stdout

    in_stream = getattr(sys.stdin, "buffer", None)
    if in_stream is None:
        in_stream = sys.stdin

    for raw_line in in_stream:
        try:
            line = (
                raw_line.decode("utf-8", errors="strict")
                if isinstance(raw_line, (bytes, bytearray))
                else raw_line
            )
            raw = line.strip()
            if not raw:
                continue
            req = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            resp: dict[str, Any] | None = _error(None, _ERR_PARSE, "Parse error")
        else:
            try:
                with contextlib.redirect_stdout(sys.stderr):
                    resp = handle_request(req, engine, active_session)
            except Exception:
                req_id = (
                    req.get("id")
                    if isinstance(req, dict) and "id" in req and _valid_id(req.get("id"))
                    else None
                )
                resp = _error(req_id, _ERR_INTERNAL, "Internal error") if (isinstance(req, dict) and "id" in req) else None

        if resp is not None:
            try:
                _write_json(out, resp)
            except BrokenPipeError:
                break
