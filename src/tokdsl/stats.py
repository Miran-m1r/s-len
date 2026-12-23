"""Zero-dependency token-savings analytics and local HTML dashboard renderer."""

from __future__ import annotations

import html
import json
import math
import os
import stat
import sys
import webbrowser
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tokdsl._compat import O_NOFOLLOW, O_NONBLOCK, is_symlink_loop_error

_DEFAULT_RATE_PER_MILLION = 3.0
_CSP_HEADER = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none';"


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iter_audit_records(
    audit_path: Path,
    *,
    since_days: int | None = None,
):
    """Stream redacted JSONL audit entries safely without buffering the entire file."""
    if since_days is not None and since_days <= 0:
        raise ValueError("--since must be a positive integer")
    if audit_path.parent.is_symlink():
        raise PermissionError(f"Audit log directory must not be a symlink: {audit_path.parent}")
    if audit_path.is_symlink():
        raise PermissionError(f"Audit log must not be a symlink: {audit_path}")
    if not audit_path.exists():
        return
    try:
        fd = os.open(audit_path, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    except OSError as exc:
        if is_symlink_loop_error(exc):
            raise PermissionError(f"Audit log must not be a symlink: {audit_path}") from exc
        raise
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=since_days)
        if since_days is not None
        else None
    )
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise PermissionError(f"Audit log must be a regular file: {audit_path}")
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if cutoff is not None:
                dt = _parse_iso_utc(obj.get("ts"))
                if dt is None or dt < cutoff:
                    continue
            yield obj


def load_audit_records(
    audit_path: Path,
    *,
    since_days: int | None = None,
) -> list[dict[str, Any]]:
    """Read redacted JSONL audit entries safely, refusing symlinks and non-regular files."""
    return list(_iter_audit_records(audit_path, since_days=since_days))


def compute_stats_from_audit(
    audit_path: Path,
    *,
    since_days: int | None = None,
    rate_per_million: float = _DEFAULT_RATE_PER_MILLION,
) -> dict[str, Any]:
    """Stream-aggregate audit.jsonl in bounded memory (keeps only the last 25 calls)."""
    return _aggregate_stats(
        _iter_audit_records(audit_path, since_days=since_days),
        rate_per_million=rate_per_million,
    )


def compute_stats(
    records: list[dict[str, Any]],
    *,
    rate_per_million: float = _DEFAULT_RATE_PER_MILLION,
) -> dict[str, Any]:
    """Aggregate token savings, tier counts, top ops, daily buckets, and recent calls."""
    return _aggregate_stats(records, rate_per_million=rate_per_million)


def _aggregate_stats(
    records: Any,
    *,
    rate_per_million: float = _DEFAULT_RATE_PER_MILLION,
) -> dict[str, Any]:
    if not math.isfinite(rate_per_million) or rate_per_million < 0:
        raise ValueError("--rate must be a finite non-negative number")
    total_calls = 0
    ok_calls = 0
    error_calls = 0
    raw_total = 0
    cmp_total = 0
    by_tier: dict[str, int] = defaultdict(int)
    by_op_acc: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "raw_tokens": 0, "compressed_tokens": 0}
    )
    daily_acc: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "raw_tokens": 0, "compressed_tokens": 0}
    )
    sessions: set[str] = set()
    recent_buf: deque[dict[str, Any]] = deque(maxlen=25)

    for rec in records:
        total_calls += 1
        exit_code = _safe_int(rec.get("exit_code"), 0)
        if exit_code == 0:
            ok_calls += 1
        else:
            error_calls += 1
        raw_tok = max(0, _safe_int(rec.get("raw_tokens"), 0))
        cmp_tok = max(0, _safe_int(rec.get("compressed_tokens"), 0))
        raw_total += raw_tok
        cmp_total += cmp_tok

        tier = str(rec.get("tier") or "T0")
        by_tier[tier] += 1

        op = str(rec.get("op") or rec.get("tool") or "unknown")
        op_row = by_op_acc[op]
        op_row["calls"] += 1
        op_row["raw_tokens"] += raw_tok
        op_row["compressed_tokens"] += cmp_tok

        sid = rec.get("session_id")
        if isinstance(sid, str) and sid:
            sessions.add(sid)

        dt = _parse_iso_utc(rec.get("ts"))
        day_key = dt.strftime("%Y-%m-%d") if dt is not None else "unknown"
        d_row = daily_acc[day_key]
        d_row["calls"] += 1
        d_row["raw_tokens"] += raw_tok
        d_row["compressed_tokens"] += cmp_tok

        recent_buf.append(
            {
                "ts": str(rec.get("ts") or ""),
                "op": str(rec.get("op") or ""),
                "tier": str(rec.get("tier") or ""),
                "exit_code": exit_code,
                "raw_tokens": raw_tok,
                "compressed_tokens": cmp_tok,
                "saved_tokens": raw_tok - cmp_tok,
            }
        )

    saved_total = raw_total - cmp_total
    savings_pct = (saved_total / raw_total * 100.0) if raw_total > 0 else 0.0
    usd_saved = (max(0, saved_total) / 1_000_000.0) * rate_per_million

    by_op = []
    for op, row in by_op_acc.items():
        saved = row["raw_tokens"] - row["compressed_tokens"]
        pct = (saved / row["raw_tokens"] * 100.0) if row["raw_tokens"] > 0 else 0.0
        by_op.append(
            {
                "op": op,
                "calls": row["calls"],
                "raw_tokens": row["raw_tokens"],
                "compressed_tokens": row["compressed_tokens"],
                "saved_tokens": saved,
                "savings_pct": round(pct, 1),
            }
        )
    by_op.sort(key=lambda item: (-item["saved_tokens"], -item["calls"], item["op"]))

    daily = []
    for day in sorted(daily_acc):
        row = daily_acc[day]
        daily.append(
            {
                "date": day,
                "calls": row["calls"],
                "raw_tokens": row["raw_tokens"],
                "compressed_tokens": row["compressed_tokens"],
                "saved_tokens": row["raw_tokens"] - row["compressed_tokens"],
            }
        )

    recent = list(reversed(recent_buf))

    return {
        "total_calls": total_calls,
        "ok_calls": ok_calls,
        "error_calls": error_calls,
        "sessions": len(sessions),
        "raw_tokens": raw_total,
        "compressed_tokens": cmp_total,
        "saved_tokens": saved_total,
        "savings_pct": round(savings_pct, 1),
        "estimated_usd_saved": round(usd_saved, 4),
        "rate_per_million": rate_per_million,
        "by_tier": dict(sorted(by_tier.items())),
        "by_op": by_op[:15],
        "daily": daily,
        "recent": recent,
    }


def format_stats_text(summary: dict[str, Any]) -> str:
    """Format aggregated savings metrics as a concise terminal report."""
    lines = [
        f"S-len stats ({summary['total_calls']} calls, {summary['sessions']} sessions)",
        (
            f"tokens: {summary['raw_tokens']:,} -> {summary['compressed_tokens']:,} "
            f"(saved {summary['saved_tokens']:,}, {summary['savings_pct']:.1f}%)"
        ),
        (
            f"est. savings: ${summary['estimated_usd_saved']:.4f} "
            f"(@ ${summary['rate_per_million']:.2f}/1M tokens)"
        ),
    ]
    tiers = summary.get("by_tier") or {}
    if tiers:
        tier_str = " ".join(f"{k}={v}" for k, v in tiers.items())
        lines.append(f"tiers: {tier_str} | ok={summary['ok_calls']} err={summary['error_calls']}")
    by_op = summary.get("by_op") or []
    if by_op:
        lines.append("")
        lines.append(f"{'op':<10} {'calls':>5} {'raw':>9} {'cmp':>9} {'saved':>9} {'pct':>7}")
        for row in by_op[:10]:
            lines.append(
                f"{row['op']:<10} {row['calls']:>5} {row['raw_tokens']:>9,} "
                f"{row['compressed_tokens']:>9,} {row['saved_tokens']:>9,} {row['savings_pct']:>6.1f}%"
            )
    return "\n".join(lines)


def _build_daily_svg(daily: list[dict[str, Any]]) -> str:
    if not daily:
        return '<div class="empty">No audit records yet. Run commands via s-len to populate metrics.</div>'
    rows = daily[-14:]
    max_raw = max((max(r["raw_tokens"], r["compressed_tokens"], 1) for r in rows), default=1)
    width = 760
    height = 200
    pad_l = 16
    pad_r = 16
    pad_t = 18
    pad_b = 34
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    slot_w = plot_w / max(len(rows), 1)
    bar_w = max(8.0, min(32.0, slot_w * 0.34))

    parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="Daily token usage">'
    ]
    for frac in (0.25, 0.5, 0.75, 1.0):
        y = pad_t + plot_h * (1.0 - frac)
        parts.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" class="grid" />'
        )
    for idx, row in enumerate(rows):
        cx = pad_l + slot_w * (idx + 0.5)
        raw_h = (row["raw_tokens"] / max_raw) * plot_h
        cmp_h = (row["compressed_tokens"] / max_raw) * plot_h
        raw_y = pad_t + plot_h - raw_h
        cmp_y = pad_t + plot_h - cmp_h
        label = html.escape(row["date"][-5:] if len(row["date"]) >= 5 else row["date"])
        tip = html.escape(
            f"{row['date']}: raw {row['raw_tokens']:,}, cmp {row['compressed_tokens']:,}, saved {row['saved_tokens']:,}"
        )
        parts.append(f"<g><title>{tip}</title>")
        parts.append(
            f'<rect x="{cx - bar_w - 1.5:.1f}" y="{raw_y:.1f}" width="{bar_w:.1f}" '
            f'height="{max(raw_h, 1.0):.1f}" rx="4" class="bar-raw" />'
        )
        parts.append(
            f'<rect x="{cx + 1.5:.1f}" y="{cmp_y:.1f}" width="{bar_w:.1f}" '
            f'height="{max(cmp_h, 1.0):.1f}" rx="4" class="bar-cmp" />'
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{height - 10}" text-anchor="middle" class="axis">{label}</text>'
        )
        parts.append("</g>")
    parts.append("</svg>")
    return "".join(parts)


def render_dashboard_html(summary: dict[str, Any]) -> str:
    """Render a self-contained, zero-dependency, XSS-safe local HTML savings dashboard."""
    e = lambda v: html.escape(str(v), quote=True)
    svg_chart = _build_daily_svg(summary.get("daily") or [])

    op_rows = []
    for row in summary.get("by_op") or []:
        saved_cls = "accent" if row["saved_tokens"] > 0 else ("bad" if row["saved_tokens"] < 0 else "muted")
        op_rows.append(
            "<tr>"
            f"<td><code>{e(row['op'])}</code></td>"
            f'<td class="num">{row["calls"]:,}</td>'
            f'<td class="num">{row["raw_tokens"]:,}</td>'
            f'<td class="num">{row["compressed_tokens"]:,}</td>'
            f'<td class="num {saved_cls}">{row["saved_tokens"]:,}</td>'
            f'<td class="num">{row["savings_pct"]:.1f}%</td>'
            "</tr>"
        )
    op_table_body = "".join(op_rows) or '<tr><td colspan="6" class="muted">No operations logged</td></tr>'

    recent_rows = []
    for row in summary.get("recent") or []:
        ts_short = row["ts"].replace("T", " ")[:19]
        status_cls = "ok" if row["exit_code"] == 0 else "bad"
        status_txt = "ok" if row["exit_code"] == 0 else f"exit {row['exit_code']}"
        saved_cls = "accent" if row["saved_tokens"] > 0 else ("bad" if row["saved_tokens"] < 0 else "muted")
        recent_rows.append(
            "<tr>"
            f'<td class="mono muted">{e(ts_short)}</td>'
            f"<td><code>{e(row['op'])}</code></td>"
            f'<td><span class="pill">{e(row["tier"])}</span></td>'
            f'<td><span class="pill {status_cls}">{e(status_txt)}</span></td>'
            f'<td class="num">{row["raw_tokens"]:,} → {row["compressed_tokens"]:,}</td>'
            f'<td class="num {saved_cls}">{row["saved_tokens"]:,}</td>'
            "</tr>"
        )
    recent_body = "".join(recent_rows) or '<tr><td colspan="6" class="muted">No calls yet</td></tr>'

    tiers = summary.get("by_tier") or {}
    tier_pills = " ".join(
        f'<span class="pill">{e(k)}: {int(v):,}</span>' for k, v in tiers.items()
    ) or '<span class="muted">none</span>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{html.escape(_CSP_HEADER, quote=True)}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>S-len Token Savings Dashboard</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f5f5f7;
    --card: #ffffff;
    --text: #1d1d1f;
    --muted: #6e6e73;
    --line: rgba(0, 0, 0, 0.08);
    --raw: #c7c7cc;
    --cmp: #0071e3;
    --accent: #0f7b3e;
    --bad: #c9342b;
    --pill: rgba(0, 0, 0, 0.05);
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0c0c0e;
      --card: #16161a;
      --text: #f5f5f7;
      --muted: #98989d;
      --line: rgba(255, 255, 255, 0.1);
      --raw: #48484a;
      --cmp: #409cff;
      --accent: #32d74b;
      --bad: #ff6961;
      --pill: rgba(255, 255, 255, 0.08);
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 20px 56px;
    background: var(--bg);
    color: var(--text);
    font: 14px/1.45 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 24px;
  }}
  h1 {{ margin: 0; font-size: 24px; font-weight: 650; letter-spacing: -0.02em; }}
  .sub {{ color: var(--muted); font-size: 13px; }}
  .grid-kpi {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  .card {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 18px 20px;
    margin-bottom: 18px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; font-weight: 500; }}
  .kpi-val {{
    margin-top: 6px;
    font-size: 26px;
    font-weight: 650;
    letter-spacing: -0.02em;
    font-variant-numeric: tabular-nums;
  }}
  .kpi-note {{ margin-top: 4px; color: var(--muted); font-size: 12px; }}
  h2 {{ margin: 0 0 12px; font-size: 15px; font-weight: 600; }}
  .legend {{ display: flex; gap: 14px; font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
  .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 3px; margin-right: 5px; vertical-align: middle; }}
  .chart {{ width: 100%; height: auto; display: block; }}
  .chart .grid {{ stroke: var(--line); stroke-width: 1; }}
  .chart .bar-raw {{ fill: var(--raw); }}
  .chart .bar-cmp {{ fill: var(--cmp); }}
  .chart .axis {{ fill: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--line); font-size: 13px; }}
  th {{ color: var(--muted); font-weight: 500; font-size: 12px; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .accent {{ color: var(--accent); font-weight: 600; }}
  .muted {{ color: var(--muted); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    background: var(--pill);
    padding: 2px 6px;
    border-radius: 6px;
  }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--pill);
    font-size: 11px;
    font-weight: 500;
  }}
  .pill.ok {{ color: var(--accent); }}
  .pill.bad {{ color: var(--bad); }}
  .empty {{ color: var(--muted); padding: 28px 0; text-align: center; }}
  .tiers {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
  footer {{ color: var(--muted); font-size: 12px; text-align: center; margin-top: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>S-len Token Savings</h1>
      <div class="sub">Local redacted audit summary · zero API calls · zero raw secrets</div>
    </div>
    <div class="tiers">{tier_pills}</div>
  </header>

  <div class="grid-kpi">
    <div class="card">
      <div class="kpi-label">Tokens Saved</div>
      <div class="kpi-val accent">{summary["saved_tokens"]:,}</div>
      <div class="kpi-note">{summary["savings_pct"]:.1f}% reduction ({summary["raw_tokens"]:,} → {summary["compressed_tokens"]:,})</div>
    </div>
    <div class="card">
      <div class="kpi-label">Est. Cost Saved</div>
      <div class="kpi-val">${summary["estimated_usd_saved"]:.4f}</div>
      <div class="kpi-note">Assumed ${summary["rate_per_million"]:.2f} / 1M tokens</div>
    </div>
    <div class="card">
      <div class="kpi-label">Tool Calls</div>
      <div class="kpi-val">{summary["total_calls"]:,}</div>
      <div class="kpi-note">{summary["ok_calls"]:,} ok · {summary["error_calls"]:,} err · {summary["sessions"]:,} sessions</div>
    </div>
  </div>

  <div class="card">
    <h2>Daily Usage (last 14 active days)</h2>
    <div class="legend">
      <span><span class="dot" style="background:var(--raw)"></span>Raw tokens</span>
      <span><span class="dot" style="background:var(--cmp)"></span>Compressed tokens</span>
    </div>
    {svg_chart}
  </div>

  <div class="card">
    <h2>Top Operations by Savings</h2>
    <table>
      <thead><tr><th>Op</th><th class="num">Calls</th><th class="num">Raw</th><th class="num">Compressed</th><th class="num">Saved</th><th class="num">Savings</th></tr></thead>
      <tbody>{op_table_body}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Recent Calls</h2>
    <table>
      <thead><tr><th>Time (UTC)</th><th>Op</th><th>Tier</th><th>Status</th><th class="num">Tokens</th><th class="num">Saved</th></tr></thead>
      <tbody>{recent_body}</tbody>
    </table>
  </div>

  <footer>Rendered locally from audit.jsonl · safe to open offline</footer>
</div>
</body>
</html>
"""


def serve_dashboard(
    html_body: str,
    *,
    port: int = 0,
    open_browser: bool = True,
) -> int:
    """Serve the dashboard strictly on loopback 127.0.0.1 until interrupted."""
    payload = html_body.encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path not in ("/", "/index.html"):
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", _CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                return

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"S-len dashboard: {url} (Ctrl+C to stop)", file=sys.stderr, flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
