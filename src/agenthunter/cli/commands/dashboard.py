"""`agent-hunter dashboard` — read-only web dashboard (v0.4.0).

Serves a JSON report (from ``agent-hunter hunt -f json -o
report.json``) as a small web UI using ONLY the Python standard
library (``http.server`` — no new dependency): an HTML page with
alert counts by severity and by detector, a simple inline-SVG bar
chart, and an alerts table, plus a ``/api/alerts`` JSON endpoint.

Binds 127.0.0.1 by default — the dashboard is for the local
operator, not the public internet. Runs until Ctrl-C, then shuts
down cleanly.
"""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import typer

from agenthunter.cli.commands.tui import load_report


def _bar_chart(counts: dict[str, int], width: int = 320) -> str:
    """Inline-SVG horizontal bars (no JavaScript, no external assets)."""
    if not counts:
        return "<p>No alerts.</p>"
    top = max(counts.values())
    rows: list[str] = []
    for label, count in sorted(counts.items(), key=lambda item: -item[1]):
        bar = int(width * count / top) if top else 0
        rows.append(
            f'<div class="bar-row"><span class="bar-label">{html.escape(label)}</span>'
            f'<svg width="{width}" height="16">'
            f'<rect width="{bar}" height="16" fill="#d62728"/></svg>'
            f'<span class="bar-count">{count}</span></div>'
        )
    return "\n".join(rows)


def build_dashboard_html(report: dict[str, Any]) -> str:
    """Render the dashboard page for a loaded report dict."""
    alerts: list[dict[str, Any]] = report.get("alerts", [])
    summary = report.get("summary", {})
    by_severity: dict[str, int] = {}
    by_detector: dict[str, int] = {}
    for alert in alerts:
        severity = str(alert.get("severity", "?"))
        by_severity[severity] = by_severity.get(severity, 0) + 1
        detector = str(alert.get("detector", "?"))
        by_detector[detector] = by_detector.get(detector, 0) + 1
    rows: list[str] = []
    for alert in alerts:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(alert.get('severity', '')))}</td>"
            f"<td>{html.escape(str(alert.get('detector', '')))}</td>"
            f"<td>{html.escape(str(alert.get('atlas_technique', '')))}</td>"
            f"<td>{html.escape(str(alert.get('session_id', '')))}</td>"
            f"<td>{html.escape(str(alert.get('score', '')))}</td>"
            f"<td>{html.escape(str(alert.get('message', '')))}</td>"
            "</tr>"
        )
    severity_boxes = "".join(
        f'<div class="stat"><span class="stat-n">{count}</span>'
        f'<span class="stat-l">{html.escape(name)}</span></div>'
        for name, count in sorted(by_severity.items())
    )
    event_count = html.escape(str(summary.get("events", len(alerts))))
    alert_count = html.escape(str(summary.get("alerts", len(alerts))))
    table_rows = "".join(rows)
    detector_chart = _bar_chart(by_detector)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">\n'
        "<title>agent-hunter dashboard</title>\n"
        "<style>\n"
        "body{font-family:sans-serif;margin:2em;color:#222}\n"
        "h1{font-size:1.4em} table{border-collapse:collapse;width:100%}\n"
        "th,td{border:1px solid #ccc;padding:6px;text-align:left;font-size:.9em}\n"
        "th{background:#f0f0f0} .stat{display:inline-block;margin:0 1em 1em 0;\n"
        "padding:.5em 1em;border:1px solid #ccc;border-radius:6px}\n"
        ".stat-n{font-size:1.6em;font-weight:bold;display:block}\n"
        ".bar-row{margin:4px 0} .bar-label{display:inline-block;width:180px}\n"
        ".bar-count{margin-left:8px}\n"
        "</style></head><body>\n"
        "<h1>agent-hunter dashboard</h1>\n"
        f"<p>{event_count} events, {alert_count} alerts</p>\n"
        f"<div>{severity_boxes}</div>\n"
        "<h2>Alerts by detector</h2>\n"
        f"{detector_chart}\n"
        "<h2>Alerts</h2>\n"
        "<table><tr><th>Severity</th><th>Detector</th><th>ATLAS</th>\n"
        "<th>Session</th><th>Score</th><th>Message</th></tr>\n"
        f"{table_rows}\n"
        "</table>\n"
        '<p><a href="/api/alerts">/api/alerts</a> (JSON)</p>\n'
        "</body></html>"
    )


def make_handler(report: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
    """Build a request handler serving one fixed report."""

    class DashboardHandler(BaseHTTPRequestHandler):
        """Serves the dashboard page and the alerts JSON endpoint."""

        def log_message(self, fmt: str, *args: Any) -> None:
            # Quiet — the dashboard is a local tool, not a service log.
            return

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                self._send(
                    200,
                    build_dashboard_html(report).encode("utf-8"),
                    "text/html; charset=utf-8",
                )
            elif self.path == "/api/alerts":
                self._send(
                    200,
                    json.dumps(report, indent=2).encode("utf-8"),
                    "application/json",
                )
            else:
                self._send(404, b"not found", "text/plain")

    return DashboardHandler


def run(
    report: Path = typer.Argument(
        ..., help="JSON report file (from `agent-hunter hunt -f json -o report.json`)"
    ),
    port: int = typer.Option(8080, "--port", "-p", help="Port to listen on"),
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Interface to bind (default: loopback only)"
    ),
) -> None:
    """Serve a read-only web dashboard for a JSON report."""
    try:
        loaded = load_report(report)
    except ValueError as exc:
        typer.echo(f"Invalid report: {exc}", err=True)
        raise typer.Exit(code=1)
    server = ThreadingHTTPServer((host, port), make_handler(loaded))
    typer.echo(f"agent-hunter dashboard at http://{host}:{server.server_port}/ (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("\nStopping dashboard.")
    finally:
        server.shutdown()
        server.server_close()
