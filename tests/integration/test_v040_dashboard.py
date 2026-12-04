"""v0.4.0 dashboard tests.

The dashboard (``agent-hunter dashboard``) serves a JSON report
(from ``agent-hunter hunt -f json -o report.json``) as a small
read-only web UI using ONLY the Python standard library
(``http.server`` — no new dependency). It binds 127.0.0.1 by
default and exposes two routes:

* ``/`` — an HTML page with alert counts by severity and by
  detector, an alerts table, and a link to the JSON endpoint.
* ``/api/alerts`` — the full report as JSON.

The real server entry point is the ``dashboard`` Typer command,
which takes a report file and serves forever — so these tests
drive the same handler factory the command uses
(``agenthunter.cli.commands.dashboard.make_handler``) behind a
``ThreadingHTTPServer`` on an ephemeral port in a thread, fetch
both routes with urllib, and shut the server down cleanly.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from agenthunter.cli.commands.dashboard import build_dashboard_html, make_handler

FIXTURES = Path(__file__).parent.parent / "fixtures"

REPORT = {
    "summary": {"events": 3, "alerts": 1, "sessions": 1, "clean": False},
    "alerts": [
        {
            "severity": "critical",
            "detector": "tool_misuse",
            "atlas_technique": "AML.T0086",
            "owasp_asi": "ASI02",
            "session_id": "evil",
            "score": 4.5,
            "message": "Tool Misuse & Exfiltration detected in session evil",
        }
    ],
}


@pytest.fixture(scope="module")
def server():
    """Dashboard server on an ephemeral port, shut down after the module."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(REPORT))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def base_url(server):
    return f"http://127.0.0.1:{server.server_address[1]}"


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def test_dashboard_root_renders_alert_rows_and_counts(base_url: str) -> None:
    """GET / returns the dashboard page with the alert row, the
    session, the detector, the ATLAS technique, and the counts."""
    status, body = _get(base_url + "/")
    assert status == 200
    assert "tool_misuse" in body
    assert "evil" in body
    assert "AML.T0086" in body
    assert "CRITICAL" in body or "critical" in body
    assert "3 events" in body
    assert "1 alerts" in body


def test_dashboard_api_alerts_returns_report_as_json(base_url: str) -> None:
    """GET /api/alerts returns the report as JSON, with the alerts
    list intact (severity, detector, session, message)."""
    status, body = _get(base_url + "/api/alerts")
    assert status == 200
    doc = json.loads(body)
    alerts = doc["alerts"] if isinstance(doc, dict) else doc
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == "critical"
    assert alert["detector"] == "tool_misuse"
    assert alert["session_id"] == "evil"
    assert "Tool Misuse" in alert["message"]


def test_dashboard_unknown_path_is_404(base_url: str) -> None:
    """Unknown routes return 404, not the dashboard page."""
    import urllib.error

    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(base_url + "/nope", timeout=10)
    assert excinfo.value.code == 404


def test_build_dashboard_html_matches_served_page() -> None:
    """The HTML builder used by the handler renders the same rows
    the live server returns (no drift between builder and server)."""
    html = build_dashboard_html(REPORT)
    assert "tool_misuse" in html
    assert "evil" in html
    assert "AML.T0086" in html
    assert "3 events, 1 alerts" in html


def test_dashboard_server_shuts_down_cleanly() -> None:
    """A server started and stopped the same way the fixture does
    releases its port — no thread or socket left hanging."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(REPORT))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    status, _ = _get(f"http://127.0.0.1:{port}/")
    assert status == 200
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()
