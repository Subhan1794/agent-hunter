"""v0.4.0 notifier tests — Slack, Discord, SMTP email.

Written against the IMPLEMENTED notifiers (verified firsthand):
- ``agenthunter.reporting.notifiers.notify_slack(alerts, webhook_url)``
  posts ``{"text": ...}``; ``notify_discord`` posts ``{"content": ...}``.
  Both use stdlib ``urllib.request.urlopen`` and return True on 2xx.
- ``notify_email(alerts, smtp_config, password, recipients)`` sends
  via stdlib ``smtplib.SMTP`` (STARTTLS when configured).
- ``notify(alerts, config)`` dispatches to every configured channel
  and returns a channel -> success mapping; unconfigured channels
  are omitted, and only Critical/High alerts are ever notified.
- Webhook URLs / SMTP passwords come from config or environment,
  never hardcoded.

No test here ever hits the real internet: ``urllib.request.urlopen``
is monkeypatched for the webhook tests and ``smtplib.SMTP`` for the
email tests. Payload contents are asserted (severity, detector,
session, message) — not just "called". The ``--notify`` CLI flag on
``hunt`` is exercised end to end (webhook posted, payload asserted).
"""

from __future__ import annotations

import importlib
import inspect
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.cli.main import app
from agenthunter.engine.baseline import Baseline
from agenthunter.models.alerts import Alert

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def _load_notifiers():
    try:
        return importlib.import_module("agenthunter.reporting.notifiers")
    except ImportError:
        return None


notifiers = _load_notifiers()


def _critical_alert() -> Alert:
    return Alert(
        session_id="evil",
        severity="critical",
        detector="tool_misuse",
        atlas_technique="AML.T0086",
        owasp_asi="ASI02",
        score=5.0,
        message="Tool Misuse & Exfiltration detected in session evil",
    )


def _medium_alert() -> Alert:
    return Alert(
        session_id="s1",
        severity="medium",
        detector="drift",
        atlas_technique="AML.T0019",
        owasp_asi="ASI01",
        score=2.0,
        message="Agent stuck repeating the same action",
    )


class _FakeResponse:
    """Minimal urlopen stand-in: a context manager with .status."""

    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


class _FakeSMTP:
    """Records the SMTP conversation; never touches the network."""

    instances: list["_FakeSMTP"] = []

    def __init__(self, host: str, port: int, timeout: float = 10) -> None:
        self.host = host
        self.port = port
        self.started_tls = False
        self.login_args: tuple[str, str] | None = None
        self.sent: list[Any] = []
        _FakeSMTP.instances.append(self)

    def __enter__(self) -> "_FakeSMTP":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def starttls(self) -> None:
        self.started_tls = True

    def login(self, user: str, password: str) -> None:
        self.login_args = (user, password)

    def send_message(self, message: Any) -> None:
        self.sent.append(message)


def _hunt_has_notify_flag() -> bool:
    """True when `agent-hunter hunt --help` lists --notify."""
    out = runner.invoke(app, ["hunt", "--help"])
    return "--notify" in out.output


# ---------------------------------------------------------------------------
# Slack / Discord webhooks (mocked HTTP layer)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_slack_posts_alert_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    def fake_urlopen(request: Any, timeout: float = 10.0) -> _FakeResponse:
        captured.append(
            {
                "url": request.full_url,
                "method": request.get_method(),
                "content_type": request.get_header("Content-type"),
                "body": json.loads(request.data.decode("utf-8")),
            }
        )
        return _FakeResponse(200)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    sent = notifiers.notify_slack([_critical_alert()], "https://hooks.slack.com/services/T/B/X")
    assert sent is True
    assert len(captured) == 1
    post = captured[0]
    assert post["url"] == "https://hooks.slack.com/services/T/B/X"
    assert post["method"] == "POST"
    assert post["content_type"] == "application/json"
    text = post["body"]["text"]
    assert "CRITICAL" in text
    assert "tool_misuse" in text
    assert "evil" in text
    assert "AML.T0086" in text
    assert "Tool Misuse & Exfiltration" in text


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_discord_posts_alert_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    def fake_urlopen(request: Any, timeout: float = 10.0) -> _FakeResponse:
        captured.append({"url": request.full_url, "body": json.loads(request.data.decode("utf-8"))})
        return _FakeResponse(204)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert notifiers.notify_discord(
        [_critical_alert()], "https://discord.com/api/webhooks/123/abc"
    ) is True
    assert len(captured) == 1
    content = captured[0]["body"]["content"]
    assert "CRITICAL" in content
    assert "tool_misuse" in content
    assert "evil" in content
    assert "AML.T0086" in content


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_webhook_failure_returns_false(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    def failing_urlopen(request: Any, timeout: float = 10.0) -> Any:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", failing_urlopen)
    sent = notifiers.notify_slack([_critical_alert()], "https://hooks.slack.com/services/T/B/X")
    assert sent is False


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_medium_alerts_are_never_notified(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only Critical/High alerts are sent — a Medium-only run posts nothing."""
    calls: list[Any] = []

    def _capture(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        return _FakeResponse(200)

    monkeypatch.setattr("urllib.request.urlopen", _capture)
    webhook = "https://hooks.slack.com/services/T/B/X"
    assert notifiers.notify_slack([_medium_alert()], webhook) is True
    assert calls == []


# ---------------------------------------------------------------------------
# Email (mocked SMTP)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_email_sends_alert_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeSMTP.instances.clear()
    monkeypatch.setattr("agenthunter.reporting.notifiers.smtplib.SMTP", _FakeSMTP)
    smtp_config = {
        "host": "smtp.example.com",
        "port": 587,
        "user": "bot",
        "from": "hunter@example.com",
        "use_tls": True,
    }
    assert notifiers.notify_email(
        [_critical_alert()], smtp_config, "s3cret", ["soc@example.com"]
    ) is True
    assert len(_FakeSMTP.instances) == 1
    server = _FakeSMTP.instances[0]
    assert server.host == "smtp.example.com"
    assert server.port == 587
    assert server.started_tls is True
    assert server.login_args == ("bot", "s3cret")
    assert len(server.sent) == 1
    message = server.sent[0]
    assert message["Subject"] == "agent-hunter: 1 critical/high alert(s)"
    assert message["From"] == "hunter@example.com"
    assert message["To"] == "soc@example.com"
    body = message.get_content()
    assert "CRITICAL" in body
    assert "tool_misuse" in body
    assert "evil" in body
    assert "AML.T0086" in body


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_email_without_host_or_recipients_fails() -> None:
    assert notifiers.notify_email([_critical_alert()], {}, None, ["soc@example.com"]) is False
    assert notifiers.notify_email(
        [_critical_alert()], {"host": "smtp.example.com", "from": "hunter@example.com"}, None, []
    ) is False


# ---------------------------------------------------------------------------
# Dispatch + CLI wiring
# ---------------------------------------------------------------------------


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_notify_dispatches_to_configured_channels(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    def fake_urlopen(request: Any, timeout: float = 10.0) -> _FakeResponse:
        captured.append({"url": request.full_url})
        return _FakeResponse(200)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    _FakeSMTP.instances.clear()
    monkeypatch.setattr("agenthunter.reporting.notifiers.smtplib.SMTP", _FakeSMTP)
    config = {
        "notifications": {
            "slack_webhook": "https://hooks.slack.com/services/T/B/X",
            "discord_webhook": "https://discord.com/api/webhooks/123/abc",
            "smtp": {"host": "smtp.example.com", "from": "hunter@example.com"},
            "email_to": ["soc@example.com"],
        }
    }
    results = notifiers.notify([_critical_alert()], config)
    assert results == {"slack": True, "discord": True, "email": True}
    assert {c["url"] for c in captured} == {
        "https://hooks.slack.com/services/T/B/X",
        "https://discord.com/api/webhooks/123/abc",
    }
    assert len(_FakeSMTP.instances) == 1


@pytest.mark.skipif(notifiers is None, reason="v0.4.0 notifiers module not landed yet")
def test_notify_skips_unconfigured_channels() -> None:
    """No webhook/recipient configured: nothing is attempted, {} returned."""
    assert notifiers.notify([_critical_alert()], {}) == {}
    assert notifiers.notify([_critical_alert()], None) == {}
    config = {"notifications": {"slack_webhook": "https://x"}}
    assert notifiers.notify([_medium_alert()], config) == {}


@pytest.mark.skipif(
    notifiers is None or not _hunt_has_notify_flag(),
    reason="v0.4.0 --notify flag on hunt not landed yet",
)
def test_cli_hunt_notify_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """`hunt --notify` posts the Critical alert to the webhook.

    The flag's shape was still settling while the code agent
    worked (boolean flag vs. a channel value like ``--notify
    slack``) — the test probes the landed signature and invokes
    it the way the implementation expects, then asserts the same
    outcome either way: the Slack webhook (from the
    AGENT_HUNTER_SLACK_WEBHOOK env var) receives the alert."""
    from agenthunter.cli.commands.hunt import run as hunt_run

    notify_args = (
        ["--notify", "slack"]
        if "notify_channel" in inspect.signature(hunt_run).parameters
        else ["--notify"]
    )
    captured: list[dict[str, Any]] = []

    def fake_urlopen(request: Any, timeout: float = 10.0) -> _FakeResponse:
        captured.append({"body": json.loads(request.data.decode("utf-8"))})
        return _FakeResponse(200)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setenv("AGENT_HUNTER_SLACK_WEBHOOK", "https://hooks.slack.com/services/T/B/X")
    model = tmp_path / "model.json"
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text().splitlines()
        if line.strip()
    ]
    Baseline().train(list(JsonlAdapter().parse({"lines": lines}))).save(model)
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "malicious_trace.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "json",
            *notify_args,
            "--fail-on", "critical",
        ],
    )
    assert hunt.exit_code == 1, hunt.output
    assert len(captured) == 1
    assert "CRITICAL" in captured[0]["body"]["text"]
    assert "tool_misuse" in captured[0]["body"]["text"]
