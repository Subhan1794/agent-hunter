"""Outbound notifiers — Slack, Discord, SMTP email (v0.4.0).

``notify(alerts, config)`` posts Critical/High alerts to every
channel that is configured. Webhook URLs come ONLY from the config
file (``notifications.slack_webhook`` / ``notifications.discord_webhook``)
or the environment (``AGENT_HUNTER_SLACK_WEBHOOK`` /
``AGENT_HUNTER_DISCORD_WEBHOOK``) — never hardcoded. SMTP settings
come from ``notifications.smtp`` (host/port/user/from); the SMTP
password comes ONLY from the ``AGENT_HUNTER_SMTP_PASSWORD``
environment variable and is never written into a config file.

Only stdlib is used (urllib + smtplib) — no new dependency.
Nothing here ever raises: a channel that is not configured is
skipped, and a failed post is logged and reported as False.
"""

from __future__ import annotations

import json
import logging
import os
import smtplib
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any

from agenthunter.models.alerts import Alert
from agenthunter.utils.logging import get_logger

logger: logging.Logger = get_logger(__name__)

NOTIFY_SEVERITIES = ("critical", "high")
MAX_ALERTS_PER_MESSAGE = 10


def _notifiable(alerts: list[Alert]) -> list[Alert]:
    """Only Critical/High alerts are ever notified."""
    return [a for a in alerts if a.severity.lower() in NOTIFY_SEVERITIES]


def _summary_text(alerts: list[Alert]) -> str:
    lines = [
        f"agent-hunter: {len(alerts)} critical/high alert(s)",
    ]
    for alert in alerts[:MAX_ALERTS_PER_MESSAGE]:
        lines.append(
            f"- [{alert.severity.upper()}] {alert.detector} "
            f"({alert.atlas_technique}/{alert.owasp_asi}) — {alert.message}"
        )
    if len(alerts) > MAX_ALERTS_PER_MESSAGE:
        lines.append(f"... and {len(alerts) - MAX_ALERTS_PER_MESSAGE} more")
    return "\n".join(lines)


def _post_webhook(url: str, payload: dict[str, Any], timeout: float = 10.0) -> bool:
    """POST a JSON payload; True on any 2xx response."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return bool(200 <= response.status < 300)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        host = url.split("/")[2] if "://" in url else "?"
        logger.warning("webhook post to %s failed: %s", host, exc)
        return False


def notify_slack(alerts: list[Alert], webhook_url: str) -> bool:
    """Post the alert summary to a Slack incoming webhook."""
    todo = _notifiable(alerts)
    if not todo:
        return True
    return _post_webhook(webhook_url, {"text": _summary_text(todo)})


def notify_discord(alerts: list[Alert], webhook_url: str) -> bool:
    """Post the alert summary to a Discord webhook."""
    todo = _notifiable(alerts)
    if not todo:
        return True
    return _post_webhook(webhook_url, {"content": _summary_text(todo)})


def notify_email(
    alerts: list[Alert],
    smtp_config: dict[str, Any],
    password: str | None,
    recipients: list[str],
) -> bool:
    """Send the alert summary by SMTP (STARTTLS when configured)."""
    todo = _notifiable(alerts)
    if not todo:
        return True
    host = smtp_config.get("host")
    sender = smtp_config.get("from")
    if not isinstance(host, str) or not host or not recipients:
        return False
    if not isinstance(sender, str) or not sender:
        return False
    port = smtp_config.get("port")
    port = port if isinstance(port, int) and port > 0 else 587
    use_tls = smtp_config.get("use_tls", True) is True
    user = smtp_config.get("user")
    message = EmailMessage()
    message["Subject"] = f"agent-hunter: {len(todo)} critical/high alert(s)"
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(_summary_text(todo))
    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            if use_tls:
                server.starttls()
            if isinstance(user, str) and user and password:
                server.login(user, password)
            server.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning("SMTP notification failed: %s", exc)
        return False
    return True


def notify(
    alerts: list[Alert],
    config: dict[str, Any] | None,
    channels: set[str] | None = None,
) -> dict[str, bool]:
    """Notify every configured channel; returns channel -> success.

    Channels with no URL/recipient configured are omitted from the
    result (not reported as failures). A channel is only attempted
    when there is at least one Critical/High alert to send.
    ``channels`` limits the attempt to named channels (``"all"``
    means every configured channel); None means all of them.
    """
    todo = _notifiable(alerts)
    results: dict[str, bool] = {}
    if not todo:
        return results
    wanted = {c.lower() for c in channels} if channels else None

    def allowed(name: str) -> bool:
        return wanted is None or "all" in wanted or name in wanted
    section: dict[str, Any] = {}
    if isinstance(config, dict):
        raw = config.get("notifications")
        if isinstance(raw, dict):
            section = raw
    slack_url = section.get("slack_webhook") or os.environ.get(
        "AGENT_HUNTER_SLACK_WEBHOOK"
    )
    if allowed("slack") and isinstance(slack_url, str) and slack_url:
        results["slack"] = notify_slack(todo, slack_url)
    discord_url = section.get("discord_webhook") or os.environ.get(
        "AGENT_HUNTER_DISCORD_WEBHOOK"
    )
    if allowed("discord") and isinstance(discord_url, str) and discord_url:
        results["discord"] = notify_discord(todo, discord_url)
    smtp_config = section.get("smtp")
    recipients = section.get("email_to")
    if (
        allowed("email")
        and isinstance(smtp_config, dict)
        and isinstance(recipients, list)
        and recipients
        and all(isinstance(r, str) for r in recipients)
    ):
        results["email"] = notify_email(
            todo,
            smtp_config,
            os.environ.get("AGENT_HUNTER_SMTP_PASSWORD"),
            recipients,
        )
    return results
