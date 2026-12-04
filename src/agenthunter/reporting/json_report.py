"""Structured JSON report writer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agenthunter import __version__
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent


def build_json_report(
    alerts: list[Alert],
    events: list[AgentEvent] | None = None,
    blocked_sessions: set[str] | None = None,
) -> dict[str, Any]:
    """Build a machine-readable JSON report.

    ``blocked_sessions`` (sessions enforcement must block) is only
    included when non-empty, so existing reports are unchanged.
    """
    summary: dict[str, Any] = {
        "events": len(events or []),
        "alerts": len(alerts),
        "critical": sum(1 for a in alerts if a.severity == "critical"),
        "high": sum(1 for a in alerts if a.severity == "high"),
        "medium": sum(1 for a in alerts if a.severity == "medium"),
        "low": sum(1 for a in alerts if a.severity == "low"),
    }
    if blocked_sessions:
        summary["blocked_sessions"] = sorted(blocked_sessions)
    return {
        "tool": "agent-hunter",
        "version": __version__,
        "summary": summary,
        "alerts": [a.model_dump(mode="json") for a in alerts],
    }


def write_json_report(
    alerts: list[Alert],
    path: str | Path,
    events: list[AgentEvent] | None = None,
    blocked_sessions: set[str] | None = None,
) -> Path:
    """Write a JSON report to ``path`` and return the path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(
            build_json_report(alerts, events, blocked_sessions=blocked_sessions),
            indent=2,
        ),
        encoding="utf-8",
    )
    return target
