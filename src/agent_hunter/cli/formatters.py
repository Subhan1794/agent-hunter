"""CLI output formatters (Rich / JSON / SARIF)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent
from agent_hunter.reporting.console import render_alerts_rich, render_summary_table
from agent_hunter.reporting.json_report import build_json_report
from agent_hunter.reporting.sarif import build_sarif


def format_output(
    alerts: list[Alert],
    output: str,
    console: Console | None = None,
    output_path: str | Path | None = None,
    events: list[AgentEvent] | None = None,
) -> str:
    """Render alerts in the requested format and return the rendered text."""
    if output == "json":
        text = json.dumps(build_json_report(alerts, events), indent=2)
        typer.echo(text)
        return text
    if output == "sarif":
        doc = build_sarif(alerts)
        text = json.dumps(doc, indent=2)
        if output_path:
            Path(output_path).write_text(text, encoding="utf-8")
            typer.echo(f"SARIF report written to {output_path}")
        else:
            typer.echo(text)
        return text
    # rich (default)
    text = render_alerts_rich(alerts, console=console)
    render_summary_table(alerts, console=console)
    return text
