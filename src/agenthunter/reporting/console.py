"""Rich terminal output.

Sheet 9 — the hunt report prints this shape for each alert::

    [CRITICAL] ASI02 / AML.T0086 — Tool Misuse & Exfiltration detected in session evil
    Session: evil
    Sequence: read_file → http_post → http_post
    Evidence: 3 events
    Action: BLOCK + NOTIFY SOC
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agenthunter.models.alerts import Alert

SEVERITY_STYLE = {
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold red",
}


def alert_summary_line(alert: Alert) -> str:
    """One-line human summary of an alert."""
    suppressed = " (baseline-suppressed: known-safe behavior)" if alert.baseline_suppressed else ""
    return (
        f"[{alert.severity.upper()}] {alert.owasp_asi} / {alert.atlas_technique} — "
        f"{alert.message}{suppressed}"
    )


def alert_action_line(alert: Alert) -> str:
    """Policy action line, e.g. ``BLOCK + NOTIFY SOC``."""
    if alert.action:
        action = alert.action
        if alert.notify:
            return f"{action} + NOTIFY SOC"
        return action
    return "ALERT"


def render_alerts_rich(alerts: list[Alert], console: Console | None = None) -> str:
    """Render alerts to the terminal and return the plain-text rendering."""
    console = console or Console()
    if not alerts:
        console.print("[green]No anomalies detected — clean.[/green]")
        return "No anomalies detected — clean."
    lines: list[str] = []
    for alert in alerts:
        sequence = " → ".join(e.tool_name for e in alert.evidence if e.tool_name)
        body = (
            f"[bold]{alert_summary_line(alert)}[/bold]\n"
            f"Session: {alert.session_id}\n"
            f"Sequence: {sequence}\n"
            f"Evidence: {len(alert.evidence)} events\n"
            f"Action: {alert_action_line(alert)}"
        )
        console.print(
            Panel(
                body,
                title=f"{alert.severity.upper()} {alert.detector}",
                border_style=SEVERITY_STYLE[alert.severity],
            )
        )
        plain = (
            f"{alert_summary_line(alert)}\n"
            f"Session: {alert.session_id}\n"
            f"Sequence: {sequence}\n"
            f"Evidence: {len(alert.evidence)} events\n"
            f"Action: {alert_action_line(alert)}"
        )
        lines.append(plain)
    return "\n\n".join(lines)


def render_summary_table(alerts: list[Alert], console: Console | None = None) -> None:
    """Render a compact alert table."""
    console = console or Console()
    table = Table(title="Agent Hunter — Alerts")
    table.add_column("Severity", style="bold")
    table.add_column("Detector")
    table.add_column("ATLAS")
    table.add_column("OWASP ASI")
    table.add_column("Session")
    table.add_column("Score")
    for alert in alerts:
        table.add_row(
            alert.severity.upper(),
            alert.detector,
            alert.atlas_technique,
            alert.owasp_asi,
            alert.session_id,
            f"{alert.score:.1f}",
        )
    console.print(table)
