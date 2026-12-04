"""Interactive Textual TUI for browsing an agent-hunter JSON report.

Read-only alert browser: takes the report dict produced by
``agenthunter.reporting.json_report.build_json_report`` (its single
positional argument), lists its alerts in a table, and shows
evidence/details for the selected row (arrow keys to move, Enter to
select, ``q`` to quit).

Requires the optional ``textual`` dependency: importing THIS module
fails when Textual is absent. The ``agent-hunter tui`` command imports
it lazily and prints an install hint instead (see
``agenthunter.cli.commands.tui``), so the rest of the CLI keeps working
without Textual installed.
"""

from __future__ import annotations

from typing import Any

from textual.app import App, ComposeResult
from textual.widgets import DataTable, Footer, Header, Static


class AlertTUI(App[None]):
    """Read-only Textual alert browser for a JSON report.

    Takes the full report dict (as built by ``build_json_report``);
    ``app.alerts`` is the report's alert list and ``app.report`` is
    the whole report. Constructing the app does not start a screen,
    so it can be instantiated in tests without a live terminal.
    """

    CSS = """
    #details { height: 9; border: solid $accent; padding: 1; }
    """

    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, report: dict[str, Any]) -> None:
        super().__init__()
        self.report: dict[str, Any] = report
        self.alerts: list[dict[str, Any]] = report.get("alerts", [])

    def compose(self) -> ComposeResult:
        yield Header()
        yield DataTable(id="alerts")
        yield Static(
            "Select an alert and press Enter for details (q to quit).",
            id="details",
        )
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#alerts", DataTable)
        table.add_column("Severity", width=10)
        table.add_column("Detector", width=18)
        table.add_column("Session", width=12)
        table.add_column("Score", width=6)
        table.add_column("ATLAS", width=10)
        table.add_column("Message")
        for index, alert in enumerate(self.alerts):
            try:
                score = float(alert.get("score", 0) or 0)
            except (TypeError, ValueError):
                score = 0.0
            table.add_row(
                str(alert.get("severity", "?")).upper(),
                str(alert.get("detector", "?")),
                str(alert.get("session_id", "?")),
                f"{score:.1f}",
                str(alert.get("atlas_technique", "?")),
                str(alert.get("message", "")),
                key=str(index),
            )
        table.cursor_type = "row"
        table.focus()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Show the selected alert's evidence in the details pane."""
        raw_key = event.row_key.value
        if raw_key is None:
            return
        try:
            index = int(raw_key)
        except ValueError:
            return
        if not 0 <= index < len(self.alerts):
            return
        alert = self.alerts[index]
        evidence = alert.get("evidence")
        evidence_count = len(evidence) if isinstance(evidence, list) else 0
        details = (
            f"[{str(alert.get('severity', '?')).upper()}] "
            f"{alert.get('detector', '?')} / {alert.get('atlas_technique', '?')} "
            f"/ {alert.get('owasp_asi', '?')}\n"
            f"Session: {alert.get('session_id', '?')}  "
            f"Score: {alert.get('score', '?')}  "
            f"Confidence: {alert.get('confidence', '?')}\n"
            f"Action: {alert.get('action') or '-'}  "
            f"Notify: {alert.get('notify') or '-'}\n"
            f"{alert.get('message', '')}\n"
            f"Evidence: {evidence_count} event(s)"
        )
        self.query_one("#details", Static).update(details)
