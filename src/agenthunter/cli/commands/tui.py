"""`agent-hunter tui` — interactive alert browser (Textual).

Read-only: loads a JSON report produced by
``agent-hunter hunt -f json -o report.json`` and lets a SOC analyst
browse alerts (arrow keys to move, Enter to show evidence/details,
``q`` to quit).

Textual is an optional import: the package imports fine without it,
and the command prints a clear "install textual" message instead of
crashing. ``build_app()`` constructs the app object without starting
a screen, so it can be instantiated in tests without a live terminal.
The app class itself lives in ``agenthunter.cli.tui`` as ``AlertTUI``
and is imported lazily here.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer

if TYPE_CHECKING:  # pragma: no cover - typing only
    from agenthunter.cli.tui import AlertTUI


def load_report(path: str | Path) -> dict[str, Any]:
    """Load a JSON report file; return {"summary": ..., "alerts": [...]}.

    Raises ValueError with a plain message when the file is not a
    valid agent-hunter JSON report.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read report {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("alerts"), list):
        raise ValueError(
            f"report {path} is not an agent-hunter JSON report "
            "(expected an object with an 'alerts' list — produce one with "
            "`agent-hunter hunt -f json -o report.json`)"
        )
    return {"summary": data.get("summary", {}), "alerts": data["alerts"]}


def build_app(alerts: list[dict[str, Any]]) -> "AlertTUI":
    """Build the alert-browser Textual app (does not start a screen).

    Raises RuntimeError with an install hint when Textual is not
    installed; the caller turns that into the "install textual"
    message.
    """
    try:
        from agenthunter.cli.tui import AlertTUI
    except ImportError as exc:
        raise RuntimeError(
            "The TUI needs the optional 'textual' dependency: "
            "pip install textual"
        ) from exc
    return AlertTUI({"alerts": alerts})


def run(
    report: Path = typer.Argument(
        ..., help="JSON report file (from `agent-hunter hunt -f json -o report.json`)"
    ),
) -> None:
    """Browse a JSON alert report interactively (arrows, Enter, q)."""
    if importlib.util.find_spec("textual") is None:
        typer.echo(
            "Textual is not installed — install it with: pip install textual",
            err=True,
        )
        raise typer.Exit(code=1)
    try:
        loaded = load_report(report)
    except ValueError as exc:
        typer.echo(f"Invalid report: {exc}", err=True)
        raise typer.Exit(code=1)
    alerts = loaded["alerts"]
    if not alerts:
        typer.echo("No alerts in this report — nothing to browse.")
        return
    try:
        app = build_app(alerts)
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    app.run()
