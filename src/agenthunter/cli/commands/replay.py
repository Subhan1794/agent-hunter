"""`agent-hunter replay` — session replay / forensics (v0.4.0).

Re-runs a recorded session trace through the pipeline event by
event and prints a timeline: each event (timestamp, tool, params
summary) with every alert inline at the checkpoint where it first
fires, plus a final summary. Detection logic is NOT duplicated —
each checkpoint is a real ``Pipeline.run_events`` call on the
prefix so far, so replay shows exactly when each alert became
detectable.

Long traces are evaluated at every 10th event (plus the final
event) instead of every event, to keep the replay fast.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from agenthunter.engine.pipeline import Pipeline
from agenthunter.models.events import AgentEvent
from agenthunter.reporting.console import render_summary_table

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_STYLE = {
    "low": "dim",
    "medium": "yellow",
    "high": "red",
    "critical": "bold red",
}
MAX_EVENTS_PER_STEP = 200
STRIDE = 10


def _params_summary(event: AgentEvent) -> str:
    """Short tool + params summary for one event (timeline row)."""
    tool = event.tool_name or event.action_type
    params: str = ""
    for key in ("tool_params", "params", "input", "arguments"):
        value = event.raw.get(key)
        if value is not None:
            params = json.dumps(value, default=str)
            break
    if not params and event.target_uri:
        params = event.target_uri
    if len(params) > 60:
        params = params[:57] + "..."
    return f"{tool} {params}" if params else tool


def run(
    trace: Path = typer.Argument(..., help="Recorded trace file (JSONL)"),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp, mcp_proxy"
    ),
    baseline: Optional[Path] = typer.Option(
        None, "--baseline", "-b", help="Trained baseline .json"
    ),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Sentinel policy JSON"),
    env: Optional[str] = typer.Option(None, "--env", help="Environment name"),
    fail_on: str = typer.Option(
        "critical", "--fail-on", help="Exit 1 when an alert of this severity or higher fires"
    ),
) -> None:
    """Replay a recorded session event by event, with alerts inline."""
    console = Console()
    if fail_on.lower() not in SEVERITY_RANK:
        typer.echo(
            f"Error: invalid --fail-on value: {fail_on!r} "
            f"(choices: {sorted(SEVERITY_RANK)})"
        )
        raise typer.Exit(code=2)
    if baseline is None and not env:
        typer.echo("Error: provide --baseline or --env", err=True)
        raise typer.Exit(code=2)
    baseline_path: Path | None = baseline
    if baseline_path is None and env:
        baseline_path = Path(f"model-{env}.json")
    pipeline = Pipeline(
        adapter=adapter,
        baseline_path=baseline_path,
        config_path=config,
        policy_path=policy,
        env=env,
    )
    events = pipeline._read_events(trace)
    if not events:
        console.print("[yellow]No events parsed from this trace — nothing to replay.[/yellow]")
        return
    stride = 1 if len(events) <= MAX_EVENTS_PER_STEP else STRIDE
    if stride > 1:
        console.print(
            f"[dim]Trace has {len(events)} events — evaluating every "
            f"{stride}th event.[/dim]"
        )
    seen: set[tuple[str, str, str, str]] = set()
    all_alerts = []
    checkpoints = list(range(0, len(events), stride))
    if checkpoints[-1] != len(events) - 1:
        checkpoints.append(len(events) - 1)
    for index in checkpoints:
        event = events[index]
        console.print(
            f"[dim]{event.timestamp.isoformat()}[/dim]  #{index + 1}  "
            f"{_params_summary(event)}"
        )
        prefix = events[: index + 1]
        result = pipeline.run_events(prefix)
        for alert in result.alerts:
            key = (
                alert.session_id,
                alert.detector,
                alert.atlas_technique,
                alert.message,
            )
            if key in seen:
                continue
            seen.add(key)
            all_alerts.append(alert)
            style = SEVERITY_STYLE.get(alert.severity, "white")
            console.print(
                f"  [{style}]ALERT [{alert.severity.upper()}] {alert.detector} "
                f"({alert.atlas_technique}/{alert.owasp_asi}) — "
                f"{alert.message}[/{style}]"
            )
    console.print()
    console.print(f"[bold]Replay summary: {len(events)} events, {len(all_alerts)} alerts[/bold]")
    if all_alerts:
        render_summary_table(all_alerts, console=console)
    threshold = SEVERITY_RANK[fail_on.lower()]
    if any(SEVERITY_RANK[a.severity] >= threshold for a in all_alerts):
        raise typer.Exit(code=1)
