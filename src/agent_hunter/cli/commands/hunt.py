"""`agent-hunter hunt` — run detection against a telemetry file."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from agent_hunter.cli.formatters import format_output
from agent_hunter.engine.pipeline import Pipeline

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def run(
    input: Path = typer.Option(..., "--input", "-i", help="Telemetry file to hunt in"),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp"
    ),
    baseline: Path = typer.Option(..., "--baseline", "-b", help="Trained baseline .pkl"),
    output: str = typer.Option("rich", "--format", "-f", help="Output format: rich, json, sarif"),
    fail_on: str = typer.Option(
        "critical", "--fail-on", help="Exit 1 when an alert of this severity or higher fires"
    ),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Sentinel policy JSON"),
) -> None:
    """Run detection against a telemetry file."""
    console = Console()
    pipeline = Pipeline(
        adapter=adapter, baseline_path=baseline, config_path=config, policy_path=policy
    )
    result = pipeline.run(input)
    if not result.alerts and result.clean:
        console.print("[green]No anomalies detected — clean.[/green]")
    format_output(result.alerts, output, console=console, events=result.events)
    threshold = SEVERITY_RANK.get(fail_on.lower(), 4)
    if any(SEVERITY_RANK[a.severity] >= threshold for a in result.alerts):
        raise typer.Exit(code=1)
