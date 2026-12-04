"""`agent-hunter baseline train` — train a behavioral baseline."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from agent_hunter.adapters.base import BaseAdapter
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.pipeline import ADAPTERS, read_events


def train(
    input: Path = typer.Option(..., "--input", "-i", help="Healthy telemetry file"),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp, mcp_proxy"
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Where to write the baseline .json"),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
) -> None:
    """Train a behavioral baseline from healthy telemetry."""
    if adapter not in ADAPTERS:
        raise typer.BadParameter(f"unknown adapter: {adapter} (choices: {sorted(ADAPTERS)})")
    adapter_obj: BaseAdapter = ADAPTERS[adapter]()
    events = read_events(input, adapter_obj)
    baseline = Baseline().train(list(events))
    baseline.save(output)
    typer.echo(f"Baseline trained on {baseline.event_count} events")
