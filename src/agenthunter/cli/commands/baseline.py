"""`agent-hunter baseline train` — train a behavioral baseline."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from agenthunter.adapters.base import BaseAdapter
from agenthunter.engine.baseline import MIN_MATURE_BASELINE_EVENTS, Baseline
from agenthunter.engine.pipeline import ADAPTERS, read_events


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
    # A tiny baseline cannot tell a genuinely new sequence from one it
    # simply never saw — warn at train time, so the operator knows the
    # alerts it produces will be low-confidence (see hunt).
    if baseline.event_count < MIN_MATURE_BASELINE_EVENTS:
        typer.echo(
            f"Warning: Baseline has only {baseline.event_count} events — "
            "alerts are low-confidence; train on more healthy traffic "
            f"({MIN_MATURE_BASELINE_EVENTS}+ events recommended)."
        )
