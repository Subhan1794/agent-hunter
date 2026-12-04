"""`agent-hunter baseline train` — train a behavioral baseline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from agent_hunter.adapters.base import BaseAdapter
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.pipeline import ADAPTERS
from agent_hunter.models.events import AgentEvent


def train(
    input: Path = typer.Option(..., "--input", "-i", help="Healthy telemetry file"),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp"
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Where to write the baseline .pkl"),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
) -> None:
    """Train a behavioral baseline from healthy telemetry."""
    if adapter not in ADAPTERS:
        raise typer.BadParameter(f"unknown adapter: {adapter} (choices: {sorted(ADAPTERS)})")
    adapter_obj: BaseAdapter = ADAPTERS[adapter]()
    text = input.read_text(encoding="utf-8")
    events: list[AgentEvent] = []
    if adapter == "jsonl":
        lines = [json.loads(line) for line in text.splitlines() if line.strip()]
        events.extend(adapter_obj.parse({"lines": lines}))
    elif adapter == "otel":
        events.extend(adapter_obj.parse(json.loads(text)))
    else:
        for line in text.splitlines():
            if line.strip():
                events.extend(adapter_obj.parse(json.loads(line)))
    baseline = Baseline().train(list(events))
    baseline.save(output)
    typer.echo(f"Baseline trained on {baseline.event_count} events")
