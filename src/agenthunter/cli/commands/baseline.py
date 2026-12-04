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
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Where to write the baseline .json"
    ),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
    update: Optional[Path] = typer.Option(
        None,
        "--update",
        help="Existing baseline .json to merge into (incremental learning)",
    ),
    env: Optional[str] = typer.Option(
        None,
        "--env",
        help="Environment name: default output becomes model-<env>.json",
    ),
) -> None:
    """Train a behavioral baseline from healthy telemetry.

    Without --update, a fresh baseline is trained from scratch.
    With --update <existing.json>, the new healthy events are merged
    into the existing baseline (incremental learning): counts add up,
    new sequences are learned, old ones are kept — so the baseline
    adapts as the agent's normal behavior legitimately evolves.

    With --env NAME and no --output, the baseline is written to
    model-<env>.json (per-environment baselines, e.g. dev vs prod).
    """
    if adapter not in ADAPTERS:
        raise typer.BadParameter(f"unknown adapter: {adapter} (choices: {sorted(ADAPTERS)})")
    if output is None:
        if env:
            output = Path(f"model-{env}.json")
        else:
            typer.echo("Error: provide --output or --env", err=True)
            raise typer.Exit(code=2)
    adapter_obj: BaseAdapter = ADAPTERS[adapter]()
    events = read_events(input, adapter_obj)
    if update is not None:
        try:
            baseline = Baseline.load(update)
        except ValueError as exc:
            typer.echo(f"Invalid baseline: {exc}", err=True)
            raise typer.Exit(code=1)
        before = baseline.event_count
        baseline.update(list(events))
        baseline.save(output)
        typer.echo(
            f"Baseline updated: merged {baseline.event_count - before} new events "
            f"(total {baseline.event_count} events)"
        )
    else:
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
