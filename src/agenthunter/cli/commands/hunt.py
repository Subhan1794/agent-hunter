"""`agent-hunter hunt` — run detection against a telemetry file."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from agenthunter.cli.formatters import format_output
from agenthunter.engine.baseline import MIN_MATURE_BASELINE_EVENTS
from agenthunter.engine.pipeline import Pipeline

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def run(
    input: Path = typer.Option(..., "--input", "-i", help="Telemetry file to hunt in"),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp, mcp_proxy"
    ),
    baseline: Optional[Path] = typer.Option(
        None, "--baseline", "-b", help="Trained baseline .json"
    ),
    output: str = typer.Option("rich", "--format", "-f", help="Output format: rich, json, sarif"),
    output_path: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write the json/sarif report to this file"
    ),
    fail_on: str = typer.Option(
        "critical", "--fail-on", help="Exit 1 when an alert of this severity or higher fires"
    ),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Sentinel policy JSON"),
    env: Optional[str] = typer.Option(
        None,
        "--env",
        help="Environment name: default baseline becomes model-<env>.json",
    ),
) -> None:
    """Run detection against a telemetry file.

    With --env NAME and no --baseline, the baseline is read from
    model-<env>.json (per-environment baselines, e.g. dev vs prod),
    and an [environments.<env>] section in the YAML config overlays
    the top-level config for this run.
    """
    console = Console()
    if fail_on.lower() not in SEVERITY_RANK:
        # Deterministic error: Click/Typer render BadParameter differently
        # across versions (and Rich re-wraps it), so print the message
        # ourselves as plain text and exit 2 instead of relying on their
        # rendering. This keeps the error identical on every version.
        typer.echo(
            f"Error: invalid --fail-on value: {fail_on!r} "
            f"(choices: {sorted(SEVERITY_RANK)})"
        )
        raise typer.Exit(code=2)
    # Per-environment baselines: --env NAME selects model-<env>.json
    # when no explicit --baseline is given.
    baseline_path: Path | None = baseline
    if baseline_path is None:
        if env:
            baseline_path = Path(f"model-{env}.json")
        else:
            typer.echo("Error: provide --baseline or --env", err=True)
            raise typer.Exit(code=2)
    pipeline = Pipeline(
        adapter=adapter,
        baseline_path=baseline_path,
        config_path=config,
        policy_path=policy,
        env=env,
    )
    # Baseline maturity warning, at hunt start. Printed only for the
    # human (rich) format: for json/sarif the warning would corrupt
    # the machine-readable output — those formats carry the same
    # signal per alert instead (confidence: "low").
    if output == "rich" and pipeline.baseline.event_count < MIN_MATURE_BASELINE_EVENTS:
        console.print(
            f"[yellow]Warning: Baseline has only {pipeline.baseline.event_count} events — "
            "alerts are low-confidence; train on more healthy traffic.[/yellow]"
        )
    result = pipeline.run(input)
    if not result.alerts:
        if result.clean:
            # The rich renderer prints the clean message exactly once.
            format_output(
                result.alerts, output, console=console, events=result.events,
                output_path=output_path,
            )
        else:
            # Inconclusive is NOT clean — surface the gate's reason.
            console.print(f"[yellow]Inconclusive — {result.clean_reason}[/yellow]")
            if output in ("json", "sarif"):
                format_output(
                    result.alerts, output, console=console, events=result.events,
                    output_path=output_path,
                )
    else:
        format_output(
            result.alerts, output, console=console, events=result.events,
            output_path=output_path,
        )
    threshold = SEVERITY_RANK[fail_on.lower()]
    if any(SEVERITY_RANK[a.severity] >= threshold for a in result.alerts):
        raise typer.Exit(code=1)
