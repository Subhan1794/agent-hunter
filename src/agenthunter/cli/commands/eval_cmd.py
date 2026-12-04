"""`agent-hunter eval` — detector benchmark (v0.4.0).

Runs the pipeline over a directory of labeled traces and scores
each detector: per-detector true positives / false positives /
false negatives, detection rate (TP / (TP + FN)), and a
false-positive summary over the benign traces.

Labels live in a sidecar file next to each trace:
``<name>.expected.json`` with ``{"expected_detectors": [...]}``
(a trace with no sidecar is skipped with a warning — unlabeled
traces cannot be scored). A directory may instead carry a single
``manifest.json`` — a list of ``{"file", "label",
"expected_detector"}`` entries (one expected detector per trace,
or null for benign) — which takes precedence over sidecars when
present. Example traces ship under ``examples/eval/`` so the
benchmark works out of the box.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from agenthunter.engine.pipeline import Pipeline


def load_expected(trace_path: Path) -> set[str] | None:
    """Expected detector names for a trace, or None when unlabeled."""
    sidecar = trace_path.with_name(trace_path.stem + ".expected.json")
    if not sidecar.exists():
        return None
    try:
        data = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    expected = data.get("expected_detectors") if isinstance(data, dict) else None
    if not isinstance(expected, list):
        return None
    return {str(d) for d in expected}


def load_manifest(traces_dir: Path) -> dict[str, set[str]] | None:
    """Labels from ``manifest.json`` ({filename: expected detectors}).

    Returns None when the directory carries no manifest (the caller
    then falls back to per-trace sidecars).
    """
    manifest_path = traces_dir / "manifest.json"
    if not manifest_path.exists():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, list):
        return None
    labels: dict[str, set[str]] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        filename = entry.get("file")
        if not isinstance(filename, str):
            continue
        expected = entry.get("expected_detector")
        labels[filename] = {str(expected)} if isinstance(expected, str) else set()
    return labels


def run(
    traces: Path = typer.Option(
        ..., "--traces", help="Directory of labeled *.jsonl traces"
    ),
    adapter: str = typer.Option(
        "jsonl", "--adapter", "-a", help="Adapter: jsonl, litellm, otel, mcp, mcp_proxy"
    ),
    baseline: Optional[Path] = typer.Option(
        None, "--baseline", "-b", help="Trained baseline .json"
    ),
    config: Optional[Path] = typer.Option(None, "--config", help="YAML config file"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Sentinel policy JSON"),
    env: Optional[str] = typer.Option(None, "--env", help="Environment name"),
) -> None:
    """Score detectors against labeled traces in a directory."""
    console = Console()
    if not traces.is_dir():
        typer.echo(f"Error: --traces {traces} is not a directory", err=True)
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
    trace_files = sorted(traces.glob("*.jsonl"))
    if not trace_files:
        typer.echo(f"No *.jsonl traces found in {traces}", err=True)
        raise typer.Exit(code=2)
    manifest = load_manifest(traces)
    # Per-detector confusion counts.
    stats: dict[str, dict[str, int]] = {}
    benign_total = 0
    benign_clean = 0
    attack_total = 0
    attack_detected = 0
    evaluated = 0
    for trace_path in trace_files:
        if manifest is not None:
            expected = manifest.get(trace_path.name)
            if expected is None:
                console.print(
                    f"[yellow]Skipping {trace_path.name} — not listed in "
                    f"manifest.json.[/yellow]"
                )
                continue
        else:
            expected = load_expected(trace_path)
        if expected is None:
            console.print(
                f"[yellow]Skipping {trace_path.name} — no "
                f"{trace_path.stem}.expected.json sidecar.[/yellow]"
            )
            continue
        evaluated += 1
        result = pipeline.run(trace_path)
        predicted = {a.detector for a in result.alerts}
        for detector in expected | predicted:
            entry = stats.setdefault(detector, {"tp": 0, "fp": 0, "fn": 0})
            if detector in expected and detector in predicted:
                entry["tp"] += 1
            elif detector in predicted:
                entry["fp"] += 1
            else:
                entry["fn"] += 1
        if not expected:
            benign_total += 1
            if not predicted:
                benign_clean += 1
        else:
            attack_total += 1
            if expected & predicted:
                attack_detected += 1
    if evaluated == 0:
        typer.echo("No labeled traces to evaluate.", err=True)
        raise typer.Exit(code=2)
    table = Table(title="agent-hunter eval — per-detector scores")
    table.add_column("Detector")
    table.add_column("TP", justify="right")
    table.add_column("FP", justify="right")
    table.add_column("FN", justify="right")
    table.add_column("Detection rate", justify="right")
    for detector in sorted(stats):
        entry = stats[detector]
        denom = entry["tp"] + entry["fn"]
        rate = f"{entry['tp'] / denom:.2f}" if denom else "—"
        table.add_row(
            detector,
            str(entry["tp"]),
            str(entry["fp"]),
            str(entry["fn"]),
            rate,
        )
    console.print(table)
    console.print(
        f"[bold]Traces: {evaluated} evaluated — "
        f"attack traces detected {attack_detected}/{attack_total}, "
        f"benign traces clean {benign_clean}/{benign_total}[/bold]"
    )
