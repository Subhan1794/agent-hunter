"""`agent-hunter learn` — what the mind knows now (v0.6.0).

``learn --status`` prints the baseline: path, sessions learned,
total events, tools seen, top sequences, current adaptive
thresholds, and the last auto-learn time.

``learn --reset`` (with --yes) wipes the learned baseline back to
the seeded one (the bundled healthy fixtures) — the mind forgets
everything it learned from live traffic and starts over.
"""

from __future__ import annotations

import importlib.resources
from typing import Annotated, Any

import typer

from agenthunter.engine.baseline import Baseline
from agenthunter.engine.budget import adaptive_budget_max_tokens
from agenthunter.gateway.credentials import (
    config_path,
    learning_log_path,
    model_path,
    try_unlock_fernet,
)
from agenthunter.learning.auto_learn import read_learning_log
from agenthunter.utils.config import load_config


def _load_baseline_for_status(fernet: Any | None) -> Baseline | None:
    target = model_path()
    if not target.exists():
        return None
    try:
        return Baseline.load(target, key=fernet)
    except ValueError as exc:
        typer.echo(f"baseline is locked or unreadable: {exc}", err=True)
        return None


def _print_status() -> None:
    fernet = try_unlock_fernet()
    target = model_path()
    typer.echo(f"baseline: {target}")
    baseline = _load_baseline_for_status(fernet)
    if baseline is None:
        typer.echo("  (no baseline yet — run `agent-hunter setup` to seed one, "
                   "or let the gateway learn from clean traffic)")
        return
    typer.echo(f"  sessions learned: {baseline.session_count}")
    typer.echo(f"  total events: {baseline.event_count}")
    typer.echo(f"  tools seen: {len(baseline.tool_freq)}")
    if baseline.tool_freq:
        top_tools = ", ".join(
            f"{name} ({count})"
            for name, count in baseline.tool_freq.most_common(5)
        )
        typer.echo(f"  top tools: {top_tools}")
    if baseline.tool_seq_counts:
        top_seqs = ", ".join(
            "→".join(seq) + f" ({count})"
            for seq, count in baseline.tool_seq_counts.most_common(5)
        )
        typer.echo(f"  top sequences: {top_seqs}")
    if baseline.known_hosts:
        top_hosts = ", ".join(
            f"{host} ({count})"
            for host, count in baseline.known_hosts.most_common(5)
        )
        typer.echo(f"  known hosts: {top_hosts}")
    config = load_config(config_path() if config_path().exists() else None)
    learning_cfg = config.get("learning", {}) or {}
    adaptive = adaptive_budget_max_tokens(baseline)
    typer.echo(
        "  adaptive token budget: "
        + (
            f"{adaptive} tokens/session (1.5x the largest healthy session)"
            if adaptive is not None
            else "(no session-token data yet — using the configured default)"
        )
    )
    typer.echo(f"  auto-learn: {'on' if learning_cfg.get('auto') else 'off'} "
               f"(gateway default: on; plain hunt: off)")
    typer.echo(
        f"  max events learned per session: {learning_cfg.get('max_events_per_session', 200)}"
    )
    records = read_learning_log(learning_log_path())
    if records:
        last = records[-1]
        typer.echo(
            f"  last auto-learn: {last.get('timestamp')} "
            f"(session {last.get('session_id')}, "
            f"{last.get('events_learned')} events, "
            f"baseline now {last.get('baseline_events')} events)"
        )
        typer.echo(f"  auto-learns logged: {len(records)}")
    else:
        typer.echo("  last auto-learn: never")


def _reset_baseline(*, yes: bool) -> None:
    target = model_path()
    if not yes:
        answer = input(
            "Reset the baseline to the seeded one? All learning from live "
            "traffic will be lost. [y/N]: "
        ).strip().lower()
        if answer not in ("y", "yes"):
            typer.echo("  (kept)")
            return
    fernet = try_unlock_fernet()
    try:
        seed = importlib.resources.files("agenthunter.data").joinpath("seed_healthy.jsonl")
        from agenthunter.adapters.jsonl_adapter import JsonlAdapter

        lines = seed.read_text(encoding="utf-8").splitlines()
        events = list(JsonlAdapter().parse({"lines": lines}))
        baseline = Baseline().update(events)
        baseline.save(target, key=fernet)
        typer.echo(f"baseline reset to the seeded one ({len(events)} events)")
    except (OSError, ValueError) as exc:
        typer.echo(f"error: could not reset the baseline: {exc}", err=True)
        raise typer.Exit(code=2) from exc


def learn(
    status: Annotated[
        bool,
        typer.Option("--status", help="Show what the mind knows now."),
    ] = False,
    reset: Annotated[
        bool,
        typer.Option("--reset", help="Wipe the learned baseline back to the seeded one."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip the confirmation prompt for --reset."),
    ] = False,
) -> None:
    """Inspect or reset the learned baseline (the mind)."""
    if reset:
        _reset_baseline(yes=yes)
        return
    if status:
        _print_status()
        return
    _print_status()
