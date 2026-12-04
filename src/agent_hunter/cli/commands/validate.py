"""`agent-hunter validate` — validate config and schema files."""

from __future__ import annotations

from pathlib import Path

import typer

from agent_hunter.models.schemas import get_schemas
from agent_hunter.utils.config import load_config, validate_config


def validate(
    config: Path = typer.Option(..., "--config", help="YAML config file to validate"),
) -> None:
    """Validate a config file (and print the canonical JSON schemas)."""
    try:
        loaded = load_config(config)
    except Exception as exc:  # noqa: BLE001 - surface any load failure
        typer.echo(f"Invalid config: {exc}", err=True)
        raise typer.Exit(code=1)
    problems = validate_config(loaded)
    if problems:
        for problem in problems:
            typer.echo(f"Invalid config: {problem}", err=True)
        raise typer.Exit(code=1)
    schemas = get_schemas()
    typer.echo(f"Config OK: {config}")
    typer.echo(f"Schemas available: {', '.join(sorted(schemas))}")
