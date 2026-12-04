"""`agent-hunter version` — print version and supported adapters."""

from __future__ import annotations

import typer

from agent_hunter import __version__
from agent_hunter.engine.pipeline import ADAPTERS


def version() -> None:
    """Print version and supported adapters."""
    typer.echo(f"agent-hunter {__version__}")
    typer.echo(f"adapters: {', '.join(sorted(ADAPTERS))}")
