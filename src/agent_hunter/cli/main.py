"""Root Typer app — sub-apps hunt / baseline / validate / version.

Sheet 3 — ``cli/main.py``: Typer app with sub-apps.
"""

from __future__ import annotations

import typer

from agent_hunter.cli.commands import baseline as baseline_cmd
from agent_hunter.cli.commands import hunt as hunt_cmd
from agent_hunter.cli.commands import validate as validate_cmd
from agent_hunter.cli.commands import version as version_cmd

app = typer.Typer(
    name="agent-hunter",
    help="Behavioral threat hunting for LLM agent pipelines.",
    no_args_is_help=True,
)

baseline_app = typer.Typer(help="Train and manage behavioral baselines.", no_args_is_help=True)
baseline_app.command("train")(baseline_cmd.train)

app.add_typer(baseline_app, name="baseline")
app.command("hunt")(hunt_cmd.run)
app.command("validate")(validate_cmd.validate)
app.command("version")(version_cmd.version)


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
