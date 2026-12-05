"""Root Typer app — sub-apps hunt / baseline / validate / version.

Sheet 3 — ``cli/main.py``: Typer app with sub-apps.
"""

from __future__ import annotations

import typer

from agenthunter.cli.commands import baseline as baseline_cmd
from agenthunter.cli.commands import dashboard as dashboard_cmd
from agenthunter.cli.commands import eval_cmd as eval_cmd
from agenthunter.cli.commands import gateway as gateway_cmd
from agenthunter.cli.commands import hunt as hunt_cmd
from agenthunter.cli.commands import learn as learn_cmd
from agenthunter.cli.commands import panel as panel_cmd
from agenthunter.cli.commands import replay as replay_cmd
from agenthunter.cli.commands import setup as setup_cmd
from agenthunter.cli.commands import tui as tui_cmd
from agenthunter.cli.commands import validate as validate_cmd
from agenthunter.cli.commands import version as version_cmd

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
app.command("tui")(tui_cmd.run)
app.command("dashboard")(dashboard_cmd.run)
app.command("replay")(replay_cmd.run)
app.command("eval")(eval_cmd.run)
app.command("gateway")(gateway_cmd.gateway)
app.command("setup")(setup_cmd.setup)
app.command("learn")(learn_cmd.learn)
app.command("panel")(panel_cmd.panel)


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
