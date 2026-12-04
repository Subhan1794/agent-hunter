"""v0.4.0 token budget guard tests.

Written against the IMPLEMENTED guard (verified firsthand):
- ``agenthunter.engine.budget.budget_alerts(events, max_tokens)`` —
  one Critical alert (detector ``budget_guard``, score 5.0) per
  session whose token total exceeds ``max_tokens``; ``[]`` when the
  budget is 0/disabled or no session is over.
- ``agenthunter.engine.budget.budget_max_tokens(config)`` — reads
  ``budget.max_tokens_per_session`` from the YAML config (default
  100_000; 0 = disabled).
- ``agenthunter.engine.budget.session_token_totals(events)`` — total
  tokens per session (real ``total_tokens`` fields when present,
  else a ~4-chars-per-token estimate).
- The pipeline adds budget alerts before the gates, so policy action
  and enforcement see them like any other alert.

Fixtures: ``budget_burst.jsonl`` totals 5,000 real tokens in one
session; ``budget_small.jsonl`` totals 50. The ``--budget`` CLI
flag on ``hunt`` is probed separately and skipped until it lands.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.cli.main import app
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def _load_budget():
    """Return the budget module, or None if it has not landed."""
    try:
        return importlib.import_module("agenthunter.engine.budget")
    except ImportError:
        return None


budget_mod = _load_budget()


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _train_model(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(_load_fixture_events("healthy.jsonl")).save(model)
    return model


def _budget_config(tmp_path: Path, max_tokens: int) -> Path:
    config = tmp_path / "config.yaml"
    config.write_text(
        f"budget:\n  max_tokens_per_session: {max_tokens}\n", encoding="utf-8"
    )
    return config


def _hunt_has_budget_flag() -> bool:
    """True when `agent-hunter hunt --help` lists --budget."""
    out = runner.invoke(app, ["hunt", "--help"])
    return "--budget" in out.output


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_totals_count_real_tokens() -> None:
    assert budget_mod.session_token_totals(_load_fixture_events("budget_burst.jsonl")) == {
        "budget-1": 5000
    }
    assert budget_mod.session_token_totals(_load_fixture_events("budget_small.jsonl")) == {
        "budget-1": 50
    }


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_guard_fires_over_budget() -> None:
    alerts = budget_mod.budget_alerts(_load_fixture_events("budget_burst.jsonl"), 100)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detector == "budget_guard"
    assert alert.severity == "critical"
    assert alert.session_id == "budget-1"
    assert "5000" in alert.message
    assert "100" in alert.message


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_guard_silent_under_budget() -> None:
    assert budget_mod.budget_alerts(_load_fixture_events("budget_small.jsonl"), 100) == []


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_guard_disabled_never_fires() -> None:
    """Budget 0 disables the guard entirely — even a 5,000-token session."""
    assert budget_mod.budget_alerts(_load_fixture_events("budget_burst.jsonl"), 0) == []
    assert budget_mod.budget_alerts(_load_fixture_events("budget_burst.jsonl"), -5) == []


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_max_tokens_reads_config() -> None:
    assert budget_mod.budget_max_tokens(None) == 100_000
    assert budget_mod.budget_max_tokens({}) == 100_000
    assert budget_mod.budget_max_tokens({"budget": {"max_tokens_per_session": 100}}) == 100
    assert budget_mod.budget_max_tokens({"budget": {"max_tokens_per_session": 0}}) == 0


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_guard_end_to_end_via_config(tmp_path: Path) -> None:
    """Pipeline + config file: burst fires Critical, small stays silent."""
    model = _train_model(tmp_path)
    config = _budget_config(tmp_path, 100)
    burst = Pipeline(adapter="jsonl", baseline_path=model, config_path=config).run(
        FIXTURES / "budget_burst.jsonl"
    )
    budget_alerts = [a for a in burst.alerts if a.detector == "budget_guard"]
    assert len(budget_alerts) == 1
    assert budget_alerts[0].severity == "critical"
    small = Pipeline(adapter="jsonl", baseline_path=model, config_path=config).run(
        FIXTURES / "budget_small.jsonl"
    )
    assert [a for a in small.alerts if a.detector == "budget_guard"] == []


@pytest.mark.skipif(budget_mod is None, reason="v0.4.0 budget module not landed yet")
def test_budget_guard_default_budget_does_not_fire(tmp_path: Path) -> None:
    """Default budget (100,000) does not fire on the 5,000-token burst."""
    model = _train_model(tmp_path)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "budget_burst.jsonl"
    )
    assert [a for a in result.alerts if a.detector == "budget_guard"] == []


@pytest.mark.skipif(
    budget_mod is None or not _hunt_has_budget_flag(),
    reason="v0.4.0 --budget flag on hunt not landed yet",
)
def test_cli_hunt_budget_flag(tmp_path: Path) -> None:
    """`hunt --budget 100` fires a Critical budget alert (exit 1)."""
    model = _train_model(tmp_path)
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "budget_burst.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "json",
            "--budget", "100",
            "--fail-on", "critical",
        ],
    )
    assert hunt.exit_code == 1, hunt.output
    doc = json.loads(hunt.output)
    assert any(a["detector"] == "budget_guard" for a in doc["alerts"])
    assert any(a["severity"] == "critical" for a in doc["alerts"])
    small = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "budget_small.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "json",
            "--budget", "100",
            "--fail-on", "critical",
        ],
    )
    assert small.exit_code == 0, small.output
    doc = json.loads(small.output)
    assert [a for a in doc["alerts"] if a["detector"] == "budget_guard"] == []
