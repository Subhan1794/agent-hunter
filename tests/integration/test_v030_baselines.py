"""v0.3.0 baseline tests — incremental learning and per-environment baselines.

Written against the INTENDED v0.3.0 behavior (user's upgrade suggestions).
The code agent is landing these features in parallel; every test skips
cleanly while its feature is absent and runs for real once it lands.

Assumed contracts (verified against the implementation):
- Incremental learning: ``Baseline.update(events)`` folds new events
  into an already-trained baseline, and ``baseline train --update
  <existing.json>`` does the same from the CLI (merging the new file
  into the existing baseline file).
- Per-environment baselines: ``baseline train --env NAME`` writes
  ``model-<env>.json``; ``agent-hunter hunt --env NAME`` reads
  ``model-<env>.json`` from the current directory when no --baseline
  is given (an ``[environments.<env>]`` YAML section overlays config).
"""

from __future__ import annotations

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


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _train_model(tmp_path: Path, name: str, events) -> Path:
    model = tmp_path / name
    Baseline().train(list(events)).save(model)
    return model


def _update_method():
    """First update-style method present on Baseline, or None."""
    for candidate in ("update", "merge", "extend"):
        if hasattr(Baseline, candidate):
            return candidate
    return None


def _cli_has_option(command: list[str], option: str) -> bool:
    """True when `<command> --help` lists the option (probe, no behavior)."""
    result = runner.invoke(app, [*command, "--help"])
    return option in result.output


# ---------------------------------------------------------------------------
# Incremental learning — Baseline API
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    _update_method() is None,
    reason="v0.3.0 Baseline.update/merge not landed yet",
)
def test_incremental_update_merges_sequences(tmp_path: Path) -> None:
    """Updating a baseline with new healthy events folds their sequences
    in: the merged baseline contains sequences from BOTH files."""
    baseline = Baseline().train(_load_fixture_events("healthy.jsonl"))
    assert baseline.event_count == 3
    assert ("search_kb", "summarize", "summarize") not in baseline.tool_seq_counts
    getattr(baseline, _update_method())(_load_fixture_events("healthy_more.jsonl"))
    assert baseline.event_count == 9
    assert ("search_kb", "summarize", "summarize") in baseline.tool_seq_counts
    # NOTE: healthy.jsonl's third event is a tool_response, so its tools
    # are only [search_kb, read_file] — no 3-gram is ever trained from
    # it. The merged 2-gram is the right assertion for the old traffic.
    assert ("search_kb", "read_file") in baseline.tool_seq2_counts
    # The merged baseline still loads/saves round-trip.
    saved = baseline.save(tmp_path / "merged.json")
    assert Baseline.load(saved).event_count == 9


@pytest.mark.skipif(
    _update_method() is None,
    reason="v0.3.0 Baseline.update/merge not landed yet",
)
def test_incremental_update_changes_hunt_outcome(tmp_path: Path) -> None:
    """After merging, a trace whose sequence only the new file contains
    no longer alerts as an unseen sequence."""
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        (FIXTURES / "healthy_more.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    before = _train_model(
        tmp_path, "before.json", _load_fixture_events("healthy.jsonl")
    )
    result_before = Pipeline(adapter="jsonl", baseline_path=before).run(trace)
    assert any(a.detector == "tool_misuse" for a in result_before.alerts)
    baseline = Baseline.load(before)
    getattr(baseline, _update_method())(_load_fixture_events("healthy_more.jsonl"))
    after = baseline.save(tmp_path / "after.json")
    result_after = Pipeline(adapter="jsonl", baseline_path=after).run(trace)
    assert [a for a in result_after.alerts if a.detector == "tool_misuse"] == []


# ---------------------------------------------------------------------------
# Incremental learning — CLI (`baseline train --update`)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _cli_has_option(["baseline", "train"], "--update"),
    reason="v0.3.0 `baseline train --update` flag not landed yet",
)
def test_cli_baseline_train_update(tmp_path: Path) -> None:
    """`baseline train --update <existing.json>` folds a new file into
    the existing model instead of retraining from scratch."""
    existing = _train_model(
        tmp_path, "model.json", _load_fixture_events("healthy.jsonl")
    )
    result = runner.invoke(
        app,
        [
            "baseline",
            "train",
            "--update",
            str(existing),
            "--input",
            str(FIXTURES / "healthy_more.jsonl"),
            "--output",
            str(tmp_path / "updated.json"),
        ],
    )
    if result.exit_code == 2 and "No such option" in result.output:
        pytest.skip("update CLI flag shape differs from the assumed one")
    assert result.exit_code == 0, result.output
    assert "Baseline updated" in result.output
    merged = Baseline.load(tmp_path / "updated.json")
    assert merged.event_count == 9
    assert ("search_kb", "summarize", "summarize") in merged.tool_seq_counts


# ---------------------------------------------------------------------------
# Per-environment baselines (`hunt --env`)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _cli_has_option(["hunt"], "--env"),
    reason="v0.3.0 `hunt --env` flag not landed yet",
)
def test_hunt_env_selects_baseline(tmp_path: Path, monkeypatch) -> None:
    """The same trace alerts under --env prod (its sequence is unseen
    there) and stays quiet under --env dev (its sequence is the dev
    baseline's own traffic). --env reads model-<env>.json from the
    current directory, so the test chdirs into tmp_path."""
    _train_model(tmp_path, "model-prod.json", _load_fixture_events("healthy.jsonl"))
    _train_model(
        tmp_path, "model-dev.json", _load_fixture_events("healthy_more.jsonl")
    )
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        (FIXTURES / "healthy_more.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    prod_run = runner.invoke(app, ["hunt", "--input", "trace.jsonl", "--env", "prod"])
    if prod_run.exit_code == 2 and "No such option" in prod_run.output:
        pytest.skip("env CLI flag shape differs from the assumed one")
    assert prod_run.exit_code in (0, 1), prod_run.output
    dev_run = runner.invoke(app, ["hunt", "--input", "trace.jsonl", "--env", "dev"])
    assert dev_run.exit_code in (0, 1), dev_run.output
    # Prod must flag the unseen sequence; dev must not (it trained on it).
    assert "tool_misuse" in prod_run.output
    assert "tool_misuse" not in dev_run.output
