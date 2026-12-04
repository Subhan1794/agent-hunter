"""v0.4.0 session replay tests.

``agent-hunter replay <trace.jsonl> -b model.json`` re-runs a
recorded session through the real pipeline event by event and
prints a timeline: each event (timestamp, tool, params summary)
with every alert inline at the checkpoint where it first fires,
plus a final summary. Detection logic is NOT duplicated — each
checkpoint is a real ``Pipeline.run_events`` call on the prefix
so far, so replay shows exactly when each alert became
detectable.

One behavior to know when reading replay output: a prefix can
fire an alert that the full trace fires under a different
message, so the malicious trace shows TWO tool_misuse alerts in
replay (the 2-event prefix read_file → http_post, and the
3-event prefix read_file → http_post → http_post) where the
full-trace hunt shows one. That is the design, not a duplicate.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.cli.main import app
from agenthunter.engine.baseline import Baseline

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def _train_healthy_baseline(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    Baseline().train(list(JsonlAdapter().parse({"lines": lines}))).save(model)
    return model


def _replay(trace: str, model: Path) -> object:
    return runner.invoke(app, ["replay", str(FIXTURES / trace), "-a", "jsonl", "-b", str(model)])


def test_replay_malicious_shows_timeline_and_alerts_inline(tmp_path: Path) -> None:
    """Replay on the malicious fixture prints every event in order
    (read_file, then the two http_post calls), the CRITICAL
    tool_misuse alert inline right after the http_post that makes
    it detectable, and the final summary (3 events, 2 alerts —
    see the module docstring for why replay shows two)."""
    model = _train_healthy_baseline(tmp_path)
    out = _replay("malicious_trace.jsonl", model)
    assert out.exit_code == 1, out.output  # --fail-on critical (default)
    assert "read_file" in out.output
    assert "http_post" in out.output
    assert "tool_misuse" in out.output
    assert "CRITICAL" in out.output
    assert "AML.T0086" in out.output
    assert "evil" in out.output
    assert out.output.index("http_post") < out.output.index("tool_misuse")
    assert "Replay summary: 3 events, 2 alerts" in out.output


def test_replay_healthy_shows_timeline_and_no_alerts(tmp_path: Path) -> None:
    """Replay on the healthy fixture prints the timeline and a
    zero-alert summary, and exits 0."""
    model = _train_healthy_baseline(tmp_path)
    out = _replay("healthy.jsonl", model)
    assert out.exit_code == 0, out.output
    assert "search_kb" in out.output
    assert "read_file" in out.output
    assert "Replay summary: 3 events, 0 alerts" in out.output
    assert "ALERT" not in out.output


def test_replay_invalid_fail_on_exits_2(tmp_path: Path) -> None:
    """An invalid --fail-on value is the same deterministic error
    as hunt's (plain text, exit 2)."""
    model = _train_healthy_baseline(tmp_path)
    out = runner.invoke(
        app, ["replay", str(FIXTURES / "healthy.jsonl"), "-b", str(model), "--fail-on", "banana"]
    )
    assert out.exit_code == 2
    assert "invalid --fail-on value: 'banana'" in out.output


def test_replay_requires_baseline_or_env(tmp_path: Path) -> None:
    """Replay without --baseline and without --env errors cleanly
    instead of running with no baseline."""
    out = runner.invoke(app, ["replay", str(FIXTURES / "healthy.jsonl")])
    assert out.exit_code == 2
    assert "provide --baseline or --env" in out.output
