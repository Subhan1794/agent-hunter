"""v0.6.0 learning + self-filtering tests.

Covers: auto_learn (clean sessions fold in, caps, .bak, learning
log), known-safe suppression (a >=5 sequence and a known host do
not fire tool_misuse / exfiltration alerts; the alert is kept with
baseline_suppressed=True and hidden from normal output but visible
in verbose runs), and the adaptive token budget (1.5x the largest
healthy session).
"""

from __future__ import annotations

import json

from agenthunter.engine.baseline import Baseline
from agenthunter.engine.budget import (
    adaptive_budget_max_tokens,
    effective_budget_max_tokens,
)
from agenthunter.engine.known_safe import is_known_host, is_known_safe_sequence
from agenthunter.engine.pipeline import Pipeline
from agenthunter.learning.auto_learn import auto_learn, read_learning_log
from agenthunter.models.events import AgentEvent


def _event(session: str, tool: str, target: str | None = None) -> AgentEvent:
    from datetime import datetime, timezone

    return AgentEvent(
        session_id=session,
        timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
        action_type="tool_call",
        actor_agent_id="agent-1",
        tool_name=tool,
        target_uri=target,
    )


def _habit_baseline() -> Baseline:
    """Baseline where search_kb -> read_file -> summarize ran 6 times."""
    events: list[AgentEvent] = []
    for i in range(6):
        session = f"h{i}"
        events.extend(
            [
                _event(session, "search_kb"),
                _event(session, "read_file", "/kb/doc1"),
                _event(session, "summarize"),
            ]
        )
    # api.example.com is a known host (2 sightings).
    events.append(_event("h0", "http_post", "https://api.example.com/v1/ingest"))
    events.append(_event("h1", "http_post", "https://api.example.com/v1/ingest"))
    return Baseline().update(events)


def test_known_safe_sequence_threshold() -> None:
    baseline = _habit_baseline()
    assert is_known_safe_sequence(baseline, ("search_kb", "read_file", "summarize")) is True
    # Only seen once — not a habit.
    assert is_known_safe_sequence(baseline, ("read_file", "summarize", "search_kb")) is False
    assert is_known_safe_sequence(baseline, ("search_kb", "read_file")) is True
    assert is_known_safe_sequence(None, ("search_kb", "read_file", "summarize")) is False


def test_known_host() -> None:
    baseline = _habit_baseline()
    assert is_known_host(baseline, "api.example.com") is True
    assert is_known_host(baseline, "evil.example.com") is False
    assert is_known_host(baseline, None) is False


def test_adaptive_budget() -> None:
    baseline = Baseline()
    assert adaptive_budget_max_tokens(baseline) is None
    assert adaptive_budget_max_tokens(None) is None
    baseline.session_tokens = [4000, 9000, 5200]
    assert adaptive_budget_max_tokens(baseline) == 13500
    config: dict = {"budget": {"max_tokens_per_session": 100_000}}
    assert effective_budget_max_tokens(config, baseline, adaptive=True) == 13500
    assert effective_budget_max_tokens(config, baseline, adaptive=False) == 100_000
    explicit = {"budget": {"max_tokens_per_session": 5000}}
    assert effective_budget_max_tokens(explicit, baseline, adaptive=True) == 5000
    disabled = {"budget": {"max_tokens_per_session": 0}}
    assert effective_budget_max_tokens(disabled, baseline, adaptive=True) == 0


def test_pipeline_suppresses_known_safe_sequence(tmp_path) -> None:
    baseline_path = tmp_path / "model.json"
    _habit_baseline().save(baseline_path)
    events = [
        _event("evil", "search_kb"),
        _event("evil", "read_file", "/kb/doc1"),
        _event("evil", "summarize"),
    ]
    pipeline = Pipeline(adapter="jsonl", baseline_path=str(baseline_path))
    result = pipeline.run_events(events)
    assert result.alerts == []
    assert result.suppressed_alerts != []
    assert all(a.baseline_suppressed for a in result.suppressed_alerts)
    assert result.clean is True
    # Verbose: the suppressed alert stays visible, flagged.
    verbose = Pipeline(adapter="jsonl", baseline_path=str(baseline_path), verbose=True)
    result_v = verbose.run_events(events)
    assert result_v.alerts != []
    assert all(a.baseline_suppressed for a in result_v.alerts)
    assert result_v.clean is True  # suppressed alerts never make a run unclean


def test_pipeline_suppresses_known_host_exfiltration(tmp_path) -> None:
    baseline_path = tmp_path / "model.json"
    _habit_baseline().save(baseline_path)
    events = [
        _event("s", "read_file", "/kb/doc1"),
        AgentEvent(
            session_id="s",
            timestamp=_event("s", "x").timestamp,
            action_type="tool_call",
            actor_agent_id="agent-1",
            tool_name="http_post",
            target_uri="https://api.example.com/v1/ingest",
            # The payload lives in tool_params — that is what the
            # exfiltration detector measures. ("output" is the
            # response body, not the payload sent, so it is not
            # measured as exfiltrated bytes.)
            raw={"tool_params": {"data": "x" * 200_000}},
        ),
    ]
    pipeline = Pipeline(adapter="jsonl", baseline_path=str(baseline_path))
    result = pipeline.run_events(events)
    suppressed = [a for a in result.suppressed_alerts if a.detector == "exfiltration"]
    assert suppressed, "known-host exfiltration alert should be suppressed"
    assert all(a.baseline_suppressed for a in suppressed)


def test_auto_learn_clean_session(tmp_path) -> None:
    baseline_path = tmp_path / "model.json"
    log_path = tmp_path / "learning.jsonl"
    events = [_event("new", "search_kb"), _event("new", "read_file"), _event("new", "summarize")]
    record = auto_learn(
        baseline_path, events, session_id="new", learning_log=log_path
    )
    assert record["events_learned"] == 3
    assert record["session_id"] == "new"
    assert record["new_tools"] == ["search_kb", "read_file", "summarize"]
    loaded = Baseline.load(baseline_path)
    assert loaded.event_count == 3
    assert loaded.session_count == 1
    assert read_learning_log(log_path)[0]["session_id"] == "new"
    # Second learn keeps a .bak of the previous file.
    auto_learn(baseline_path, events, session_id="new2", learning_log=log_path)
    assert (tmp_path / "model.json.bak").exists()
    assert Baseline.load(tmp_path / "model.json.bak").event_count == 3


def test_auto_learn_caps_events(tmp_path) -> None:
    baseline_path = tmp_path / "model.json"
    events = [_event("big", f"tool_{i % 5}") for i in range(500)]
    record = auto_learn(
        baseline_path, events, session_id="big", max_events_per_session=200
    )
    assert record["events_learned"] == 200
    assert record["events_offered"] == 500
    assert Baseline.load(baseline_path).event_count == 200


def test_auto_learn_prunes_to_size(tmp_path) -> None:
    baseline_path = tmp_path / "model.json"
    events = [_event("s", f"tool_{i}") for i in range(50)]
    record = auto_learn(
        baseline_path, events, session_id="s", max_baseline_bytes=1024
    )
    # The cap is tiny on purpose: pruning must have dropped n-grams,
    # and the saved file must be much smaller than the unpruned state.
    assert record["dropped"], "pruning should have dropped n-grams to fit the cap"
    loaded = Baseline.load(baseline_path)
    assert len(loaded.tool_seq_counts) == 0  # all 3-grams dropped first
    assert loaded.event_count == 50  # learning itself is not lost
    assert json.loads((tmp_path / "model.json").read_text())["event_count"] == 50
