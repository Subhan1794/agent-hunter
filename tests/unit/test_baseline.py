"""Unit tests — baseline trainer."""

from __future__ import annotations

from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.events import AgentEvent


def test_train_counts_events_and_grams(healthy_events: list[AgentEvent]) -> None:
    baseline = Baseline().train(healthy_events)
    assert baseline.event_count == 3
    assert baseline.session_count == 1
    # Only tool_call events form grams: search_kb -> read_file (2 calls, no 3-gram).
    assert baseline.tool_seq_counts == {}
    assert baseline.tool_freq["search_kb"] == 1
    assert baseline.tool_freq["read_file"] == 1


def test_train_3gram_counts(healthy_events: list[AgentEvent]) -> None:
    events = healthy_events + [healthy_events[0]]
    baseline = Baseline().train(events)
    # Sorted by timestamp, the duplicate search_kb (10:00:00) lands second:
    # tool calls in order are search_kb, search_kb, read_file.
    assert ("search_kb", "search_kb", "read_file") in baseline.tool_seq_counts


def test_save_load_roundtrip(tmp_path, healthy_events: list[AgentEvent]) -> None:
    baseline = Baseline().train(healthy_events)
    path = tmp_path / "model.pkl"
    baseline.save(path)
    loaded = Baseline.load(path)
    assert loaded.event_count == 3
    assert loaded.tool_freq == baseline.tool_freq
    assert loaded.tool_seq_counts == baseline.tool_seq_counts


def test_write_memory_stats_empty() -> None:
    baseline = Baseline()
    assert baseline.write_memory_stats() == (0.0, 0.0)
