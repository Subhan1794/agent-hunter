"""Unit tests — baseline trainer."""

from __future__ import annotations

import json
import pickle

import pytest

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
    path = tmp_path / "model.json"
    baseline.save(path)
    loaded = Baseline.load(path)
    assert loaded.event_count == 3
    assert loaded.tool_freq == baseline.tool_freq
    assert loaded.tool_seq_counts == baseline.tool_seq_counts


def test_save_writes_json(tmp_path, healthy_events: list[AgentEvent]) -> None:
    baseline = Baseline().train(healthy_events)
    path = tmp_path / "model.json"
    baseline.save(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["format"] == "agent-hunter-baseline"
    assert doc["event_count"] == 3
    assert doc["tool_freq"] == {"read_file": 1, "search_kb": 1}


def test_load_rejects_legacy_pickle(tmp_path, healthy_events: list[AgentEvent]) -> None:
    baseline = Baseline().train(healthy_events)
    path = tmp_path / "model.pkl"
    path.write_bytes(pickle.dumps(dict(baseline.__dict__)))
    with pytest.raises(ValueError, match="no longer supported"):
        Baseline.load(path)


def test_load_rejects_garbage(tmp_path) -> None:
    path = tmp_path / "model.json"
    path.write_text("not json at all", encoding="utf-8")
    with pytest.raises(ValueError, match="not a valid"):
        Baseline.load(path)


def test_write_memory_stats_empty() -> None:
    baseline = Baseline()
    assert baseline.write_memory_stats() == (0.0, 0.0)
