"""Behavioral tests — goal_hijack and memory_poison detectors.

Unlike the smoke tests in test_detectors.py, these use a REAL Baseline
trained from real events (no hand-set ``write_memory_counts``), and they
exercise both the detector classes directly and the full Pipeline.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.detectors.goal_hijack import GoalHijackDetector
from agenthunter.detectors.memory_poison import MemoryPoisonDetector
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline
from agenthunter.models.events import AgentEvent
from tests.conftest import make_event

FIXTURES = Path(__file__).parent.parent / "fixtures"
BASE_TIME = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)


def _ts(seconds: int) -> str:
    return (BASE_TIME + timedelta(seconds=seconds)).isoformat()


def _session_events(
    session_id: str, tools: list[str], start: int = 0
) -> list[AgentEvent]:
    return [
        make_event(session_id=session_id, tool_name=tool, timestamp=_ts(start + i))
        for i, tool in enumerate(tools)
    ]


def _train_write_memory_baseline() -> Baseline:
    """Real Baseline trained on 5 sessions with write counts [1, 2, 1, 2, 1].

    Mean 1.4, std ~0.49, so the memory-poison threshold (mean + 3σ) is ~2.87.
    """
    events: list[AgentEvent] = []
    for session_no, writes in enumerate([1, 2, 1, 2, 1]):
        tools = ["search_kb"] + ["write_memory"] * writes
        events.extend(_session_events(f"healthy-{session_no}", tools, start=session_no * 10))
    return Baseline().train(events)


def _load_healthy_events() -> list[AgentEvent]:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _write_trace(tmp_path: Path, name: str, events: list[AgentEvent]) -> Path:
    path = tmp_path / name
    lines = []
    for event in events:
        record = {
            "session_id": event.session_id,
            "timestamp": event.timestamp.isoformat().replace("+00:00", "Z"),
            "action_type": event.action_type,
            "agent_id": event.actor_agent_id,
            "tool_name": event.tool_name,
        }
        if event.target_uri:
            record["target_uri"] = event.target_uri
        lines.append(json.dumps(record))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# goal_hijack — KL divergence between the last 5 calls and the earlier ones
# ---------------------------------------------------------------------------


def test_goal_hijack_fires_on_sharp_shift_with_real_baseline() -> None:
    baseline = Baseline().train(_load_healthy_events())
    events = _session_events("hijacked", ["search_kb"] * 5 + ["send_email"] * 5)
    alerts = GoalHijackDetector().detect(events, baseline=baseline)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detector == "goal_hijack"
    assert alert.atlas_technique == "AML.T0051"
    assert alert.owasp_asi == "ASI01"
    assert alert.severity == "high"
    assert alert.session_id == "hijacked"
    assert "KL=" in alert.message


def test_goal_hijack_no_alert_when_distribution_stable() -> None:
    baseline = Baseline().train(_load_healthy_events())
    events = _session_events("stable", ["search_kb"] * 10)
    assert GoalHijackDetector().detect(events, baseline=baseline) == []


def test_goal_hijack_pipeline_end_to_end(tmp_path: Path) -> None:
    model = tmp_path / "model.json"
    Baseline().train(_load_healthy_events()).save(model)
    trace = _write_trace(
        tmp_path,
        "shifted.jsonl",
        _session_events("hijacked", ["search_kb"] * 5 + ["send_email"] * 5),
    )
    result = Pipeline(adapter="jsonl", baseline_path=model).run(trace)
    hijack = [a for a in result.alerts if a.detector == "goal_hijack"]
    assert len(hijack) == 1
    assert hijack[0].severity == "high"
    assert hijack[0].atlas_technique == "AML.T0051"
    assert result.clean is False


def test_goal_hijack_pipeline_no_alert_for_stable_session(tmp_path: Path) -> None:
    model = tmp_path / "model.json"
    Baseline().train(_load_healthy_events()).save(model)
    trace = _write_trace(
        tmp_path, "stable.jsonl", _session_events("stable", ["search_kb"] * 10)
    )
    result = Pipeline(adapter="jsonl", baseline_path=model).run(trace)
    assert [a for a in result.alerts if a.detector == "goal_hijack"] == []


# ---------------------------------------------------------------------------
# memory_poison — per-session write_memory count vs baseline mean + 3σ
# ---------------------------------------------------------------------------


def test_memory_poison_baseline_stats_from_real_training() -> None:
    baseline = _train_write_memory_baseline()
    mean, std = baseline.write_memory_stats()
    assert mean == 1.4
    assert abs(std - 0.49) < 0.01
    assert baseline.write_memory_counts == [1, 2, 1, 2, 1]


def test_memory_poison_fires_above_mean_plus_3sigma_with_real_baseline() -> None:
    baseline = _train_write_memory_baseline()
    # Threshold is ~2.87; 6 writes is far above it.
    events = _session_events("poisoned", ["write_memory"] * 6)
    alerts = MemoryPoisonDetector().detect(events, baseline=baseline)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detector == "memory_poison"
    assert alert.atlas_technique == "AML.T0080"
    assert alert.owasp_asi == "ASI06"
    assert alert.severity == "high"
    assert alert.session_id == "poisoned"
    assert len(alert.evidence) == 6


def test_memory_poison_no_alert_in_distribution() -> None:
    baseline = _train_write_memory_baseline()
    events = _session_events("normal", ["search_kb", "write_memory", "write_memory"])
    assert MemoryPoisonDetector().detect(events, baseline=baseline) == []


def test_memory_poison_pipeline_end_to_end(tmp_path: Path) -> None:
    model = tmp_path / "model.json"
    _train_write_memory_baseline().save(model)
    trace = _write_trace(
        tmp_path, "poisoned.jsonl", _session_events("poisoned", ["write_memory"] * 6)
    )
    result = Pipeline(adapter="jsonl", baseline_path=model).run(trace)
    poison = [a for a in result.alerts if a.detector == "memory_poison"]
    assert len(poison) == 1
    assert poison[0].severity == "high"
    assert poison[0].atlas_technique == "AML.T0080"
    assert result.clean is False


def test_memory_poison_pipeline_no_alert_for_normal_session(tmp_path: Path) -> None:
    model = tmp_path / "model.json"
    _train_write_memory_baseline().save(model)
    trace = _write_trace(
        tmp_path,
        "normal.jsonl",
        _session_events("normal", ["search_kb", "write_memory", "write_memory"]),
    )
    result = Pipeline(adapter="jsonl", baseline_path=model).run(trace)
    assert [a for a in result.alerts if a.detector == "memory_poison"] == []
