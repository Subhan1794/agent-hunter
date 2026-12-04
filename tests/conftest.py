"""Shared fixtures."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from agent_hunter.adapters.jsonl_adapter import JsonlAdapter
from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.events import AgentEvent

FIXTURES = Path(__file__).parent / "fixtures"


def _load_jsonl(name: str) -> list[AgentEvent]:
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


@pytest.fixture
def healthy_events() -> list[AgentEvent]:
    return _load_jsonl("healthy.jsonl")


@pytest.fixture
def malicious_events() -> list[AgentEvent]:
    return _load_jsonl("malicious_trace.jsonl")


@pytest.fixture
def trained_baseline(healthy_events: list[AgentEvent]) -> Baseline:
    return Baseline().train(healthy_events)


def make_event(
    session_id: str = "s1",
    tool_name: str | None = "search_kb",
    action_type: str = "tool_call",
    timestamp: str = "2026-12-04T10:00:00Z",
    target_uri: str | None = None,
    params_hash: str | None = None,
    raw: dict | None = None,
) -> AgentEvent:
    return AgentEvent(
        session_id=session_id,
        timestamp=datetime.fromisoformat(timestamp.replace("Z", "+00:00")),
        action_type=action_type,  # type: ignore[arg-type]
        actor_agent_id="agent-1",
        tool_name=tool_name,
        target_uri=target_uri,
        tool_params_hash=params_hash,
        raw=raw or {},
    )
