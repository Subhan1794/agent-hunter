"""Generic JSONL adapter.

Sheet 3 — ``parse({"lines": [...]})``: each line is one JSON object that
becomes an :class:`AgentEvent`. Also accepts a single event dict.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter, _coerce_timestamp
from agent_hunter.models.events import ActionType, AgentEvent, compute_params_hash


def _event_from_dict(data: dict[str, Any]) -> AgentEvent:
    params = data.get("tool_params") or data.get("params")
    params_hash = data.get("tool_params_hash")
    if params_hash is None and params is not None:
        params_hash = compute_params_hash(params)
    raw_ts = _coerce_timestamp(data.get("timestamp"))
    timestamp = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    raw_action = data.get("action_type", "tool_call")
    action: ActionType = (
        raw_action
        if raw_action in ("tool_call", "tool_response", "decision", "error", "escalation")
        else "tool_call"
    )
    return AgentEvent(
        session_id=str(data.get("session_id", "unknown")),
        timestamp=timestamp,
        action_type=action,
        actor_agent_id=str(data.get("actor_agent_id") or data.get("agent_id") or "unknown"),
        actor_user_id=data.get("actor_user_id") or data.get("user_id"),
        actor_team_id=data.get("actor_team_id") or data.get("team_id"),
        tool_name=data.get("tool_name"),
        tool_params_hash=params_hash,
        target_uri=data.get("target_uri"),
        trace_id=data.get("trace_id"),
        span_id=data.get("span_id"),
        raw=dict(data),
    )


class JsonlAdapter(BaseAdapter):
    """Parse JSONL telemetry (one JSON object per line)."""

    name = "jsonl"

    def parse(self, raw: dict[str, Any]) -> Iterator[AgentEvent]:
        lines = raw.get("lines")
        if lines is None:
            # Single event dict.
            yield _event_from_dict(raw)
            return
        for item in lines:
            if isinstance(item, str):
                item = json.loads(item)
            if isinstance(item, dict):
                yield _event_from_dict(item)
