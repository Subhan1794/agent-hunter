"""Generic JSONL adapter.

Sheet 3 — ``parse({"lines": [...]})``: each line is one JSON object that
becomes an :class:`AgentEvent`. Also accepts a single event dict.

Malformed input never kills the run: a line that is not valid JSON or
an event with an unparsable timestamp is skipped with a warning.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter, _coerce_timestamp
from agent_hunter.models.events import ActionType, AgentEvent, compute_params_hash
from agent_hunter.utils.logging import get_logger

logger: logging.Logger = get_logger(__name__)


def _event_from_dict(data: dict[str, Any]) -> AgentEvent | None:
    """Build an AgentEvent, or None when the record is unusable.

    A bad timestamp skips the event (with a warning) instead of
    crashing the whole run.
    """
    params = data.get("tool_params") or data.get("params")
    params_hash = data.get("tool_params_hash")
    if params_hash is None and params is not None:
        params_hash = compute_params_hash(params)
    raw_ts = _coerce_timestamp(data.get("timestamp"))
    try:
        timestamp = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("skipping event with unparsable timestamp: %r", raw_ts)
        return None
    raw_action = data.get("action_type", "tool_call")
    action: ActionType = (
        raw_action
        if raw_action in ("tool_call", "tool_response", "decision", "error", "escalation")
        else "tool_call"
    )
    session_id = data.get("session_id") or "unknown"
    return AgentEvent(
        session_id=str(session_id),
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
            event = _event_from_dict(raw)
            if event is not None:
                yield event
            return
        for item in lines:
            if isinstance(item, str):
                try:
                    item = json.loads(item)
                except json.JSONDecodeError:
                    logger.warning("skipping malformed JSON line: %.80s", item)
                    continue
            if isinstance(item, dict):
                event = _event_from_dict(item)
                if event is not None:
                    yield event
