"""LiteLLM adapter — parses LiteLLM StandardLoggingPayload records.

Key fields extracted: user_api_key_user_id (identity), guardrail_status,
session_id, and the sequence of model/tool calls within a session.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter
from agent_hunter.adapters.jsonl_adapter import _event_from_dict
from agent_hunter.models.events import AgentEvent


class LiteLLMAdapter(BaseAdapter):
    """Parse LiteLLM logging payloads into AgentEvents."""

    name = "litellm"

    def parse(self, raw: dict[str, Any]) -> Iterator[AgentEvent]:
        payload = raw.get("standard_logging_object") or raw.get("payload") or raw
        if not isinstance(payload, dict):
            return
        # A payload may carry an explicit list of tool calls.
        calls = payload.get("tool_calls") or payload.get("calls") or []
        if calls:
            for call in calls:
                if not isinstance(call, dict):
                    continue
                merged = {
                    "session_id": payload.get("session_id") or call.get("session_id"),
                    "timestamp": call.get("timestamp") or payload.get("timestamp"),
                    "action_type": call.get("action_type", "tool_call"),
                    "agent_id": call.get("agent_id") or payload.get("agent_id"),
                    "user_id": payload.get("user_api_key_user_id")
                    or payload.get("user_id"),
                    "tool_name": call.get("tool_name") or call.get("function_name"),
                    "target_uri": call.get("target_uri") or call.get("url"),
                    "tool_params": call.get("tool_params") or call.get("arguments"),
                    "trace_id": payload.get("trace_id") or call.get("trace_id"),
                    "span_id": call.get("span_id"),
                }
                event = _event_from_dict({k: v for k, v in merged.items() if v is not None})
                if event is not None:
                    yield event
            return
        # Single-call payload: model completion with optional tool use.
        tool_name = payload.get("tool_name")
        message = payload.get("message") or {}
        if isinstance(message, dict):
            tool_calls = message.get("tool_calls") or []
            if tool_calls and isinstance(tool_calls[0], dict):
                fn = tool_calls[0].get("function") or {}
                tool_name = tool_name or fn.get("name")
        record = {
            "session_id": payload.get("session_id") or payload.get("request_id"),
            "timestamp": payload.get("timestamp") or payload.get("start_time"),
            "action_type": "tool_call" if tool_name else "decision",
            "agent_id": payload.get("agent_id") or payload.get("model") or "litellm",
            "user_id": payload.get("user_api_key_user_id") or payload.get("user_id"),
            "tool_name": tool_name,
            "target_uri": payload.get("target_uri"),
            "trace_id": payload.get("trace_id"),
            "span_id": payload.get("span_id"),
        }
        if record["session_id"] is None:
            record["session_id"] = "litellm-default"
        if record["timestamp"] is None:
            record["timestamp"] = datetime.now(timezone.utc).isoformat()
        event = _event_from_dict({k: v for k, v in record.items() if v is not None})
        if event is not None:
            yield event
