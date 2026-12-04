"""OpenTelemetry adapter — parses OTel trace JSON (spans) into AgentEvents."""

from __future__ import annotations

from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter, _coerce_timestamp
from agent_hunter.adapters.jsonl_adapter import _event_from_dict
from agent_hunter.models.events import AgentEvent


def _span_timestamp(span: dict[str, Any]) -> str:
    """Convert an OTel start time (UnixNano or ISO) to an ISO-8601 string."""
    value = span.get("startTimeUnixNano") or span.get("start_time") or span.get("timestamp")
    if value is None:
        return "1970-01-01T00:00:00Z"
    text = str(value)
    if text.isdigit() and len(text) >= 15:  # Unix nanoseconds
        from datetime import datetime, timezone

        return datetime.fromtimestamp(int(text) / 1e9, tz=timezone.utc).isoformat()
    if text.isdigit() and len(text) >= 12:  # Unix microseconds
        from datetime import datetime, timezone

        return datetime.fromtimestamp(int(text) / 1e6, tz=timezone.utc).isoformat()
    return _coerce_timestamp(text)


def _span_to_event(span: dict[str, Any], resource_attrs: dict[str, Any]) -> AgentEvent:
    attrs = span.get("attributes") or {}
    if isinstance(attrs, list):  # OTel JSON attribute list form
        attrs = {a.get("key"): (a.get("value") or {}).get("stringValue") for a in attrs}
    tool_name = (
        attrs.get("tool.name")
        or attrs.get("gen_ai.tool.name")
        or span.get("name")
    )
    record = {
        "session_id": attrs.get("session.id") or resource_attrs.get("service.name")
        or "otel-default",
        "timestamp": _span_timestamp(span),
        "action_type": "tool_call",
        "agent_id": attrs.get("agent.id") or resource_attrs.get("service.name") or "otel",
        "user_id": attrs.get("user.id") or attrs.get("enduser.id"),
        "tool_name": tool_name,
        "target_uri": attrs.get("target.uri") or attrs.get("http.url"),
        "trace_id": span.get("traceId") or span.get("trace_id"),
        "span_id": span.get("spanId") or span.get("span_id"),
    }
    return _event_from_dict({k: v for k, v in record.items() if v is not None})


class OtelAdapter(BaseAdapter):
    """Parse OpenTelemetry trace documents into AgentEvents."""

    name = "otel"

    def parse(self, raw: dict[str, Any]) -> Iterator[AgentEvent]:
        spans: list[dict[str, Any]] = []
        resource_attrs: dict[str, Any] = {}
        if "resourceSpans" in raw:
            for rs in raw.get("resourceSpans") or []:
                res = (rs.get("resource") or {}).get("attributes") or []
                if isinstance(res, list):
                    resource_attrs = {
                        a.get("key"): (a.get("value") or {}).get("stringValue")
                        for a in res
                    }
                elif isinstance(res, dict):
                    resource_attrs = dict(res)
                for scope in rs.get("scopeSpans") or []:
                    spans.extend(scope.get("spans") or [])
        elif "spans" in raw:
            spans = list(raw.get("spans") or [])
        elif "name" in raw:  # a single span dict
            spans = [raw]
        for span in spans:
            if isinstance(span, dict):
                yield _span_to_event(span, resource_attrs)
