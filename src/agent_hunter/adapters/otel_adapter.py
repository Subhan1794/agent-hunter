"""OpenTelemetry adapter — parses OTel trace JSON (spans) into AgentEvents."""

from __future__ import annotations

from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter, _coerce_timestamp
from agent_hunter.adapters.jsonl_adapter import _event_from_dict
from agent_hunter.models.events import AgentEvent


def _attr_value(value: dict[str, Any] | None) -> Any:
    """Extract an OTel attribute value of any type (not just stringValue)."""
    if not isinstance(value, dict):
        return None
    if "stringValue" in value:
        return value["stringValue"]
    if "intValue" in value:
        return value["intValue"]
    if "doubleValue" in value:
        return value["doubleValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "bytesValue" in value:
        return value["bytesValue"]
    if "arrayValue" in value:
        items = (value["arrayValue"] or {}).get("values") or []
        return [_attr_value(item) for item in items]
    if "kvlistValue" in value:
        fields = (value["kvlistValue"] or {}).get("values") or []
        return {f.get("key"): _attr_value(f.get("value")) for f in fields}
    return None


def _span_timestamp(span: dict[str, Any]) -> str:
    """Convert an OTel start time (UnixNano/Micro/Milli or ISO) to ISO-8601."""
    value = span.get("startTimeUnixNano") or span.get("start_time") or span.get("timestamp")
    if value is None:
        return "1970-01-01T00:00:00Z"
    text = str(value)
    if text.isdigit():
        from datetime import datetime, timezone

        digits = len(text)
        if digits >= 18:  # Unix nanoseconds (19 digits)
            return datetime.fromtimestamp(int(text) / 1e9, tz=timezone.utc).isoformat()
        if digits >= 15:  # Unix microseconds (16 digits)
            return datetime.fromtimestamp(int(text) / 1e6, tz=timezone.utc).isoformat()
        if digits >= 12:  # Unix milliseconds (13 digits)
            return datetime.fromtimestamp(int(text) / 1e3, tz=timezone.utc).isoformat()
        # Unix seconds (10 digits).
        return datetime.fromtimestamp(int(text), tz=timezone.utc).isoformat()
    return _coerce_timestamp(text)


def _span_to_event(span: dict[str, Any], resource_attrs: dict[str, Any]) -> AgentEvent | None:
    attrs = span.get("attributes") or {}
    if isinstance(attrs, list):  # OTel JSON attribute list form
        attrs = {a.get("key"): _attr_value(a.get("value")) for a in attrs}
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
                        a.get("key"): _attr_value(a.get("value")) for a in res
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
                event = _span_to_event(span, resource_attrs)
                if event is not None:
                    yield event
