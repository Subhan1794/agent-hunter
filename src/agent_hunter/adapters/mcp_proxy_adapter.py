"""MCP proxy adapter — parses MCP proxy logs into AgentEvents.

Each log record describes one MCP tool invocation. The raw record keeps the
tool description + JSON schema so the rug-pull detector can hash them.
"""

from __future__ import annotations

from typing import Any, Iterator

from agent_hunter.adapters.base import BaseAdapter
from agent_hunter.adapters.jsonl_adapter import _event_from_dict
from agent_hunter.models.events import AgentEvent


class McpProxyAdapter(BaseAdapter):
    """Parse MCP proxy log records into AgentEvents."""

    name = "mcp_proxy"

    def parse(self, raw: dict[str, Any]) -> Iterator[AgentEvent]:
        method = raw.get("method") or raw.get("type") or ""
        if "tools/call" not in str(method) and raw.get("tool_name") is None:
            # Not a tool invocation — still record it as a decision event
            # so the session timeline stays complete.
            record = {
                "session_id": raw.get("session_id") or "mcp-default",
                "timestamp": raw.get("timestamp") or "1970-01-01T00:00:00Z",
                "action_type": "decision",
                "agent_id": raw.get("agent_id") or "mcp-proxy",
                "tool_name": None,
            }
            event = _event_from_dict(record)
            if event is not None:
                yield event
            return
        params = raw.get("params") or {}
        tool_name = raw.get("tool_name") or params.get("name")
        record = {
            "session_id": raw.get("session_id") or "mcp-default",
            "timestamp": raw.get("timestamp") or "1970-01-01T00:00:00Z",
            "action_type": "tool_call",
            "agent_id": raw.get("agent_id") or "mcp-proxy",
            "tool_name": tool_name,
            "tool_params": params.get("arguments") or raw.get("arguments"),
            "target_uri": raw.get("target_uri"),
            "trace_id": raw.get("trace_id"),
            "span_id": raw.get("span_id"),
        }
        event = _event_from_dict({k: v for k, v in record.items() if v is not None})
        if event is None:
            return
        # Keep description/schema in raw for the rug-pull detector.
        event.raw["tool_description"] = raw.get("tool_description") or raw.get("description")
        event.raw["tool_schema"] = raw.get("tool_schema") or raw.get("inputSchema")
        yield event
