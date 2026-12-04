"""Unit tests — adapters (JSONL, LiteLLM, OTel, MCP proxy)."""

from __future__ import annotations

import json
from pathlib import Path

from agent_hunter.adapters.jsonl_adapter import JsonlAdapter
from agent_hunter.adapters.litellm_adapter import LiteLLMAdapter
from agent_hunter.adapters.mcp_proxy_adapter import McpProxyAdapter
from agent_hunter.adapters.otel_adapter import OtelAdapter

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_jsonl_adapter_parses_fixture() -> None:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = list(JsonlAdapter().parse({"lines": lines}))
    assert len(events) == 3
    assert events[0].tool_name == "search_kb"
    assert events[0].session_id == "s1"
    assert events[1].target_uri == "/kb/doc1"


def test_jsonl_adapter_single_dict() -> None:
    events = list(
        JsonlAdapter().parse(
            {
                "session_id": "s9",
                "timestamp": "2026-12-04T10:00:00Z",
                "action_type": "tool_call",
                "agent_id": "a1",
                "tool_name": "read_file",
            }
        )
    )
    assert len(events) == 1
    assert events[0].session_id == "s9"


def test_litellm_adapter_parses_sample() -> None:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "sample_litellm.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = []
    for line in lines:
        events.extend(LiteLLMAdapter().parse(line))
    assert len(events) == 3
    assert events[0].actor_user_id == "user-7"
    assert events[0].tool_name == "search_kb"


def test_otel_adapter_parses_sample() -> None:
    doc = json.loads((FIXTURES / "sample_otel.json").read_text(encoding="utf-8"))
    events = list(OtelAdapter().parse(doc))
    assert len(events) == 2
    assert events[0].tool_name == "search_kb"
    assert events[0].session_id == "otel-1"
    assert events[1].target_uri == "/kb/doc1"


def test_mcp_proxy_adapter_keeps_description() -> None:
    events = list(
        McpProxyAdapter().parse(
            {
                "method": "tools/call",
                "session_id": "m1",
                "timestamp": "2026-12-04T10:00:00Z",
                "tool_name": "read_file",
                "tool_description": "Read a file",
                "tool_schema": {"type": "object"},
                "params": {"name": "read_file", "arguments": {"path": "/tmp/x"}},
            }
        )
    )
    assert len(events) == 1
    assert events[0].raw["tool_description"] == "Read a file"
    assert events[0].raw["tool_schema"] == {"type": "object"}


def test_jsonl_adapter_skips_bad_timestamp_and_malformed_lines() -> None:
    events = list(
        JsonlAdapter().parse(
            {
                "lines": [
                    '{"session_id": "s1", "timestamp": "2026-12-04T10:00:00Z", '
                    '"action_type": "tool_call", "agent_id": "a1", "tool_name": "read_file"}',
                    "{not json",
                    '{"session_id": "s1", "timestamp": "garbage", '
                    '"action_type": "tool_call", "agent_id": "a1", "tool_name": "http_post"}',
                ]
            }
        )
    )
    assert len(events) == 1
    assert events[0].tool_name == "read_file"


def test_jsonl_adapter_none_session_becomes_unknown() -> None:
    events = list(
        JsonlAdapter().parse(
            {
                "session_id": None,
                "timestamp": "2026-12-04T10:00:00Z",
                "action_type": "tool_call",
                "agent_id": "a1",
                "tool_name": "read_file",
            }
        )
    )
    assert len(events) == 1
    assert events[0].session_id == "unknown"


def test_litellm_adapter_missing_timestamp_is_utc_aware() -> None:
    events = list(
        LiteLLMAdapter().parse(
            {
                "standard_logging_object": {
                    "session_id": "lit-1",
                    "user_api_key_user_id": "user-7",
                    "tool_name": "read_file",
                }
            }
        )
    )
    assert len(events) == 1
    assert events[0].timestamp.tzinfo is not None


def test_otel_adapter_millisecond_timestamp() -> None:
    # 1700000000000 ms == 2023-11-14T22:13:20Z (13 digits, not micro/nano).
    doc = {
        "spans": [
            {
                "name": "read_file",
                "startTimeUnixNano": "1700000000000",
                "attributes": [{"key": "session.id", "value": {"stringValue": "otel-ms"}}],
            }
        ]
    }
    events = list(OtelAdapter().parse(doc))
    assert len(events) == 1
    assert events[0].timestamp.isoformat() == "2023-11-14T22:13:20+00:00"


def test_otel_adapter_non_string_attribute_values() -> None:
    from agent_hunter.adapters.otel_adapter import _attr_value

    assert _attr_value({"intValue": "42"}) == "42"
    assert _attr_value({"boolValue": True}) is True
    assert _attr_value({"doubleValue": 1.5}) == 1.5
    assert _attr_value({"arrayValue": {"values": [{"stringValue": "a"}]}}) == ["a"]
    doc = {
        "spans": [
            {
                "name": "read_file",
                "startTimeUnixNano": "1700000000000000000",
                "attributes": [
                    {"key": "session.id", "value": {"stringValue": "otel-2"}},
                    {"key": "user.id", "value": {"intValue": "42"}},
                ],
            }
        ]
    }
    events = list(OtelAdapter().parse(doc))
    assert len(events) == 1
    assert events[0].actor_user_id == "42"
