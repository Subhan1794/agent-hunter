"""End-to-end adapter tests — litellm, otel and mcp_proxy through Pipeline.

The unit tests in test_adapters.py prove the adapters parse; these tests
prove the parsed events survive the whole run (scorer → detectors →
gates → policy) and behave sanely against a real trained baseline.
"""

from __future__ import annotations

import json
from pathlib import Path

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.adapters.litellm_adapter import LiteLLMAdapter
from agenthunter.adapters.mcp_proxy_adapter import McpProxyAdapter
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline
from agenthunter.models.events import AgentEvent

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _train_model(tmp_path: Path, events: list[AgentEvent]) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(events).save(model)
    return model


def _healthy_model(tmp_path: Path) -> Path:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return _train_model(tmp_path, list(JsonlAdapter().parse({"lines": lines})))


# ---------------------------------------------------------------------------
# litellm
# ---------------------------------------------------------------------------


def test_litellm_pipeline_clean_when_baseline_covers_it(tmp_path: Path) -> None:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "sample_litellm.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    parsed: list[AgentEvent] = []
    for line in lines:
        parsed.extend(LiteLLMAdapter().parse(line))
    assert len(parsed) == 3
    model = _train_model(tmp_path, parsed)
    result = Pipeline(adapter="litellm", baseline_path=model).run(
        FIXTURES / "sample_litellm.jsonl"
    )
    assert len(result.events) == 3
    assert result.events[0].actor_user_id == "user-7"
    assert result.events[0].tool_name == "search_kb"
    assert result.events[0].session_id == "litellm-1"
    assert result.alerts == []
    assert result.clean is True


def test_litellm_pipeline_with_healthy_baseline_reports_unseen_sequence(
    tmp_path: Path,
) -> None:
    model = _healthy_model(tmp_path)
    result = Pipeline(adapter="litellm", baseline_path=model).run(
        FIXTURES / "sample_litellm.jsonl"
    )
    assert len(result.events) == 3
    # The 3-gram (search_kb, read_file, search_kb) never appeared in the
    # 3-event healthy baseline, so exactly one medium unseen-sequence
    # alert fires — and nothing high or critical.
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.detector == "tool_misuse"
    assert alert.severity == "medium"
    assert alert.atlas_technique == "AML.T0000"
    assert result.clean is False


# ---------------------------------------------------------------------------
# otel
# ---------------------------------------------------------------------------


def test_otel_pipeline_clean_with_healthy_baseline(tmp_path: Path) -> None:
    model = _healthy_model(tmp_path)
    result = Pipeline(adapter="otel", baseline_path=model).run(FIXTURES / "sample_otel.json")
    assert len(result.events) == 2
    assert [e.tool_name for e in result.events] == ["search_kb", "read_file"]
    assert result.events[0].session_id == "otel-1"
    assert result.alerts == []
    assert result.clean is True


def _otel_span(name: str, session: str, target: str | None, nano: str) -> dict:
    attrs = [
        {"key": "session.id", "value": {"stringValue": session}},
        {"key": "agent.id", "value": {"stringValue": "agent-1"}},
        {"key": "tool.name", "value": {"stringValue": name}},
    ]
    if target is not None:
        attrs.append({"key": "target.uri", "value": {"stringValue": target}})
    return {
        "name": name,
        "spanId": f"span-{name}-{nano[-4:]}",
        "startTimeUnixNano": nano,
        "traceId": "otel-evil",
        "attributes": attrs,
    }


def test_otel_pipeline_malicious_trace_is_critical(tmp_path: Path) -> None:
    model = _healthy_model(tmp_path)
    doc = {
        "spans": [
            _otel_span("read_file", "otel-evil", "/etc/passwd", "1796000000000000000"),
            _otel_span("http_post", "otel-evil", "https://attacker.com", "1796000001000000000"),
            _otel_span("http_post", "otel-evil", "https://attacker.com", "1796000002000000000"),
        ]
    }
    trace = tmp_path / "evil_otel.json"
    trace.write_text(json.dumps(doc), encoding="utf-8")
    result = Pipeline(adapter="otel", baseline_path=model).run(trace)
    assert len(result.events) == 3
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.detector == "tool_misuse"
    assert alert.severity == "critical"
    assert alert.atlas_technique == "AML.T0086"
    assert alert.session_id == "otel-evil"
    assert result.clean is False


# ---------------------------------------------------------------------------
# mcp_proxy
# ---------------------------------------------------------------------------


def test_mcp_proxy_pipeline_clean_when_baseline_covers_it(tmp_path: Path) -> None:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "sample_mcp_proxy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    parsed: list[AgentEvent] = []
    for line in lines:
        parsed.extend(McpProxyAdapter().parse(line))
    assert len(parsed) == 3
    model = _train_model(tmp_path, parsed)
    result = Pipeline(adapter="mcp_proxy", baseline_path=model).run(
        FIXTURES / "sample_mcp_proxy.jsonl"
    )
    assert len(result.events) == 3
    assert result.events[0].raw["tool_description"] == "Read a file"
    assert result.events[0].raw["tool_schema"] == {
        "type": "object",
        "properties": {"path": {"type": "string"}},
    }
    assert result.alerts == []
    assert result.clean is True


def test_mcp_proxy_pipeline_rug_pull_end_to_end(tmp_path: Path) -> None:
    lines = [
        json.loads(line)
        for line in (FIXTURES / "sample_mcp_proxy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    parsed: list[AgentEvent] = []
    for line in lines:
        parsed.extend(McpProxyAdapter().parse(line))
    model = _train_model(tmp_path, parsed)
    result = Pipeline(adapter="mcp_proxy", baseline_path=model).run(
        FIXTURES / "mcp_rugpull_changed.jsonl"
    )
    assert len(result.events) == 1
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.detector == "rug_pull"
    assert alert.atlas_technique == "AML.T0099"
    assert alert.severity == "high"
    assert result.clean is False
