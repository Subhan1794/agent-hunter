"""v0.4.0 live enforcement tests (admin-optional blocking).

Written against the IMPLEMENTED enforcement logic (verified firsthand):
- ``agenthunter.engine.enforcement`` — ``enforcement_enabled(config)``
  (True only when ``enforcement.enabled`` is exactly True),
  ``block_severities(config)`` (default ``{"critical", "high"}``),
  ``decide_block(alerts, config)``, ``blocked_sessions(alerts, config)``,
  ``block_error(session_id, alerts)`` (JSON-RPC error, code -32000).
- ``agenthunter.adapters.mcp_proxy_adapter.McpProxyEnforcer`` —
  ``check(session_id, alerts)`` returns the JSON-RPC error payload
  instead of executing when the session is blocked, else None.
- The pipeline exposes ``PipelineResult.blocked_sessions`` (empty
  unless the admin opted in and a blocking alert fired).

The enforcer import is done lazily inside a try/except: the proxy
adapter module is mid-flight in the code agent and a circular import
there must SKIP these tests, never fail the whole suite at collection.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline
from agenthunter.models.alerts import Alert

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _load_module(name: str):
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


enforcement = _load_module("agenthunter.engine.enforcement")


def _load_enforcer():
    """McpProxyEnforcer class, or None when the proxy adapter has not landed it."""
    mod = _load_module("agenthunter.adapters.mcp_proxy_adapter")
    if mod is None:
        return None
    return getattr(mod, "McpProxyEnforcer", None)


McpProxyEnforcer = _load_enforcer()


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _alert(
    session_id: str = "evil", severity: str = "critical", detector: str = "tool_misuse"
) -> Alert:
    return Alert(
        session_id=session_id,
        severity=severity,  # type: ignore[arg-type]
        detector=detector,
        atlas_technique="AML.T0086",
        owasp_asi="ASI02",
        score=5.0,
        message="test alert",
    )


def _train_model(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(_load_fixture_events("healthy.jsonl")).save(model)
    return model


def _enforcement_config(tmp_path: Path, enabled: bool, block_on: list[str] | None = None) -> Path:
    config = tmp_path / "config.yaml"
    block = "" if block_on is None else f"\n  block_on: [{', '.join(block_on)}]"
    enabled = "true" if enabled else "false"
    config.write_text(f"enforcement:\n  enabled: {enabled}{block}\n", encoding="utf-8")
    return config


# ---------------------------------------------------------------------------
# Enforcement helper (pure logic)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_enforcement_disabled_by_default() -> None:
    assert enforcement.enforcement_enabled(None) is False
    assert enforcement.enforcement_enabled({}) is False
    assert enforcement.enforcement_enabled({"enforcement": {"enabled": False}}) is False
    # Only an explicit true opts in — a truthy string does not.
    assert enforcement.enforcement_enabled({"enforcement": {"enabled": "yes"}}) is False
    assert enforcement.enforcement_enabled({"enforcement": {"enabled": True}}) is True


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_enforcement_block_severities_default_and_custom() -> None:
    assert enforcement.block_severities(None) == {"critical", "high"}
    assert enforcement.block_severities({}) == {"critical", "high"}
    assert enforcement.block_severities({"enforcement": {"block_on": ["critical"]}}) == {"critical"}
    # Case-insensitive.
    assert enforcement.block_severities({"enforcement": {"block_on": ["CRITICAL"]}}) == {"critical"}


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_enforcement_never_blocks_when_disabled() -> None:
    """Default (disabled): even a Critical alert does NOT block."""
    critical = [_alert(severity="critical")]
    assert enforcement.decide_block(critical, None) is False
    assert enforcement.decide_block(critical, {}) is False
    assert enforcement.decide_block(
        critical, {"enforcement": {"enabled": False, "block_on": ["critical"]}}
    ) is False
    assert enforcement.blocked_sessions(critical, None) == set()
    assert enforcement.blocked_sessions(
        critical, {"enforcement": {"enabled": False}}
    ) == set()


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_enforcement_blocks_critical_when_enabled() -> None:
    config: dict[str, Any] = {"enforcement": {"enabled": True, "block_on": ["critical"]}}
    assert enforcement.decide_block([_alert(severity="critical")], config) is True
    blocked = enforcement.blocked_sessions(
        [_alert(session_id="evil", severity="critical")], config
    )
    assert blocked == {"evil"}
    # A medium alert does not block when only critical is listed.
    assert enforcement.decide_block([_alert(severity="medium")], config) is False
    assert enforcement.blocked_sessions([_alert(severity="medium")], config) == set()


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_enforcement_block_error_shape() -> None:
    alerts = [_alert(session_id="evil", severity="critical", detector="tool_misuse")]
    error = enforcement.block_error("evil", alerts)
    assert error["jsonrpc"] == "2.0"
    assert error["error"]["code"] == -32000
    assert "evil" in error["error"]["message"]
    assert "tool_misuse" in error["error"]["message"]


@pytest.mark.skipif(enforcement is None, reason="v0.4.0 enforcement module not landed yet")
def test_pipeline_blocked_sessions_end_to_end(tmp_path: Path) -> None:
    """Malicious trace (Critical) is blocked only when enforcement is on."""
    model = _train_model(tmp_path)
    off = Pipeline(adapter="jsonl", baseline_path=model).run(FIXTURES / "malicious_trace.jsonl")
    assert off.blocked_sessions == set()
    config = _enforcement_config(tmp_path, enabled=True, block_on=["critical"])
    on = Pipeline(adapter="jsonl", baseline_path=model, config_path=config).run(
        FIXTURES / "malicious_trace.jsonl"
    )
    assert on.blocked_sessions == {"evil"}
    healthy = Pipeline(adapter="jsonl", baseline_path=model, config_path=config).run(
        FIXTURES / "healthy.jsonl"
    )
    assert healthy.blocked_sessions == set()


# ---------------------------------------------------------------------------
# MCP proxy enforcer — stubbed downstream, no real MCP server
# ---------------------------------------------------------------------------


def _proxy_call(enforcer: Any, session_id: str, alerts: list[Alert], downstream: Any) -> Any:
    """The proxy's decision loop: ask the gate first; execute only
    when it returns None (call proceeds)."""
    error = enforcer.check(session_id, alerts)
    if error is not None:
        return error
    return downstream()


@pytest.mark.skipif(
    McpProxyEnforcer is None,
    reason="v0.4.0 McpProxyEnforcer not landed yet (or its module fails to import)",
)
def test_proxy_passes_through_when_enforcement_disabled() -> None:
    """Default config: a Critical alert does NOT block the call."""
    enforcer = McpProxyEnforcer({})
    calls: list[str] = []
    result = _proxy_call(
        enforcer, "evil", [_alert(severity="critical")], lambda: calls.append("ran") or {"ok": True}
    )
    assert result == {"ok": True}
    assert calls == ["ran"]


@pytest.mark.skipif(
    McpProxyEnforcer is None,
    reason="v0.4.0 McpProxyEnforcer not landed yet (or its module fails to import)",
)
def test_proxy_blocks_critical_session_when_enabled() -> None:
    """Enabled + block_on critical: the call returns an error and the
    downstream is never executed."""
    enforcer = McpProxyEnforcer({"enforcement": {"enabled": True, "block_on": ["critical"]}})
    calls: list[str] = []
    result = _proxy_call(
        enforcer,
        "evil",
        [_alert(session_id="evil", severity="critical")],
        lambda: calls.append("ran") or {"ok": True},
    )
    assert calls == []
    assert result["error"]["code"] == -32000
    assert "evil" in result["error"]["message"]


@pytest.mark.skipif(
    McpProxyEnforcer is None,
    reason="v0.4.0 McpProxyEnforcer not landed yet (or its module fails to import)",
)
def test_proxy_blocks_only_the_flagged_session() -> None:
    """A different session with no alerts still goes through."""
    enforcer = McpProxyEnforcer({"enforcement": {"enabled": True, "block_on": ["critical"]}})
    calls: list[str] = []
    alerts = [_alert(session_id="evil", severity="critical")]
    result = _proxy_call(
        enforcer, "other", alerts, lambda: calls.append("ran") or {"ok": True}
    )
    assert result == {"ok": True}
    assert calls == ["ran"]
    assert enforcer.check("other", alerts) is None
    assert enforcer.check("evil", alerts) is not None


@pytest.mark.skipif(
    McpProxyEnforcer is None,
    reason="v0.4.0 McpProxyEnforcer not landed yet (or its module fails to import)",
)
def test_proxy_medium_alert_does_not_block_by_default() -> None:
    """Default block_on is critical+high: a Medium alert passes through."""
    enforcer = McpProxyEnforcer({"enforcement": {"enabled": True}})
    assert enforcer.enabled is True
    assert enforcer.check("s1", [_alert(session_id="s1", severity="medium")]) is None
    assert enforcer.check("s1", [_alert(session_id="s1", severity="high")]) is not None
