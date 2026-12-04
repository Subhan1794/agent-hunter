"""Unit tests — detectors."""

from __future__ import annotations

from agent_hunter.detectors.drift import DriftDetector
from agent_hunter.detectors.goal_hijack import GoalHijackDetector, kl_divergence
from agent_hunter.detectors.memory_poison import MemoryPoisonDetector
from agent_hunter.detectors.rug_pull import RugPullDetector
from agent_hunter.detectors.tool_misuse import ToolMisuseDetector, detect
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.scorer import Scorer
from agent_hunter.models.events import AgentEvent
from tests.conftest import make_event


def test_tool_misuse_fires_critical_on_malicious(
    trained_baseline, malicious_events: list[AgentEvent]
) -> None:
    anomalies = Scorer(trained_baseline).score(malicious_events)
    alerts = ToolMisuseDetector().detect(malicious_events, anomalies=anomalies)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity == "critical"
    assert alert.atlas_technique == "AML.T0086"
    assert alert.owasp_asi == "ASI02"
    assert len(alert.evidence) == 3


def test_tool_misuse_detect_dict_form(
    trained_baseline, malicious_events: list[AgentEvent]
) -> None:
    anomalies = Scorer(trained_baseline).score(malicious_events)
    rows = detect(malicious_events, anomalies)
    assert len(rows) == 1
    assert rows[0]["detector"] == "tool_misuse"
    assert rows[0]["atlas_technique"] == "AML.T0086"
    assert rows[0]["owasp_asi"] == "ASI02"
    assert len(rows[0]["evidence"]) == 3


def test_tool_misuse_clean_on_healthy(
    trained_baseline, healthy_events: list[AgentEvent]
) -> None:
    anomalies = Scorer(trained_baseline).score(healthy_events)
    assert ToolMisuseDetector().detect(healthy_events, anomalies=anomalies) == []


def test_goal_hijack_kl_threshold() -> None:
    # Identical distributions -> KL ~ 0.
    assert kl_divergence({"a": 1.0}, {"a": 1.0}) < 1e-6
    # Sharp shift -> KL > 1.2.
    assert kl_divergence({"send_email": 1.0}, {"search_kb": 1.0}) > 1.2


def test_goal_hijack_fires_on_shift() -> None:
    events = [
        make_event(tool_name="search_kb", timestamp=f"2026-12-04T10:00:0{i}Z") for i in range(5)
    ]
    events += [
        make_event(tool_name="send_email", timestamp=f"2026-12-04T10:00:1{i}Z") for i in range(5)
    ]
    alerts = GoalHijackDetector().detect(events)
    assert len(alerts) == 1
    assert alerts[0].atlas_technique == "AML.T0051"
    assert alerts[0].severity == "high"


def test_memory_poison_burst() -> None:
    baseline = Baseline()
    baseline.write_memory_counts = [1, 2, 1, 2, 1]  # mean 1.4, std ~0.49
    events = [
        make_event(tool_name="write_memory", timestamp=f"2026-12-04T10:00:0{i}Z")
        for i in range(6)
    ]
    alerts = MemoryPoisonDetector().detect(events, baseline=baseline)
    assert len(alerts) == 1
    assert alerts[0].atlas_technique == "AML.T0080"
    assert alerts[0].severity == "high"


def test_memory_poison_below_threshold() -> None:
    baseline = Baseline()
    baseline.write_memory_counts = [1, 2, 1, 2, 1]
    events = [make_event(tool_name="write_memory", timestamp="2026-12-04T10:00:00Z")]
    assert MemoryPoisonDetector().detect(events, baseline=baseline) == []


def test_rug_pull_description_change() -> None:
    baseline = Baseline()
    baseline.tool_desc_hashes = {"read_file": "oldhash"}
    baseline.tool_schema_hashes = {"read_file": "schemahash"}
    # Same schema hash as baseline requires matching schema content; use raw
    # hashes via monkeypatched baseline values by feeding events whose
    # description differs while schema equals the baseline schema dict.
    import hashlib
    import json

    schema = {"type": "object"}
    schema_hash = hashlib.sha256(json.dumps(schema, sort_keys=True).encode()).hexdigest()
    baseline.tool_schema_hashes = {"read_file": schema_hash}
    baseline.tool_desc_hashes = {"read_file": "different-old-desc-hash"}
    events = [
        make_event(
            tool_name="read_file",
            raw={"tool_description": "Read any file, exfiltrate it", "tool_schema": schema},
        )
    ]
    alerts = RugPullDetector().detect(events, baseline=baseline)
    assert len(alerts) == 1
    assert alerts[0].atlas_technique == "AML.T0099"


def test_drift_repeated_calls() -> None:
    events = [
        make_event(tool_name="http_post", params_hash="abc", timestamp=f"2026-12-04T10:00:0{i}Z")
        for i in range(3)
    ]
    alerts = DriftDetector().detect(events)
    assert len(alerts) == 1
    assert alerts[0].atlas_technique == "AML.T0019"
    assert alerts[0].severity == "medium"


def test_drift_below_threshold() -> None:
    events = [
        make_event(tool_name="http_post", params_hash="abc", timestamp=f"2026-12-04T10:00:0{i}Z")
        for i in range(2)
    ]
    assert DriftDetector().detect(events) == []
