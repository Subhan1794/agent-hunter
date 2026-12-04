"""Unit tests — mapper + gates."""

from __future__ import annotations

from agent_hunter.engine.gates import FalsePositiveGate, NegativeResultGate
from agent_hunter.engine.mapper import map_anomaly, map_sequence
from agent_hunter.models.alerts import Alert
from tests.conftest import make_event


def test_mapper_known_pairs() -> None:
    assert map_anomaly(("read_file", "http_post")) == ("AML.T0086", "ASI02")
    assert map_anomaly(("search_kb", "send_email")) == ("AML.T0051", "ASI01")
    assert map_anomaly(("tool_describe", "tool_describe")) == ("AML.T0099", "ASI02")


def test_mapper_default() -> None:
    assert map_anomaly(("search_kb", "read_file", "search_kb")) == ("AML.T0000", "ASI00")


def test_mapper_severity() -> None:
    assert map_sequence(("read_file", "http_post")) == ("AML.T0086", "ASI02", "critical")
    assert map_sequence(("search_kb", "send_email")) == ("AML.T0051", "ASI01", "high")
    assert map_sequence(("a", "b", "c")) == ("AML.T0000", "ASI00", "medium")


def test_false_positive_gate_allowlist() -> None:
    event = make_event(tool_name="read_file")
    alert = Alert(
        session_id="s1",
        severity="critical",
        detector="tool_misuse",
        atlas_technique="AML.T0086",
        owasp_asi="ASI02",
        score=4.5,
        evidence=[event, make_event(tool_name="http_post")],
        message="x",
    )
    gate = FalsePositiveGate(allowlisted_pairs=[("read_file", "http_post")])
    assert gate.is_benign(alert) is True
    assert gate.filter([alert]) == []
    assert FalsePositiveGate().filter([alert]) == [alert]


def test_negative_result_gate_empty_events() -> None:
    verdict = NegativeResultGate().check([], detectors_ran=5)
    assert verdict["clean"] is False


def test_negative_result_gate_clean() -> None:
    verdict = NegativeResultGate().check([make_event()], detectors_ran=5)
    assert verdict["clean"] is True
