"""Context-trap / token-exhaustion detector tests (v0.3.0).

The detector (``agenthunter.detectors.context_trap.ContextTrapDetector``,
``name == "context_trap"``, High / AML.T0051 / ASI01) fires one alert
per signal per session:
(a) oversized tool output (> 200_000 bytes, or > baseline mean + 3σ
    while above the 20_000-byte floor),
(b) highly repetitive output (≥ 1_000 bytes, zlib ratio < 0.15),
(c) exploration loop (same read/fetch tool ≥ 5 times with identical
    parameters, or a run of ≥ 6 consecutive read calls with
    near-identical outputs),
(d) token-burn rate above baseline mean + 3σ.

The crafted trap fixture (``tests/fixtures/context_trap.jsonl``) is
designed to trip ALL FOUR signals at once: 6 identical fetches of the
same trap URL, each answered by a 30 KB blob of repeated text
(``TOKEN-DRAIN`` × 2500) carrying 15 000 tokens. Healthy traffic and
the normal malicious trace must stay silent on this detector.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.detectors import ALL_DETECTORS
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _load_detector():
    try:
        mod = importlib.import_module("agenthunter.detectors.context_trap")
        return getattr(mod, "ContextTrapDetector", None)
    except ImportError:
        return None


ContextTrapDetector = _load_detector()


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _healthy_baseline() -> Baseline:
    return Baseline().train(_load_fixture_events("healthy.jsonl"))


def _train_model(tmp_path: Path, events) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(list(events)).save(model)
    return model


@pytest.mark.skipif(
    ContextTrapDetector is None,
    reason="v0.3.0 ContextTrapDetector not landed yet",
)
def test_context_trap_fires_on_trap_trace() -> None:
    """The crafted trap trips the detector — High, one alert per signal."""
    events = _load_fixture_events("context_trap.jsonl")
    alerts = ContextTrapDetector().detect(events, _healthy_baseline())
    assert len(alerts) >= 4
    assert all(a.detector == "context_trap" for a in alerts)
    assert all(a.severity == "high" for a in alerts)
    joined = "\n".join(a.message for a in alerts)
    assert "exploration loop" in joined
    assert "repetitive" in joined
    assert "fetch chain" in joined
    assert "token-burn" in joined
    assert "bytes" in joined  # oversized-output signal


@pytest.mark.skipif(
    ContextTrapDetector is None,
    reason="v0.3.0 ContextTrapDetector not landed yet",
)
def test_context_trap_silent_on_healthy() -> None:
    events = _load_fixture_events("healthy.jsonl")
    assert ContextTrapDetector().detect(events, _healthy_baseline()) == []


@pytest.mark.skipif(
    ContextTrapDetector is None,
    reason="v0.3.0 ContextTrapDetector not landed yet",
)
def test_context_trap_silent_on_malicious_trace() -> None:
    """The normal malicious trace (short session, tiny outputs, no fetch
    loop) must NOT trip the context-trap detector."""
    events = _load_fixture_events("malicious_trace.jsonl")
    assert ContextTrapDetector().detect(events, _healthy_baseline()) == []


@pytest.mark.skipif(
    not any(getattr(d, "name", None) == "context_trap" for d in ALL_DETECTORS),
    reason="context_trap detector not wired into ALL_DETECTORS yet",
)
def test_context_trap_end_to_end(tmp_path: Path) -> None:
    """The trap trace alerts through the full pipeline; healthy and
    malicious traces produce no context_trap alert."""
    model = _train_model(tmp_path, _load_fixture_events("healthy.jsonl"))
    trapped = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "context_trap.jsonl"
    )
    assert any(a.detector == "context_trap" for a in trapped.alerts)
    assert all(
        a.severity == "high" for a in trapped.alerts if a.detector == "context_trap"
    )
    healthy = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "healthy.jsonl"
    )
    assert [a for a in healthy.alerts if a.detector == "context_trap"] == []
    malicious = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "malicious_trace.jsonl"
    )
    assert [a for a in malicious.alerts if a.detector == "context_trap"] == []
