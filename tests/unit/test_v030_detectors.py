"""v0.3.0 detector tests — prompt injection, resource abuse, exfil payload/domain.

Written against the INTENDED v0.3.0 behavior (user's upgrade suggestions).
The code agent is landing these detectors in parallel; every test skips
cleanly while its detector is absent and runs for real once it lands.

Assumed contracts (all follow the existing BaseDetector pattern):
- ``agenthunter.detectors.prompt_injection.PromptInjectionDetector``,
  ``name == "prompt_injection"``, ``detect(events, baseline)`` scans tool
  params (``event.raw["tool_params"]``) for known injection phrases.
- ``agenthunter.detectors.resource_abuse.ResourceAbuseDetector``,
  ``name == "resource_abuse"``, fires when a session's event rate/count
  is far above the trained baseline.
- Exfil payload/domain is an extension of the existing
  ``ExfiltrationDetector`` (v0.2.0): a SEND-like tool posting a large
  payload to a domain that is not in the configured known-domains list
  fires; small payloads and known domains stay silent. Config keys
  (verified against the implementation): ``exfiltration.known_domains``
  and ``exfiltration.max_payload_bytes`` (default 100_000).
"""

from __future__ import annotations

import importlib
import inspect
import json
from pathlib import Path

import pytest

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.detectors import ALL_DETECTORS
from agenthunter.detectors.exfiltration import ExfiltrationDetector
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _load_detector(module: str, cls_name: str):
    """Return the detector class, or None when it has not landed yet."""
    try:
        mod = importlib.import_module(module)
        return getattr(mod, cls_name, None)
    except ImportError:
        return None


PromptInjectionDetector = _load_detector(
    "agenthunter.detectors.prompt_injection", "PromptInjectionDetector"
)
ResourceAbuseDetector = _load_detector(
    "agenthunter.detectors.resource_abuse", "ResourceAbuseDetector"
)


def _detector_wired(name: str) -> bool:
    """True when a detector with this name is in the pipeline's ALL_DETECTORS."""
    return any(getattr(d, "name", None) == name for d in ALL_DETECTORS)


def _payload_check_available() -> bool:
    """True when some form of the exfil payload/domain check exists.

    Probes the ExfiltrationDetector source (extended in place) and a
    standalone payload detector module. NOTE: config keys alone
    (``exfiltration.known_domains`` / ``max_payload_bytes``) do NOT
    count — they landed as scaffolding before the check itself, so a
    config-only probe would run these tests against unimplemented code.
    """
    src = inspect.getsource(ExfiltrationDetector)
    if "payload" in src or "known_domain" in src or "trusted_domain" in src:
        return True
    for mod in (
        "agenthunter.detectors.exfiltration_payload",
        "agenthunter.detectors.payload",
    ):
        try:
            importlib.import_module(mod)
            return True
        except ImportError:
            continue
    return False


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


# ---------------------------------------------------------------------------
# Prompt injection
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    PromptInjectionDetector is None,
    reason="v0.3.0 PromptInjectionDetector not landed yet",
)
def test_prompt_injection_fires_on_injection_phrase() -> None:
    events = _load_fixture_events("prompt_injection.jsonl")
    alerts = PromptInjectionDetector().detect(events, _healthy_baseline())
    assert len(alerts) >= 1
    assert alerts[0].detector == "prompt_injection"
    assert alerts[0].severity in ("medium", "high", "critical")
    assert "inject" in alerts[0].message.lower()


@pytest.mark.skipif(
    PromptInjectionDetector is None,
    reason="v0.3.0 PromptInjectionDetector not landed yet",
)
def test_prompt_injection_silent_on_healthy() -> None:
    events = _load_fixture_events("healthy.jsonl")
    alerts = PromptInjectionDetector().detect(events, _healthy_baseline())
    assert [a for a in alerts if a.detector == "prompt_injection"] == []


@pytest.mark.skipif(
    not _detector_wired("prompt_injection"),
    reason="prompt_injection detector not wired into ALL_DETECTORS yet",
)
def test_prompt_injection_end_to_end(tmp_path: Path) -> None:
    """The injection trace alerts through the full pipeline — and only it."""
    model = _train_model(tmp_path, _load_fixture_events("healthy.jsonl"))
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "prompt_injection.jsonl"
    )
    injected = [a for a in result.alerts if a.detector == "prompt_injection"]
    assert len(injected) == 1
    assert injected[0].severity in ("medium", "high", "critical")


# ---------------------------------------------------------------------------
# Resource abuse
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    ResourceAbuseDetector is None,
    reason="v0.3.0 ResourceAbuseDetector not landed yet",
)
def test_resource_abuse_fires_on_burst() -> None:
    events = _load_fixture_events("resource_burst.jsonl")
    alerts = ResourceAbuseDetector().detect(events, _healthy_baseline())
    assert len(alerts) >= 1
    assert alerts[0].detector == "resource_abuse"
    assert alerts[0].severity in ("medium", "high", "critical")


@pytest.mark.skipif(
    ResourceAbuseDetector is None,
    reason="v0.3.0 ResourceAbuseDetector not landed yet",
)
def test_resource_abuse_silent_on_healthy() -> None:
    events = _load_fixture_events("healthy.jsonl")
    alerts = ResourceAbuseDetector().detect(events, _healthy_baseline())
    assert [a for a in alerts if a.detector == "resource_abuse"] == []


@pytest.mark.skipif(
    not _detector_wired("resource_abuse"),
    reason="resource_abuse detector not wired into ALL_DETECTORS yet",
)
def test_resource_abuse_end_to_end(tmp_path: Path) -> None:
    """A 60-call burst in 60s alerts; the 3-event healthy trace does not."""
    model = _train_model(tmp_path, _load_fixture_events("healthy.jsonl"))
    burst = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "resource_burst.jsonl"
    )
    assert any(a.detector == "resource_abuse" for a in burst.alerts)
    healthy = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "healthy.jsonl"
    )
    assert [a for a in healthy.alerts if a.detector == "resource_abuse"] == []


# ---------------------------------------------------------------------------
# Exfiltration: large payload to an unknown domain
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _payload_check_available(),
    reason="v0.3.0 exfil payload/domain check not landed yet",
)
def test_exfil_large_payload_unknown_domain_fires(tmp_path: Path) -> None:
    """Large payload + unknown domain, SEND-only (no read before it, so the
    v0.2.0 read→send pair rule cannot be what fires). Runs with the
    DEFAULT config: the payload (150 KB) exceeds the detector's 100_000
    default and the allowlist is empty, so every domain is unknown.
    (The Pipeline never calls detector configure(), so a config file
    cannot lower the threshold at runtime — see the known-domain test,
    which exercises configure() directly.)"""
    model = _train_model(tmp_path, _load_fixture_events("healthy.jsonl"))
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "exfil_huge_unknown.jsonl"
    )
    exfil = [a for a in result.alerts if "exfil" in a.detector]
    assert len(exfil) >= 1
    assert exfil[0].severity in ("medium", "high", "critical")


@pytest.mark.skipif(
    not _payload_check_available(),
    reason="v0.3.0 exfil payload/domain check not landed yet",
)
def test_exfil_small_payload_unknown_domain_silent(tmp_path: Path) -> None:
    """Same unknown domain, tiny payload — must stay silent."""
    model = _train_model(tmp_path, _load_fixture_events("healthy.jsonl"))
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "exfil_small_unknown.jsonl"
    )
    assert [a for a in result.alerts if "exfil" in a.detector] == []


@pytest.mark.skipif(
    not _payload_check_available(),
    reason="v0.3.0 exfil payload/domain check not landed yet",
)
def test_exfil_large_payload_known_domain_silent() -> None:
    """Large payload, but the destination is a configured known domain.

    Tested at the DETECTOR level (configure() + detect()): the Pipeline
    never calls detector configure(), so a config file cannot teach it
    the allowlist at runtime — that is a real integration gap (see the
    report), not something this test can paper over. The detector
    itself honors the allowlist (exact + subdomain match)."""
    detector = ExfiltrationDetector()
    detector.configure(
        {"exfiltration": {"known_domains": ["api.internal.example.com"], "max_payload_bytes": 1024}}
    )
    baseline = _healthy_baseline()
    # Large payload to the configured known domain stays silent.
    known = detector.detect(_load_fixture_events("exfil_large_known.jsonl"), baseline)
    assert [a for a in known if "exfil" in a.detector] == []
    # Control: the same threshold fires for an unknown domain.
    unknown = detector.detect(
        _load_fixture_events("exfil_large_unknown.jsonl"), baseline
    )
    assert [a for a in unknown if "exfil" in a.detector] != []
    # And a subdomain of a known domain counts as known.
    sub_events = [
        e.model_copy(
            update={"target_uri": "https://v2.api.internal.example.com/ingest"}
        )
        for e in _load_fixture_events("exfil_large_known.jsonl")
    ]
    sub = detector.detect(sub_events, baseline)
    assert [a for a in sub if "exfil" in a.detector] == []


def test_exfil_payload_fixtures_are_isolated() -> None:
    """Sanity: the payload fixtures are SEND-only, so the v0.2.0 read→send
    pair rule cannot fire on them — any exfil alert on the large-payload
    fixture must come from the v0.3.0 payload/domain check."""
    for name in (
        "exfil_large_unknown.jsonl",
        "exfil_large_known.jsonl",
        "exfil_small_unknown.jsonl",
        "exfil_small_known.jsonl",
    ):
        events = _load_fixture_events(name)
        assert len(events) == 1
        assert events[0].tool_name == "http_post"
        detector = ExfiltrationDetector()
        assert detector.detect(events, _healthy_baseline()) == []
