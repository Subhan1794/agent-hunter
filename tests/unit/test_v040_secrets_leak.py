"""v0.4.0 secrets-leak detector tests.

Written against the IMPLEMENTED detector (verified firsthand):
- ``agenthunter.detectors.secrets_leak.SecretsLeakDetector``,
  ``name == "secrets_leak"``, AML.T0086 / ASI02 / High.
- Pattern scan over tool inputs AND outputs: AWS access keys
  (``AKIA[0-9A-Z]{16}``), GitHub tokens (``ghp_``/``gho_``/``github_pat_``),
  Slack tokens, private-key blocks, JWTs.
- Entropy check ONLY on values under sensitive keys (``api_key``,
  ``token``, ``password``, ...) in tool params: length >= 16 and
  Shannon entropy >= ``min_entropy`` (default 4.5).
- Secrets are never printed in full: alert messages carry a masked
  preview (first 4 + last 2 characters) only.

The fixture (``tests/fixtures/secrets_leak.jsonl``) has one session
per case: leak-aws, leak-ghp, leak-key, leak-entropy, plus two
controls that must stay silent (leak-clean: plain-English output;
leak-clean-key: a low-entropy value under a sensitive key). The AWS
key in the fixture is AWS's published example key, not a real
credential.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _load_detector():
    """Return the SecretsLeakDetector class, or None if not landed."""
    try:
        mod = importlib.import_module("agenthunter.detectors.secrets_leak")
        return getattr(mod, "SecretsLeakDetector", None)
    except ImportError:
        return None


SecretsLeakDetector = _load_detector()


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _healthy_baseline() -> Baseline:
    return Baseline().train(_load_fixture_events("healthy.jsonl"))


def _session_alerts(detector, session_id: str):
    events = [e for e in _load_fixture_events("secrets_leak.jsonl") if e.session_id == session_id]
    return detector.detect(events, _healthy_baseline())


def _train_model(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(_load_fixture_events("healthy.jsonl")).save(model)
    return model


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_fires_on_aws_key() -> None:
    alerts = _session_alerts(SecretsLeakDetector(), "leak-aws")
    assert len(alerts) == 1
    assert alerts[0].detector == "secrets_leak"
    assert alerts[0].severity == "high"
    assert "aws_access_key" in alerts[0].message
    # The secret itself must never appear in full in the alert.
    assert "AKIAIOSFODNN7EXAMPLE" not in alerts[0].message


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_fires_on_github_token() -> None:
    alerts = _session_alerts(SecretsLeakDetector(), "leak-ghp")
    assert len(alerts) == 1
    assert alerts[0].detector == "secrets_leak"
    assert alerts[0].severity == "high"
    assert "github_token" in alerts[0].message
    assert "ghp_" + "A" * 36 not in alerts[0].message


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_fires_on_private_key() -> None:
    alerts = _session_alerts(SecretsLeakDetector(), "leak-key")
    assert len(alerts) == 1
    assert alerts[0].detector == "secrets_leak"
    assert alerts[0].severity == "high"
    assert "private_key" in alerts[0].message


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_entropy_fires_on_random_value() -> None:
    """A long random value under a sensitive key fires (entropy 5.15)."""
    alerts = _session_alerts(SecretsLeakDetector(), "leak-entropy")
    assert len(alerts) == 1
    assert alerts[0].detector == "secrets_leak"
    assert "high-entropy" in alerts[0].message
    assert "api_key" in alerts[0].message


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_entropy_silent_on_normal_words() -> None:
    """Plain-English output and a low-entropy password both stay silent."""
    for session_id in ("leak-clean", "leak-clean-key"):
        alerts = _session_alerts(SecretsLeakDetector(), session_id)
        assert alerts == [], session_id


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_silent_on_healthy() -> None:
    events = _load_fixture_events("healthy.jsonl")
    alerts = SecretsLeakDetector().detect(events, _healthy_baseline())
    assert alerts == []


@pytest.mark.skipif(
    SecretsLeakDetector is None,
    reason="v0.4.0 SecretsLeakDetector not landed yet",
)
def test_secrets_leak_end_to_end(tmp_path: Path) -> None:
    """The leak fixture alerts through the full pipeline — and only it."""
    model = _train_model(tmp_path)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "secrets_leak.jsonl"
    )
    leaked = [a for a in result.alerts if a.detector == "secrets_leak"]
    # AWS key, GitHub token, private key, high-entropy api_key value.
    assert len(leaked) == 4
    assert {a.session_id for a in leaked} == {
        "leak-aws",
        "leak-ghp",
        "leak-key",
        "leak-entropy",
    }
    healthy = Pipeline(adapter="jsonl", baseline_path=model).run(FIXTURES / "healthy.jsonl")
    assert [a for a in healthy.alerts if a.detector == "secrets_leak"] == []
