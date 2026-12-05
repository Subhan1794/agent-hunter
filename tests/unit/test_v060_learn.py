"""v0.6.0 learn tests — self-filtering, adaptive budget, learn CLI.

* Self-filtering for baseline-known tool sequences runs against the
  shipped ``Pipeline``/``Baseline``: a 3-gram with a baseline count
  > 0 is not an anomaly, so a sequence seen >= 5 times does NOT
  fire tool_misuse, while a novel sequence still does.
* Baseline-known DOMAINS: the baseline learns hosts
  (``Baseline.known_hosts``, populated from target_uri) and the
  exfiltration detector suppresses the unknown-domain alert for
  them (``is_known_host`` → ``baseline_suppressed``; the alert
  lands in ``result.suppressed_alerts``, not ``result.alerts``).
  A brand-new domain still fires. Config-level
  ``exfiltration.known_domains`` suppresses it the same way.
* Adaptive budget: ``adaptive_budget_max_tokens`` in
  ``agenthunter.engine.budget`` (1.5x max healthy session tokens);
  the Pipeline applies it only when
  ``config["learning"]["adaptive_budget"]`` is on.
* ``agent-hunter learn --status`` / ``learn --reset`` are CLI tests
  driving the real command functions on a test-local Typer app.

Auto-learn mechanics (200-event cap, .bak, learning.jsonl) are
covered end-to-end in tests/integration/test_v060_gateway.py.
"""

from __future__ import annotations

import importlib.resources
from datetime import datetime, timedelta, timezone
from pathlib import Path

from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.budget import adaptive_budget_max_tokens
from agenthunter.engine.pipeline import Pipeline, read_events
from agenthunter.models.events import AgentEvent
from agenthunter.utils.config import load_config
from tests.v060_helpers import local_cli_app, tmp_state

runner = CliRunner()
APP = local_cli_app()
FIXTURES = Path(__file__).parent.parent / "fixtures"

KNOWN_SEQ = ("search_kb", "read_file", "summarize")
NOVEL_SEQ = ("search_kb", "read_file", "delete_db")


def _ts(minutes: int = 0, seconds: int = 0) -> datetime:
    return datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc) + timedelta(
        minutes=minutes, seconds=seconds
    )


def _events(session_id: str, tools: tuple[str, ...], start_minute: int = 0) -> list[AgentEvent]:
    return [
        AgentEvent(
            session_id=session_id,
            timestamp=_ts(minutes=start_minute + i),
            action_type="tool_call",
            actor_agent_id="agent-1",
            tool_name=tool,
            raw={},
        )
        for i, tool in enumerate(tools)
    ]


def _events_with_tokens(
    session_id: str, tools: tuple[str, ...], total_tokens: int, start_minute: int = 0
) -> list[AgentEvent]:
    """One session whose events carry token counts summing to total_tokens."""
    per_event = total_tokens // max(len(tools), 1)
    events = _events(session_id, tools, start_minute)
    for event in events:
        event.raw["total_tokens"] = per_event
    return events


def _baseline_with_known_sequence(path: Path, occurrences: int = 7) -> Baseline:
    """Baseline where KNOWN_SEQ appears `occurrences` times (>= 5)."""
    baseline = Baseline()
    for n in range(occurrences):
        baseline.update(_events(f"healthy-{n}", KNOWN_SEQ, start_minute=n * 10))
    baseline.save(path)
    return baseline


def _detectors(result, name: str) -> list:
    return [a for a in result.alerts if a.detector == name]


def _adaptive_config() -> dict:
    """Full default config with the adaptive budget switched on."""
    cfg = load_config(None)
    cfg.setdefault("learning", {})["adaptive_budget"] = True
    return cfg


# ----------------------------------------------------------------------
# Self-filtering: baseline-known tool sequences
# ----------------------------------------------------------------------
def test_known_sequence_does_not_fire_tool_misuse(tmp_path) -> None:
    """A sequence seen >= 5 times in the baseline does not fire tool_misuse."""
    model = tmp_path / "model.json"
    baseline = _baseline_with_known_sequence(model, occurrences=7)
    assert baseline.tool_seq_counts[KNOWN_SEQ] == 7
    pipeline = Pipeline(baseline_path=model)
    result = pipeline.run_events(_events("live-1", KNOWN_SEQ))
    assert _detectors(result, "tool_misuse") == [], (
        f"known sequence fired: {[a.message for a in result.alerts]}"
    )


def test_novel_sequence_still_fires_tool_misuse(tmp_path) -> None:
    """A novel sequence still fires tool_misuse against the same baseline."""
    model = tmp_path / "model.json"
    _baseline_with_known_sequence(model, occurrences=7)
    pipeline = Pipeline(baseline_path=model)
    result = pipeline.run_events(_events("live-1", NOVEL_SEQ))
    alerts = _detectors(result, "tool_misuse")
    assert alerts, "novel sequence should fire tool_misuse"
    assert any("delete_db" in a.message for a in alerts)


def test_known_sequence_below_threshold_still_suppressed_when_seen_once(tmp_path) -> None:
    """Documented behaviour: ANY baseline count suppresses the 3-gram
    anomaly (the scorer flags only count == 0). The v0.6.0 spec's
    >= 5 threshold is the documented minimum for trusting a
    sequence; a single sighting already suppresses via the scorer."""
    model = tmp_path / "model.json"
    _baseline_with_known_sequence(model, occurrences=1)
    pipeline = Pipeline(baseline_path=model)
    result = pipeline.run_events(_events("live-1", KNOWN_SEQ))
    assert _detectors(result, "tool_misuse") == []


# ----------------------------------------------------------------------
# Self-filtering: baseline-known domains
# ----------------------------------------------------------------------
def _baseline_with_known_host(path: Path) -> Baseline:
    """Baseline that has learned api.corp.example (5 healthy sends)."""
    baseline = Baseline()
    for n in range(5):
        baseline.update(
            [
                AgentEvent(
                    session_id=f"healthy-{n}",
                    timestamp=_ts(minutes=n * 10),
                    action_type="tool_call",
                    actor_agent_id="agent-1",
                    tool_name="http_post",
                    target_uri="https://api.corp.example/ingest",
                    raw={"output": "ok"},
                )
            ]
        )
    baseline.save(path)
    assert baseline.known_hosts["api.corp.example"] == 5
    return baseline


def _big_send(session_id: str, url: str) -> list[AgentEvent]:
    """A SEND-like event with a payload over the 100_000-byte default.

    The payload lives in ``tool_params`` — that is what the detector
    measures (``_payload_size`` reads tool_params/params/input/text/
    content, not ``output``).
    """
    return [
        AgentEvent(
            session_id=session_id,
            timestamp=_ts(),
            action_type="tool_call",
            actor_agent_id="agent-1",
            tool_name="http_post",
            target_uri=url,
            raw={"tool_params": {"data": "x" * 150_000}},
        )
    ]


def test_known_domain_does_not_fire_unknown_domain(tmp_path) -> None:
    """A baseline-known domain does NOT surface an unknown-domain alert.

    The detector still creates the alert but marks it
    ``baseline_suppressed`` (``is_known_host``) — it lands in
    ``result.suppressed_alerts``, not in ``result.alerts``.
    """
    model = tmp_path / "model.json"
    _baseline_with_known_host(model)
    pipeline = Pipeline(baseline_path=model)
    result = pipeline.run_events(_big_send("live-1", "https://api.corp.example/ingest"))
    exfil = [a for a in result.alerts if a.detector == "exfiltration"]
    assert not any("unknown domain" in a.message for a in exfil), (
        f"known domain fired: {[a.message for a in exfil]}"
    )
    suppressed = [a for a in result.suppressed_alerts if a.detector == "exfiltration"]
    assert suppressed, (
        "the known-host alert should exist as a suppressed alert, proving "
        "the baseline suppression path ran"
    )
    assert all(a.baseline_suppressed for a in suppressed)


def test_new_domain_still_fires_unknown_domain(tmp_path) -> None:
    """A brand-new domain still fires the unknown-domain check."""
    model = tmp_path / "model.json"
    _baseline_with_known_host(model)
    pipeline = Pipeline(baseline_path=model)
    result = pipeline.run_events(_big_send("live-1", "https://never-seen.example/ingest"))
    exfil = [a for a in result.alerts if a.detector == "exfiltration"]
    assert any("unknown domain" in a.message for a in exfil), (
        "a new domain should fire the unknown-domain check"
    )


def test_config_known_domains_suppress_unknown_domain(tmp_path) -> None:
    """Config-level known domains DO suppress the check (what ships today)."""
    model = tmp_path / "model.json"
    _baseline_with_known_host(model)
    cfg = load_config(None)
    cfg.setdefault("exfiltration", {})["known_domains"] = ["api.corp.example"]
    pipeline = Pipeline(baseline_path=model, config=cfg)
    result = pipeline.run_events(_big_send("live-1", "https://api.corp.example/ingest"))
    exfil = [a for a in result.alerts if a.detector == "exfiltration"]
    assert not any("unknown domain" in a.message for a in exfil)


# ----------------------------------------------------------------------
# Adaptive token budget
# ----------------------------------------------------------------------
def _budget_baseline(path: Path) -> Baseline:
    """Baseline with per-session token totals [1000, 1200, 1500, 1800, 2000]."""
    baseline = Baseline()
    for n, total in enumerate((1000, 1200, 1500, 1800, 2000)):
        baseline.update(
            _events_with_tokens(f"healthy-{n}", ("search_kb", "read_file"), total, n * 10)
        )
    baseline.save(path)
    return baseline


def test_adaptive_budget_equals_1_5x_max_healthy_tokens(tmp_path) -> None:
    """Adaptive budget = 1.5x the max healthy session token total."""
    model = tmp_path / "model.json"
    baseline = _budget_baseline(model)
    assert max(baseline.session_tokens) == 2000
    assert adaptive_budget_max_tokens(baseline) == 3000


def test_adaptive_budget_allows_under_and_blocks_over(tmp_path) -> None:
    """Under 1.5x max → no budget alert; over it → a budget_guard alert."""
    model = tmp_path / "model.json"
    _budget_baseline(model)
    pipeline = Pipeline(baseline_path=model, config=_adaptive_config())
    under = pipeline.run_events(
        _events_with_tokens("live-under", ("search_kb", "read_file"), 2500)
    )
    assert _detectors(under, "budget_guard") == [], "2500 tokens is under the 3000 budget"
    over = pipeline.run_events(
        _events_with_tokens("live-over", ("search_kb", "read_file"), 3500)
    )
    assert _detectors(over, "budget_guard"), "3500 tokens is over the 3000 budget"


# ----------------------------------------------------------------------
# learn CLI
# ----------------------------------------------------------------------
def _seed_state_baseline(state_dir: Path) -> Path:
    """A baseline in the state dir, trained from tests/fixtures/healthy.jsonl."""
    events = read_events(FIXTURES / "healthy.jsonl", JsonlAdapter())
    model = state_dir / "model.json"
    Baseline().train(list(events)).save(model)
    return model


def test_learn_status_prints_baseline_stats(tmp_path, monkeypatch) -> None:
    """`learn --status` prints baseline path, sessions, tools, thresholds."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    model = _seed_state_baseline(state_dir)
    out = runner.invoke(APP, ["learn", "--status"])
    assert out.exit_code == 0, out.output
    assert str(model) in out.output
    assert "sessions learned:" in out.output
    assert "total events: 3" in out.output
    assert "tools seen:" in out.output
    assert "adaptive token budget:" in out.output


def test_learn_status_without_baseline_says_so(tmp_path, monkeypatch) -> None:
    """`learn --status` with no baseline says none exists yet."""
    tmp_state(monkeypatch, tmp_path)
    out = runner.invoke(APP, ["learn", "--status"])
    assert out.exit_code == 0, out.output
    assert "no baseline yet" in out.output


def test_learn_reset_without_yes_refuses(tmp_path, monkeypatch) -> None:
    """`learn --reset` without --yes refuses on 'n' (no silent wipe)."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    model = _seed_state_baseline(state_dir)
    before = model.read_bytes()
    out = runner.invoke(APP, ["learn", "--reset"], input="n\n")
    assert out.exit_code == 0, out.output
    assert "(kept)" in out.output
    assert model.read_bytes() == before, "reset without --yes must not touch the baseline"


def test_learn_reset_with_yes_restores_seeded_baseline(tmp_path, monkeypatch) -> None:
    """`learn --reset --yes` restores the bundled seeded baseline."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    model = _seed_state_baseline(state_dir)
    # Mutate the baseline, then reset.
    baseline = Baseline.load(model)
    baseline.update(_events("extra", KNOWN_SEQ))
    baseline.save(model)
    assert Baseline.load(model).event_count > 3
    out = runner.invoke(APP, ["learn", "--reset", "--yes"])
    assert out.exit_code == 0, out.output
    seed = importlib.resources.files("agenthunter.data").joinpath("seed_healthy.jsonl")
    seed_events = len(seed.read_text(encoding="utf-8").splitlines())
    restored = Baseline.load(model)
    assert restored.event_count == seed_events, (
        f"reset must restore the {seed_events}-event seeded baseline, "
        f"got {restored.event_count}"
    )
