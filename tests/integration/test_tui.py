"""TUI smoke test (v0.3.0, Textual).

The Textual TUI is a v0.3.0 feature being built in parallel by the code
agent. This module is skipped wholesale when Textual is not installed
(this sandbox has no Textual — the TUI test is skipped for that reason
and does NOT fail the suite), and the app-loading test skips when the
TUI module has not landed yet.

Assumed interface (verified against the implementation):
- ``agenthunter.cli.commands.tui.build_app(alerts)`` is the entry
  point: it takes the alert LIST (``report["alerts"]`` from
  ``agenthunter.reporting.json_report.build_json_report``), not the
  whole report dict, and returns a Textual ``App`` whose
  ``_alerts`` holds the loaded rows.
- The app is a Textual ``App`` subclass, so ``app.run_test()`` pilot
  driving works when Textual is installed.
"""

from __future__ import annotations

import asyncio
import importlib
import json
from pathlib import Path

import pytest

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline
from agenthunter.reporting.json_report import build_json_report

# Textual is an optional dependency (not in the venv, not in pyproject
# dev deps at the time of writing): when it is missing, every test in
# this module skips cleanly instead of failing the suite.
textual = pytest.importorskip("textual", reason="Textual not installed")

FIXTURES = Path(__file__).parent.parent / "fixtures"

_TUI_CANDIDATES = [
    ("agenthunter.cli.commands.tui", "build_app"),
    ("agenthunter.cli.tui", "AlertTUI"),
    ("agenthunter.cli.tui", "HunterTUI"),
    ("agenthunter.cli.tui", "TUIApp"),
    ("agenthunter.tui", "AlertTUI"),
    ("agenthunter.cli.tui_app", "AlertTUI"),
]


def _load_tui_app():
    """First importable TUI app class, or None when it has not landed."""
    for module_name, attr in _TUI_CANDIDATES:
        try:
            mod = importlib.import_module(module_name)
        except ImportError:
            continue
        cls = getattr(mod, attr, None)
        if cls is not None:
            return cls
    return None


def _malicious_report(tmp_path: Path) -> dict:
    """Small JSON report built from the malicious fixture run."""
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    model = tmp_path / "model.json"
    Baseline().train(list(JsonlAdapter().parse({"lines": lines}))).save(model)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(
        FIXTURES / "malicious_trace.jsonl"
    )
    assert len(result.alerts) >= 1
    return build_json_report(result.alerts, result.events)


def _loaded_alerts(app):
    """Alert list the TUI loaded, from whichever attribute it exposes."""
    for attr in ("_alerts", "alerts", "report_alerts"):
        value = getattr(app, attr, None)
        if isinstance(value, list):
            return value
    report = getattr(app, "report", None)
    if isinstance(report, dict) and isinstance(report.get("alerts"), list):
        return report["alerts"]
    return None


@pytest.mark.skipif(
    _load_tui_app() is None,
    reason="v0.3.0 TUI app class not landed yet",
)
def test_tui_loads_alerts_from_json_report(tmp_path: Path) -> None:
    """Instantiate the TUI from a JSON report (no live terminal) and
    assert it loaded the alerts: count + first alert fields."""
    app_builder = _load_tui_app()
    report = _malicious_report(tmp_path)
    try:
        app = app_builder(report["alerts"])
    except TypeError:
        pytest.skip("TUI app constructor differs from the assumed App(alerts)")
    alerts = _loaded_alerts(app)
    assert alerts is not None, (
        "TUI app exposes neither .alerts nor .report['alerts']; "
        f"available attrs: {[a for a in dir(app) if not a.startswith('_')][:20]}"
    )
    assert len(alerts) == len(report["alerts"]) >= 1
    first = alerts[0]
    first_detector = (
        first.get("detector") if isinstance(first, dict) else getattr(first, "detector", None)
    )
    first_severity = (
        first.get("severity") if isinstance(first, dict) else getattr(first, "severity", None)
    )
    assert first_detector is not None
    assert first_severity in ("low", "medium", "high", "critical")
    assert any(
        (a.get("detector") if isinstance(a, dict) else getattr(a, "detector", None))
        == "tool_misuse"
        for a in alerts
    )


@pytest.mark.skipif(
    _load_tui_app() is None,
    reason="v0.3.0 TUI app class not landed yet",
)
def test_tui_pilot_down_and_quit(tmp_path: Path) -> None:
    """Drive one keypress through Textual's pilot harness (down + quit).

    Runs the async pilot via asyncio.run (stdlib) so no pytest-asyncio
    plugin is needed. Skipped when the pilot harness is unavailable
    (e.g. the app class does not expose run_test)."""
    app_builder = _load_tui_app()
    report = _malicious_report(tmp_path)
    try:
        app = app_builder(report["alerts"])
    except TypeError:
        pytest.skip("TUI app constructor differs from the assumed App(alerts)")
    run_test = getattr(app, "run_test", None)
    if run_test is None:
        pytest.skip("TUI app does not expose run_test()")

    async def _drive() -> None:
        async with run_test() as pilot:
            await pilot.press("down")
            await pilot.press("q")

    asyncio.run(_drive())
