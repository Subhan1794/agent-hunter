"""v0.4.0 eval benchmark tests.

The eval benchmark (``agent-hunter eval --traces examples/eval/
-b model.json``) runs the pipeline over the labeled traces in
``examples/eval/`` and reports per-detector TP/FP/FN plus a
summary: "attack traces detected X/Y, benign traces clean Z/W".

Labels live in a sidecar next to each trace:
``<name>.expected.json`` with ``{"expected_detectors": [...]}``
(an empty list = benign). ``examples/eval/manifest.json`` is the
human-readable index of the same labels.

Two layers here:
1. **Trace grounding** — runs the real pipeline directly: every
   attack trace in the manifest fires its expected detector, and
   every benign trace fires nothing. This pins the shipped
   traces to real behavior, so a bad trace is caught here
   instead of silently dragging the eval numbers down.
2. **Eval command** — runs the shipped ``eval`` CLI over the
   traces and asserts the reported rates: detection 5/5 on the
   attack traces (>= 0.8 required) and 2/2 benign clean (FP
   rate 0 required). If a shipped trace scores badly, the
   failure names the trace — the assertion is never weakened
   to hide it.

The eval baseline is healthy + healthy_more (9 events): the
combined baseline matters, because ``benign_two_step``
(search_kb → summarize) is an unseen 2-gram under a
healthy-only baseline and would fire tool_misuse — with
healthy_more trained in, that sequence is known and the trace
is clean.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.cli.main import app
from agenthunter.detectors import ALL_DETECTORS
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"
EVAL_DIR = Path(__file__).parent.parent.parent / "examples" / "eval"
runner = CliRunner()


def _manifest() -> list[dict[str, Any]]:
    return json.loads((EVAL_DIR / "manifest.json").read_text(encoding="utf-8"))


def _load_fixture_events(name: str):
    lines = [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


def _eval_baseline(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
    Baseline().train(
        _load_fixture_events("healthy.jsonl") + _load_fixture_events("healthy_more.jsonl")
    ).save(model)
    return model


def _detector_wired(name: str | None) -> bool:
    if name is None:
        return False
    return any(getattr(d, "name", None) == name for d in ALL_DETECTORS)


# ---------------------------------------------------------------------------
# 1. Trace grounding — runs the real pipeline directly
# ---------------------------------------------------------------------------


def test_eval_traces_are_grounded(tmp_path: Path) -> None:
    """Every manifest attack trace fires its expected detector; every
    benign trace fires nothing. Attack traces whose expected detector
    is not wired yet are reported (not silently counted as clean)."""
    model = _eval_baseline(tmp_path)
    for entry in _manifest():
        result = Pipeline(adapter="jsonl", baseline_path=model).run(EVAL_DIR / entry["file"])
        detectors = {a.detector for a in result.alerts}
        if entry["label"] == "attack":
            expected = entry["expected_detector"]
            assert _detector_wired(expected), (
                f"{entry['file']}: expected detector {expected!r} is not wired "
                "into ALL_DETECTORS yet — the trace cannot be evaluated"
            )
            assert expected in detectors, (
                f"{entry['file']}: expected detector {expected!r} did not fire; "
                f"got {sorted(detectors)}"
            )
        else:
            assert result.alerts == [], (
                f"{entry['file']}: benign trace fired {sorted(detectors)} — "
                "a benign eval trace must be clean"
            )


def test_eval_traces_have_expected_sidecars() -> None:
    """Every shipped eval trace has its <name>.expected.json sidecar,
    and the sidecar agrees with the manifest (expected detector for
    attacks, empty list for benign). The eval command skips traces
    without a sidecar, so a missing one would silently shrink the
    benchmark."""
    for entry in _manifest():
        trace = EVAL_DIR / entry["file"]
        sidecar = trace.with_name(trace.stem + ".expected.json")
        assert sidecar.exists(), f"{trace.name}: missing {sidecar.name}"
        data = json.loads(sidecar.read_text(encoding="utf-8"))
        expected = data.get("expected_detectors")
        assert isinstance(expected, list), f"{sidecar.name}: expected_detectors is not a list"
        if entry["label"] == "attack":
            assert entry["expected_detector"] in expected, (
                f"{sidecar.name}: manifest expects {entry['expected_detector']!r}, "
                f"sidecar says {expected}"
            )
        else:
            assert expected == [], f"{sidecar.name}: benign trace must expect no detectors"


# ---------------------------------------------------------------------------
# 2. Eval command — the shipped CLI
# ---------------------------------------------------------------------------


def test_eval_command_reports_full_detection_and_zero_false_positives(tmp_path: Path) -> None:
    """``agent-hunter eval`` over the shipped traces reports
    attack traces detected 5/5 (detection rate 1.0, >= 0.8
    required) and benign traces clean 2/2 (false-positive rate
    0). A bad trace fails loudly here — the assertion is never
    weakened to hide it."""
    model = _eval_baseline(tmp_path)
    out = runner.invoke(app, ["eval", "--traces", str(EVAL_DIR), "-b", str(model)])
    assert out.exit_code == 0, out.output
    assert "attack traces detected 5/5" in out.output
    assert "benign traces clean 2/2" in out.output
    # Every expected detector scores a true positive in the table.
    expected_detectors = (
        "goal_hijack",
        "exfiltration",
        "prompt_injection",
        "context_trap",
        "secrets_leak",
    )
    for detector in expected_detectors:
        assert detector in out.output, f"{detector} missing from the eval table"


def test_eval_command_rejects_missing_traces_dir(tmp_path: Path) -> None:
    """--traces pointing at a non-directory errors cleanly (exit 2)
    instead of scoring nothing."""
    model = _eval_baseline(tmp_path)
    out = runner.invoke(app, ["eval", "--traces", str(tmp_path / "nope"), "-b", str(model)])
    assert out.exit_code == 2
    assert "is not a directory" in out.output
