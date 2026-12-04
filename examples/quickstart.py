"""Programmatic usage — trains a baseline from the healthy fixture, then
hunts the malicious trace. Run from the repo root; no pre-trained model
or trace files needed."""

import json
import tempfile
from pathlib import Path

from agent_hunter.adapters.jsonl_adapter import JsonlAdapter
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent


def _load_jsonl(name: str) -> list:
    lines = [
        json.loads(line)
        for line in (ROOT / "tests" / "fixtures" / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return list(JsonlAdapter().parse({"lines": lines}))


baseline = Baseline().train(_load_jsonl("healthy.jsonl"))
with tempfile.TemporaryDirectory() as tmp:
    model_path = Path(tmp) / "model.json"
    baseline.save(model_path)
    result = Pipeline(adapter="jsonl", baseline_path=model_path).run(
        ROOT / "tests" / "fixtures" / "malicious_trace.jsonl"
    )
for alert in result.alerts:
    print(f"[{alert.severity.upper()}] {alert.owasp_asi} / {alert.atlas_technique} — {alert.message}")
