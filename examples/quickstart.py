"""5-line programmatic usage."""

from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.pipeline import Pipeline

baseline = Baseline.load("model.pkl")  # or Baseline().train(events)
result = Pipeline(adapter="jsonl", baseline_path="model.pkl").run("traces.jsonl")
for alert in result.alerts:
    print(f"[{alert.severity.upper()}] {alert.owasp_asi} / {alert.atlas_technique} — {alert.message}")
