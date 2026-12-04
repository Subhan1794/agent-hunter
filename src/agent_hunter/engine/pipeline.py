"""Detection pipeline — orchestrates ingest → detect → output.

Sheet 3 — ``ADAPTERS = {"jsonl": JsonlAdapter, "litellm": LiteLLMAdapter}``
(plus OTel and MCP proxy). ``Pipeline.run(path)`` reads lines, parses,
scores, runs the detectors, applies the gates and the sentinel policy.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_hunter.adapters.base import BaseAdapter
from agent_hunter.adapters.jsonl_adapter import JsonlAdapter
from agent_hunter.adapters.litellm_adapter import LiteLLMAdapter
from agent_hunter.adapters.mcp_proxy_adapter import McpProxyAdapter
from agent_hunter.adapters.otel_adapter import OtelAdapter
from agent_hunter.detectors import ALL_DETECTORS
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.gates import apply_gates
from agent_hunter.engine.scorer import Scorer
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent
from agent_hunter.utils.config import load_config, load_policy

ADAPTERS: dict[str, type[BaseAdapter]] = {
    "jsonl": JsonlAdapter,
    "litellm": LiteLLMAdapter,
    "otel": OtelAdapter,
    "mcp": McpProxyAdapter,
    "mcp_proxy": McpProxyAdapter,
}


class PipelineResult:
    """Outcome of one pipeline run."""

    def __init__(
        self,
        events: list[AgentEvent],
        alerts: list[Alert],
        anomalies: list[dict[str, Any]],
        clean: bool,
        clean_reason: str,
    ) -> None:
        self.events = events
        self.alerts = alerts
        self.anomalies = anomalies
        self.clean = clean
        self.clean_reason = clean_reason


class Pipeline:
    """adapter → normalizer → detector(s) → scorer → mapper → gate → report."""

    def __init__(
        self,
        adapter: str | BaseAdapter = "jsonl",
        baseline_path: str | Path | None = None,
        config_path: str | Path | None = None,
        policy_path: str | Path | None = None,
    ) -> None:
        if isinstance(adapter, str):
            if adapter not in ADAPTERS:
                raise ValueError(f"unknown adapter: {adapter} (choices: {sorted(ADAPTERS)})")
            self.adapter: BaseAdapter = ADAPTERS[adapter]()
        else:
            self.adapter = adapter
        self.config = load_config(config_path)
        self.baseline = Baseline.load(baseline_path) if baseline_path else Baseline()
        self.policy = load_policy(policy_path)
        self.scorer = Scorer(
            self.baseline, threshold=float(self.config["engine"]["anomaly_threshold"])
        )

    # -- input ---------------------------------------------------------
    def _read_events(self, path: str | Path) -> list[AgentEvent]:
        text = Path(path).read_text(encoding="utf-8")
        events: list[AgentEvent] = []
        if isinstance(self.adapter, JsonlAdapter):
            lines = [json.loads(line) for line in text.splitlines() if line.strip()]
            events.extend(self.adapter.parse({"lines": lines}))
            return events
        if isinstance(self.adapter, OtelAdapter):
            doc = json.loads(text)
            events.extend(self.adapter.parse(doc))
            return events
        for line in text.splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            if isinstance(record, dict):
                events.extend(self.adapter.parse(record))
        return events

    def _apply_policy(self, alerts: list[Alert]) -> list[Alert]:
        for alert in alerts:
            for rule in self.policy.get("rules", []):
                match = rule.get("match", {})
                atlas = match.get("atlas")
                severity = match.get("severity")
                if atlas and atlas != alert.atlas_technique:
                    continue
                if severity and severity != alert.severity:
                    continue
                alert.action = str(rule.get("action", "alert")).upper()
                alert.notify = rule.get("notify")
                break
        return alerts

    # -- run -----------------------------------------------------------
    def run(self, path: str | Path) -> PipelineResult:
        events = self._read_events(path)
        return self.run_events(events)

    def run_events(self, events: list[AgentEvent]) -> PipelineResult:
        anomalies = self.scorer.score(events)
        alerts: list[Alert] = []
        enabled = self.config.get("detectors", {})
        for detector_cls in ALL_DETECTORS:
            probe = detector_cls()
            if not enabled.get(probe.name, {}).get("enabled", True):
                continue
            alerts.extend(probe.detect(events, baseline=self.baseline, anomalies=anomalies))
        # De-duplicate identical (session, detector, atlas, message) alerts.
        unique: dict[tuple[str, str, str, str], Alert] = {}
        for alert in alerts:
            unique.setdefault(
                (alert.session_id, alert.detector, alert.atlas_technique, alert.message), alert
            )
        alerts = list(unique.values())
        alerts, gate_verdict = apply_gates(alerts, events)
        alerts = self._apply_policy(alerts)
        clean = bool(gate_verdict.get("clean")) and not alerts
        return PipelineResult(
            events=events,
            alerts=alerts,
            anomalies=anomalies,
            clean=clean,
            clean_reason=str(gate_verdict.get("reason", "")),
        )
