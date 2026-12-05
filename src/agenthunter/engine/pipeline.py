"""Detection pipeline — orchestrates ingest → detect → output.

Sheet 3 — ``ADAPTERS = {"jsonl": JsonlAdapter, "litellm": LiteLLMAdapter}``
(plus OTel and MCP proxy). ``Pipeline.run(path)`` reads lines, parses,
scores, runs the detectors, applies the gates and the sentinel policy.

Malformed input never kills the run: a line that is not valid JSON is
skipped with a warning (``read_events`` is the single input-reading
helper used by both the pipeline and the ``baseline train`` command).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from agenthunter.adapters.base import BaseAdapter
from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.adapters.litellm_adapter import LiteLLMAdapter
from agenthunter.adapters.mcp_proxy_adapter import McpProxyAdapter
from agenthunter.adapters.otel_adapter import OtelAdapter
from agenthunter.detectors import ALL_DETECTORS
from agenthunter.engine.baseline import MIN_MATURE_BASELINE_EVENTS, Baseline
from agenthunter.engine.budget import (
    budget_alerts,
    effective_budget_max_tokens,
)
from agenthunter.engine.enforcement import blocked_sessions
from agenthunter.engine.gates import apply_gates
from agenthunter.engine.scorer import Scorer
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent
from agenthunter.utils.config import apply_environment, load_config, load_policy
from agenthunter.utils.logging import get_logger

logger: logging.Logger = get_logger(__name__)

ADAPTERS: dict[str, type[BaseAdapter]] = {
    "jsonl": JsonlAdapter,
    "litellm": LiteLLMAdapter,
    "otel": OtelAdapter,
    "mcp": McpProxyAdapter,
    "mcp_proxy": McpProxyAdapter,
}


def read_events(path: str | Path, adapter: BaseAdapter) -> list[AgentEvent]:
    """Read a telemetry file with one adapter.

    A malformed JSON line is skipped with a warning instead of crashing
    the run; a malformed whole-document (OTel) file is a hard error
    because it cannot be partially parsed.
    """
    text = Path(path).read_text(encoding="utf-8")
    events: list[AgentEvent] = []
    if isinstance(adapter, JsonlAdapter):
        lines: list[Any] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                lines.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("skipping malformed JSON line in %s: %.80s", path, line)
        events.extend(adapter.parse({"lines": lines}))
        return events
    if isinstance(adapter, OtelAdapter):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid OTel JSON document {path}: {exc}") from exc
        events.extend(adapter.parse(doc))
        return events
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("skipping malformed JSON line in %s: %.80s", path, line)
            continue
        if isinstance(record, dict):
            try:
                events.extend(adapter.parse(record))
            except (ValueError, TypeError) as exc:
                logger.warning("skipping unparsable record in %s: %s", path, exc)
    return events


class PipelineResult:
    """Outcome of one pipeline run."""

    def __init__(
        self,
        events: list[AgentEvent],
        alerts: list[Alert],
        anomalies: list[dict[str, Any]],
        clean: bool,
        clean_reason: str,
        blocked_sessions: set[str] | None = None,
        suppressed_alerts: list[Alert] | None = None,
    ) -> None:
        self.events = events
        self.alerts = alerts
        self.anomalies = anomalies
        self.clean = clean
        self.clean_reason = clean_reason
        # Sessions enforcement must block (empty unless the admin
        # opted into enforcement and a blocking alert fired).
        self.blocked_sessions: set[str] = set(blocked_sessions or set())
        # Alerts the baseline itself suppressed as known-safe behavior
        # (v0.6.0): excluded from `alerts` unless the run is verbose,
        # but always available here for verbose/debug output.
        self.suppressed_alerts: list[Alert] = list(suppressed_alerts or [])


class Pipeline:
    """adapter → normalizer → detector(s) → scorer → mapper → gate → report."""

    def __init__(
        self,
        adapter: str | BaseAdapter = "jsonl",
        baseline_path: str | Path | None = None,
        config_path: str | Path | None = None,
        policy_path: str | Path | None = None,
        env: str | None = None,
        config: dict[str, Any] | None = None,
        baseline_key: Any | None = None,
        verbose: bool = False,
    ) -> None:
        if isinstance(adapter, str):
            if adapter not in ADAPTERS:
                raise ValueError(f"unknown adapter: {adapter} (choices: {sorted(ADAPTERS)})")
            self.adapter: BaseAdapter = ADAPTERS[adapter]()
        else:
            self.adapter = adapter
        # A caller-supplied config dict wins over config_path (the
        # gateway builds its merged config in memory).
        self.config = config if config is not None else load_config(config_path)
        # Per-environment baselines (v0.3.0): an [environments.<env>]
        # config section overlays the top-level config for this run.
        if env:
            self.config = apply_environment(self.config, env)
        self.env = env
        self.verbose = verbose
        self.baseline = (
            Baseline.load(baseline_path, key=baseline_key)
            if baseline_path
            else Baseline()
        )
        self.policy = load_policy(policy_path)
        self.scorer = Scorer(
            self.baseline, threshold=float(self.config["engine"]["anomaly_threshold"])
        )

    # -- input ---------------------------------------------------------
    def _read_events(self, path: str | Path) -> list[AgentEvent]:
        return read_events(path, self.adapter)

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
        detectors_ran = 0
        for detector_cls in ALL_DETECTORS:
            probe = detector_cls()
            if not enabled.get(probe.name, {}).get("enabled", True):
                continue
            detectors_ran += 1
            # Detectors with a semantic taxonomy (exfiltration,
            # tool_misuse) get the configured read/send tool lists.
            set_taxonomy = getattr(probe, "set_taxonomy", None)
            if callable(set_taxonomy):
                set_taxonomy(self.config.get("taxonomy", {}))
            # Detectors with their own config section (prompt
            # injection, resource abuse, exfiltration, context trap)
            # get the whole config to read it from.
            configure = getattr(probe, "configure", None)
            if callable(configure):
                configure(self.config)
            alerts.extend(probe.detect(events, baseline=self.baseline, anomalies=anomalies))
        # De-duplicate identical (session, detector, atlas, message) alerts.
        unique: dict[tuple[str, str, str, str], Alert] = {}
        for alert in alerts:
            unique.setdefault(
                (alert.session_id, alert.detector, alert.atlas_technique, alert.message), alert
            )
        alerts = list(unique.values())
        # Known-safe suppression (v0.6.0): alerts the baseline marked
        # as known-safe behavior leave the normal result and are kept
        # in `suppressed_alerts` — unless this run is verbose, in
        # which case they stay visible (flagged on the alert object).
        suppressed_alerts: list[Alert] = []
        if not self.verbose:
            kept: list[Alert] = []
            for alert in alerts:
                if alert.baseline_suppressed:
                    suppressed_alerts.append(alert)
                else:
                    kept.append(alert)
            alerts = kept
        else:
            suppressed_alerts = [a for a in alerts if a.baseline_suppressed]
        # Baseline maturity: a baseline trained on very few events
        # cannot tell a genuinely new sequence from one it simply
        # never saw, so its alerts are low-confidence.
        if self.baseline.event_count < MIN_MATURE_BASELINE_EVENTS:
            logger.warning(
                "Baseline has only %d events — alerts are low-confidence; "
                "train on more healthy traffic",
                self.baseline.event_count,
            )
            for alert in alerts:
                alert.confidence = "low"
        # Token budget guard (v0.4.0): one Critical alert per session
        # over budget, added before the gates so policy action and
        # enforcement see it like any other alert. The budget is
        # adaptive (v0.6.0) only when learning.adaptive_budget is on
        # (the gateway enables it; plain `hunt` defaults it off, so
        # the configured 100_000 default stands) — 1.5x the largest
        # healthy session total in the baseline.
        adaptive = bool(self.config.get("learning", {}).get("adaptive_budget", False))
        max_tokens = effective_budget_max_tokens(self.config, self.baseline, adaptive=adaptive)
        if max_tokens > 0:
            alerts.extend(budget_alerts(events, max_tokens))
        alerts, gate_verdict = apply_gates(alerts, events, detectors_ran=detectors_ran)
        alerts = self._apply_policy(alerts)
        # Suppressed alerts never block a session and never make a
        # run unclean — they are known-safe behavior, shown only in
        # verbose output.
        effective = [a for a in alerts if not a.baseline_suppressed]
        clean = bool(gate_verdict.get("clean")) and not effective
        return PipelineResult(
            events=events,
            alerts=alerts,
            anomalies=anomalies,
            clean=clean,
            clean_reason=str(gate_verdict.get("reason", "")),
            blocked_sessions=blocked_sessions(effective, self.config),
            suppressed_alerts=suppressed_alerts,
        )
