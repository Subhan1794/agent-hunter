"""ASI06 — Memory Poisoning detection.

Sheet 4 — count ``write_memory`` calls per session; flag when the count
exceeds the baseline mean + 3σ. Maps to AML.T0080 / ASI06 / High
(Sheet 5).
"""

from __future__ import annotations

from typing import Any

from agent_hunter.detectors.base import BaseDetector
from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent


class MemoryPoisonDetector(BaseDetector):
    """Detects bursts of memory writes that poison agent memory."""

    name = "memory_poison"
    atlas_technique = "AML.T0080"
    owasp_asi = "ASI06"
    severity = "high"

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        if baseline is None:
            mean, std = 0.0, 0.0
        else:
            mean, std = baseline.write_memory_stats()
        threshold = mean + 3 * std if std > 0 else mean + 3
        alerts: list[Alert] = []
        by_session: dict[str, list[AgentEvent]] = {}
        for event in sorted(events, key=lambda e: (e.session_id, e.timestamp)):
            by_session.setdefault(event.session_id, []).append(event)
        for session_id, session_events in by_session.items():
            writes = [
                e
                for e in session_events
                if e.action_type == "tool_call" and e.tool_name == "write_memory"
            ]
            if len(writes) > threshold:
                alerts.append(
                    self._alert(
                        session_id=session_id,
                        score=float(len(writes)),
                        evidence=writes,
                        message=(
                            f"Memory Poisoning suspected in session {session_id}: "
                            f"{len(writes)} write_memory calls "
                            f"(baseline mean {mean:.1f} + 3σ = {threshold:.1f})"
                        ),
                    )
                )
        return alerts
