"""ASI01 — Goal Hijack detection.

Sheet 4 — KL-divergence of the tool-call distribution: the current
5-event window vs the session baseline. Flag when KL > 1.2.
Maps to AML.T0051 / ASI01 / High (Sheet 5).
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from agent_hunter.detectors.base import BaseDetector
from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent

WINDOW = 5
KL_THRESHOLD = 1.2


def kl_divergence(p: dict[str, float], q: dict[str, float]) -> float:
    """KL(P || Q) with additive smoothing over the shared vocabulary."""
    vocab = set(p) | set(q)
    total = 0.0
    for token in vocab:
        pv = p.get(token, 0.0) + 1e-9
        qv = q.get(token, 0.0) + 1e-9
        total += pv * math.log(pv / qv)
    return total


class GoalHijackDetector(BaseDetector):
    """Detects a sudden semantic shift in the agent's goal."""

    name = "goal_hijack"
    atlas_technique = "AML.T0051"
    owasp_asi = "ASI01"
    severity = "high"

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        by_session: dict[str, list[AgentEvent]] = {}
        for event in sorted(events, key=lambda e: (e.session_id, e.timestamp)):
            by_session.setdefault(event.session_id, []).append(event)
        for session_id, session_events in by_session.items():
            calls = [
                e for e in session_events if e.action_type == "tool_call" and e.tool_name
            ]
            if len(calls) < WINDOW + 2:
                continue
            tools = [str(e.tool_name) for e in calls]
            prior = tools[:-WINDOW]
            window = tools[-WINDOW:]
            prior_counts = Counter(prior)
            window_counts = Counter(window)
            n_prior = sum(prior_counts.values())
            n_window = sum(window_counts.values())
            p = {k: v / n_window for k, v in window_counts.items()}
            q = {k: v / n_prior for k, v in prior_counts.items()}
            kl = kl_divergence(p, q)
            if kl > KL_THRESHOLD:
                alerts.append(
                    self._alert(
                        session_id=session_id,
                        score=round(kl, 2),
                        evidence=calls[-WINDOW:],
                        message=(
                            f"Goal Hijack suspected in session {session_id}: "
                            f"tool distribution shifted (KL={kl:.2f} > {KL_THRESHOLD}); "
                            f"window tools: {', '.join(window)}"
                        ),
                    )
                )
        return alerts
