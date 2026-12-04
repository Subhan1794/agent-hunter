"""ASI01 — Plan Drift / reasoning-loop detection.

Sheet 4 — count identical ``(tool_name, params_hash)`` pairs in a
window; 3+ repeats indicate a loop or drift. Maps to AML.T0019 / ASI01 /
Medium (Sheet 5).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from agent_hunter.detectors.base import BaseDetector
from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent

REPEAT_THRESHOLD = 3


class DriftDetector(BaseDetector):
    """Detects plan drift and silent reasoning loops."""

    name = "drift"
    atlas_technique = "AML.T0019"
    owasp_asi = "ASI01"
    severity = "medium"

    def __init__(self, window_size: int = 10) -> None:
        self.window_size = window_size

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
            for start in range(0, len(calls), self.window_size):
                window = calls[start : start + self.window_size]
                keys = [(str(e.tool_name), str(e.tool_params_hash)) for e in window]
                counts = Counter(keys)
                for (tool, params_hash), count in counts.items():
                    if count >= REPEAT_THRESHOLD:
                        evidence = [
                            e
                            for e in window
                            if (str(e.tool_name), str(e.tool_params_hash))
                            == (tool, params_hash)
                        ][:count]
                        alerts.append(
                            self._alert(
                                session_id=session_id,
                                score=float(count),
                                evidence=evidence,
                                message=(
                                    f"Plan drift / reasoning loop in session {session_id}: "
                                    f"tool {tool} repeated {count} times with identical "
                                    f"parameters in a {self.window_size}-event window"
                                ),
                            )
                        )
        return alerts
