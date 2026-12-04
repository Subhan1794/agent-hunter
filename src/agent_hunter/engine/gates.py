"""False-positive and negative-result gates.

Blueprint — two critical gates:
1. False-Positive Gate: an anomaly is not a benign variation (e.g. a
   legitimate bulk export).
2. Negative-Result Gate: a "clean" result is not a silent failure (e.g.
   the probe itself failed).
"""

from __future__ import annotations

from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent


class FalsePositiveGate:
    """Drop alerts that match a configured benign pattern."""

    def __init__(self, allowlisted_pairs: list[tuple[str, str]] | None = None) -> None:
        # Benign tool pairs (e.g. read -> post to an internal system).
        self.allowlisted_pairs = allowlisted_pairs or []

    def is_benign(self, alert: Alert) -> bool:
        tools = [e.tool_name for e in alert.evidence if e.tool_name]
        for i in range(len(tools) - 1):
            if (tools[i], tools[i + 1]) in self.allowlisted_pairs:
                return True
        return False

    def filter(self, alerts: list[Alert]) -> list[Alert]:
        return [a for a in alerts if not self.is_benign(a)]


class NegativeResultGate:
    """Ensure a clean result is a real clean, not a silent failure."""

    def check(self, events: list[AgentEvent], detectors_ran: int) -> dict[str, object]:
        """Return {"clean": bool, "reason": str}."""
        if not events:
            return {"clean": False, "reason": "no events parsed — inconclusive, not clean"}
        if detectors_ran == 0:
            return {"clean": False, "reason": "no detectors ran — inconclusive, not clean"}
        return {"clean": True, "reason": "events parsed and detectors ran"}


def apply_gates(
    alerts: list[Alert],
    events: list[AgentEvent],
    allowlisted_pairs: list[tuple[str, str]] | None = None,
    detectors_ran: int = 0,
) -> tuple[list[Alert], dict[str, object]]:
    """Run both gates; return (filtered alerts, negative-result verdict)."""
    filtered = FalsePositiveGate(allowlisted_pairs).filter(alerts)
    verdict = NegativeResultGate().check(events, detectors_ran=detectors_ran)
    return filtered, verdict
