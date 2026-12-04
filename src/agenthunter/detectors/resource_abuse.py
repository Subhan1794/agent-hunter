"""Resource Abuse detection (v0.3.0).

Flags a session whose activity explodes past what the baseline ever
saw — the shape of a runaway agent, a denial-of-service loop, or a
token-burn / cryptojacking attempt. Two dimensions, each judged
against the trained baseline with a mean + sigma*std rule (the same
shape as the memory-poisoning detector):

- **event rate**: events-per-minute in the session (the window is
  floored at 60 seconds, so a 2-second session does not explode the
  rate) vs the baseline's per-session rates;
- **token total**: tokens consumed in the session, from the events'
  raw token fields (``total_tokens`` / ``tokens`` / ``prompt_tokens``
  + ``completion_tokens``) — when no event in the session carries
  token fields, the session's event count is used as a proxy.

A dimension only fires when the baseline actually has data for it
(a baseline saved before v0.3.0 has no rate/token stats, so the
detector treats that as "cannot judge" and stays silent instead of
flagging everything). Severity is Medium: a burst alone is not
proof of malice, but it is exactly what an operator wants paged
about. The sigma threshold is configurable
(``resource_abuse.sigma``, default 3.0).

Mapping: resource abuse has no dedicated technique in the project's
Sheet 5 mapping, so it rides the tool-misuse family — AML.T0086 /
ASI02 / Medium — as a best fit.
"""

from __future__ import annotations

from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.engine.baseline import Baseline, extract_token_count
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

DEFAULT_SIGMA = 3.0


class ResourceAbuseDetector(BaseDetector):
    """Detects per-session event-rate / token bursts vs the baseline."""

    name = "resource_abuse"
    atlas_technique = "AML.T0086"
    owasp_asi = "ASI02"
    severity = "medium"

    def __init__(self, sigma: float = DEFAULT_SIGMA) -> None:
        self._sigma = sigma

    def set_sigma(self, sigma: float | None) -> None:
        """Replace the sigma threshold (config supplies None = default)."""
        if sigma is None:
            return
        try:
            value = float(sigma)
        except (TypeError, ValueError):
            return
        if value > 0:
            self._sigma = value

    def configure(self, config: dict[str, Any]) -> None:
        """Read the ``resource_abuse.sigma`` threshold from the config."""
        section = config.get("resource_abuse")
        if isinstance(section, dict):
            self.set_sigma(section.get("sigma"))

    @staticmethod
    def _threshold(mean: float, std: float, sigma: float) -> float:
        # Same shape as memory_poison: when the baseline has no spread,
        # fall back to mean + sigma instead of mean + sigma*0.
        return mean + sigma * std if std > 0 else mean + sigma

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        if baseline is None:
            return []
        rate_mean, rate_std = baseline.session_rate_stats()
        token_mean, token_std = baseline.session_token_stats()
        has_rates = bool(baseline.session_rates)
        has_tokens = bool(baseline.session_tokens)
        if not has_rates and not has_tokens:
            # Baseline predates v0.3.0 (no rate/token stats): cannot
            # judge, so stay silent instead of flagging everything.
            return []
        alerts: list[Alert] = []
        by_session: dict[str, list[AgentEvent]] = {}
        for event in sorted(events, key=lambda e: (e.session_id, e.timestamp)):
            by_session.setdefault(event.session_id, []).append(event)
        for session_id, session_events in by_session.items():
            span = 0.0
            if len(session_events) > 1:
                span = (
                    session_events[-1].timestamp - session_events[0].timestamp
                ).total_seconds()
            rate = len(session_events) / (max(span, 60.0) / 60.0)
            token_total = 0
            saw_tokens = False
            for event in session_events:
                tokens = extract_token_count(event)
                if tokens is not None:
                    saw_tokens = True
                    token_total += tokens
            if not saw_tokens:
                token_total = len(session_events)
            if has_rates:
                threshold = self._threshold(rate_mean, rate_std, self._sigma)
                if rate > threshold:
                    alerts.append(
                        self._alert(
                            session_id=session_id,
                            score=3.0,
                            evidence=session_events[:5],
                            message=(
                                f"Resource abuse suspected in session {session_id}: "
                                f"{rate:.1f} events/min (baseline mean "
                                f"{rate_mean:.1f} + {self._sigma:g}σ = {threshold:.1f})"
                            ),
                        )
                    )
            if has_tokens:
                threshold = self._threshold(token_mean, token_std, self._sigma)
                if token_total > threshold:
                    alerts.append(
                        self._alert(
                            session_id=session_id,
                            score=3.0,
                            evidence=session_events[:5],
                            message=(
                                f"Resource abuse suspected in session {session_id}: "
                                f"{token_total} tokens (baseline mean "
                                f"{token_mean:.1f} + {self._sigma:g}σ = {threshold:.1f})"
                            ),
                        )
                    )
        return alerts
