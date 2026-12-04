"""Anomaly scoring.

Sheet 3 — a 3-gram of tool names that never appeared in the baseline
scores ``threshold + 1``. Sheet 4/CUSUM — a cumulative-sum control chart
over per-window anomaly scores detects gradual drift, not just point
anomalies.
"""

from __future__ import annotations

from typing import Any

from agent_hunter.engine.baseline import NGRAM, Baseline
from agent_hunter.models.events import AgentEvent


class Scorer:
    """Score event streams against a trained baseline."""

    def __init__(self, baseline: Baseline, threshold: float = 3.5) -> None:
        self.baseline = baseline
        self.threshold = threshold

    def score(self, events: list[AgentEvent]) -> list[dict[str, Any]]:
        """Return one anomaly dict per unseen 3-gram.

        Each dict: ``{"index", "seq", "score", "event_indices"}`` where
        ``index`` is the offset into the tool-call sequence and
        ``event_indices`` maps the gram back to positions in ``events``.
        """
        ordered = sorted(events, key=lambda e: (e.session_id, e.timestamp))
        anomalies: list[dict[str, Any]] = []
        # Score per session so grams never span sessions.
        by_session: dict[str, list[tuple[int, AgentEvent]]] = {}
        for idx, event in enumerate(ordered):
            by_session.setdefault(event.session_id, []).append((idx, event))
        for session_events in by_session.values():
            calls = [
                (idx, ev)
                for idx, ev in session_events
                if ev.action_type == "tool_call" and ev.tool_name
            ]
            tools: list[str] = [ev.tool_name for _, ev in calls if ev.tool_name]
            for i in range(len(tools) - NGRAM + 1):
                seq = tuple(tools[i : i + NGRAM])
                if self.baseline.tool_seq_counts.get(seq, 0) == 0:
                    anomalies.append(
                        {
                            "index": i,
                            "seq": seq,
                            "score": self.threshold + 1.0,
                            "event_indices": [calls[i + k][0] for k in range(NGRAM)],
                            "session_id": session_events[0][1].session_id,
                        }
                    )
        return anomalies

    def window_scores(self, events: list[AgentEvent], window_size: int = 10) -> list[float]:
        """Per-window anomaly rate (fraction of unseen 3-grams)."""
        ordered = sorted(events, key=lambda e: e.timestamp)
        tools = [e.tool_name for e in ordered if e.action_type == "tool_call" and e.tool_name]
        scores: list[float] = []
        for start in range(0, max(1, len(tools)), window_size):
            window = tools[start : start + window_size]
            if len(window) < NGRAM:
                scores.append(0.0)
                continue
            grams = [tuple(window[i : i + NGRAM]) for i in range(len(window) - NGRAM + 1)]
            unseen = sum(1 for g in grams if self.baseline.tool_seq_counts.get(g, 0) == 0)
            scores.append(unseen / len(grams))
        return scores

    def cusum_drift(
        self, scores: list[float], drift_threshold: float = 1.2
    ) -> dict[str, Any]:
        """CUSUM drift test over a series of per-window scores.

        Returns ``{"drift": bool, "cusum": [...], "max_cusum": float}``.
        """
        if not scores:
            return {"drift": False, "cusum": [], "max_cusum": 0.0}
        mean = sum(scores) / len(scores)
        cusum: list[float] = []
        running = 0.0
        for value in scores:
            running = max(0.0, running + (value - mean - 0.05))
            cusum.append(running)
        max_cusum = max(cusum)
        return {"drift": max_cusum > drift_threshold, "cusum": cusum, "max_cusum": max_cusum}
