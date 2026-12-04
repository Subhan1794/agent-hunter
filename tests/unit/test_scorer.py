"""Unit tests — scorer (3-gram novelty + CUSUM)."""

from __future__ import annotations

from agent_hunter.engine.scorer import Scorer
from agent_hunter.models.events import AgentEvent


def test_unseen_gram_scores_threshold_plus_one(
    trained_baseline, malicious_events: list[AgentEvent]
) -> None:
    scorer = Scorer(trained_baseline, threshold=3.5)
    anomalies = scorer.score(malicious_events)
    assert len(anomalies) == 1
    assert anomalies[0]["seq"] == ("read_file", "http_post", "http_post")
    assert anomalies[0]["score"] == 4.5
    assert anomalies[0]["event_indices"] == [0, 1, 2]


def test_seen_gram_scores_nothing(trained_baseline, healthy_events: list[AgentEvent]) -> None:
    scorer = Scorer(trained_baseline, threshold=3.5)
    assert scorer.score(healthy_events) == []


def test_cusum_detects_drift(trained_baseline) -> None:
    scorer = Scorer(trained_baseline)
    result = scorer.cusum_drift([0.0, 0.0, 0.0, 0.9, 0.9, 0.9, 0.9, 0.9], drift_threshold=1.2)
    assert result["drift"] is True
    assert result["max_cusum"] > 1.2


def test_cusum_clean_series(trained_baseline) -> None:
    scorer = Scorer(trained_baseline)
    result = scorer.cusum_drift([0.0, 0.0, 0.0, 0.0], drift_threshold=1.2)
    assert result["drift"] is False
