"""Auto self-training package (v0.6.0)."""

from __future__ import annotations

from agenthunter.learning.auto_learn import (
    DEFAULT_MAX_BASELINE_BYTES,
    DEFAULT_MAX_EVENTS_PER_SESSION,
    auto_learn,
    read_learning_log,
)

__all__ = [
    "DEFAULT_MAX_BASELINE_BYTES",
    "DEFAULT_MAX_EVENTS_PER_SESSION",
    "auto_learn",
    "read_learning_log",
]
