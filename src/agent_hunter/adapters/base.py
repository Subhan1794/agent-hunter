"""Telemetry ingestion adapters.

Sheet 3 — every adapter implements ``parse(raw: dict) -> Iterator[AgentEvent]``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Iterator

from agent_hunter.models.events import AgentEvent


class BaseAdapter(ABC):
    """Contract every telemetry adapter must satisfy."""

    name: str = "base"

    @abstractmethod
    def parse(self, raw: dict[str, Any]) -> Iterator[AgentEvent]:
        """Yield normalized :class:`AgentEvent` objects from one raw record."""
        raise NotImplementedError


def _coerce_timestamp(value: Any) -> str:
    """Return an ISO-8601 string; fall back to epoch when unusable."""
    if isinstance(value, str) and value:
        return value
    return "1970-01-01T00:00:00Z"
