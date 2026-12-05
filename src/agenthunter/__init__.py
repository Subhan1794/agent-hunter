"""Agent Hunter — behavioral threat hunting for LLM agent pipelines."""

from __future__ import annotations

from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

__version__ = "0.6.0"

__all__ = ["__version__", "AgentEvent", "Alert"]
