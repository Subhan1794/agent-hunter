"""JSON Schema definitions for the canonical models."""

from __future__ import annotations

from typing import Any

from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent

AGENT_EVENT_SCHEMA: dict[str, Any] = AgentEvent.model_json_schema()
ALERT_SCHEMA: dict[str, Any] = Alert.model_json_schema()


def get_schemas() -> dict[str, dict[str, Any]]:
    """Return the JSON Schemas for the public models."""
    return {"AgentEvent": AGENT_EVENT_SCHEMA, "Alert": ALERT_SCHEMA}
