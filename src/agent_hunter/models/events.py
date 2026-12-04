"""Canonical telemetry models (Pydantic v2).

Sheet 2 — exact fields.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

ActionType = Literal["tool_call", "tool_response", "decision", "error", "escalation"]


def compute_params_hash(params: Any) -> str:
    """SHA-256 of the canonical JSON encoding of tool parameters."""
    payload = json.dumps(params, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AgentEvent(BaseModel):
    """One normalized event inside an LLM agent pipeline."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp: datetime
    action_type: ActionType
    actor_agent_id: str
    actor_user_id: Optional[str] = None
    actor_team_id: Optional[str] = None
    tool_name: Optional[str] = None
    tool_params_hash: Optional[str] = None
    target_uri: Optional[str] = None
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)

    def tool_sequence_key(self) -> Optional[str]:
        """Tool name used for sequence modelling (tool calls only)."""
        if self.action_type == "tool_call" and self.tool_name:
            return self.tool_name
        return None


class ToolCall(BaseModel):
    """A single tool invocation extracted from a trace."""

    tool_name: str
    params_hash: Optional[str] = None
    target_uri: Optional[str] = None


class Decision(BaseModel):
    """An agent planning/decision record."""

    summary: str
    plan: list[str] = Field(default_factory=list)
