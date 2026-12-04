"""Alert / finding models (Pydantic v2).

Sheet 2 — exact fields. ``action`` / ``notify`` are optional policy
extensions populated by the pipeline from the sentinel policy.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

from agent_hunter.models.events import AgentEvent

Severity = Literal["low", "medium", "high", "critical"]


class Alert(BaseModel):
    """One framework-aligned detection."""

    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    severity: Severity
    detector: str
    atlas_technique: str
    owasp_asi: str
    score: float
    evidence: list[AgentEvent] = Field(default_factory=list)
    message: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action: Optional[str] = None
    notify: Optional[str] = None


class Finding(BaseModel):
    """A grouped finding (one detector + one session)."""

    session_id: str
    detector: str
    severity: Severity
    alerts: list[Alert] = Field(default_factory=list)
    summary: str = ""
