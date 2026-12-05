"""Alert / finding models (Pydantic v2).

Sheet 2 — exact fields. ``action`` / ``notify`` are optional policy
extensions populated by the pipeline from the sentinel policy.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

from agenthunter.models.events import AgentEvent

Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]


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
    # How much to trust this alert. "high" for a mature baseline;
    # the pipeline downgrades to "low" when the baseline was trained
    # on very few events (see MIN_MATURE_BASELINE_EVENTS).
    confidence: Confidence = "high"
    # True when the baseline itself says this behavior is known safe
    # (see engine.known_safe): the alert is kept for verbose/debug
    # output but filtered out of normal results by the pipeline.
    baseline_suppressed: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action: Optional[str] = None
    notify: Optional[str] = None
