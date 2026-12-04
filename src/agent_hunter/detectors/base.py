"""Detector base class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from agent_hunter.engine.baseline import Baseline
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent


class BaseDetector(ABC):
    """One detection playbook for one attack class."""

    name: str = "base"
    atlas_technique: str = "AML.T0000"
    owasp_asi: str = "ASI00"
    severity: str = "medium"

    @abstractmethod
    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        """Return alerts found in ``events``."""
        raise NotImplementedError

    def _alert(
        self,
        session_id: str,
        score: float,
        evidence: list[AgentEvent],
        message: str,
        severity: str | None = None,
        atlas: str | None = None,
        asi: str | None = None,
    ) -> Alert:
        return Alert(
            session_id=session_id,
            severity=severity or self.severity,  # type: ignore[arg-type]
            detector=self.name,
            atlas_technique=atlas or self.atlas_technique,
            owasp_asi=asi or self.owasp_asi,
            score=score,
            evidence=evidence,
            message=message,
        )
