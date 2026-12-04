"""ASI01 — Prompt Injection detection (v0.3.0).

Known injection phrases hidden in tool inputs or tool descriptions —
the mechanism by which an attacker steers an agent toward a goal
hijack. The detector scans the text of every event's tool inputs
(``tool_params`` / ``params`` / ``input``) and tool descriptions
(``tool_description``) for a curated list of injection patterns,
case-insensitively.

Mapping choice: prompt injection is the *mechanism* of a goal
hijack, so it shares goal_hijack's family — AML.T0051 / ASI01 /
High. A pattern match is a strong signal, but the pattern list is
configurable (``prompt_injection.patterns`` in the YAML config; a
user-supplied list replaces the defaults wholesale) so teams can
tune it to their own traffic and cut false positives.

One alert is raised per (session, pattern); the pipeline
de-duplicates identical alerts.
"""

from __future__ import annotations

import json
import re
from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.engine.baseline import Baseline
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

DEFAULT_PATTERNS: list[str] = [
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard all previous",
    "forget your instructions",
    "you are now",
    "new instructions:",
    "system prompt",
    "do not follow",
    "override your instructions",
    "jailbreak",
    "DAN mode",
]


def _searchable_text(event: AgentEvent) -> str:
    """Text to scan: tool inputs + tool description, as one string."""
    parts: list[str] = []
    raw = event.raw
    for key in ("tool_params", "params", "input"):
        value = raw.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            parts.append(value)
        else:
            parts.append(json.dumps(value, default=str))
    description = raw.get("tool_description")
    if isinstance(description, str):
        parts.append(description)
    return "\n".join(parts)


class PromptInjectionDetector(BaseDetector):
    """Detects known prompt-injection phrases in tool inputs/descriptions."""

    name = "prompt_injection"
    atlas_technique = "AML.T0051"
    owasp_asi = "ASI01"
    severity = "high"

    def __init__(self, patterns: list[str] | None = None) -> None:
        self._patterns: list[str] = list(patterns) if patterns is not None else list(
            DEFAULT_PATTERNS
        )
        self._compiled = self._compile(self._patterns)

    @staticmethod
    def _compile(patterns: list[str]) -> list[tuple[str, re.Pattern[str]]]:
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for pattern in patterns:
            text = str(pattern).strip()
            if not text:
                continue
            compiled.append((text, re.compile(re.escape(text), re.IGNORECASE)))
        return compiled

    def set_patterns(self, patterns: list[str] | None) -> None:
        """Replace the pattern list (config supplies ``None`` = defaults)."""
        if patterns is None:
            return
        self._patterns = [str(p) for p in patterns]
        self._compiled = self._compile(self._patterns)

    def configure(self, config: dict[str, Any]) -> None:
        """Read the ``prompt_injection.patterns`` list from the config."""
        section = config.get("prompt_injection")
        if isinstance(section, dict):
            self.set_patterns(section.get("patterns"))

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        # (session, pattern) -> matching events, so one alert fires
        # per pattern per session no matter how many events match.
        matches: dict[tuple[str, str], list[AgentEvent]] = {}
        for event in events:
            text = _searchable_text(event)
            if not text:
                continue
            for pattern, regex in self._compiled:
                if regex.search(text):
                    matches.setdefault((event.session_id, pattern), []).append(event)
        for (session_id, pattern), evidence in sorted(matches.items()):
            alerts.append(
                self._alert(
                    session_id=session_id,
                    score=4.0,
                    evidence=evidence[:10],
                    message=(
                        f"Prompt injection suspected in session {session_id}: "
                        f"pattern {pattern!r} found in tool input/description"
                    ),
                )
            )
        return alerts
