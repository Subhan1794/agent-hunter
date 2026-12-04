"""ASI02 — Secrets Leak detection (v0.4.0).

Scans tool inputs and tool outputs for leaked secrets: known
credential patterns (AWS access keys, GitHub / Slack tokens,
private keys, JWTs) plus a Shannon-entropy check on the values of
sensitive keys (``api_key``, ``token``, ``password``, ...) — a long,
random-looking value under such a key is a secret even when it
matches no known format.

Mapping choice: a leaked secret is exfiltrated data, so it rides
the exfiltration family — AML.T0086 / ASI02 / High — the same
family as the exfiltration and resource-abuse detectors.

Secrets are never printed in full: alert messages carry only a
masked preview (first 4 + last 2 characters). The pattern list is
configurable (``secrets_leak.patterns`` in the YAML config; entries
may be plain regex strings or ``{"name", "regex"}`` mappings — a
user-supplied list replaces the defaults wholesale) and so is the
entropy floor (``secrets_leak.min_entropy``, default 4.5).

One alert fires per (session, pattern/key); the pipeline
de-duplicates identical alerts.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.engine.baseline import Baseline
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

DEFAULT_MIN_ENTROPY = 4.5
DEFAULT_MIN_VALUE_LENGTH = 16

DEFAULT_PATTERNS: list[dict[str, str] | str] = [
    {"name": "aws_access_key", "regex": "AKIA[0-9A-Z]{16}"},
    {
        "name": "github_token",
        "regex": "ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}"
        "|github_pat_[A-Za-z0-9_]{20,}",
    },
    {"name": "slack_token", "regex": "xox[baprs]-[A-Za-z0-9-]{10,}"},
    {"name": "private_key", "regex": "-----BEGIN [A-Z ]*PRIVATE KEY-----"},
    {
        "name": "jwt",
        "regex": "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
    },
]

# Keys whose values are treated as secrets when they look random.
SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|apikey|secret|password|passwd|pwd|token|auth|credential)",
    re.IGNORECASE,
)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts.values()
    )


def mask_secret(value: str) -> str:
    """Masked preview — never print a secret in full."""
    if len(value) <= 8:
        return "********"
    return f"{value[:4]}…{value[-2:]}"


def _searchable_text(event: AgentEvent) -> str:
    """Tool inputs + tool outputs + description, as one string."""
    parts: list[str] = []
    raw = event.raw
    for key in ("tool_params", "params", "input", "arguments"):
        value = raw.get(key)
        if value is not None:
            parts.append(value if isinstance(value, str) else json.dumps(value, default=str))
    for key in ("output", "content", "result", "response", "text", "body"):
        value = raw.get(key)
        if isinstance(value, str):
            parts.append(value)
        elif value is not None:
            parts.append(json.dumps(value, default=str))
    description = raw.get("tool_description")
    if isinstance(description, str):
        parts.append(description)
    return "\n".join(parts)


def _sensitive_values(event: AgentEvent) -> list[tuple[str, str]]:
    """(key, value) pairs under sensitive keys in the tool params."""
    found: list[tuple[str, str]] = []

    def walk(obj: Any, key: str | None = None) -> None:
        if isinstance(obj, dict):
            for sub_key, sub_value in obj.items():
                walk(sub_value, str(sub_key))
        elif isinstance(obj, list):
            for item in obj:
                walk(item, key)
        elif isinstance(obj, str) and key is not None and SENSITIVE_KEY_RE.search(key):
            found.append((key, obj))

    for param_key in ("tool_params", "params", "input", "arguments"):
        walk(event.raw.get(param_key))
    return found


class SecretsLeakDetector(BaseDetector):
    """Detects leaked secrets in tool inputs and outputs."""

    name = "secrets_leak"
    atlas_technique = "AML.T0086"
    owasp_asi = "ASI02"
    severity = "high"

    def __init__(
        self,
        patterns: list[dict[str, str] | str] | None = None,
        min_entropy: float = DEFAULT_MIN_ENTROPY,
    ) -> None:
        self._min_entropy = min_entropy
        self._patterns: list[tuple[str, re.Pattern[str]]] = self._compile(
            patterns if patterns is not None else DEFAULT_PATTERNS
        )

    @staticmethod
    def _compile(
        patterns: list[dict[str, str] | str],
    ) -> list[tuple[str, re.Pattern[str]]]:
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for entry in patterns:
            if isinstance(entry, str):
                name, regex_text = "secret_pattern", entry
            elif isinstance(entry, dict):
                regex_text = str(entry.get("regex", ""))
                name = str(entry.get("name") or "secret_pattern")
            else:
                continue
            if not regex_text.strip():
                continue
            try:
                compiled.append((name, re.compile(regex_text)))
            except re.error:
                continue
        return compiled

    def set_patterns(self, patterns: list[dict[str, str] | str] | None) -> None:
        """Replace the pattern list (config supplies None = defaults)."""
        if patterns is None:
            return
        self._patterns = self._compile(patterns)

    def set_min_entropy(self, value: float | None) -> None:
        """Replace the entropy floor (config supplies None = default)."""
        if value is None:
            return
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            return
        if parsed > 0:
            self._min_entropy = parsed

    def configure(self, config: dict[str, Any]) -> None:
        """Read ``secrets_leak.patterns`` / ``min_entropy`` from config."""
        section = config.get("secrets_leak")
        if isinstance(section, dict):
            patterns = section.get("patterns")
            if isinstance(patterns, list):
                self.set_patterns(patterns)
            self.set_min_entropy(section.get("min_entropy"))

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        # (session, finding) -> matching events, one alert per finding.
        matches: dict[tuple[str, str], list[AgentEvent]] = {}
        previews: dict[tuple[str, str], str] = {}
        for event in events:
            text = _searchable_text(event)
            if text:
                for name, regex in self._patterns:
                    found = regex.search(text)
                    if found:
                        key = (event.session_id, f"pattern:{name}")
                        matches.setdefault(key, []).append(event)
                        previews.setdefault(key, mask_secret(found.group(0)))
            for param_key, value in _sensitive_values(event):
                if len(value) >= DEFAULT_MIN_VALUE_LENGTH and (
                    shannon_entropy(value) >= self._min_entropy
                ):
                    key = (event.session_id, f"high-entropy:{param_key}")
                    matches.setdefault(key, []).append(event)
                    previews.setdefault(key, mask_secret(value))
        for (session_id, finding), evidence in sorted(matches.items()):
            kind, detail = finding.split(":", 1)
            if kind == "pattern":
                message = (
                    f"Secrets leak suspected in session {session_id}: "
                    f"{detail} value {previews[(session_id, finding)]} "
                    f"seen in tool input/output"
                )
            else:
                message = (
                    f"Secrets leak suspected in session {session_id}: "
                    f"high-entropy value for key {detail!r} "
                    f"({previews[(session_id, finding)]}) in tool input"
                )
            alerts.append(
                self._alert(
                    session_id=session_id,
                    score=4.0,
                    evidence=evidence[:10],
                    message=message,
                )
            )
        return alerts
