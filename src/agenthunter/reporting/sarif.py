"""SARIF 2.1.0 report writer (for GitHub Code Scanning integration)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agenthunter import __version__
from agenthunter.models.alerts import Alert

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _level(severity: str) -> str:
    return {"low": "note", "medium": "warning", "high": "error", "critical": "error"}[severity]


def build_sarif(alerts: list[Alert], tool_name: str = "AgentHunter") -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from alerts."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for alert in alerts:
        rule_id = f"{alert.detector}/{alert.atlas_technique}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": alert.detector,
                "shortDescription": {"text": f"{alert.owasp_asi} {alert.atlas_technique}"},
                "fullDescription": {"text": alert.message},
                "defaultConfiguration": {"level": _level(alert.severity)},
                "properties": {
                    "tags": ["security", alert.owasp_asi, alert.atlas_technique],
                    "precision": "high",
                },
            }
        evidence = " → ".join(e.tool_name or "?" for e in alert.evidence if e.tool_name)
        results.append(
            {
                "ruleId": rule_id,
                "level": _level(alert.severity),
                "message": {"text": f"{alert.message} | Sequence: {evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"session://{alert.session_id}"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": alert.severity,
                    "confidence": alert.confidence,
                    "atlas": alert.atlas_technique,
                    "owasp_asi": alert.owasp_asi,
                    "score": alert.score,
                    "session_id": alert.session_id,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "informationUri": "https://github.com/Subhan1794/agent-hunter",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(alerts: list[Alert], path: str | Path, tool_name: str = "AgentHunter") -> Path:
    """Write a SARIF report to ``path`` and return the path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(build_sarif(alerts, tool_name), indent=2), encoding="utf-8")
    return target
