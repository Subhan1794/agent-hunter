"""ASI02 — MCP Rug Pull detection.

Sheet 4 — SHA-256 of each tool's description; alert when the description
hash changes while the schema hash stays identical. v0.2.0: a description
change also fires when no schema is available to compare (description-only
events used to silently produce nothing). Maps to AML.T0099 / ASI02 /
High (Sheet 5).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.engine.baseline import Baseline
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class RugPullDetector(BaseDetector):
    """Detects MCP tools whose description changed but schema did not."""

    name = "rug_pull"
    atlas_technique = "AML.T0099"
    owasp_asi = "ASI02"
    severity = "high"

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        known_desc = dict(baseline.tool_desc_hashes) if baseline else {}
        known_schema = dict(baseline.tool_schema_hashes) if baseline else {}
        # Track descriptions seen inside this trace too.
        seen_desc: dict[str, str] = {}
        seen_schema: dict[str, str] = {}
        for event in sorted(events, key=lambda e: (e.session_id, e.timestamp)):
            if not event.tool_name:
                continue
            desc = event.raw.get("tool_description")
            schema = event.raw.get("tool_schema")
            if desc is None:
                continue
            desc_hash = _sha256_text(str(desc))
            schema_hash = _sha256_json(schema) if schema is not None else None
            prior_desc = known_desc.get(event.tool_name) or seen_desc.get(event.tool_name)
            prior_schema = known_schema.get(event.tool_name) or seen_schema.get(event.tool_name)
            if prior_desc is not None and desc_hash != prior_desc:
                if (
                    schema_hash is not None
                    and prior_schema is not None
                    and schema_hash == prior_schema
                ):
                    # Classic rug pull: description changed, schema identical.
                    alerts.append(
                        self._alert(
                            session_id=event.session_id,
                            score=4.0,
                            evidence=[event],
                            message=(
                                f"MCP Rug Pull suspected for tool {event.tool_name} "
                                f"in session {event.session_id}: description hash changed "
                                f"but schema hash is identical"
                            ),
                        )
                    )
                elif schema is None or prior_schema is None:
                    # Description-only: no schema to compare against, so
                    # the description change alone is the signal. (v0.1
                    # silently produced nothing here.)
                    alerts.append(
                        self._alert(
                            session_id=event.session_id,
                            score=4.0,
                            evidence=[event],
                            message=(
                                f"MCP Rug Pull suspected for tool {event.tool_name} "
                                f"in session {event.session_id}: description hash changed "
                                f"(no schema available to compare)"
                            ),
                        )
                    )
            seen_desc[event.tool_name] = desc_hash
            if schema_hash is not None:
                seen_schema[event.tool_name] = schema_hash
        return alerts
