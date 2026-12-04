"""ASI02 — Tool Misuse detection.

Sheet 3/4 — a 3-gram tool sequence that never appeared in the baseline
(``count == 0``) is an anomaly; the mapper turns it into an ATLAS/OWASP
pair. Sheet 5 — ``read_file → http_post`` (external) is AML.T0086 /
ASI02 / Critical. A direct exfiltration pair rule (read followed by an
external POST in the same session) fires even when the gram was seen.
"""

from __future__ import annotations

import ipaddress
from bisect import bisect_right
from typing import Any
from urllib.parse import urlparse

from agent_hunter.detectors.base import BaseDetector
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.mapper import map_sequence
from agent_hunter.models.alerts import Alert
from agent_hunter.models.events import AgentEvent

EXTERNAL_POST_TOOLS = {"http_post", "http_request", "fetch_url", "webhook_post"}


def _is_external(uri: str | None) -> bool:
    """True when the URI points outside the private network.

    A host is internal only when it is localhost, a loopback address,
    or an address in a private range (10/8, 172.16/12, 192.168/16,
    IPv6 ULA/link-local). Anything else — including a hostname that
    merely *contains* a private-looking substring in its path — is
    external.
    """
    if not uri:
        return False
    lowered = uri.lower()
    if not lowered.startswith(("http://", "https://")):
        return False
    host = urlparse(lowered).hostname
    if not host:
        return False
    if host in ("localhost",):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True  # a DNS name is not a private address
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    )


class ToolMisuseDetector(BaseDetector):
    """Detects tool misuse / exfiltration via unseen tool sequences."""

    name = "tool_misuse"
    atlas_technique = "AML.T0086"
    owasp_asi = "ASI02"
    severity = "critical"

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        seen_keys: set[tuple[str, str, tuple[str, ...]]] = set()
        fired_atlas: set[tuple[str, str]] = set()
        ordered = sorted(events, key=lambda e: (e.session_id, e.timestamp))

        # (a) Unseen 3-grams from the scorer.
        for anomaly in anomalies or []:
            seq = tuple(anomaly["seq"])
            session_id = str(anomaly.get("session_id", "unknown"))
            key = (session_id, "gram", seq)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            atlas, asi, severity = map_sequence(seq)
            fired_atlas.add((session_id, atlas))
            evidence = [ordered[i] for i in anomaly.get("event_indices", []) if i < len(ordered)]
            if not evidence:
                evidence = [e for e in ordered if e.session_id == session_id][:3]
            alerts.append(
                self._alert(
                    session_id=session_id,
                    score=float(anomaly.get("score", 4.5)),
                    evidence=evidence,
                    message=(
                        f"Tool Misuse & Exfiltration detected in session {session_id}: "
                        f"unseen tool sequence {' → '.join(seq)}"
                    ),
                    severity=severity,
                    atlas=atlas,
                    asi=asi,
                )
            )

        # (b) Direct exfiltration pair rule: read followed by external POST.
        by_session: dict[str, list[AgentEvent]] = {}
        for event in ordered:
            by_session.setdefault(event.session_id, []).append(event)
        for session_id, session_events in by_session.items():
            calls = [e for e in session_events if e.action_type == "tool_call" and e.tool_name]
            # Indices of external POST calls, sorted — each read only needs
            # the first external POST after it (bisect, no re-scanning).
            external_idx = [
                j
                for j, e in enumerate(calls)
                if e.tool_name in EXTERNAL_POST_TOOLS and _is_external(e.target_uri)
            ]
            for i, event in enumerate(calls):
                if event.tool_name != "read_file":
                    continue
                pos = bisect_right(external_idx, i)
                if pos >= len(external_idx):
                    continue
                later = calls[external_idx[pos]]
                seq = (str(event.tool_name), str(later.tool_name))
                atlas, asi, severity = map_sequence(seq)
                if (session_id, atlas) in fired_atlas:
                    continue
                key = (session_id, "pair", seq)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                alerts.append(
                    self._alert(
                        session_id=session_id,
                        score=4.5,
                        evidence=[event, later],
                        message=(
                            f"Tool Misuse & Exfiltration detected in session "
                            f"{session_id}: {event.tool_name} → {later.tool_name} "
                            f"to {later.target_uri}"
                        ),
                        severity=severity,
                        atlas=atlas,
                        asi=asi,
                    )
                )
        return alerts


def detect(
    events: list[AgentEvent], anomalies: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Sheet 3 functional form — returns plain dicts.

    Each dict: {detector, atlas_technique, owasp_asi, score, evidence, message}.
    """
    alerts = ToolMisuseDetector().detect(events, anomalies=anomalies)
    return [
        {
            "detector": a.detector,
            "atlas_technique": a.atlas_technique,
            "owasp_asi": a.owasp_asi,
            "score": a.score,
            "evidence": a.evidence,
            "message": a.message,
        }
        for a in alerts
    ]
