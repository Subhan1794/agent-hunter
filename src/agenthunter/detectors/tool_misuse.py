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

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.taxonomy import (
    DEFAULT_READ_TOOLS,
    DEFAULT_SEND_TOOLS,
    classify_tool,
)
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.known_safe import is_known_safe_sequence
from agenthunter.engine.mapper import map_sequence
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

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

    def __init__(self, taxonomy: dict[str, Any] | None = None) -> None:
        self._read_tools: list[str] = list(DEFAULT_READ_TOOLS)
        self._send_tools: list[str] = list(DEFAULT_SEND_TOOLS)
        if taxonomy is not None:
            self.set_taxonomy(taxonomy)

    def set_taxonomy(self, taxonomy: dict[str, Any] | None) -> None:
        """Replace the read/send tool lists from the YAML config."""
        if not isinstance(taxonomy, dict):
            return
        read_tools = taxonomy.get("read_tools")
        send_tools = taxonomy.get("send_tools")
        if isinstance(read_tools, list):
            self._read_tools = [str(t) for t in read_tools]
        if isinstance(send_tools, list):
            self._send_tools = [str(t) for t in send_tools]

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
                # Known-safe: healthy traffic does this read→send pair
                # often (baseline 2-gram count >= 5), so the pair rule
                # does not fire on it — the alert is marked suppressed
                # (visible in verbose output, hidden in normal output).
                suppressed = is_known_safe_sequence(baseline, seq)
                alert = self._alert(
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
                alert.baseline_suppressed = suppressed
                alerts.append(alert)

        # (c) Unseen 2-grams (v0.2.0). A two-step sequence the baseline
        # never saw is worth a Medium alert — the 3-gram rule cannot
        # see it at all (a 2-event trace has no 3-gram). Suppressed
        # when the pair is already covered: inside an alerted 3-gram,
        # or a semantic read→send pair the exfiltration detector
        # covers at High. Without a baseline there is nothing to
        # judge novelty against, so 2-gram alerts need one; and a
        # baseline saved before v0.2.0 carries no 2-gram counts, so
        # with events but no 2-gram data we cannot judge novelty
        # either and 2-gram alerts are skipped for it.
        if baseline is not None and not (
            baseline.event_count > 0 and not baseline.tool_seq2_counts
        ):
            covered_pairs: set[tuple[str, tuple[str, str]]] = set()
            for anomaly in anomalies or []:
                seq = tuple(str(t) for t in anomaly.get("seq", ()))
                anomaly_session = str(anomaly.get("session_id", "unknown"))
                for i in range(len(seq) - 1):
                    covered_pairs.add((anomaly_session, (seq[i], seq[i + 1])))
            for session_id, session_events in by_session.items():
                calls = [e for e in session_events if e.action_type == "tool_call" and e.tool_name]
                for i in range(len(calls) - 1):
                    pair = (str(calls[i].tool_name), str(calls[i + 1].tool_name))
                    key = (session_id, "gram2", pair)
                    if key in seen_keys:
                        continue
                    if baseline is not None and baseline.tool_seq2_counts.get(pair, 0) > 0:
                        continue
                    if (session_id, pair) in covered_pairs:
                        continue
                    if (
                        classify_tool(pair[0], self._read_tools, self._send_tools) == "read"
                        and classify_tool(pair[1], self._read_tools, self._send_tools) == "send"
                    ):
                        continue
                    seen_keys.add(key)
                    atlas, asi, _ = map_sequence(pair)
                    alerts.append(
                        self._alert(
                            session_id=session_id,
                            score=3.0,
                            evidence=[calls[i], calls[i + 1]],
                            message=(
                                f"Tool Misuse detected in session {session_id}: "
                                f"unseen tool sequence {' → '.join(pair)}"
                            ),
                            severity="medium",
                            atlas=atlas,
                            asi=asi,
                        )
                    )

        # (d) Known-safe sequences (v0.6.0): a 3-gram the baseline
        # has seen often (>= 5) is known-safe behavior — the rule
        # does NOT fire on it as an attack. The detector still
        # records it, marked suppressed, so verbose output shows
        # the mind actively filtering instead of the sequence
        # silently vanishing. Suppressed alerts never make a run
        # unclean and never block (the pipeline partitions them
        # out of the normal result).
        if baseline is not None:
            for session_id, session_events in by_session.items():
                calls = [e for e in session_events if e.action_type == "tool_call" and e.tool_name]
                tools = [str(e.tool_name) for e in calls]
                seen_grams: set[tuple[str, str, str]] = set()
                for i in range(len(tools) - 2):
                    gram = (tools[i], tools[i + 1], tools[i + 2])
                    if gram in seen_grams:
                        continue
                    seen_grams.add(gram)
                    if not is_known_safe_sequence(baseline, gram):
                        continue
                    count = baseline.tool_seq_counts.get(gram, 0)
                    atlas, asi, _ = map_sequence(gram)
                    alert = self._alert(
                        session_id=session_id,
                        score=1.0,
                        evidence=[calls[i], calls[i + 1], calls[i + 2]],
                        message=(
                            f"Known-safe tool sequence {' → '.join(gram)} in "
                            f"session {session_id} (seen {count} times in "
                            f"healthy traffic) — suppressed by baseline"
                        ),
                        severity="low",
                        atlas=atlas,
                        asi=asi,
                    )
                    alert.baseline_suppressed = True
                    alerts.append(alert)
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
