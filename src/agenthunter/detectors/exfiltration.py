"""ASI02 — Semantic exfiltration detection (v0.2.0).

The v0.1 pair rule only knew the literal pair (``read_file``,
``http_post``), so a two-step exfiltration under different tool names
(``read_file → send_email``) passed silently. This detector classifies
tools by *role* (see :mod:`agenthunter.detectors.taxonomy`) and fires
a High alert when a session contains a READ-like tool followed later
by a SEND-like tool — whatever the tools are called, and however many
benign calls sit in between.

To avoid double-alerting the same incident, a pair is skipped when
another detector already covers it:

- the pair sits inside an unseen 3-gram anomaly for the same session
  (the tool_misuse 3-gram alert already fires), or
- the send is an external POST the tool_misuse pair rule already
  catches (``EXTERNAL_POST_TOOLS`` + external target URI).

v0.3.0 adds a second, independent check: a SEND-like event whose
payload exceeds ``max_payload_bytes`` (default 100_000) AND whose
destination domain is not in ``known_domains`` fires a High alert
on its own — no preceding read is required. A send already covered
by the read→send rule is skipped here too (no double-alerting).

Maps to AML.T0086 / ASI02 / High (Sheet 5).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.taxonomy import (
    DEFAULT_READ_TOOLS,
    DEFAULT_SEND_TOOLS,
    classify_tool,
)
from agenthunter.detectors.tool_misuse import EXTERNAL_POST_TOOLS, _is_external
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.known_safe import is_known_domain, is_known_safe_sequence
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

DEFAULT_MAX_PAYLOAD_BYTES = 100_000


def _payload_size(event: AgentEvent) -> int:
    """Byte size of a send event's payload (0 when it carries none).

    Prefers explicit numeric fields (``payload_bytes`` /
    ``content_length`` / ``size``), else the length of the serialized
    tool parameters, else the length of a string input field.
    """
    raw = event.raw
    for key in ("payload_bytes", "content_length", "size"):
        value = raw.get(key)
        if isinstance(value, int) and value > 0:
            return value
    for key in ("tool_params", "params"):
        value = raw.get(key)
        if value is not None:
            return len(json.dumps(value, default=str).encode("utf-8"))
    for key in ("input", "text", "content"):
        value = raw.get(key)
        if isinstance(value, str):
            return len(value.encode("utf-8"))
    return 0


def _destination_host(event: AgentEvent) -> str | None:
    """Destination hostname of a send event, or None when unknown."""
    for uri in (event.target_uri, event.raw.get("url"), event.raw.get("endpoint")):
        if not isinstance(uri, str) or not uri:
            continue
        host = urlparse(uri).hostname
        if host:
            return host.lower()
    return None


def _is_known_domain(host: str, known_domains: list[str]) -> bool:
    """True when the host matches the allowlist (exact or subdomain)."""
    host = host.lower()
    for entry in known_domains:
        entry = entry.strip().lower()
        if not entry:
            continue
        if host == entry or host.endswith("." + entry):
            return True
    return False


class ExfiltrationDetector(BaseDetector):
    """Detects semantic read→send exfiltration, independent of tool names."""

    name = "exfiltration"
    atlas_technique = "AML.T0086"
    owasp_asi = "ASI02"
    severity = "high"

    def __init__(self, taxonomy: dict[str, Any] | None = None) -> None:
        self._read_tools: list[str] = list(DEFAULT_READ_TOOLS)
        self._send_tools: list[str] = list(DEFAULT_SEND_TOOLS)
        # Payload + unknown-domain checks (v0.3.0): an empty
        # allowlist means every external domain is unknown.
        self._known_domains: list[str] = []
        self._max_payload_bytes = DEFAULT_MAX_PAYLOAD_BYTES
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

    def configure(self, config: dict[str, Any]) -> None:
        """Read ``exfiltration.known_domains`` / ``max_payload_bytes``."""
        section = config.get("exfiltration")
        if not isinstance(section, dict):
            return
        domains = section.get("known_domains")
        if isinstance(domains, list):
            self._known_domains = [str(d) for d in domains]
        max_payload = section.get("max_payload_bytes")
        if isinstance(max_payload, int) and max_payload > 0:
            self._max_payload_bytes = max_payload

    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        # 3-gram anomalies already alerted for this session: (session,
        # adjacent pair) — a read→send pair inside one is covered.
        covered: set[tuple[str, tuple[str, str]]] = set()
        for anomaly in anomalies or []:
            seq = tuple(str(t) for t in anomaly.get("seq", ()))
            session_id = str(anomaly.get("session_id", "unknown"))
            for i in range(len(seq) - 1):
                covered.add((session_id, (seq[i], seq[i + 1])))

        ordered = sorted(events, key=lambda e: (e.session_id, e.timestamp))
        by_session: dict[str, list[AgentEvent]] = {}
        for event in ordered:
            by_session.setdefault(event.session_id, []).append(event)
        # Send events already covered by a read→send alert in this
        # run (by object id): the payload check must not double-alert
        # the same incident.
        covered_sends: set[int] = set()
        for session_id, session_events in by_session.items():
            calls = [e for e in session_events if e.action_type == "tool_call" and e.tool_name]
            # First READ-like call, then the first SEND-like call after it
            # — benign calls in between do not break the pair.
            read_event: AgentEvent | None = None
            read_idx = -1
            for i, event in enumerate(calls):
                if classify_tool(event.tool_name, self._read_tools, self._send_tools) == "read":
                    read_event = event
                    read_idx = i
                    break
            if read_event is None:
                continue
            send_event: AgentEvent | None = None
            for event in calls[read_idx + 1 :]:
                if classify_tool(event.tool_name, self._read_tools, self._send_tools) == "send":
                    send_event = event
                    break
            if send_event is None:
                continue
            pair = (str(read_event.tool_name), str(send_event.tool_name))
            if (session_id, pair) in covered:
                continue
            if (
                send_event.tool_name in EXTERNAL_POST_TOOLS
                and _is_external(send_event.target_uri)
            ):
                # tool_misuse's direct pair rule already fires for this.
                continue
            covered_sends.add(id(send_event))
            # Known-safe: healthy traffic does this read→send pair
            # often, so the rule does not fire on it — the alert is
            # marked suppressed (verbose only), not dropped silently.
            alert = self._alert(
                session_id=session_id,
                score=4.0,
                evidence=[read_event, send_event],
                message=(
                    f"Exfiltration suspected in session {session_id}: "
                    f"{read_event.tool_name} → {send_event.tool_name} "
                    f"(read-like tool followed by send-like tool)"
                ),
            )
            alert.baseline_suppressed = is_known_safe_sequence(baseline, pair)
            alerts.append(alert)
        # Payload + unknown-domain check (v0.3.0): a SEND-like event
        # whose payload exceeds max_payload_bytes AND whose
        # destination domain is not allowlisted fires on its own —
        # no preceding read is required. A send already covered by
        # the read→send rule above is skipped (no double-alerting).
        for session_id, session_events in by_session.items():
            for event in session_events:
                if event.action_type != "tool_call" or not event.tool_name:
                    continue
                if classify_tool(event.tool_name, self._read_tools, self._send_tools) != "send":
                    continue
                if id(event) in covered_sends:
                    continue
                size = _payload_size(event)
                if size <= self._max_payload_bytes:
                    continue
                host = _destination_host(event)
                if host is None or _is_known_domain(host, self._known_domains):
                    continue
                # Known domain: healthy traffic talks to this host, so
                # it is not an "unknown domain" — the alert is marked
                # suppressed (verbose only), not dropped silently.
                alert = self._alert(
                    session_id=session_id,
                    score=4.0,
                    evidence=[event],
                    message=(
                        f"Exfiltration suspected in session {session_id}: "
                        f"{event.tool_name} sent {size} bytes to unknown "
                        f"domain {host} (limit {self._max_payload_bytes} bytes)"
                    ),
                )
                alert.baseline_suppressed = is_known_domain(baseline, host)
                alerts.append(alert)
        return alerts
