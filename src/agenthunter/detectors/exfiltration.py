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

Maps to AML.T0086 / ASI02 / High (Sheet 5).
"""

from __future__ import annotations

from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.taxonomy import (
    DEFAULT_READ_TOOLS,
    DEFAULT_SEND_TOOLS,
    classify_tool,
)
from agenthunter.detectors.tool_misuse import EXTERNAL_POST_TOOLS, _is_external
from agenthunter.engine.baseline import Baseline
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent


class ExfiltrationDetector(BaseDetector):
    """Detects semantic read→send exfiltration, independent of tool names."""

    name = "exfiltration"
    atlas_technique = "AML.T0086"
    owasp_asi = "ASI02"
    severity = "high"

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
            alerts.append(
                self._alert(
                    session_id=session_id,
                    score=4.0,
                    evidence=[read_event, send_event],
                    message=(
                        f"Exfiltration suspected in session {session_id}: "
                        f"{read_event.tool_name} → {send_event.tool_name} "
                        f"(read-like tool followed by send-like tool)"
                    ),
                )
            )
        return alerts
