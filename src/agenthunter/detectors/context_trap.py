"""ASI01 — Context-Trap / Token-Exhaustion detection (v0.3.0).

Researched trap techniques (the detector is built to catch these):

- **Context flooding / token-cost amplification** — a target plants
  a large file, a giant base64 blob, or repetitive instructions so
  the agent's context window fills; every later turn re-sends the
  blob, so costs amplify per turn (a 500 KB blob costs ~125K tokens
  per turn, ~$50 over 10 turns).
- **AI tar pits** (Nepenthes, Iocaine, Cloudflare AI Labyrinth) —
  an endless tree of generated pages, each stuffed with links back
  into the maze; no exit condition, a slow drip per page, and
  deterministic garbage that looks like a stable archive.
- **Möbius Injection** — one indirect injection that closes a
  semantic loop, driving sustained recursive execution (up to 51x
  call amplification, ~123K+ tokens drained per node).
- **Induced loops** — retry bait (tool results written as
  instructions), verification traps ("your answer was wrong,
  re-check"), unsatisfiable conditions, and recursive delegation
  (spawn a sub-agent with the same task).
- **Response amplification** — inputs crafted to produce
  disproportionately long outputs.

Four signals, one alert per signal per session (High — a trap in
progress is actively draining the agent's budget and context):

(a) **Oversized output** — a tool output larger than
    ``max_output_bytes`` (default 200_000), or larger than the
    baseline's typical output (mean + 3σ) while also above
    ``max_output_bytes // 10`` (so a tiny baseline does not flag
    every slightly-large output).
(b) **Repetitive output** — output text (≥ ``min_repetitive_bytes``)
    whose zlib compression ratio is below ``max_compression_ratio``
    (default 0.15): near-identical content repeated over and over.
(c) **Exploration loop** — the same read/fetch tool called
    ``max_repeat_calls`` (default 5) times with identical parameters,
    or a run of ``max_fetch_chain`` (default 6) consecutive
    read/fetch calls whose outputs are near-identical (sizes within
    10%), i.e. fetching with no new information.
(d) **Token-burn rate** — tokens-per-minute in the session above
    the baseline mean + ``sigma`` standard deviations (same shape
    as the resource-abuse detector, but a *rate*, not a total).

Mapping choice: a context trap is planted content steering the
agent — an indirect prompt-injection / goal-hijack mechanism — so
it shares that family: AML.T0051 / ASI01 / High.

All four signals stay silent on the healthy fixture and on the
normal malicious trace (short sessions, tiny outputs, no loops).
"""

from __future__ import annotations

import json
import zlib
from typing import Any

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.taxonomy import (
    DEFAULT_READ_TOOLS,
    DEFAULT_SEND_TOOLS,
    classify_tool,
)
from agenthunter.engine.baseline import Baseline, extract_output_size, extract_token_count
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

DEFAULT_MAX_OUTPUT_BYTES = 200_000
DEFAULT_MIN_REPETITIVE_BYTES = 1_000
DEFAULT_MAX_COMPRESSION_RATIO = 0.15
DEFAULT_MAX_REPEAT_CALLS = 5
DEFAULT_MAX_FETCH_CHAIN = 6
DEFAULT_SIGMA = 3.0
_RELATIVE_FLOOR_DIVISOR = 10
_SIMILARITY_TOLERANCE = 0.10


def _output_text(event: AgentEvent) -> str | None:
    """The tool output as text, or None when the event carries none."""
    raw = event.raw
    for key in ("output", "content", "result", "response", "text", "body"):
        value = raw.get(key)
        if isinstance(value, str):
            return value
        if value is not None:
            return json.dumps(value, default=str)
    return None


def _compression_ratio(text: str) -> float:
    data = text.encode("utf-8")
    if not data:
        return 1.0
    return len(zlib.compress(data, level=6)) / len(data)


class ContextTrapDetector(BaseDetector):
    """Detects context traps: oversized / repetitive outputs, fetch loops, token burn."""

    name = "context_trap"
    atlas_technique = "AML.T0051"
    owasp_asi = "ASI01"
    severity = "high"

    def __init__(self) -> None:
        self._max_output_bytes = DEFAULT_MAX_OUTPUT_BYTES
        self._min_repetitive_bytes = DEFAULT_MIN_REPETITIVE_BYTES
        self._max_compression_ratio = DEFAULT_MAX_COMPRESSION_RATIO
        self._max_repeat_calls = DEFAULT_MAX_REPEAT_CALLS
        self._max_fetch_chain = DEFAULT_MAX_FETCH_CHAIN
        self._sigma = DEFAULT_SIGMA
        self._read_tools: list[str] = list(DEFAULT_READ_TOOLS)
        self._send_tools: list[str] = list(DEFAULT_SEND_TOOLS)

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
        """Read the ``context_trap`` section from the config."""
        section = config.get("context_trap")
        if not isinstance(section, dict):
            return
        max_output = section.get("max_output_bytes")
        if isinstance(max_output, int) and max_output > 0:
            self._max_output_bytes = max_output
        min_rep = section.get("min_repetitive_bytes")
        if isinstance(min_rep, int) and min_rep > 0:
            self._min_repetitive_bytes = min_rep
        ratio = section.get("max_compression_ratio")
        if isinstance(ratio, (int, float)) and 0 < ratio < 1:
            self._max_compression_ratio = float(ratio)
        repeats = section.get("max_repeat_calls")
        if isinstance(repeats, int) and repeats > 1:
            self._max_repeat_calls = repeats
        chain = section.get("max_fetch_chain")
        if isinstance(chain, int) and chain > 1:
            self._max_fetch_chain = chain
        sigma = section.get("sigma")
        if isinstance(sigma, (int, float)) and sigma > 0:
            self._sigma = float(sigma)

    # -- signal helpers -------------------------------------------------
    def _oversized(
        self, session_id: str, responses: list[AgentEvent], baseline: Baseline | None
    ) -> Alert | None:
        mean, std = (0.0, 0.0)
        has_stats = bool(baseline and baseline.output_sizes)
        if has_stats and baseline is not None:
            mean, std = baseline.output_size_stats()
        relative_floor = self._max_output_bytes // _RELATIVE_FLOOR_DIVISOR
        worst: AgentEvent | None = None
        worst_size = 0
        for event in responses:
            size = extract_output_size(event)
            absolute = size > self._max_output_bytes
            relative = (
                has_stats
                and size > mean + 3 * std
                and size > relative_floor
            )
            if (absolute or relative) and size > worst_size:
                worst = event
                worst_size = size
        if worst is None:
            return None
        return self._alert(
            session_id=session_id,
            score=4.0,
            evidence=[worst],
            message=(
                f"Context trap suspected in session {session_id}: "
                f"tool output of {worst_size} bytes "
                f"(limit {self._max_output_bytes} bytes)"
            ),
        )

    def _repetitive(
        self, session_id: str, responses: list[AgentEvent]
    ) -> Alert | None:
        worst: AgentEvent | None = None
        worst_ratio = 1.0
        worst_size = 0
        for event in responses:
            text = _output_text(event)
            if text is None:
                continue
            size = len(text.encode("utf-8"))
            if size < self._min_repetitive_bytes:
                continue
            ratio = _compression_ratio(text)
            if ratio < self._max_compression_ratio and ratio < worst_ratio:
                worst = event
                worst_ratio = ratio
                worst_size = size
        if worst is None:
            return None
        return self._alert(
            session_id=session_id,
            score=4.0,
            evidence=[worst],
            message=(
                f"Context trap suspected in session {session_id}: "
                f"highly repetitive tool output ({worst_size} bytes, "
                f"compression ratio {worst_ratio:.2f} < "
                f"{self._max_compression_ratio})"
            ),
        )

    def _repeat_loop(
        self, session_id: str, calls: list[AgentEvent]
    ) -> Alert | None:
        counts: dict[tuple[str, str], list[AgentEvent]] = {}
        for event in calls:
            if not event.tool_name or event.tool_params_hash is None:
                continue
            key = (str(event.tool_name), str(event.tool_params_hash))
            counts.setdefault(key, []).append(event)
        for (tool, _params), events in counts.items():
            if len(events) >= self._max_repeat_calls:
                return self._alert(
                    session_id=session_id,
                    score=4.0,
                    evidence=events[:5],
                    message=(
                        f"Context trap suspected in session {session_id}: "
                        f"exploration loop — {tool} called {len(events)} times "
                        "with identical parameters"
                    ),
                )
        return None

    def _fetch_chain(
        self, session_id: str, session_events: list[AgentEvent]
    ) -> Alert | None:
        # A run is consecutive READ-like calls, each paired with the
        # output size of the tool_response that followed it. A run
        # ends (and is evaluated) when a non-read call arrives, when
        # a read arrives with no response for the previous one, or at
        # the end of the session.
        run: list[tuple[AgentEvent, int]] = []
        pending: AgentEvent | None = None

        def flush() -> Alert | None:
            if len(run) < self._max_fetch_chain:
                return None
            sizes = [size for _event, size in run]
            if any(size <= 0 for size in sizes):
                return None
            first = sizes[0]
            if any(abs(size - first) > first * _SIMILARITY_TOLERANCE for size in sizes):
                return None
            return self._alert(
                session_id=session_id,
                score=4.0,
                evidence=[event for event, _size in run[:5]],
                message=(
                    f"Context trap suspected in session {session_id}: "
                    f"fetch chain of {len(run)} consecutive read calls with "
                    "near-identical outputs (no new information)"
                ),
            )

        for event in session_events:
            if event.action_type == "tool_call" and event.tool_name:
                is_read = (
                    classify_tool(event.tool_name, self._read_tools, self._send_tools)
                    == "read"
                )
                if not is_read:
                    # A non-read call breaks the chain: evaluate, reset.
                    alert = flush()
                    if alert is not None:
                        return alert
                    run = []
                    pending = None
                elif pending is not None:
                    # Previous read never got a response: the chain
                    # breaks here too. Evaluate the run so far, reset.
                    alert = flush()
                    if alert is not None:
                        return alert
                    run = []
                    pending = event
                else:
                    # Chain continues: remember this read, wait for
                    # its response.
                    pending = event
                continue
            if event.action_type == "tool_response" and pending is not None:
                run.append((pending, extract_output_size(event)))
                pending = None
                if len(run) >= self._max_fetch_chain:
                    alert = flush()
                    if alert is not None:
                        return alert
        return flush()

    def _token_burn(
        self,
        session_id: str,
        session_events: list[AgentEvent],
        baseline: Baseline | None,
    ) -> Alert | None:
        if baseline is None or not baseline.session_token_rates:
            return None
        mean, std = baseline.session_token_rate_stats()
        threshold = mean + self._sigma * std if std > 0 else mean + self._sigma
        token_total = 0
        saw_tokens = False
        for event in session_events:
            tokens = extract_token_count(event)
            if tokens is not None:
                saw_tokens = True
                token_total += tokens
        if not saw_tokens:
            token_total = len(session_events)
        span = 0.0
        if len(session_events) > 1:
            span = (
                session_events[-1].timestamp - session_events[0].timestamp
            ).total_seconds()
        rate = token_total / (max(span, 60.0) / 60.0)
        if rate <= threshold:
            return None
        return self._alert(
            session_id=session_id,
            score=4.0,
            evidence=session_events[:5],
            message=(
                f"Context trap suspected in session {session_id}: "
                f"token-burn rate {rate:.1f} tokens/min (baseline mean "
                f"{mean:.1f} + {self._sigma:g}σ = {threshold:.1f})"
            ),
        )

    # -- main entry -----------------------------------------------------
    def detect(
        self,
        events: list[AgentEvent],
        baseline: Baseline | None = None,
        anomalies: list[dict[str, Any]] | None = None,
    ) -> list[Alert]:
        alerts: list[Alert] = []
        by_session: dict[str, list[AgentEvent]] = {}
        for event in sorted(events, key=lambda e: (e.session_id, e.timestamp)):
            by_session.setdefault(event.session_id, []).append(event)
        for session_id, session_events in by_session.items():
            responses = [e for e in session_events if e.action_type == "tool_response"]
            calls = [
                e
                for e in session_events
                if e.action_type == "tool_call" and e.tool_name
            ]
            for alert in (
                self._oversized(session_id, responses, baseline),
                self._repetitive(session_id, responses),
                self._repeat_loop(session_id, calls),
                self._fetch_chain(session_id, session_events),
                self._token_burn(session_id, session_events, baseline),
            ):
                if alert is not None:
                    alerts.append(alert)
        return alerts
