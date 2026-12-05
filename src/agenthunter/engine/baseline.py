"""Behavioral baseline (UEBA model).

Sheet 3 — the baseline is a Counter of 3-grams of tool names plus a
Counter of tool frequencies, learned from healthy telemetry. It also
records per-session ``write_memory`` counts (mean/std for the memory
poisoning detector) and tool description/schema hashes (rug-pull
detector).

Persistence is plain JSON (never pickle: a baseline file is
user-supplied input and must not be able to execute code on load).
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agenthunter.models.events import AgentEvent

NGRAM = 3

# A baseline trained on fewer events than this is "immature": alerts
# raised against it are low-confidence (the pipeline downgrades them
# and the CLI warns). A tiny baseline cannot tell a genuinely new
# sequence from one it simply never saw.
MIN_MATURE_BASELINE_EVENTS = 20

_BASELINE_FORMAT = "agent-hunter-baseline"
_BASELINE_VERSION = 1


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _host_of(uri: str) -> str | None:
    """Lowercased hostname of a URI, or None when there is none."""
    try:
        host = urlparse(uri).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def extract_token_count(event: AgentEvent) -> int | None:
    """Token count for one event, or None when the event carries none.

    Looks in the event's raw payload: ``total_tokens`` or ``tokens``
    first, else ``prompt_tokens`` + ``completion_tokens``. Returns
    None when no token field is present (the resource-abuse detector
    then falls back to the session's event count as a proxy).
    """
    raw = event.raw
    for key in ("total_tokens", "tokens"):
        value = raw.get(key)
        if isinstance(value, int) and value >= 0:
            return value
    prompt = raw.get("prompt_tokens")
    completion = raw.get("completion_tokens")
    if isinstance(prompt, int) and isinstance(completion, int):
        return prompt + completion
    return None


def extract_output_size(event: AgentEvent) -> int:
    """Byte size of one event's tool output (0 when it carries none).

    Prefers explicit numeric fields (``output_bytes`` /
    ``content_length`` / ``size``), then the length of the output
    text fields (``output`` / ``content`` / ``result`` / ``response``
    / ``text`` / ``body``), else the length of the serialized raw
    record. Used by the context-trap detector and the baseline's
    output-size stats.
    """
    raw = event.raw
    for key in ("output_bytes", "content_length", "size"):
        value = raw.get(key)
        if isinstance(value, int) and value > 0:
            return value
    for key in ("output", "content", "result", "response", "text", "body"):
        value = raw.get(key)
        if isinstance(value, str):
            return len(value.encode("utf-8"))
        if value is not None:
            return len(json.dumps(value, default=str).encode("utf-8"))
    return len(json.dumps(raw, default=str).encode("utf-8"))


def _mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return mean, math.sqrt(var)


class Baseline:
    """Learned model of healthy agent behavior."""

    def __init__(self) -> None:
        self.tool_seq_counts: Counter[tuple[str, ...]] = Counter()
        # 2-gram counts, for the unseen-2-gram detector. A baseline file
        # saved before v0.2.0 has no 2-gram data; load() leaves this
        # empty and the detector treats that as "cannot judge" (skips
        # 2-gram alerts) rather than "everything is unseen".
        self.tool_seq2_counts: Counter[tuple[str, str]] = Counter()
        self.tool_freq: Counter[str] = Counter()
        self.event_count: int = 0
        self.session_count: int = 0
        self.write_memory_counts: list[int] = []
        # Per-session resource stats (v0.3.0): events-per-minute and
        # token totals, for the resource-abuse detector. A baseline
        # file saved before v0.3.0 has neither; load() leaves them
        # empty and the detector treats that as "cannot judge".
        self.session_rates: list[float] = []
        self.session_tokens: list[int] = []
        # Token-burn rates (tokens/min per session) and tool-output
        # sizes (bytes per tool_response event) — v0.3.0, for the
        # context-trap detector. Baselines saved before v0.3.0 lack
        # them; load() leaves them empty and the detector treats
        # that as "cannot judge".
        self.session_token_rates: list[float] = []
        self.output_sizes: list[int] = []
        self.tool_desc_hashes: dict[str, str] = {}
        self.tool_schema_hashes: dict[str, str] = {}
        # Destination hosts seen in healthy traffic (v0.6.0): a host
        # the agent legitimately talks to is a KNOWN domain — it does
        # not fire the exfiltration unknown-domain check (see
        # engine.known_safe). Kept twice: as a set of hostnames
        # (``known_domains``) and as per-host sighting counts
        # (``known_hosts``) — the counts are what the learn CLI and
        # the panel show, and what the prune step drops first.
        self.known_domains: set[str] = set()
        self.known_hosts: Counter[str] = Counter()

    # -- training ------------------------------------------------------
    def train(self, events: list[AgentEvent]) -> "Baseline":
        """Train from scratch: reset all counters, then learn ``events``."""
        self.tool_seq_counts = Counter()
        self.tool_seq2_counts = Counter()
        self.tool_freq = Counter()
        self.event_count = 0
        self.session_count = 0
        self.write_memory_counts = []
        self.session_rates = []
        self.session_tokens = []
        self.session_token_rates = []
        self.output_sizes = []
        self.tool_desc_hashes = {}
        self.tool_schema_hashes = {}
        self.known_domains = set()
        self.known_hosts = Counter()
        return self.update(events)

    def update(self, events: list[AgentEvent]) -> "Baseline":
        """Incrementally learn ``events`` into this baseline (v0.3.0).

        Merges new healthy traffic into an existing baseline: counts
        add up, new sequences/2-grams/3-grams are learned, old ones
        are kept. This is how a baseline adapts as an agent's normal
        behavior legitimately evolves, instead of retraining from
        scratch every time.
        """
        sessions: dict[str, list[AgentEvent]] = defaultdict(list)
        for event in events:
            sessions[event.session_id].append(event)
        self.event_count += len(events)
        self.session_count += len(sessions)
        for session_events in sessions.values():
            ordered = sorted(session_events, key=lambda e: e.timestamp)
            tools = [e.tool_name for e in ordered if e.tool_name and e.action_type == "tool_call"]
            self.tool_freq.update(tools)
            for i in range(len(tools) - NGRAM + 1):
                self.tool_seq_counts[tuple(tools[i : i + NGRAM])] += 1
            for i in range(len(tools) - 1):
                self.tool_seq2_counts[(tools[i], tools[i + 1])] += 1
            self.write_memory_counts.append(sum(1 for t in tools if t == "write_memory"))
            # Resource stats: events-per-minute (window floored at 60s
            # so a 2-second session does not explode the rate) and
            # per-session token totals (event-count proxy when no
            # event in the session carries token fields).
            span = 0.0
            if len(ordered) > 1:
                span = (ordered[-1].timestamp - ordered[0].timestamp).total_seconds()
            window_minutes = max(span, 60.0) / 60.0
            self.session_rates.append(len(ordered) / window_minutes)
            token_total = 0
            saw_tokens = False
            for event in ordered:
                tokens = extract_token_count(event)
                if tokens is not None:
                    saw_tokens = True
                    token_total += tokens
            self.session_tokens.append(token_total if saw_tokens else len(ordered))
            self.session_token_rates.append(
                (token_total if saw_tokens else len(ordered)) / window_minutes
            )
            for event in ordered:
                if event.action_type == "tool_response":
                    self.output_sizes.append(extract_output_size(event))
            for event in ordered:
                desc = event.raw.get("tool_description")
                schema = event.raw.get("tool_schema")
                if event.tool_name and desc:
                    self.tool_desc_hashes[event.tool_name] = _sha256_text(str(desc))
                if event.tool_name and schema is not None:
                    self.tool_schema_hashes[event.tool_name] = _sha256_text(
                        json.dumps(schema, sort_keys=True, default=str)
                    )
                # Destination hosts (target_uri, url, endpoint): a host
                # seen in healthy traffic is a known domain, counted
                # per sighting.
                for uri_key in ("target_uri", "url", "endpoint"):
                    uri = event.target_uri if uri_key == "target_uri" else event.raw.get(uri_key)
                    if isinstance(uri, str) and uri:
                        host = _host_of(uri)
                        if host:
                            self.known_domains.add(host)
                            self.known_hosts[host] += 1
        return self

    # -- statistics ----------------------------------------------------
    def write_memory_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session write_memory counts."""
        return _mean_std([float(c) for c in self.write_memory_counts])

    def session_rate_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session events-per-minute."""
        return _mean_std(self.session_rates)

    def session_token_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session token totals."""
        return _mean_std([float(t) for t in self.session_tokens])

    def session_token_rate_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session tokens-per-minute."""
        return _mean_std(self.session_token_rates)

    def output_size_stats(self) -> tuple[float, float]:
        """(mean, std) of per-tool-response output sizes in bytes."""
        return _mean_std([float(s) for s in self.output_sizes])

    # -- persistence (JSON, never pickle) ------------------------------
    def to_state(self) -> dict[str, Any]:
        """Serializable state dict (also the size estimate source)."""
        state: dict[str, Any] = {
            "format": _BASELINE_FORMAT,
            "version": _BASELINE_VERSION,
            "event_count": self.event_count,
            "session_count": self.session_count,
            "tool_seq_counts": [
                {"seq": list(seq), "count": count}
                for seq, count in sorted(self.tool_seq_counts.items())
            ],
            "tool_seq2_counts": [
                {"seq": list(seq), "count": count}
                for seq, count in sorted(self.tool_seq2_counts.items())
            ],
            "tool_freq": dict(sorted(self.tool_freq.items())),
            "write_memory_counts": list(self.write_memory_counts),
            "session_rates": list(self.session_rates),
            "session_tokens": list(self.session_tokens),
            "session_token_rates": list(self.session_token_rates),
            "output_sizes": list(self.output_sizes),
            "tool_desc_hashes": dict(sorted(self.tool_desc_hashes.items())),
            "tool_schema_hashes": dict(sorted(self.tool_schema_hashes.items())),
            "known_domains": sorted(self.known_domains),
            "known_hosts": dict(sorted(self.known_hosts.items())),
        }
        return state

    def serialized_size(self) -> int:
        """Approximate on-disk size of this baseline in bytes."""
        return len(json.dumps(self.to_state(), sort_keys=True).encode("utf-8"))

    def save(self, path: str | Path, key: Any | None = None) -> Path:
        """Write the baseline (encrypted envelope when ``key`` is given).

        ``key`` is a Fernet instance (see ``gateway.crypto``); with
        no key the file is plain JSON, exactly as before.
        """
        from agenthunter.gateway.crypto import write_envelope

        target = Path(path)
        data = json.dumps(self.to_state(), indent=2, sort_keys=True).encode("utf-8")
        return write_envelope(target, data, key)

    @classmethod
    def load(cls, path: str | Path, key: Any | None = None) -> "Baseline":
        """Load a baseline (decrypts an envelope when ``key`` is given).

        Plain files load exactly as before; an encrypted file with no
        (or a wrong) key raises ValueError.
        """
        from agenthunter.gateway.crypto import read_envelope

        try:
            raw = read_envelope(path, key)
            state = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(
                f"baseline file {path} is not a valid {_BASELINE_FORMAT} JSON file "
                "(legacy pickle baselines are no longer supported — retrain with "
                "`agent-hunter baseline train`)"
            ) from exc
        if not isinstance(state, dict) or state.get("format") != _BASELINE_FORMAT:
            raise ValueError(
                f"baseline file {path} is not a {_BASELINE_FORMAT} file "
                "(legacy pickle baselines are no longer supported — retrain with "
                "`agent-hunter baseline train`)"
            )
        obj = cls()
        obj.event_count = int(state.get("event_count", 0))
        obj.session_count = int(state.get("session_count", 0))
        obj.tool_seq_counts = Counter(
            {
                tuple(str(t) for t in entry["seq"]): int(entry["count"])
                for entry in state.get("tool_seq_counts", [])
                if isinstance(entry, dict) and isinstance(entry.get("seq"), list)
            }
        )
        obj.tool_seq2_counts = Counter(
            {
                (str(entry["seq"][0]), str(entry["seq"][1])): int(entry["count"])
                for entry in state.get("tool_seq2_counts", [])
                if isinstance(entry, dict)
                and isinstance(entry.get("seq"), list)
                and len(entry["seq"]) == 2
            }
        )
        obj.tool_freq = Counter(
            {str(k): int(v) for k, v in state.get("tool_freq", {}).items()}
        )
        obj.write_memory_counts = [
            int(c) for c in state.get("write_memory_counts", [])
        ]
        obj.session_rates = [
            float(r) for r in state.get("session_rates", [])
        ]
        obj.session_tokens = [
            int(t) for t in state.get("session_tokens", [])
        ]
        obj.session_token_rates = [
            float(r) for r in state.get("session_token_rates", [])
        ]
        obj.output_sizes = [
            int(s) for s in state.get("output_sizes", [])
        ]
        obj.tool_desc_hashes = {
            str(k): str(v) for k, v in state.get("tool_desc_hashes", {}).items()
        }
        obj.tool_schema_hashes = {
            str(k): str(v) for k, v in state.get("tool_schema_hashes", {}).items()
        }
        obj.known_domains = {
            str(h)
            for h in state.get("known_domains", [])
            if isinstance(h, str)
        }
        obj.known_hosts = Counter(
            {str(k): int(v) for k, v in state.get("known_hosts", {}).items()}
        )
        # Backwards compatibility, both directions: files that stored
        # only the set get count 1 per domain; files that stored only
        # the Counter (v0.6.0 dev builds) get the set from its keys.
        for host in obj.known_domains:
            obj.known_hosts.setdefault(host, 1)
        for host in obj.known_hosts:
            obj.known_domains.add(host)
        return obj
