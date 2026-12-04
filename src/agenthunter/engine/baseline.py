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
        self.tool_desc_hashes: dict[str, str] = {}
        self.tool_schema_hashes: dict[str, str] = {}

    # -- training ------------------------------------------------------
    def train(self, events: list[AgentEvent]) -> "Baseline":
        sessions: dict[str, list[AgentEvent]] = defaultdict(list)
        for event in events:
            sessions[event.session_id].append(event)
        self.event_count = len(events)
        self.session_count = len(sessions)
        for session_events in sessions.values():
            ordered = sorted(session_events, key=lambda e: e.timestamp)
            tools = [e.tool_name for e in ordered if e.tool_name and e.action_type == "tool_call"]
            self.tool_freq.update(tools)
            for i in range(len(tools) - NGRAM + 1):
                self.tool_seq_counts[tuple(tools[i : i + NGRAM])] += 1
            for i in range(len(tools) - 1):
                self.tool_seq2_counts[(tools[i], tools[i + 1])] += 1
            self.write_memory_counts.append(sum(1 for t in tools if t == "write_memory"))
            for event in ordered:
                desc = event.raw.get("tool_description")
                schema = event.raw.get("tool_schema")
                if event.tool_name and desc:
                    self.tool_desc_hashes[event.tool_name] = _sha256_text(str(desc))
                if event.tool_name and schema is not None:
                    self.tool_schema_hashes[event.tool_name] = _sha256_text(
                        json.dumps(schema, sort_keys=True, default=str)
                    )
        return self

    # -- statistics ----------------------------------------------------
    def write_memory_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session write_memory counts."""
        counts = self.write_memory_counts
        if not counts:
            return 0.0, 0.0
        mean = sum(counts) / len(counts)
        var = sum((c - mean) ** 2 for c in counts) / len(counts)
        return mean, math.sqrt(var)

    # -- persistence (JSON, never pickle) ------------------------------
    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        state = {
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
            "tool_desc_hashes": dict(sorted(self.tool_desc_hashes.items())),
            "tool_schema_hashes": dict(sorted(self.tool_schema_hashes.items())),
        }
        target.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path) -> "Baseline":
        try:
            state = json.loads(Path(path).read_text(encoding="utf-8"))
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
        obj.tool_desc_hashes = {
            str(k): str(v) for k, v in state.get("tool_desc_hashes", {}).items()
        }
        obj.tool_schema_hashes = {
            str(k): str(v) for k, v in state.get("tool_schema_hashes", {}).items()
        }
        return obj
