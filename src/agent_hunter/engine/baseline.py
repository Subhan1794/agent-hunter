"""Behavioral baseline (UEBA model).

Sheet 3 — the baseline is a Counter of 3-grams of tool names plus a
Counter of tool frequencies, learned from healthy telemetry. It also
records per-session ``write_memory`` counts (mean/std for the memory
poisoning detector) and tool description/schema hashes (rug-pull
detector). An optional scikit-learn IsolationForest over per-window
feature vectors is fitted when enough windows exist; it is a secondary
signal and never required for the deterministic 3-gram path.
"""

from __future__ import annotations

import hashlib
import json
import math
import pickle
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from agent_hunter.models.events import AgentEvent

NGRAM = 3


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _feature_vector(
    tools: list[str], tool_index: dict[str, int], n_tools: int
) -> list[float]:
    """Per-window feature vector: tool counts + window shape features."""
    vec = [0.0] * (n_tools + 3)
    for tool in tools:
        if tool in tool_index:
            vec[tool_index[tool]] += 1.0
    vec[n_tools] = float(len(tools))
    vec[n_tools + 1] = float(len(set(tools)))
    vec[n_tools + 2] = float(sum(1 for t in tools if t in ("http_post", "http_get", "send_email")))
    return vec


class Baseline:
    """Learned model of healthy agent behavior."""

    def __init__(self) -> None:
        self.tool_seq_counts: Counter[tuple[str, ...]] = Counter()
        self.tool_freq: Counter[str] = Counter()
        self.event_count: int = 0
        self.session_count: int = 0
        self.write_memory_counts: list[int] = []
        self.tool_desc_hashes: dict[str, str] = {}
        self.tool_schema_hashes: dict[str, str] = {}
        self._tool_index: dict[str, int] = {}
        self._iforest: Any = None

    # -- training ------------------------------------------------------
    def train(self, events: list[AgentEvent]) -> "Baseline":
        sessions: dict[str, list[AgentEvent]] = defaultdict(list)
        for event in events:
            sessions[event.session_id].append(event)
        self.event_count = len(events)
        self.session_count = len(sessions)
        windows: list[list[str]] = []
        for session_events in sessions.values():
            ordered = sorted(session_events, key=lambda e: e.timestamp)
            tools = [e.tool_name for e in ordered if e.tool_name and e.action_type == "tool_call"]
            self.tool_freq.update(tools)
            for i in range(len(tools) - NGRAM + 1):
                self.tool_seq_counts[tuple(tools[i : i + NGRAM])] += 1
            self.write_memory_counts.append(sum(1 for t in tools if t == "write_memory"))
            windows.append(tools)
            for event in ordered:
                desc = event.raw.get("tool_description")
                schema = event.raw.get("tool_schema")
                if event.tool_name and desc:
                    self.tool_desc_hashes[event.tool_name] = _sha256_text(str(desc))
                if event.tool_name and schema is not None:
                    self.tool_schema_hashes[event.tool_name] = _sha256_text(
                        json.dumps(schema, sort_keys=True, default=str)
                    )
        self._tool_index = {tool: i for i, tool in enumerate(sorted(self.tool_freq))}
        self._fit_iforest(windows)
        return self

    def _fit_iforest(self, windows: list[list[str]]) -> None:
        """Optional IsolationForest over per-window features (needs >= 10 windows)."""
        if len(windows) < 10:
            return
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]
        except ImportError:
            return
        n_tools = len(self._tool_index)
        vectors = [_feature_vector(w, self._tool_index, n_tools) for w in windows]
        model = IsolationForest(contamination=0.1, random_state=42)
        model.fit(vectors)
        self._iforest = model

    def iforest_score(self, tools: list[str]) -> float | None:
        """Anomaly score for a tool window, or None when no model exists."""
        if self._iforest is None or not self._tool_index:
            return None
        vec = [_feature_vector(tools, self._tool_index, len(self._tool_index))]
        return float(self._iforest.decision_function(vec)[0])

    # -- statistics ----------------------------------------------------
    def write_memory_stats(self) -> tuple[float, float]:
        """(mean, std) of per-session write_memory counts."""
        counts = self.write_memory_counts
        if not counts:
            return 0.0, 0.0
        mean = sum(counts) / len(counts)
        var = sum((c - mean) ** 2 for c in counts) / len(counts)
        return mean, math.sqrt(var)

    # -- persistence ---------------------------------------------------
    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        state = {k: v for k, v in self.__dict__.items() if not k.startswith("_iforest")}
        state["_iforest"] = self._iforest
        with target.open("wb") as fh:
            pickle.dump(state, fh)
        return target

    @classmethod
    def load(cls, path: str | Path) -> "Baseline":
        with Path(path).open("rb") as fh:
            state = pickle.load(fh)
        obj = cls()
        obj.__dict__.update(state)
        return obj
