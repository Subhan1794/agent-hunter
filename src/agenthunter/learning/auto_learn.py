"""Auto self-training — the baseline learns from clean traffic (v0.6.0).

After a gateway session completes with ZERO alerts, its events are
folded into the baseline automatically (the same incremental
``Baseline.update`` math as ``baseline train --update``). Sessions
with ANY alert are never learned — learning from an attack would
poison the mind it is supposed to protect.

Safety caps: at most ``max_events_per_session`` events are learned
per session, and the baseline file is capped at ~5 MB — when it
would grow past the cap, the least-seen n-grams and the oldest
per-session stats are dropped first. Writes are atomic (temp file
+ rename) and the previous file is kept as ``model.json.bak``.

Every auto-learn is logged to ``learning.jsonl``: timestamp,
session id, events learned, new tools/sequences seen, and threshold
changes (adaptive budget before/after).
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agenthunter.engine.baseline import Baseline
from agenthunter.engine.budget import adaptive_budget_max_tokens
from agenthunter.models.events import AgentEvent

DEFAULT_MAX_EVENTS_PER_SESSION = 200
DEFAULT_MAX_BASELINE_BYTES = 5 * 1024 * 1024


def _new_tools_and_sequences(
    before: Baseline, events: list[AgentEvent]
) -> tuple[list[str], list[list[str]]]:
    """Tools / 3-grams in ``events`` the baseline had never seen."""
    tools: list[str] = []
    seen_tools: set[str] = set()
    for event in events:
        if event.tool_name and event.tool_name not in seen_tools:
            seen_tools.add(event.tool_name)
            if event.tool_name not in before.tool_freq:
                tools.append(event.tool_name)
    ordered = sorted(events, key=lambda e: e.timestamp)
    names = [e.tool_name for e in ordered if e.tool_name and e.action_type == "tool_call"]
    sequences: list[list[str]] = []
    seen_seqs: set[tuple[str, ...]] = set()
    for i in range(len(names) - 2):
        seq = tuple(names[i : i + 3])
        if seq in seen_seqs:
            continue
        seen_seqs.add(seq)
        if before.tool_seq_counts.get(seq, 0) == 0:
            sequences.append(list(seq))
    return tools, sequences


def _prune_to_size(baseline: Baseline, max_bytes: int) -> list[str]:
    """Shrink the baseline until it fits ``max_bytes`` (best effort).

    Drops the least-seen 3-grams first, then 2-grams, then the
    oldest per-session stats (front of the lists), then the
    least-seen known hosts. Returns a list of what was dropped.
    """
    dropped: list[str] = []
    guard = 0
    while baseline.serialized_size() > max_bytes and guard < 10_000:
        guard += 1
        if baseline.tool_seq_counts:
            seq, _ = min(baseline.tool_seq_counts.items(), key=lambda kv: kv[1])
            del baseline.tool_seq_counts[seq]
            dropped.append("3gram:" + "→".join(seq))
            continue
        if baseline.tool_seq2_counts:
            seq, _ = min(baseline.tool_seq2_counts.items(), key=lambda kv: kv[1])
            del baseline.tool_seq2_counts[seq]
            dropped.append("2gram:" + "→".join(seq))
            continue
        if baseline.session_rates:
            baseline.session_rates.pop(0)
            baseline.session_tokens.pop(0)
            baseline.session_token_rates.pop(0)
            dropped.append("session-stats:oldest")
            continue
        if baseline.output_sizes:
            baseline.output_sizes.pop(0)
            dropped.append("output-size:oldest")
            continue
        if baseline.write_memory_counts:
            baseline.write_memory_counts.pop(0)
            dropped.append("write-memory:oldest")
            continue
        if baseline.known_hosts:
            host, _ = min(baseline.known_hosts.items(), key=lambda kv: kv[1])
            del baseline.known_hosts[host]
            dropped.append("host:" + host)
            continue
        break
    return dropped


def auto_learn(
    baseline_path: str | Path,
    events: list[AgentEvent],
    *,
    session_id: str,
    key: Any | None = None,
    max_events_per_session: int = DEFAULT_MAX_EVENTS_PER_SESSION,
    max_baseline_bytes: int = DEFAULT_MAX_BASELINE_BYTES,
    learning_log: str | Path | None = None,
) -> dict[str, Any]:
    """Fold clean ``events`` into the baseline at ``baseline_path``.

    Loads (or creates) the baseline, learns at most
    ``max_events_per_session`` events, prunes to ``max_baseline_bytes``,
    saves atomically (previous file kept as ``.bak``), and appends a
    record to ``learning_log`` when given. Returns the log record.
    """
    target = Path(baseline_path)
    if target.exists():
        baseline = Baseline.load(target, key=key)
    else:
        baseline = Baseline()
    budget_before = adaptive_budget_max_tokens(baseline)
    learnable = list(events)[:max_events_per_session]
    new_tools, new_sequences = _new_tools_and_sequences(baseline, learnable)
    baseline.update(learnable)
    dropped = _prune_to_size(baseline, max_baseline_bytes)
    # Atomic save (temp file + rename inside Baseline.save); keep the
    # previous file as .bak first.
    if target.exists():
        shutil.copy2(target, target.with_name(target.name + ".bak"))
    baseline.save(target, key=key)
    budget_after = adaptive_budget_max_tokens(baseline)
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "events_learned": len(learnable),
        "events_offered": len(events),
        "new_tools": new_tools,
        "new_sequences": new_sequences,
        "dropped": dropped,
        "baseline_events": baseline.event_count,
        "baseline_sessions": baseline.session_count,
        "adaptive_budget_before": budget_before,
        "adaptive_budget_after": budget_after,
    }
    if learning_log is not None:
        log_path = Path(learning_log)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def read_learning_log(path: str | Path) -> list[dict[str, Any]]:
    """Learning-log records (newest last); [] when the log is missing."""
    target = Path(path)
    if not target.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records
