"""Session trace files (v0.6.0).

One file per gateway session: ``<session-id>.jsonl`` under the
traces directory, holding the trace events for that session (see
``gateway.trace_events``). Files are encrypted with the data key
(Fernet envelope) when the gateway is unlocked, plaintext JSONL
otherwise — the panel decrypts them for display with the same key.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agenthunter.gateway.crypto import read_envelope, write_envelope


def write_trace_file(
    path: str | Path, events: list[dict[str, Any]], fernet: Any | None
) -> Path:
    """Write one session's events (encrypted envelope when unlocked)."""
    payload = "".join(json.dumps(event, default=str) + "\n" for event in events)
    return write_envelope(path, payload.encode("utf-8"), fernet)


def read_trace_lines(path: str | Path, fernet: Any | None) -> list[dict[str, Any]]:
    """Read one session's trace events (decrypts when needed)."""
    raw = read_envelope(path, fernet)
    events: list[dict[str, Any]] = []
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def list_trace_files(traces_dir: str | Path) -> list[Path]:
    """Session trace files, newest first."""
    target = Path(traces_dir)
    if not target.exists():
        return []
    files = [p for p in target.glob("*.jsonl") if p.is_file()]
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)
