"""MITRE ATLAS + OWASP ASI mapping.

Sheet 5 — exact mapping table. ``map_anomaly`` returns the (ATLAS, ASI)
pair (Sheet 3 contract); ``map_sequence`` also returns the severity.
"""

from __future__ import annotations

ATLAS_MAP: dict[tuple[str, str], tuple[str, str]] = {
    ("read_file", "http_post"): ("AML.T0086", "ASI02"),
    ("search_kb", "send_email"): ("AML.T0051", "ASI01"),
    ("tool_describe", "tool_describe"): ("AML.T0099", "ASI02"),
}

# Full Sheet 5 table: (detector, signature) -> (ATLAS, ASI, severity).
SEVERITY_MAP: dict[str, str] = {
    "AML.T0086": "critical",  # Exfiltration via AI Agent Tool Invocation
    "AML.T0051": "high",  # Goal Hijack
    "AML.T0099": "high",  # MCP Rug Pull
    "AML.T0080": "high",  # Memory Poisoning
    "AML.T0019": "medium",  # Resource Exhaustion / plan drift
    "AML.T0000": "medium",  # Anomalous Behavior (unseen sequence)
}

ATLAS_DESCRIPTIONS: dict[str, str] = {
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0051": "Goal Hijack",
    "AML.T0099": "MCP Rug Pull",
    "AML.T0080": "Memory Poisoning",
    "AML.T0019": "Resource Exhaustion",
    "AML.T0000": "Anomalous Behavior",
}


def map_anomaly(seq: tuple[str, ...]) -> tuple[str, str]:
    """Map a tool sequence to (ATLAS technique, OWASP ASI category).

    Sheet 3 contract — default is ("AML.T0000", "ASI00") for unknown pairs.
    """
    if len(seq) >= 2:
        pair = (seq[0], seq[1])
        if pair in ATLAS_MAP:
            return ATLAS_MAP[pair]
        # Exfiltration pattern: any read followed by an external post.
        if seq[0] == "read_file" and "http_post" in seq:
            return ("AML.T0086", "ASI02")
        if seq[0] == "search_kb" and "send_email" in seq:
            return ("AML.T0051", "ASI01")
    return ("AML.T0000", "ASI00")


def map_sequence(seq: tuple[str, ...]) -> tuple[str, str, str]:
    """Map a tool sequence to (ATLAS technique, OWASP ASI, severity)."""
    atlas, asi = map_anomaly(seq)
    return atlas, asi, SEVERITY_MAP.get(atlas, "medium")
