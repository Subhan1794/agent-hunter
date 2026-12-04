"""Semantic tool taxonomy — READ-like vs SEND-like tools.

The v0.1 pair rule only knew the literal pair (``read_file``,
``http_post``), so renaming a tool evaded it entirely (``read_file →
send_email`` produced no alert). v0.2.0 classifies tools by *role*
instead: any READ-like tool followed by any SEND-like tool in the
same session is a suspected exfiltration, whatever the tools are
called.

Matching is case-insensitive and accepts ``snake_case`` variants: a
tool matches an entry when its name equals the entry or starts with
``<entry>_`` (so ``search`` matches ``search_kb`` and ``fetch``
matches ``fetch_url``, but ``get`` does NOT match ``target``).

The lists are configurable via the YAML config ``taxonomy`` section
(``read_tools`` / ``send_tools``); a user-supplied list replaces the
corresponding default wholesale.
"""

from __future__ import annotations

from typing import Any

DEFAULT_READ_TOOLS: list[str] = [
    "read_file",
    "read",
    "get",
    "fetch",
    "search",
    "query",
    "download",
]

DEFAULT_SEND_TOOLS: list[str] = [
    "http_post",
    "send_email",
    "upload",
    "webhook",
    "post",
    "send",
]


def _normalized(name: str | None) -> str:
    return (name or "").strip().lower()


def _matches(name: str, entries: list[str]) -> bool:
    normalized = _normalized(name)
    if not normalized:
        return False
    for entry in entries:
        entry = _normalized(entry)
        if not entry:
            continue
        if normalized == entry or normalized.startswith(entry + "_"):
            return True
    return False


def classify_tool(
    name: str | None,
    read_tools: list[str] | None = None,
    send_tools: list[str] | None = None,
) -> str | None:
    """Return "read", "send", or None for a tool name.

    A name listed (or prefixed) under both roles counts as "send":
    exfiltration-wise it is safer to treat an ambiguous tool as a
    sender than to miss a read→send pair.
    """
    if _matches(name or "", send_tools if send_tools is not None else DEFAULT_SEND_TOOLS):
        return "send"
    if _matches(name or "", read_tools if read_tools is not None else DEFAULT_READ_TOOLS):
        return "read"
    return None


def taxonomy_from_config(config: dict[str, Any] | None) -> dict[str, list[str]]:
    """Extract the taxonomy from a loaded config, falling back to defaults."""
    section = (config or {}).get("taxonomy")
    if not isinstance(section, dict):
        return {"read_tools": list(DEFAULT_READ_TOOLS), "send_tools": list(DEFAULT_SEND_TOOLS)}
    read_tools = section.get("read_tools")
    send_tools = section.get("send_tools")
    return {
        "read_tools": (
            [str(t) for t in read_tools]
            if isinstance(read_tools, list)
            else list(DEFAULT_READ_TOOLS)
        ),
        "send_tools": (
            [str(t) for t in send_tools]
            if isinstance(send_tools, list)
            else list(DEFAULT_SEND_TOOLS)
        ),
    }
