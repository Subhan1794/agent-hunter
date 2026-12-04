"""Live enforcement — real-time blocking decisions (v0.4.0).

An admin opts in with ``enforcement.enabled: true`` in the YAML
config (default is FALSE — alert-only, exactly as before). When
enabled, any session that raised an alert whose severity is listed
in ``enforcement.block_on`` (default ``["critical", "high"]``) is a
blocked session: the MCP proxy must refuse its further tool calls
instead of executing them.

This module is pure logic — no I/O, no network — so the pipeline,
the MCP proxy adapter and the CLI all share one decision. It never
blocks when enforcement is disabled, and it never raises: a missing
or malformed config section degrades to "do not block".
"""

from __future__ import annotations

from typing import Any

from agenthunter.models.alerts import Alert

DEFAULT_BLOCK_ON: tuple[str, ...] = ("critical", "high")


def enforcement_enabled(config: dict[str, Any] | None) -> bool:
    """True only when the admin explicitly opted in."""
    if not isinstance(config, dict):
        return False
    section = config.get("enforcement")
    if not isinstance(section, dict):
        return False
    return section.get("enabled") is True


def block_severities(config: dict[str, Any] | None) -> set[str]:
    """Severities that block, lower-cased (defaults critical + high)."""
    if not isinstance(config, dict):
        return set(DEFAULT_BLOCK_ON)
    section = config.get("enforcement")
    if not isinstance(section, dict):
        return set(DEFAULT_BLOCK_ON)
    raw = section.get("block_on")
    if not isinstance(raw, list) or not raw:
        return set(DEFAULT_BLOCK_ON)
    severities = {str(s).lower() for s in raw if isinstance(s, str)}
    return severities or set(DEFAULT_BLOCK_ON)


def decide_block(alerts: list[Alert], config: dict[str, Any] | None) -> bool:
    """True when enforcement is on and any alert is blocking severity."""
    if not enforcement_enabled(config):
        return False
    wanted = block_severities(config)
    return any(alert.severity.lower() in wanted for alert in alerts)


def blocked_sessions(
    alerts: list[Alert], config: dict[str, Any] | None
) -> set[str]:
    """Sessions that must be blocked (empty when enforcement is off)."""
    if not enforcement_enabled(config):
        return set()
    wanted = block_severities(config)
    return {
        alert.session_id for alert in alerts if alert.severity.lower() in wanted
    }


def block_error(session_id: str, alerts: list[Alert]) -> dict[str, Any]:
    """JSON-RPC error payload the proxy returns for a blocked call.

    Mirrors the MCP error shape (``code`` -32000 = server error) so a
    proxy can return it verbatim instead of executing the tool call.
    """
    detectors = sorted({a.detector for a in alerts if a.session_id == session_id})
    severities = sorted({a.severity for a in alerts if a.session_id == session_id})
    detail = ", ".join(detectors) if detectors else "policy"
    return {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": -32000,
            "message": (
                f"Blocked by agent-hunter enforcement policy: session "
                f"{session_id} raised {detail} "
                f"({', '.join(severities)}) — tool call refused"
            ),
        },
    }
