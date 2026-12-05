"""Token budget guard (v0.4.0).

Tracks tokens per session and raises one Critical alert per session
that exceeds ``budget.max_tokens_per_session`` (default 100_000;
0 disables the guard). Token counts come from the events' raw token
fields when present (``total_tokens`` / ``tokens`` / prompt +
completion — see ``extract_token_count``); otherwise the count is
estimated at ~4 characters = 1 token from the event's tool params
and tool output text, so a session that burns tokens through huge
payloads is still caught. When enforcement is enabled, a budget
alert is Critical, so the session is also blocked automatically
(see ``engine.enforcement``).
"""

from __future__ import annotations

import json
from typing import Any

from agenthunter.engine.baseline import Baseline, extract_output_size, extract_token_count
from agenthunter.models.alerts import Alert
from agenthunter.models.events import AgentEvent

CHARS_PER_TOKEN = 4

# Adaptive budget factor (v0.6.0): with no explicit budget, the
# per-session token budget defaults to this multiple of the largest
# healthy session total the baseline ever saw.
ADAPTIVE_BUDGET_FACTOR = 1.5


def adaptive_budget_max_tokens(baseline: Baseline | None) -> int | None:
    """1.5x the largest healthy session token total, or None.

    None when the baseline has no session-token data (nothing to
    adapt from) — the caller falls back to the configured default.
    """
    if baseline is None or not baseline.session_tokens:
        return None
    return max(1, int(ADAPTIVE_BUDGET_FACTOR * max(baseline.session_tokens)))


def effective_budget_max_tokens(
    config: dict[str, Any] | None,
    baseline: Baseline | None,
    *,
    adaptive: bool = False,
) -> int:
    """Per-session token budget actually in force.

    An explicitly configured budget always wins. With ``adaptive``
    and the configured value still at the built-in default
    (100_000 — i.e. the user never set one), the budget comes from
    the baseline instead (``adaptive_budget_max_tokens``); without
    baseline data the default applies. A user who deliberately sets
    exactly 100_000 gets the adaptive value instead — set any other
    number to pin the budget. 0 disables the guard, as before.
    """
    configured = budget_max_tokens(config)
    if configured == 0:
        return 0
    if not adaptive:
        return configured
    # Adaptive only replaces the default — a user-set budget is explicit.
    if configured != 100_000:
        return configured
    adapted = adaptive_budget_max_tokens(baseline)
    return adapted if adapted is not None else configured


def estimate_tokens(event: AgentEvent) -> int:
    """Token count for one event: real count, else a ~4-chars estimate."""
    counted = extract_token_count(event)
    if counted is not None:
        return counted
    chars = 0
    for key in ("tool_params", "params", "input", "arguments"):
        value = event.raw.get(key)
        if value is not None:
            chars += len(json.dumps(value, default=str))
    chars += extract_output_size(event)
    return chars // CHARS_PER_TOKEN


def session_token_totals(events: list[AgentEvent]) -> dict[str, int]:
    """Total tokens per session, in first-seen session order."""
    totals: dict[str, int] = {}
    for event in events:
        totals[event.session_id] = totals.get(event.session_id, 0) + estimate_tokens(
            event
        )
    return totals


def budget_alerts(events: list[AgentEvent], max_tokens: int) -> list[Alert]:
    """One Critical alert per session over ``max_tokens`` (none if off)."""
    if max_tokens <= 0 or not events:
        return []
    totals = session_token_totals(events)
    by_session: dict[str, list[AgentEvent]] = {}
    for event in events:
        by_session.setdefault(event.session_id, []).append(event)
    alerts: list[Alert] = []
    for session_id, total in totals.items():
        if total <= max_tokens:
            continue
        alerts.append(
            Alert(
                session_id=session_id,
                severity="critical",
                detector="budget_guard",
                atlas_technique="AML.T0086",
                owasp_asi="ASI02",
                score=5.0,
                evidence=by_session[session_id][:5],
                message=(
                    f"Token budget exceeded in session {session_id}: "
                    f"{total} tokens (budget {max_tokens}) — "
                    f"further calls should be blocked"
                ),
            )
        )
    return alerts


def budget_max_tokens(config: dict[str, Any] | None) -> int:
    """Configured per-session token budget (0 = disabled)."""
    if not isinstance(config, dict):
        return 100_000
    section = config.get("budget")
    if not isinstance(section, dict):
        return 100_000
    value = section.get("max_tokens_per_session")
    if isinstance(value, int) and value >= 0:
        return value
    return 100_000
