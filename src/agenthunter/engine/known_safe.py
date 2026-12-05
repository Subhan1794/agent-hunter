"""Known-safe checks — the baseline as the mind that filters itself.

A tool sequence (or a destination host) that healthy traffic
already does often is *known safe*: it must not fire an alert just
because a detector's rule matches its shape. Detectors consult
these helpers and mark the resulting alert
``baseline_suppressed=True`` instead of dropping it silently — the
pipeline keeps suppressed alerts out of normal output but visible
in verbose/debug runs.
"""

from __future__ import annotations

from agenthunter.engine.baseline import Baseline

# A sequence seen at least this often in healthy traffic is known
# safe — a single sighting could be a fluke or a past incident, but
# five is a habit.
KNOWN_SAFE_MIN_COUNT = 5


def is_known_safe_sequence(
    baseline: Baseline | None,
    tools: tuple[str, ...],
    min_count: int = KNOWN_SAFE_MIN_COUNT,
) -> bool:
    """True when ``tools`` is a habit in the baseline.

    2-tool sequences check the 2-gram counts, 3-tool sequences the
    3-gram counts; longer sequences are known safe only when every
    contained 3-gram is. Without a baseline nothing is known safe.
    """
    if baseline is None or not tools:
        return False
    if len(tools) == 2:
        return baseline.tool_seq2_counts.get((tools[0], tools[1]), 0) >= min_count
    if len(tools) == 3:
        return baseline.tool_seq_counts.get(tools, 0) >= min_count
    if len(tools) < 2:
        return False
    return all(
        baseline.tool_seq_counts.get(tuple(tools[i : i + 3]), 0) >= min_count
        for i in range(len(tools) - 2)
    )


def is_known_domain(baseline: Baseline | None, host: str | None) -> bool:
    """True when ``host`` is a known domain in the baseline.

    Any occurrence counts: a host the agent legitimately talks to is
    not an "unknown domain", whatever the payload size.
    """
    if baseline is None or not host:
        return False
    return host.lower() in baseline.known_domains


def is_known_host(baseline: Baseline | None, host: str | None) -> bool:
    """Alias for ``is_known_domain`` (older name, same meaning)."""
    return is_known_domain(baseline, host)
