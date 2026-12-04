"""Minimal 5-field cron matching for AgentHunterScan schedules.

Only what the operator needs: standard cron fields
``minute hour day-of-month month day-of-week`` with ``*``, lists
(``1,15``), ranges (``9-17``), steps (``*/15``, ``0-30/10``) and
names for months/weekdays (``jan``, ``mon``). The day-of-month /
day-of-week rule follows cron semantics: when both fields are
restricted (not ``*``), a day matches if EITHER matches; when one is
``*``, only the other decides.

No external dependency; seconds are not supported (a scan re-run
granularity of one minute is enough for a threat hunt).
"""

from __future__ import annotations

from datetime import datetime, timedelta

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_WEEKDAYS = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}


def _parse_value(token: str, names: dict[str, int]) -> int:
    token = token.strip().lower()
    if token in names:
        return names[token]
    return int(token)


def _parse_field(field: str, lo: int, hi: int, names: dict[str, int]) -> set[int]:
    """Parse one cron field into the set of matching values."""
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty cron field part in {field!r}")
        step = 1
        if "/" in part:
            part, step_text = part.split("/", 1)
            step = int(step_text)
            if step <= 0:
                raise ValueError(f"cron step must be > 0 in {field!r}")
        if part in ("*", ""):
            start, end = lo, hi
        elif "-" in part:
            start_text, end_text = part.split("-", 1)
            start = _parse_value(start_text, names)
            end = _parse_value(end_text, names)
        else:
            start = end = _parse_value(part, names)
        if start < lo or end > hi or start > end:
            raise ValueError(f"cron value out of range in {field!r}")
        values.update(range(start, end + 1, step))
    return values


def parse_cron(expr: str) -> tuple[set[int], set[int], set[int], set[int], set[int]]:
    """Parse a 5-field cron expression; raises ValueError if invalid."""
    fields = expr.split()
    if len(fields) != 5:
        raise ValueError(
            f"cron expression must have 5 fields, got {len(fields)}: {expr!r}"
        )
    minute, hour, dom, month, dow = fields
    minutes = _parse_field(minute, 0, 59, {})
    hours = _parse_field(hour, 0, 23, {})
    doms = _parse_field(dom, 1, 31, {})
    months = _parse_field(month, 1, 12, _MONTHS)
    # Cron weekdays are 0-7 with both 0 and 7 meaning Sunday.
    dows = _parse_field(dow, 0, 7, _WEEKDAYS)
    dows = {0 if d == 7 else d for d in dows}
    return minutes, hours, doms, months, dows


def cron_matches(expr: str, when: datetime) -> bool:
    """True when ``when`` (any tz; compared in its own fields) matches."""
    minutes, hours, doms, months, dows = parse_cron(expr)
    if when.minute not in minutes or when.hour not in hours:
        return False
    if when.month not in months:
        return False
    # Cron DOM/DOW rule: both restricted -> either matches.
    dom_star = doms == set(range(1, 32))
    dow_star = dows == set(range(0, 7))
    dom_match = when.day in doms
    # Python weekday(): Mon=0..Sun=6; cron: Sun=0..Sat=6.
    cron_dow = (when.weekday() + 1) % 7
    dow_match = cron_dow in dows
    if dom_star and dow_star:
        day_match = True
    elif dom_star:
        day_match = dow_match
    elif dow_star:
        day_match = dom_match
    else:
        day_match = dom_match or dow_match
    return day_match


def cron_due(expr: str, last_run: datetime | None, now: datetime) -> bool:
    """True when the cron fired at least once after ``last_run``.

    ``last_run`` None means the schedule never ran — due. The walk is
    minute-by-minute and capped at 48 hours so a stale lastRun cannot
    spin the loop (a scan that far behind is due on the first step
    anyway).
    """
    if last_run is None:
        return True
    if now <= last_run:
        return False
    start = last_run.replace(second=0, microsecond=0) + timedelta(minutes=1)
    end = now.replace(second=0, microsecond=0)
    steps = 0
    cursor = start
    while cursor <= end and steps <= 2880:
        if cron_matches(expr, cursor):
            return True
        cursor += timedelta(minutes=1)
        steps += 1
    return steps > 2880  # stale by >48h: treat as due, don't starve it
