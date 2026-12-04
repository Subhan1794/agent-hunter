"""v0.5.0 cron matcher tests (k8s_operator/controller/cron.py).

Covers the 5-field matcher the operator uses for Scan schedules:
wildcards, lists, ranges, steps, month/weekday names, the DOM/DOW
either-match rule, invalid expressions, and cron_due.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from k8s_operator.controller.cron import cron_due, cron_matches, parse_cron

# 2026-12-05 is a Saturday; 12-06 Sunday, 12-07 Monday, 12-08 Tuesday,
# 12-15 Tuesday. (Verified against the calendar, not assumed.)
SAT = datetime(2026, 12, 5, 0, 0)
SUN = datetime(2026, 12, 6, 0, 0)
MON = datetime(2026, 12, 7, 0, 0)
TUE_8 = datetime(2026, 12, 8, 0, 0)
TUE_15 = datetime(2026, 12, 15, 0, 0)


def test_parse_wildcard_covers_everything() -> None:
    minutes, hours, doms, months, dows = parse_cron("* * * * *")
    assert minutes == set(range(60))
    assert hours == set(range(24))
    assert doms == set(range(1, 32))
    assert months == set(range(1, 13))
    assert dows == set(range(7))


def test_parse_lists() -> None:
    _, _, doms, _, _ = parse_cron("0 9 1,15 * *")
    assert doms == {1, 15}
    _, _, _, _, dows = parse_cron("0 0 * * 0,3,6")
    assert dows == {0, 3, 6}


def test_parse_ranges() -> None:
    _, hours, _, _, _ = parse_cron("0 9-17 * * *")
    assert hours == set(range(9, 18))
    _, _, _, months, _ = parse_cron("0 0 * 3-5 *")
    assert months == {3, 4, 5}


def test_parse_steps() -> None:
    minutes, _, _, _, _ = parse_cron("*/15 * * * *")
    assert minutes == {0, 15, 30, 45}
    minutes, _, _, _, _ = parse_cron("0-30/10 * * * *")
    assert minutes == {0, 10, 20, 30}
    _, hours, _, _, _ = parse_cron("5 0-23/6 * * *")
    assert hours == {0, 6, 12, 18}
    _, _, _, _, dows = parse_cron("0 0 * * */2")
    assert dows == {0, 2, 4, 6}


def test_parse_month_names() -> None:
    _, _, _, months, _ = parse_cron("0 0 1 jan *")
    assert months == {1}
    _, _, _, months, _ = parse_cron("0 0 1 JAN *")
    assert months == {1}
    _, _, _, months, _ = parse_cron("0 0 1 jan-mar *")
    assert months == {1, 2, 3}
    _, _, _, months, _ = parse_cron("0 0 1 dec *")
    assert months == {12}


def test_parse_weekday_names_and_seven_is_sunday() -> None:
    _, _, _, _, dows = parse_cron("0 0 * * mon")
    assert dows == {1}
    _, _, _, _, dows = parse_cron("0 0 * * MON-FRI")
    assert dows == {1, 2, 3, 4, 5}
    _, _, _, _, dows = parse_cron("0 0 * * 7")
    assert dows == {0}
    _, _, _, _, dows = parse_cron("0 0 * * sun")
    assert dows == {0}
    _, _, _, _, dows = parse_cron("0 0 * * 0,7")
    assert dows == {0}


def test_matches_wildcard_and_exact_time() -> None:
    assert cron_matches("* * * * *", datetime(2026, 12, 5, 10, 30))
    assert cron_matches("30 10 * * *", datetime(2026, 12, 5, 10, 30))
    assert not cron_matches("30 10 * * *", datetime(2026, 12, 5, 10, 31))
    assert not cron_matches("30 10 * * *", datetime(2026, 12, 5, 11, 30))


def test_matches_weekday_numbers() -> None:
    assert cron_matches("0 0 * * 6", SAT)
    assert not cron_matches("0 0 * * 6", SUN)
    assert cron_matches("0 0 * * 0", SUN)
    assert not cron_matches("0 0 * * 0", SAT)
    assert cron_matches("0 0 * * 7", SUN)
    assert cron_matches("0 0 * * mon", MON)
    assert not cron_matches("0 0 * * mon", SAT)


def test_matches_month_names() -> None:
    assert cron_matches("0 0 1 jan *", datetime(2026, 1, 1, 0, 0))
    assert not cron_matches("0 0 1 jan *", datetime(2026, 2, 1, 0, 0))
    assert cron_matches("0 0 * dec *", datetime(2026, 12, 25, 0, 0))
    assert not cron_matches("0 0 * dec *", datetime(2026, 11, 25, 0, 0))


def test_dom_dow_either_match_when_both_restricted() -> None:
    # "0 0 15 * 1": the 15th OR a Monday.
    assert cron_matches("0 0 15 * 1", TUE_15)  # dom matches, dow does not
    assert cron_matches("0 0 15 * 1", MON)  # dow matches, dom does not
    assert not cron_matches("0 0 15 * 1", TUE_8)  # neither matches


def test_dom_dow_star_rule_when_one_is_star() -> None:
    # DOM restricted, DOW "*": only the day-of-month decides.
    assert cron_matches("0 0 15 * *", TUE_15)
    assert not cron_matches("0 0 15 * *", MON)
    # DOW restricted, DOM "*": only the weekday decides.
    assert cron_matches("0 0 * * 1", MON)
    assert not cron_matches("0 0 * * 1", TUE_15)


@pytest.mark.parametrize(
    "expr",
    [
        "0 0 * *",  # 4 fields
        "0 0 * * * *",  # 6 fields
        "60 * * * *",  # minute out of range
        "* 24 * * *",  # hour out of range
        "* * 0 * *",  # day-of-month out of range
        "* * 32 * *",  # day-of-month out of range
        "* * * 0 *",  # month out of range
        "* * * 13 *",  # month out of range
        "* * * * 8",  # day-of-week out of range
        "*/0 * * * *",  # step 0
        "5/0 * * * *",  # step 0
        "*/-1 * * * *",  # negative step
        "foo * * * *",  # not a number or name
        "1,,2 * * * *",  # empty list part
        "",  # no fields
        "   ",  # no fields
        "9-5 * * * *",  # reversed range
        "* * * * mon-0",  # reversed name range
        "* * * * 1-8",  # range past the weekday limit
    ],
)
def test_invalid_expressions_raise(expr: str) -> None:
    with pytest.raises(ValueError):
        parse_cron(expr)


def test_cron_due_never_ran_is_due() -> None:
    assert cron_due("* * * * *", None, datetime(2026, 12, 5, 10, 0))


def test_cron_due_now_not_after_last_run() -> None:
    now = datetime(2026, 12, 5, 10, 0)
    assert not cron_due("* * * * *", now, now)
    assert not cron_due("* * * * *", now + timedelta(hours=1), now)


def test_cron_due_every_minute_fired_since_last_run() -> None:
    now = datetime(2026, 12, 5, 10, 0)
    assert cron_due("* * * * *", now - timedelta(minutes=1), now)


def test_cron_due_midnight_fired_between_runs() -> None:
    assert cron_due(
        "0 0 * * *",
        datetime(2026, 12, 4, 23, 0),
        datetime(2026, 12, 5, 0, 30),
    )
    assert not cron_due(
        "0 0 * * *",
        datetime(2026, 12, 5, 0, 0),
        datetime(2026, 12, 5, 0, 30),
    )
    assert cron_due(
        "0 0 * * *",
        datetime(2026, 12, 5, 0, 0),
        datetime(2026, 12, 6, 0, 30),
    )


def test_cron_due_stale_schedule_is_due_not_starved() -> None:
    # Feb 29 at midnight never fires in the walked window, but a
    # lastRun more than 48h old is treated as due so the scan is not
    # starved forever.
    assert cron_due(
        "0 0 29 2 *",
        datetime(2026, 12, 1, 0, 0),
        datetime(2026, 12, 5, 0, 0),
    )
    assert not cron_due(
        "0 0 29 2 *",
        datetime(2026, 12, 5, 0, 0) - timedelta(hours=1),
        datetime(2026, 12, 5, 0, 0),
    )


def test_cron_due_ignores_seconds() -> None:
    # A run at 00:00:30 does not count as the 00:00 firing; the next
    # minute (00:01) is the first candidate after it.
    assert cron_due(
        "* * * * *",
        datetime(2026, 12, 5, 0, 0, 30),
        datetime(2026, 12, 5, 0, 1, 0),
    )


def test_cron_matches_uses_the_datetimes_own_fields() -> None:
    aware = datetime(2026, 12, 5, 10, 30, tzinfo=timezone.utc)
    assert cron_matches("30 10 * * *", aware)
    assert not cron_matches("30 11 * * *", aware)
