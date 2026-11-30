"""Pure-Python 5-field Cron parser and next-run-time calculator (zero external deps)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


class CronExpressionError(ValueError):
    """Raised when a 5-field Cron expression is syntactically invalid."""


@dataclass(slots=True, frozen=True)
class ParsedCron:
    """Normalized 5-field Cron matcher (minute, hour, day_of_month, month, day_of_week)."""

    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]
    dom_any: bool
    dow_any: bool


def _parse_cron_field(
    token: str,
    *,
    lo: int,
    hi: int,
    field_name: str,
    map_seven_to_zero: bool = False,
) -> tuple[frozenset[int], bool]:
    raw = token.strip()
    if not raw:
        raise CronExpressionError(f"Empty Cron field '{field_name}'")
    is_any = raw == "*"
    values: set[int] = set()

    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise CronExpressionError(f"Invalid comma segment in Cron field '{field_name}'")
        step = 1
        if "/" in part:
            range_part, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) <= 0:
                raise CronExpressionError(
                    f"Invalid step '{step_str}' in Cron field '{field_name}'"
                )
            step = int(step_str)
        else:
            range_part = part

        if range_part == "*":
            start, end = lo, hi
        elif "-" in range_part:
            a_str, b_str = range_part.split("-", 1)
            if not (a_str.isdigit() and b_str.isdigit()):
                raise CronExpressionError(
                    f"Invalid range '{range_part}' in Cron field '{field_name}'"
                )
            start, end = int(a_str), int(b_str)
            if start > end:
                raise CronExpressionError(
                    f"Range start > end in Cron field '{field_name}': {range_part}"
                )
        else:
            if not range_part.isdigit():
                raise CronExpressionError(
                    f"Invalid value '{range_part}' in Cron field '{field_name}'"
                )
            start = end = int(range_part)

        max_allowed = 7 if map_seven_to_zero else hi
        if start < lo or end > max_allowed:
            raise CronExpressionError(
                f"Value out of bounds [{lo}, {max_allowed}] in Cron field '{field_name}': {part}"
            )
        for v in range(start, end + 1, step):
            values.add(0 if (map_seven_to_zero and v == 7) else v)

    if not values:
        raise CronExpressionError(f"Cron field '{field_name}' matched no values")
    return frozenset(values), is_any


def parse_cron_expr(expr: str) -> ParsedCron:
    """解析并校验标准 5 段 Cron 表达式（分 时 日 月 周，周日支持 0 或 7）。"""
    parts = expr.strip().split()
    if len(parts) != 5:
        raise CronExpressionError(
            f"Cron expression must have exactly 5 fields (min hour dom month dow), got {expr!r}"
        )
    minutes, _ = _parse_cron_field(parts[0], lo=0, hi=59, field_name="minute")
    hours, _ = _parse_cron_field(parts[1], lo=0, hi=23, field_name="hour")
    dom, dom_any = _parse_cron_field(parts[2], lo=1, hi=31, field_name="day_of_month")
    months, _ = _parse_cron_field(parts[3], lo=1, hi=12, field_name="month")
    dow, dow_any = _parse_cron_field(
        parts[4],
        lo=0,
        hi=6,
        field_name="day_of_week",
        map_seven_to_zero=True,
    )
    return ParsedCron(
        minutes=minutes,
        hours=hours,
        days_of_month=dom,
        months=months,
        days_of_week=dow,
        dom_any=dom_any,
        dow_any=dow_any,
    )


def _cron_dow(dt: datetime) -> int:
    """将 Python weekday()（周一=0..周日=6）转换为 Cron 约定（周日=0, 周一=1..周六=6）。"""
    return (dt.weekday() + 1) % 7


def _matches_day(parsed: ParsedCron, dt: datetime) -> bool:
    dom_ok = dt.day in parsed.days_of_month
    dow_ok = _cron_dow(dt) in parsed.days_of_week
    if parsed.dom_any and parsed.dow_any:
        return True
    if parsed.dom_any:
        return dow_ok
    if parsed.dow_any:
        return dom_ok
    # 标准 Vixie Cron：dom 与 dow 均受限时取并集
    return dom_ok or dow_ok


def next_run_time(expr: str, *, after: datetime | None = None) -> datetime:
    """计算指定 Cron 表达式在 after 之后的下一次 UTC 触发时间（精确到分钟）。"""
    parsed = parse_cron_expr(expr)
    base = after if after is not None else datetime.now(UTC)
    if base.tzinfo is None:
        base = base.replace(tzinfo=UTC)
    else:
        base = base.astimezone(UTC)

    cursor = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    max_limit = cursor + timedelta(days=366 * 4)

    while cursor < max_limit:
        if cursor.month not in parsed.months:
            next_month = cursor.month + 1
            next_year = cursor.year + (1 if next_month > 12 else 0)
            next_month = 1 if next_month > 12 else next_month
            cursor = cursor.replace(year=next_year, month=next_month, day=1, hour=0, minute=0)
            continue
        if not _matches_day(parsed, cursor):
            cursor = (cursor + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cursor.hour not in parsed.hours:
            cursor = (cursor + timedelta(hours=1)).replace(minute=0)
            continue
        if cursor.minute not in parsed.minutes:
            cursor = cursor + timedelta(minutes=1)
            continue
        return cursor

    raise CronExpressionError(f"Cron expression {expr!r} has no matching run time within 4 years")
