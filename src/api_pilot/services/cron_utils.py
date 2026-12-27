"""Pure-Python 5-field Cron parser and next-run-time calculator (zero external deps)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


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
        has_step = "/" in part
        if has_step:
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
            start = int(range_part)
            # Vixie Cron：N/step 从 N 递增至字段上界 hi（如 5/15 -> 5,20,35,50）
            end = hi if has_step else start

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


def validate_timezone(tz_name: str | None) -> ZoneInfo:
    """校验并返回 IANA 时区对象，缺省时默认为 UTC。"""
    cleaned = (tz_name or "UTC").strip() or "UTC"
    if cleaned.upper() == "UTC":
        return ZoneInfo("UTC")
    try:
        return ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise CronExpressionError(f"Unsupported timezone: {tz_name!r}") from exc


def next_run_time(
    expr: str,
    *,
    after: datetime | None = None,
    tz_name: str = "UTC",
) -> datetime:
    """计算指定 Cron 表达式在目标时区下于 after 之后的下一次 UTC 触发时间（免疫 DST 空洞/回拨）。"""
    parsed = parse_cron_expr(expr)
    tz = validate_timezone(tz_name)
    base = after if after is not None else datetime.now(UTC)
    if base.tzinfo is None:
        base = base.replace(tzinfo=UTC)
    else:
        base = base.astimezone(UTC)

    base_minute_utc = base.replace(second=0, microsecond=0)
    if str(tz) == "UTC":
        cursor = base_minute_utc + timedelta(minutes=1)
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
    else:
        # 从前推 2 小时的本地墙上时间起步，维护最早合法 best_utc 防 DST 回拨重叠小时跳步
        start_local = (base_minute_utc - timedelta(hours=2)).astimezone(tz).replace(tzinfo=None)
        naive_cursor = start_local
        max_naive = start_local + timedelta(days=366 * 4)
        best_utc: datetime | None = None
        best_stop_naive: datetime | None = None

        while naive_cursor < max_naive:
            if best_stop_naive is not None and naive_cursor >= best_stop_naive:
                assert best_utc is not None
                return best_utc
            if naive_cursor.month not in parsed.months:
                next_month = naive_cursor.month + 1
                next_year = naive_cursor.year + (1 if next_month > 12 else 0)
                next_month = 1 if next_month > 12 else next_month
                naive_cursor = naive_cursor.replace(
                    year=next_year,
                    month=next_month,
                    day=1,
                    hour=0,
                    minute=0,
                )
                continue
            if not _matches_day(parsed, naive_cursor):
                naive_cursor = (naive_cursor + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if naive_cursor.hour not in parsed.hours:
                naive_cursor = (naive_cursor + timedelta(hours=1)).replace(minute=0)
                continue
            if naive_cursor.minute not in parsed.minutes:
                naive_cursor = naive_cursor + timedelta(minutes=1)
                continue

            for fold_val in (0, 1):
                cand_local = naive_cursor.replace(tzinfo=tz, fold=fold_val)
                cand_utc = cand_local.astimezone(UTC)
                roundtrip = cand_utc.astimezone(tz)
                if (
                    roundtrip.year == naive_cursor.year
                    and roundtrip.month == naive_cursor.month
                    and roundtrip.day == naive_cursor.day
                    and roundtrip.hour == naive_cursor.hour
                    and roundtrip.minute == naive_cursor.minute
                    and cand_utc > base_minute_utc
                ):
                    if best_utc is None or cand_utc < best_utc:
                        best_utc = cand_utc
                        best_stop_naive = naive_cursor + timedelta(hours=3)
                    break
            naive_cursor = naive_cursor + timedelta(minutes=1)

        if best_utc is not None:
            return best_utc

    raise CronExpressionError(f"Cron expression {expr!r} has no matching run time within 4 years")
