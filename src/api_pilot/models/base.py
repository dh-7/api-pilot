"""ORM 模型共享辅助工具与跨方言 JSON/JSONB、UTC 时间类型定义。"""

from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, TypeDecorator
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect

JsonVariant = JSON(none_as_null=True).with_variant(
    JSONB(none_as_null=True),
    "postgresql",
)


def ensure_utc_datetime(value: datetime) -> datetime:
    """将 naive 时间视作 UTC，带时区偏移的时间统一换算为 aware UTC。"""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """跨方言 UTC 时间列：写入归一化为 UTC，读回始终为 aware UTC。"""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self, value: datetime | str | None, dialect: Dialect
    ) -> datetime | None:
        if value is None:
            return None
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
        aware_utc = ensure_utc_datetime(parsed)
        if getattr(dialect, "name", "") == "sqlite":
            # SQLite 无原生时区类型，存 naive UTC 保持文本排序与既有比较语义一致
            return aware_utc.replace(tzinfo=None)
        return aware_utc

    def process_result_value(
        self, value: datetime | str | None, dialect: Dialect
    ) -> datetime | None:
        if value is None:
            return None
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
        return ensure_utc_datetime(parsed)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)
