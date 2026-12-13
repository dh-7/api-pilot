"""ORM 模型共享辅助工具与跨方言 JSON/JSONB 类型定义。"""

from datetime import UTC, datetime

from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import JSONB

JsonVariant = JSON().with_variant(JSONB(), "postgresql")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)
