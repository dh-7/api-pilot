"""ORM model for project-scoped lightweight contract Mock stubs."""

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant, utc_now


class MockStub(Base):
    """项目级轻量契约 Mock 桩规则（隔离外部第三方接口依赖）。"""

    __tablename__ = "mock_stubs"
    __table_args__ = (
        Index("ix_mock_stubs_project_enabled", "project_id", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    endpoint_id: Mapped[int | None] = mapped_column(
        ForeignKey("api_endpoints.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path_pattern: Mapped[str] = mapped_column(String(1000), nullable=False)
    match_query: Mapped[dict[str, Any]] = mapped_column(JsonVariant, default=dict, nullable=False)
    match_headers: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    response_headers: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    response_body: Mapped[Any] = mapped_column(JsonVariant, nullable=True)
    delay_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
