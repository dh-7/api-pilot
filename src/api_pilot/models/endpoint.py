"""ORM model for imported OpenAPI endpoint assets."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant, utc_now

if TYPE_CHECKING:
    from api_pilot.models.project import Project


class ApiEndpoint(Base):
    """Normalized OpenAPI endpoint contract belonging to a project."""

    __tablename__ = "api_endpoints"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "method",
            "path",
            name="uq_api_endpoints_project_method_path",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    request_schema: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    response_schema: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    is_deprecated: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    is_spec_deprecated: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    contract_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    contract_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # 持久化端点级领域业务规则（不参与 contract_hash 计算，重复导入 OpenAPI 时保持保留）
    domain_context: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    project: Mapped["Project"] = relationship(back_populates="endpoints")
