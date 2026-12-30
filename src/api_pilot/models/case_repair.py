"""ORM models for TestCase version revisions and controlled AI self-healing repair proposals."""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant, utc_now


class CaseRevision(Base):
    """测试用例历史版本快照，用于审计追踪与一键回滚。"""

    __tablename__ = "case_revisions"
    __table_args__ = (
        Index(
            "uq_case_revisions_case_id_version",
            "case_id",
            "version",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("test_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot_json: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    change_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class CaseRepairProposal(Base):
    """受控 AI 自愈修复提案（草稿 -> 隔离验证 -> 人工应用/拒绝，附完整审计日志）。"""

    __tablename__ = "case_repair_proposals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_result_id: Mapped[int] = mapped_column(
        ForeignKey("case_results.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    case_id: Mapped[int] = mapped_column(
        ForeignKey("test_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    diagnosis_category: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    target_scope: Mapped[str] = mapped_column(String(32), default="case_spec", nullable=False)
    dataset_row_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    patch_json: Mapped[dict[str, Any]] = mapped_column(JsonVariant, default=dict, nullable=False)
    unified_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    verification_result: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)
    audit_log: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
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
