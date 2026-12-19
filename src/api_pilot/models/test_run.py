"""ORM models for suite execution runs and per-case execution results."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant

if TYPE_CHECKING:
    from api_pilot.models.test_case import TestSuite


class TestRun(Base):
    """Batch execution record for a test suite against an environment."""

    __test__ = False
    __tablename__ = "test_runs"
    __table_args__ = (
        Index("ix_test_runs_status_finished_at", "status", "finished_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    suite_id: Mapped[int] = mapped_column(
        ForeignKey("test_suites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    env_id: Mapped[int | None] = mapped_column(
        ForeignKey("environments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    skipped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    trigger_source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    schedule_id: Mapped[int | None] = mapped_column(
        ForeignKey("regression_schedules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=7200, nullable=False)
    allow_draft: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    case_id_filter: Mapped[list[int] | None] = mapped_column(JsonVariant, nullable=True)
    parent_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_runs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    callback_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    callback_meta: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    suite: Mapped["TestSuite"] = relationship(back_populates="runs")
    case_results: Mapped[list["CaseResult"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class CaseResult(Base):
    """Detailed execution snapshot and AI diagnosis for one case within a run."""

    __tablename__ = "case_results"
    __table_args__ = (
        Index("ix_case_results_run_status_id", "run_id", "status", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("test_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    case_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_cases.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    case_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    actual_request: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    actual_response: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    assertion_results: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    coverage_points: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    dataset_row_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_msg: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_diagnosis: Mapped[str | None] = mapped_column(Text, nullable=True)
    diagnosis_category: Mapped[str | None] = mapped_column(String(64), nullable=True)

    run: Mapped[TestRun] = relationship(back_populates="case_results")
