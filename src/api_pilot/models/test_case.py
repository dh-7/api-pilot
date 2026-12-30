"""ORM models for standardized test cases and ordered test suites."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant, utc_now

if TYPE_CHECKING:
    from api_pilot.models.project import Project
    from api_pilot.models.test_run import TestRun


class TestCase(Base):
    """Persisted test case following the standardized TestCaseSpec protocol."""

    __test__ = False
    __tablename__ = "test_cases"
    __table_args__ = (
        Index(
            "uq_test_cases_project_case_code",
            "project_id",
            "case_code",
            unique=True,
            sqlite_where=text("case_code != ''"),
            postgresql_where=text("case_code != ''"),
        ),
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
        index=True,
    )
    case_code: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    module: Mapped[str] = mapped_column(String(100), default="default", nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    case_type: Mapped[str] = mapped_column(String(32), default="positive", nullable=False)
    priority: Mapped[str] = mapped_column(String(16), default="P1", nullable=False)
    phase: Mapped[str] = mapped_column(String(16), default="main", nullable=False)
    preconditions: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    steps: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    test_data: Mapped[dict[str, Any]] = mapped_column(JsonVariant, default=dict, nullable=False)
    expected_result: Mapped[str] = mapped_column(Text, default="", nullable=False)
    parameters: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    data_file: Mapped[str | None] = mapped_column(String(500), nullable=True)
    load_profile: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)
    coverage_points: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    depends_on: Mapped[list[str]] = mapped_column(JsonVariant, default=list, nullable=False)
    skip_if: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)
    for_each: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)
    auth_profile: Mapped[str | None] = mapped_column(String(64), nullable=True)
    data_checks: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    pre_vars: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        server_default=text("'[]'"),
        nullable=False,
    )
    post_vars: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        server_default=text("'[]'"),
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    contract_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    yaml_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    request_data: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    extract_rules: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    assertions: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    is_ai_generated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    review_status: Mapped[str] = mapped_column(
        String(32),
        default="approved",
        nullable=False,
        index=True,
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    project: Mapped["Project"] = relationship(back_populates="test_cases")


class TestSuite(Base):
    """Ordered collection of test case IDs executable against an environment."""

    __test__ = False
    __tablename__ = "test_suites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    case_ids: Mapped[list[int]] = mapped_column(JsonVariant, default=list, nullable=False)
    parallelism: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    timeout_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    setup_suite_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_suites.id", ondelete="SET NULL"),
        nullable=True,
    )
    persist_cookies: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    setup_failure_policy: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="fail_fast",
        server_default="fail_fast",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    project: Mapped["Project"] = relationship(back_populates="test_suites")
    runs: Mapped[list["TestRun"]] = relationship(
        back_populates="suite",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
