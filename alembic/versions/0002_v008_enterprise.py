"""V008 企业级分布式与治理演进：DDT 数据表、队列租约、审核状态机与 OIDC 身份字段。

Revision ID: V008
Revises: V007
Create Date: 2026-12-08 00:01:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant
from api_pilot.models.data_file import ProjectDataFile

revision: str = "V008"
down_revision: str | Sequence[str] | None = "V007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ensure_column(
    table_name: str,
    col_name: str,
    column: sa.Column[object],
) -> None:
    if context.is_offline_mode():
        op.add_column(table_name, column)
        return
    bind = op.get_bind()
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if col_name not in existing:
        op.add_column(table_name, column)


def _ensure_index(
    table_name: str,
    index_name: str,
    columns: list[str],
    *,
    unique: bool = False,
) -> None:
    if context.is_offline_mode():
        op.create_index(index_name, table_name, columns, unique=unique)
        return
    bind = op.get_bind()
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=unique)


def _ensure_foreign_key(
    source_table: str,
    constraint_name: str,
    referent_table: str,
    local_cols: list[str],
    remote_cols: list[str],
    *,
    ondelete: str = "SET NULL",
) -> None:
    """在 PostgreSQL 在线/离线模式下创建外键约束，避免 SQLite ALTER 限制与重复外键。"""
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    if context.is_offline_mode():
        op.create_foreign_key(
            constraint_name,
            source_table,
            referent_table,
            local_cols,
            remote_cols,
            ondelete=ondelete,
        )
        return
    inspector = inspect(bind)
    if not inspector.has_table(source_table) or not inspector.has_table(referent_table):
        return
    existing_cols = {col["name"] for col in inspector.get_columns(source_table)}
    if not all(col in existing_cols for col in local_cols):
        return
    for fk in inspector.get_foreign_keys(source_table):
        if fk.get("name") == constraint_name:
            return
        if (
            fk.get("referred_table") == referent_table
            and list(fk.get("constrained_columns") or []) == local_cols
        ):
            return
    op.create_foreign_key(
        constraint_name,
        source_table,
        referent_table,
        local_cols,
        remote_cols,
        ondelete=ondelete,
    )


def upgrade() -> None:
    """幂等创建 project_data_files 表并补齐企业级列、索引与 PostgreSQL 外键。"""
    from api_pilot.core.db import Base

    bind = op.get_bind()
    if context.is_offline_mode():
        Base.metadata.create_all(
            bind=bind,
            tables=[Base.metadata.tables[ProjectDataFile.__tablename__]],
            checkfirst=False,
        )
    else:
        inspector = inspect(bind)
        if not inspector.has_table(ProjectDataFile.__tablename__):
            Base.metadata.create_all(
                bind=bind,
                tables=[Base.metadata.tables[ProjectDataFile.__tablename__]],
            )

    _ensure_column(
        "projects",
        "auto_approve_on_trial_pass",
        sa.Column(
            "auto_approve_on_trial_pass",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    _ensure_column(
        "test_cases",
        "review_status",
        sa.Column("review_status", sa.String(32), nullable=False, server_default="approved"),
    )
    _ensure_column(
        "test_cases",
        "reviewed_by",
        sa.Column("reviewed_by", sa.Integer(), nullable=True),
    )
    _ensure_foreign_key(
        "test_cases",
        "fk_test_cases_reviewed_by_users",
        "users",
        ["reviewed_by"],
        ["id"],
        ondelete="SET NULL",
    )
    _ensure_column(
        "test_cases",
        "reviewed_at",
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
    )
    _ensure_index("test_cases", "ix_test_cases_review_status", ["review_status"])

    _ensure_column(
        "test_suites",
        "parallelism",
        sa.Column("parallelism", sa.Integer(), nullable=False, server_default="1"),
    )
    _ensure_column(
        "test_suites",
        "timeout_seconds",
        sa.Column("timeout_seconds", sa.Integer(), nullable=True),
    )

    _ensure_column(
        "test_runs", "worker_id", sa.Column("worker_id", sa.String(128), nullable=True)
    )
    _ensure_column(
        "test_runs",
        "claimed_at",
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
    )
    _ensure_column(
        "test_runs",
        "heartbeat_at",
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    _ensure_column(
        "test_runs",
        "lease_expires_at",
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    _ensure_column(
        "test_runs",
        "timeout_seconds",
        sa.Column("timeout_seconds", sa.Integer(), nullable=False, server_default="7200"),
    )
    _ensure_column(
        "test_runs",
        "allow_draft",
        sa.Column("allow_draft", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    _ensure_column(
        "test_runs", "case_id_filter", sa.Column("case_id_filter", JsonVariant, nullable=True)
    )
    _ensure_column(
        "test_runs", "parent_run_id", sa.Column("parent_run_id", sa.Integer(), nullable=True)
    )
    _ensure_foreign_key(
        "test_runs",
        "fk_test_runs_parent_run_id",
        "test_runs",
        ["parent_run_id"],
        ["id"],
        ondelete="SET NULL",
    )
    _ensure_column(
        "test_runs", "callback_url", sa.Column("callback_url", sa.String(1000), nullable=True)
    )
    _ensure_column(
        "test_runs", "callback_meta", sa.Column("callback_meta", JsonVariant, nullable=True)
    )
    _ensure_index("test_runs", "ix_test_runs_worker_id", ["worker_id"])
    _ensure_index("test_runs", "ix_test_runs_lease_expires_at", ["lease_expires_at"])
    _ensure_index("test_runs", "ix_test_runs_parent_run_id", ["parent_run_id"])

    _ensure_column(
        "users",
        "auth_provider",
        sa.Column("auth_provider", sa.String(32), nullable=False, server_default="local"),
    )
    _ensure_column(
        "users",
        "external_subject",
        sa.Column("external_subject", sa.String(255), nullable=True),
    )
    _ensure_index(
        "users",
        "uq_users_provider_subject",
        ["auth_provider", "external_subject"],
        unique=True,
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V008",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
