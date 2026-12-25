"""V011 标准 REST 完备能力与轻量契约 Mock 桩迁移。

Revision ID: V011
Revises: V010
Create Date: 2026-12-17 00:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant
from api_pilot.models.mock_stub import MockStub

revision: str = "V011"
down_revision: str | Sequence[str] | None = "V010"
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
) -> None:
    if context.is_offline_mode():
        op.create_index(index_name, table_name, columns, unique=False)
        return
    bind = op.get_bind()
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=False)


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
    """幂等创建 mock_stubs 表并补齐环境/用例/测试集/调度新列，同步迁移账本至 V011。"""
    from api_pilot.core.db import Base

    bind = op.get_bind()
    if context.is_offline_mode():
        Base.metadata.create_all(
            bind=bind,
            tables=[Base.metadata.tables[MockStub.__tablename__]],
            checkfirst=False,
        )
    else:
        inspector = inspect(bind)
        if not inspector.has_table(MockStub.__tablename__):
            Base.metadata.create_all(
                bind=bind,
                tables=[Base.metadata.tables[MockStub.__tablename__]],
            )
        _ensure_index(
            MockStub.__tablename__,
            "ix_mock_stubs_project_enabled",
            ["project_id", "enabled"],
        )

    _ensure_column(
        "environments",
        "default_headers",
        sa.Column(
            "default_headers",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "environments",
        "verify_tls",
        sa.Column(
            "verify_tls",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )
    _ensure_column(
        "environments",
        "service_urls",
        sa.Column(
            "service_urls",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "environments",
        "auth_config",
        sa.Column("auth_config", JsonVariant, nullable=True),
    )

    _ensure_column(
        "test_cases",
        "skip_if",
        sa.Column("skip_if", JsonVariant, nullable=True),
    )
    _ensure_column(
        "test_cases",
        "for_each",
        sa.Column("for_each", JsonVariant, nullable=True),
    )

    _ensure_column(
        "test_suites",
        "setup_suite_id",
        sa.Column("setup_suite_id", sa.Integer(), nullable=True),
    )
    _ensure_foreign_key(
        "test_suites",
        "fk_test_suites_setup_suite_id",
        "test_suites",
        ["setup_suite_id"],
        ["id"],
        ondelete="SET NULL",
    )
    _ensure_column(
        "test_suites",
        "persist_cookies",
        sa.Column(
            "persist_cookies",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    _ensure_column(
        "regression_schedules",
        "timezone",
        sa.Column(
            "timezone",
            sa.String(64),
            nullable=False,
            server_default="UTC",
        ),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V011",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
