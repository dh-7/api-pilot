"""V013 专业 QA 核心能力：多角色身份槽位、只读数据源与用例级 data_checks。

Revision ID: V013
Revises: V012
Create Date: 2026-12-20 01:05:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant

revision: str = "V013"
down_revision: str | Sequence[str] | None = "V012"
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


def upgrade() -> None:
    """幂等向 environments 与 test_cases 增补多角色鉴权与只读数据校验列。"""
    bind = op.get_bind()
    _ensure_column(
        "environments",
        "auth_profiles",
        sa.Column(
            "auth_profiles",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "environments",
        "data_sources",
        sa.Column(
            "data_sources",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "test_cases",
        "auth_profile",
        sa.Column("auth_profile", sa.String(64), nullable=True),
    )
    _ensure_column(
        "test_cases",
        "data_checks",
        sa.Column(
            "data_checks",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V013",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
