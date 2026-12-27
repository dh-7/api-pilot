"""V017 响应后置变量加工管道（post_vars）。

Revision ID: V017
Revises: V016
Create Date: 2026-12-28 01:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant

revision: str = "V017"
down_revision: str | Sequence[str] | None = "V016"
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
    """幂等增补 test_cases.post_vars 列（响应后置变量加工管道）。"""
    bind = op.get_bind()
    _ensure_column(
        "test_cases",
        "post_vars",
        sa.Column(
            "post_vars",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V017",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError("Forward-only migration")
