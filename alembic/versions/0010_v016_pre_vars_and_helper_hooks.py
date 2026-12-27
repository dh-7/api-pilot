"""V016 声明式变量预处理管道（pre_vars / pre_var_presets）与受控外部 HTTP Helper Hook。

Revision ID: V016
Revises: V015
Create Date: 2026-12-28 00:40:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant

revision: str = "V016"
down_revision: str | Sequence[str] | None = "V015"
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
    """幂等增补 environments.{pre_var_presets,helper_hooks} 与 test_cases.pre_vars 列。"""
    bind = op.get_bind()
    _ensure_column(
        "environments",
        "pre_var_presets",
        sa.Column(
            "pre_var_presets",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "environments",
        "helper_hooks",
        sa.Column(
            "helper_hooks",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "test_cases",
        "pre_vars",
        sa.Column(
            "pre_vars",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V016",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
