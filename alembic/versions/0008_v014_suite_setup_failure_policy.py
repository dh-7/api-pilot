"""V014 套件级前置用例失败策略列（test_suites.setup_failure_policy）。

Revision ID: V014
Revises: V013
Create Date: 2026-12-25 04:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op

revision: str = "V014"
down_revision: str | Sequence[str] | None = "V013"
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
    """幂等向 test_suites 增补 setup_failure_policy 列（默认 fail_fast）。"""
    bind = op.get_bind()
    _ensure_column(
        "test_suites",
        "setup_failure_policy",
        sa.Column(
            "setup_failure_policy",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'fail_fast'"),
        ),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V014",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
