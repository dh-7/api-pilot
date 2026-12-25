"""V009 接口完整说明列：为 api_endpoints 增加可空 description TEXT 字段。

Revision ID: V009
Revises: V008
Create Date: 2026-12-14 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op

revision: str = "V009"
down_revision: str | Sequence[str] | None = "V008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """幂等向 api_endpoints 添加可空 description 列并同步 schema_migrations 账本。"""
    bind = op.get_bind()
    if context.is_offline_mode():
        op.add_column("api_endpoints", sa.Column("description", sa.Text(), nullable=True))
    else:
        inspector = inspect(bind)
        if inspector.has_table("api_endpoints"):
            existing = {col["name"] for col in inspector.get_columns("api_endpoints")}
            if "description" not in existing:
                op.add_column(
                    "api_endpoints", sa.Column("description", sa.Text(), nullable=True)
                )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V009",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
