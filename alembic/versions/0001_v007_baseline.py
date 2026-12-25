"""V007 基线：对齐既有 16 张核心业务与安全运维表结构。

Revision ID: V007
Revises:
Create Date: 2026-12-08 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import api_pilot.models  # noqa: F401
from alembic import context, op
from api_pilot.core.db import Base

revision: str = "V007"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """确保基线 ORM 表结构存在（幂等建表，兼容从空库起步与 --sql 离线模式）。"""
    bind = op.get_bind()
    if context.is_offline_mode():
        Base.metadata.create_all(bind=bind, checkfirst=False)
    else:
        Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
