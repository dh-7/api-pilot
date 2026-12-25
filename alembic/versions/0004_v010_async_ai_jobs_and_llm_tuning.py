"""V010 异步 AI 生成任务表与模型级推理/超时调优字段迁移。

Revision ID: V010
Revises: V009
Create Date: 2026-12-15 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.ai_generation_job import AiGenerationJob

revision: str = "V010"
down_revision: str | Sequence[str] | None = "V009"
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


def upgrade() -> None:
    """幂等创建 ai_generation_jobs 表、索引及 llm_configs 调优列，并同步迁移账本。"""
    from api_pilot.core.db import Base

    bind = op.get_bind()
    if context.is_offline_mode():
        Base.metadata.create_all(
            bind=bind,
            tables=[Base.metadata.tables[AiGenerationJob.__tablename__]],
            checkfirst=False,
        )
    else:
        inspector = inspect(bind)
        if not inspector.has_table(AiGenerationJob.__tablename__):
            Base.metadata.create_all(
                bind=bind,
                tables=[Base.metadata.tables[AiGenerationJob.__tablename__]],
            )

        _ensure_index(
            AiGenerationJob.__tablename__,
            "ix_ai_jobs_project_created_at",
            ["project_id", "created_at"],
        )
        _ensure_index(
            AiGenerationJob.__tablename__,
            "ix_ai_jobs_status_lease",
            ["status", "lease_expires_at"],
        )

    _ensure_column(
        "llm_configs",
        "timeout_seconds",
        sa.Column("timeout_seconds", sa.Integer(), nullable=True),
    )
    _ensure_column(
        "llm_configs",
        "reasoning_effort",
        sa.Column("reasoning_effort", sa.String(32), nullable=True),
    )
    _ensure_column(
        "llm_configs",
        "max_tokens",
        sa.Column("max_tokens", sa.Integer(), nullable=True),
    )
    _ensure_column(
        "llm_configs",
        "temperature",
        sa.Column("temperature", sa.Float(), nullable=True),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V010",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
