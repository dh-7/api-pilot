"""V015 持久化领域业务上下文（projects/api_endpoints.domain_context）与任务级 LLM 路由表。

Revision ID: V015
Revises: V014
Create Date: 2026-12-27 23:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.base import JsonVariant
from api_pilot.models.llm_config import LLMTaskRoute

revision: str = "V015"
down_revision: str | Sequence[str] | None = "V014"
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
        return
    bind = op.get_bind()
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=False)


def upgrade() -> None:
    """幂等增补 projects/api_endpoints.domain_context 列并创建 llm_task_routes 表。"""
    from api_pilot.core.db import Base

    bind = op.get_bind()
    _ensure_column(
        "projects",
        "domain_context",
        sa.Column(
            "domain_context",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    _ensure_column(
        "api_endpoints",
        "domain_context",
        sa.Column(
            "domain_context",
            JsonVariant,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )

    if context.is_offline_mode():
        Base.metadata.create_all(
            bind=bind,
            tables=[Base.metadata.tables[LLMTaskRoute.__tablename__]],
            checkfirst=False,
        )
    else:
        inspector = inspect(bind)
        if not inspector.has_table(LLMTaskRoute.__tablename__):
            Base.metadata.create_all(
                bind=bind,
                tables=[Base.metadata.tables[LLMTaskRoute.__tablename__]],
            )
        _ensure_index(
            LLMTaskRoute.__tablename__,
            "ix_llm_task_routes_llm_config_id",
            ["llm_config_id"],
        )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V015",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
