"""V012 生产性能与安全加固：project_mock_tokens 表与 case_results 复合索引。

Revision ID: V012
Revises: V011
Create Date: 2026-12-20 00:50:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import inspect

from alembic import context, op
from api_pilot.models.mock_stub import ProjectMockToken

revision: str = "V012"
down_revision: str | Sequence[str] | None = "V011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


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
    """幂等创建 project_mock_tokens 表与 case_results(run_id, status, id) 复合索引。"""
    from api_pilot.core.db import Base

    bind = op.get_bind()
    if context.is_offline_mode():
        Base.metadata.create_all(
            bind=bind,
            tables=[Base.metadata.tables[ProjectMockToken.__tablename__]],
            checkfirst=False,
        )
        _ensure_index(
            "case_results",
            "ix_case_results_run_status_id",
            ["run_id", "status", "id"],
        )
    else:
        inspector = inspect(bind)
        if not inspector.has_table(ProjectMockToken.__tablename__):
            Base.metadata.create_all(
                bind=bind,
                tables=[Base.metadata.tables[ProjectMockToken.__tablename__]],
            )
        _ensure_index(
            ProjectMockToken.__tablename__,
            "ix_project_mock_tokens_project_active",
            ["project_id", "revoked_at"],
        )

        is_pg = bind.dialect.name == "postgresql"
        has_case_results = inspector.has_table("case_results")
        existing_cr_indexes = (
            {idx["name"] for idx in inspector.get_indexes("case_results")}
            if has_case_results
            else set()
        )
        if (
            is_pg
            and has_case_results
            and "ix_case_results_run_status_id" not in existing_cr_indexes
        ):
            # 热表建索引使用 CONCURRENTLY 并临时放宽 lock_timeout，避免阻塞读写或被 5s 超时误杀
            with op.get_context().autocommit_block():
                try:
                    op.execute("SET lock_timeout = '0'")
                    op.execute(
                        "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_case_results_run_status_id "
                        "ON case_results (run_id, status, id)"
                    )
                finally:
                    op.execute("SET lock_timeout = '5s'")
        elif has_case_results:
            _ensure_index(
                "case_results",
                "ix_case_results_run_status_id",
                ["run_id", "status", "id"],
            )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V012",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
