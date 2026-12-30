"""V007 基线：对齐既有 16 张核心业务与安全运维表结构。

Revision ID: V007
Revises:
Create Date: 2026-12-08 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.schema import SchemaItem

import api_pilot.models  # noqa: F401
from alembic import context, op
from api_pilot.core.db import Base

revision: str = "V007"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# V008~V018 增量迁移独立创建的表、列与索引，在离线 --sql 基线中剥离，确保全链脚本可顺序执行
_POST_V007_TABLES: frozenset[str] = frozenset(
    {
        "project_data_files",
        "ai_generation_jobs",
        "mock_stubs",
        "project_mock_tokens",
        "llm_task_routes",
    }
)
_POST_V007_COLUMNS: dict[str, frozenset[str]] = {
    "projects": frozenset({"auto_approve_on_trial_pass", "domain_context"}),
    "api_endpoints": frozenset({"description", "domain_context"}),
    "environments": frozenset(
        {
            "default_headers",
            "verify_tls",
            "service_urls",
            "auth_config",
            "auth_profiles",
            "data_sources",
            "pre_var_presets",
            "helper_hooks",
        }
    ),
    "llm_configs": frozenset(
        {"timeout_seconds", "reasoning_effort", "max_tokens", "temperature"}
    ),
    "test_cases": frozenset(
        {
            "review_status",
            "reviewed_by",
            "reviewed_at",
            "skip_if",
            "for_each",
            "auth_profile",
            "data_checks",
            "pre_vars",
            "post_vars",
        }
    ),
    "test_suites": frozenset(
        {
            "parallelism",
            "timeout_seconds",
            "setup_suite_id",
            "persist_cookies",
            "setup_failure_policy",
        }
    ),
    "test_runs": frozenset(
        {
            "worker_id",
            "claimed_at",
            "heartbeat_at",
            "lease_expires_at",
            "timeout_seconds",
            "allow_draft",
            "case_id_filter",
            "parent_run_id",
            "callback_url",
            "callback_meta",
        }
    ),
    "users": frozenset({"auth_provider", "external_subject"}),
    "regression_schedules": frozenset({"timezone"}),
}
_POST_V007_INDEXES: frozenset[str] = frozenset(
    {
        "ix_test_cases_review_status",
        "ix_test_runs_worker_id",
        "ix_test_runs_lease_expires_at",
        "ix_test_runs_parent_run_id",
        "uq_users_provider_subject",
        "ix_case_results_run_status_id",
        "uq_case_revisions_case_id_version",
        "uq_test_cases_project_case_code",
        "uq_llm_configs_single_default",
    }
)


def _build_v007_offline_metadata() -> sa.MetaData:
    """从当前 ORM 元数据裁剪出精确的 V007 基线表定义，避免离线 --sql 与后续增量脚本重复 DDL。"""
    v007_meta = sa.MetaData()
    for table in Base.metadata.sorted_tables:
        if table.name in _POST_V007_TABLES:
            continue
        excluded_cols = _POST_V007_COLUMNS.get(table.name, frozenset())
        cols: list[SchemaItem] = []
        for col in table.columns:
            if col.name in excluded_cols:
                continue
            fks = [
                sa.ForeignKey(
                    fk._colspec,
                    name=fk.name,
                    ondelete=fk.ondelete,
                    onupdate=fk.onupdate,
                )
                for fk in col.foreign_keys
                if fk.column.table.name not in _POST_V007_TABLES
                and fk.column.name
                not in _POST_V007_COLUMNS.get(fk.column.table.name, frozenset())
            ]
            cols.append(
                sa.Column(
                    col.name,
                    col.type,
                    *fks,
                    primary_key=col.primary_key,
                    nullable=col.nullable,
                    unique=col.unique,
                    index=(
                        bool(col.index)
                        and f"ix_{table.name}_{col.name}" not in _POST_V007_INDEXES
                    ),
                    server_default=col.server_default,
                    autoincrement=col.autoincrement,
                )
            )
        for constraint in table.constraints:
            if isinstance(constraint, sa.UniqueConstraint):
                c_cols = [c.name for c in constraint.columns]
                if any(name in excluded_cols for name in c_cols):
                    continue
                if constraint.name and constraint.name in _POST_V007_INDEXES:
                    continue
                # 单列 unique 已由 Column(unique=True) 表达，仅保留显式命名/多列唯一约束
                if len(c_cols) > 1 or constraint.name:
                    cols.append(sa.UniqueConstraint(*c_cols, name=constraint.name))
        v007_table = sa.Table(table.name, v007_meta, *cols)
        for idx in table.indexes:
            if idx.name in _POST_V007_INDEXES:
                continue
            idx_cols = [c.name for c in idx.columns]
            if any(name in excluded_cols for name in idx_cols):
                continue
            if len(idx_cols) == 1 and getattr(table.c[idx_cols[0]], "index", False):
                continue
            sa.Index(idx.name, *[v007_table.c[name] for name in idx_cols], unique=idx.unique)
    return v007_meta


def upgrade() -> None:
    """确保基线 ORM 表结构存在（幂等建表，兼容从空库起步与 --sql 离线模式）。"""
    bind = op.get_bind()
    if context.is_offline_mode():
        _build_v007_offline_metadata().create_all(bind=bind, checkfirst=False)
    else:
        Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError(
        "Forward-only production migration; restore from backup to roll back."
    )
