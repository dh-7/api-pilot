"""V018 审计整改加固：扩列、唯一索引补齐与历史 JSON 'null' 负载清洗。

Revision ID: V018
Revises: V017
Create Date: 2026-12-30 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy import Connection, inspect
from sqlalchemy.sql.elements import TextClause

from alembic import context, op

revision: str = "V018"
down_revision: str | Sequence[str] | None = "V017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MAX_CASE_CODE_LENGTH = 64

# 可空 JSON/JSONB 列：历史写入的 JSON 'null' 统一还原为 SQL NULL
_NULLABLE_JSON_COLUMNS: tuple[tuple[str, str], ...] = (
    ("environments", "auth_config"),
    ("mock_stubs", "response_body"),
    ("test_cases", "load_profile"),
    ("test_cases", "skip_if"),
    ("test_cases", "for_each"),
    ("test_runs", "case_id_filter"),
    ("test_runs", "callback_meta"),
    ("case_repair_proposals", "verification_result"),
)

# NOT NULL 列表型 JSON/JSONB 列：JSON 'null' 或 SQL NULL 统一回填 '[]'
_JSON_LIST_COLUMNS: tuple[tuple[str, str], ...] = (
    ("api_endpoints", "tags"),
    ("project_data_files", "rows_json"),
    ("test_suites", "case_ids"),
    ("test_cases", "preconditions"),
    ("test_cases", "steps"),
    ("test_cases", "parameters"),
    ("test_cases", "coverage_points"),
    ("test_cases", "depends_on"),
    ("test_cases", "data_checks"),
    ("test_cases", "pre_vars"),
    ("test_cases", "post_vars"),
    ("test_cases", "extract_rules"),
    ("test_cases", "assertions"),
    ("case_results", "assertion_results"),
    ("case_results", "coverage_points"),
    ("case_repair_proposals", "audit_log"),
)

# NOT NULL 字典型 JSON/JSONB 列：JSON 'null' 或 SQL NULL 统一回填 '{}'
_JSON_DICT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("projects", "domain_context"),
    ("ai_generation_jobs", "request_payload"),
    ("ai_generation_jobs", "result_summary"),
    ("api_endpoints", "request_schema"),
    ("api_endpoints", "response_schema"),
    ("api_endpoints", "domain_context"),
    ("audit_logs", "detail"),
    ("environments", "global_vars"),
    ("environments", "secret_vars"),
    ("environments", "default_headers"),
    ("environments", "service_urls"),
    ("environments", "auth_profiles"),
    ("environments", "data_sources"),
    ("environments", "pre_var_presets"),
    ("environments", "helper_hooks"),
    ("mock_stubs", "match_query"),
    ("mock_stubs", "match_headers"),
    ("mock_stubs", "response_headers"),
    ("test_cases", "test_data"),
    ("test_cases", "request_data"),
    ("case_revisions", "snapshot_json"),
    ("case_results", "actual_request"),
    ("case_results", "actual_response"),
    ("case_repair_proposals", "patch_json"),
)


def _ensure_index(
    index_name: str,
    table_name: str,
    columns: list[str],
    *,
    unique: bool = True,
    sqlite_where: TextClause | None = None,
    postgresql_where: TextClause | None = None,
) -> None:
    """幂等创建唯一索引：离线 --sql 直接输出，在线先探测避免与 ORM 预建索引冲突。"""
    if context.is_offline_mode():
        op.create_index(
            index_name,
            table_name,
            columns,
            unique=unique,
            sqlite_where=sqlite_where,
            postgresql_where=postgresql_where,
        )
        return
    bind = op.get_bind()
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(
            index_name,
            table_name,
            columns,
            unique=unique,
            sqlite_where=sqlite_where,
            postgresql_where=postgresql_where,
        )


def _dedupe_test_case_codes(bind: Connection) -> None:
    """消除同项目非空 case_code 重复，保留最小 id 原码，冲突行追加 __dup_<id> 后缀。"""
    inspector = inspect(bind)
    if not inspector.has_table("test_cases"):
        return
    rows = bind.execute(
        sa.text(
            "SELECT id, project_id, case_code FROM test_cases "
            "WHERE case_code IS NOT NULL AND case_code != '' "
            "ORDER BY project_id ASC, id ASC"
        )
    ).fetchall()
    if not rows:
        return

    used_by_project: dict[int, set[str]] = {}
    seen_by_project: dict[int, set[str]] = {}
    for row_id, project_id, case_code in rows:
        project_key = int(project_id)
        row_key = int(row_id)
        code = str(case_code)
        if project_key not in used_by_project:
            used_by_project[project_key] = {
                str(existing[0])
                for existing in bind.execute(
                    sa.text(
                        "SELECT case_code FROM test_cases "
                        "WHERE project_id = :project_id "
                        "AND case_code IS NOT NULL AND case_code != ''"
                    ),
                    {"project_id": project_key},
                ).fetchall()
            }
            seen_by_project[project_key] = set()
        used_codes = used_by_project[project_key]
        seen_codes = seen_by_project[project_key]
        if code not in seen_codes:
            seen_codes.add(code)
            continue

        suffix = f"__dup_{row_key}"
        base = code[: max(0, _MAX_CASE_CODE_LENGTH - len(suffix))]
        candidate = f"{base}{suffix}"
        seq = 2
        while candidate in used_codes or len(candidate) > _MAX_CASE_CODE_LENGTH:
            suffix = f"__dup_{row_key}_{seq}"
            base = code[: max(0, _MAX_CASE_CODE_LENGTH - len(suffix))]
            candidate = f"{base}{suffix}"
            seq += 1

        bind.execute(
            sa.text("UPDATE test_cases SET case_code = :new_code WHERE id = :id"),
            {"new_code": candidate, "id": row_key},
        )
        used_codes.add(candidate)
        seen_codes.add(candidate)


def _dedupe_case_revisions(bind: Connection) -> None:
    """按 (case_id, version) 清理历史重复版本行，仅保留最大 id。"""
    inspector = inspect(bind)
    if not inspector.has_table("case_revisions"):
        return
    groups = bind.execute(
        sa.text(
            "SELECT case_id, version, MAX(id) AS max_id FROM case_revisions "
            "GROUP BY case_id, version HAVING COUNT(*) > 1"
        )
    ).fetchall()
    for case_id, version, max_id in groups:
        bind.execute(
            sa.text(
                "DELETE FROM case_revisions "
                "WHERE case_id = :case_id AND version = :version AND id < :max_id"
            ),
            {"case_id": case_id, "version": version, "max_id": max_id},
        )


def _dedupe_llm_defaults(bind: Connection, dialect_name: str) -> None:
    """收敛 llm_configs 多条默认配置，仅保留最大 id 为默认。"""
    inspector = inspect(bind)
    if not inspector.has_table("llm_configs"):
        return
    true_predicate = "is_default IS TRUE" if dialect_name == "postgresql" else "is_default = 1"
    ids = [
        int(row[0])
        for row in bind.execute(
            sa.text(f"SELECT id FROM llm_configs WHERE {true_predicate} ORDER BY id DESC")
        ).fetchall()
    ]
    if len(ids) <= 1:
        return
    true_value: bool | int = True if dialect_name == "postgresql" else 1
    false_value: bool | int = False if dialect_name == "postgresql" else 0
    bind.execute(
        sa.text(
            "UPDATE llm_configs SET is_default = :false_val "
            "WHERE id != :keep_id AND is_default = :true_val"
        ),
        {"false_val": false_value, "keep_id": ids[0], "true_val": true_value},
    )


def _cleanup_json_null_payloads(bind: Connection, dialect_name: str) -> None:
    """按列语义清洗历史 JSON 'null'：可空列置 SQL NULL，非空列表/字典列回填默认值。"""
    if dialect_name not in {"postgresql", "sqlite"}:
        return
    inspector = inspect(bind)
    columns_cache: dict[str, set[str]] = {}

    def _has_column(table_name: str, col_name: str) -> bool:
        if table_name not in columns_cache:
            if inspector.has_table(table_name):
                columns_cache[table_name] = {
                    str(col["name"]) for col in inspector.get_columns(table_name)
                }
            else:
                columns_cache[table_name] = set()
        return col_name in columns_cache[table_name]

    if dialect_name == "postgresql":
        for table_name, col_name in _NULLABLE_JSON_COLUMNS:
            if _has_column(table_name, col_name):
                bind.execute(
                    sa.text(
                        f"UPDATE {table_name} SET {col_name} = NULL "
                        f"WHERE {col_name} IS NOT NULL AND jsonb_typeof({col_name}) = 'null'"
                    )
                )
        for table_name, col_name in _JSON_LIST_COLUMNS:
            if _has_column(table_name, col_name):
                bind.execute(
                    sa.text(
                        f"UPDATE {table_name} SET {col_name} = '[]'::jsonb "
                        f"WHERE {col_name} IS NULL OR jsonb_typeof({col_name}) = 'null'"
                    )
                )
        for table_name, col_name in _JSON_DICT_COLUMNS:
            if _has_column(table_name, col_name):
                bind.execute(
                    sa.text(
                        f"UPDATE {table_name} SET {col_name} = '{{}}'::jsonb "
                        f"WHERE {col_name} IS NULL OR jsonb_typeof({col_name}) = 'null'"
                    )
                )
        return

    for table_name, col_name in _NULLABLE_JSON_COLUMNS:
        if _has_column(table_name, col_name):
            bind.execute(
                sa.text(
                    f"UPDATE {table_name} SET {col_name} = NULL "
                    f"WHERE {col_name} IS NOT NULL "
                    f"AND trim(CAST({col_name} AS TEXT)) = 'null'"
                )
            )
    for table_name, col_name in _JSON_LIST_COLUMNS:
        if _has_column(table_name, col_name):
            bind.execute(
                sa.text(
                    f"UPDATE {table_name} SET {col_name} = '[]' "
                    f"WHERE {col_name} IS NULL "
                    f"OR trim(CAST({col_name} AS TEXT)) = 'null'"
                )
            )
    for table_name, col_name in _JSON_DICT_COLUMNS:
        if _has_column(table_name, col_name):
            bind.execute(
                sa.text(
                    f"UPDATE {table_name} SET {col_name} = '{{}}' "
                    f"WHERE {col_name} IS NULL "
                    f"OR trim(CAST({col_name} AS TEXT)) = 'null'"
                )
            )


def upgrade() -> None:
    """幂等执行 V018：方言安全扩列、在线脏数据修复、唯一索引补齐与账本同步。"""
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    # SQLite 文本列无长度限制且未启用 batch 模式，仅 PostgreSQL 执行列宽调整
    if dialect_name == "postgresql":
        op.alter_column(
            "audit_logs",
            "resource_id",
            existing_type=sa.String(64),
            type_=sa.String(512),
            existing_nullable=True,
        )
        op.alter_column(
            "llm_configs",
            "api_key",
            existing_type=sa.String(500),
            type_=sa.String(1024),
            existing_nullable=False,
        )
        op.alter_column(
            "test_runs",
            "callback_url",
            existing_type=sa.String(1000),
            type_=sa.String(2000),
            existing_nullable=True,
        )

    # 离线 --sql 禁止输出依赖在线查询结果的脏数据修复脚本
    if not context.is_offline_mode():
        _dedupe_test_case_codes(bind)
        _dedupe_case_revisions(bind)
        _dedupe_llm_defaults(bind, dialect_name)
        _cleanup_json_null_payloads(bind, dialect_name)

    _ensure_index(
        "uq_case_revisions_case_id_version",
        "case_revisions",
        ["case_id", "version"],
        unique=True,
    )
    _ensure_index(
        "uq_test_cases_project_case_code",
        "test_cases",
        ["project_id", "case_code"],
        unique=True,
        sqlite_where=sa.text("case_code != ''"),
        postgresql_where=sa.text("case_code != ''"),
    )
    _ensure_index(
        "uq_llm_configs_single_default",
        "llm_configs",
        ["is_default"],
        unique=True,
        sqlite_where=sa.text("is_default = 1"),
        postgresql_where=sa.text("is_default IS TRUE"),
    )

    from api_pilot.core.migrations import sync_schema_migrations_ledger

    sync_schema_migrations_ledger(
        bind,
        up_to_version="V018",
        offline=context.is_offline_mode(),
    )


def downgrade() -> None:
    """前向生产迁移禁止假回滚，回退请通过备份恢复。"""
    raise NotImplementedError("Forward-only migration")
