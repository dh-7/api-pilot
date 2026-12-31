"""Versioned database schema migration manager (V001~V007 shims + Alembic V008+)."""

from __future__ import annotations

import hashlib
import logging
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from alembic.config import Config as AlembicConfig
from sqlalchemy import Connection, Engine, bindparam, inspect, text
from sqlalchemy.engine.mock import MockConnection

from alembic import command as alembic_command
from api_pilot.core.security import encrypt_secret_value, is_encrypted_secret

logger = logging.getLogger(__name__)
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_PG_MIGRATION_ADVISORY_LOCK_KEY = 6174202601
_LOCAL_MIGRATION_LOCK = threading.RLock()
_MIGRATION_LOCK_TLS = threading.local()


@contextmanager
def migration_advisory_lock(target_engine: Engine) -> Iterator[None]:
    """Serialize DDL and migration execution across threads and PostgreSQL processes (reentrant)."""
    depths: dict[str, int] | None = getattr(_MIGRATION_LOCK_TLS, "depths", None)
    if depths is None:
        depths = {}
        _MIGRATION_LOCK_TLS.depths = depths

    lock_scope = str(target_engine.url)
    current_depth = depths.get(lock_scope, 0)
    if current_depth > 0:
        depths[lock_scope] = current_depth + 1
        try:
            yield
        finally:
            if depths[lock_scope] <= 1:
                depths.pop(lock_scope, None)
            else:
                depths[lock_scope] -= 1
        return

    if target_engine.dialect.name == "postgresql":
        with target_engine.connect() as lock_conn:
            lock_conn = lock_conn.execution_options(isolation_level="AUTOCOMMIT")
            lock_conn.execute(text("SET statement_timeout = 0"))
            lock_conn.execute(
                text("SELECT pg_advisory_lock(:lock_key)"),
                {"lock_key": _PG_MIGRATION_ADVISORY_LOCK_KEY},
            )
            depths[lock_scope] = 1
            try:
                yield
            finally:
                depths.pop(lock_scope, None)
                try:
                    lock_conn.execute(
                        text("SELECT pg_advisory_unlock(:lock_key)"),
                        {"lock_key": _PG_MIGRATION_ADVISORY_LOCK_KEY},
                    )
                    with suppress(Exception):
                        lock_conn.execute(text("RESET statement_timeout"))
                except Exception:
                    logger.error(
                        "Failed to unlock PostgreSQL migration advisory lock; "
                        "invalidating lock connection to force server-side release",
                        exc_info=True,
                    )
                    with suppress(Exception):
                        lock_conn.invalidate()
        return

    with _LOCAL_MIGRATION_LOCK:
        depths[lock_scope] = 1
        try:
            yield
        finally:
            depths.pop(lock_scope, None)


@dataclass(slots=True, frozen=True)
class MigrationSpec:
    """Specification for a single versioned schema migration."""

    version: str
    name: str
    description: str
    upgrade_fn: Callable[[Engine], None] | None = None

    @property
    def checksum(self) -> str:
        raw = f"{self.version}:{self.name}:{self.description}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]


def _add_missing_sqlite_columns(
    target_engine: Engine,
    table_name: str,
    column_ddls: tuple[tuple[str, str], ...],
) -> None:
    if target_engine.dialect.name != "sqlite":
        return
    inspector = inspect(target_engine)
    if not inspector.has_table(table_name):
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {ddl}"))


def _v001_initial_core(_engine: Engine) -> None:
    """V001: Base 8 core tables created via SQLAlchemy metadata."""
    return None


def _v002_eight_element_cases_and_ddt(target_engine: Engine) -> None:
    """V002: 8-element test case columns and DDT paths."""
    _add_missing_sqlite_columns(
        target_engine,
        "test_cases",
        (
            ("case_code", "VARCHAR(64) NOT NULL DEFAULT ''"),
            ("module", "VARCHAR(100) NOT NULL DEFAULT 'default'"),
            ("priority", "VARCHAR(16) NOT NULL DEFAULT 'P1'"),
            ("preconditions", "JSON NOT NULL DEFAULT '[]'"),
            ("steps", "JSON NOT NULL DEFAULT '[]'"),
            ("test_data", "JSON NOT NULL DEFAULT '{}'"),
            ("expected_result", "TEXT NOT NULL DEFAULT ''"),
            ("parameters", "JSON NOT NULL DEFAULT '[]'"),
            ("data_file", "VARCHAR(500)"),
            ("yaml_path", "VARCHAR(500)"),
        ),
    )


def _v003_openapi_deprecation_and_load_profile(target_engine: Engine) -> None:
    """V003: Endpoint deprecation flag and case phase / load_profile columns."""
    _add_missing_sqlite_columns(
        target_engine,
        "api_endpoints",
        (("is_deprecated", "BOOLEAN NOT NULL DEFAULT 0"),),
    )
    _add_missing_sqlite_columns(
        target_engine,
        "test_cases",
        (
            ("phase", "VARCHAR(16) NOT NULL DEFAULT 'main'"),
            ("load_profile", "JSON"),
        ),
    )


def _v004_deep_contract_and_four_state_runs(target_engine: Engine) -> None:
    """V004: Contract hash/version, coverage points, depends_on, and 4-state run metrics."""
    _add_missing_sqlite_columns(
        target_engine,
        "api_endpoints",
        (
            ("is_spec_deprecated", "BOOLEAN NOT NULL DEFAULT 0"),
            ("contract_hash", "VARCHAR(64)"),
            ("contract_version", "VARCHAR(64)"),
        ),
    )
    _add_missing_sqlite_columns(
        target_engine,
        "test_cases",
        (
            ("coverage_points", "JSON NOT NULL DEFAULT '[]'"),
            ("depends_on", "JSON NOT NULL DEFAULT '[]'"),
            ("version", "INTEGER NOT NULL DEFAULT 1"),
            ("contract_fingerprint", "VARCHAR(64)"),
        ),
    )
    _add_missing_sqlite_columns(
        target_engine,
        "test_runs",
        (
            ("skipped", "INTEGER NOT NULL DEFAULT 0"),
            ("trigger_source", "VARCHAR(32) NOT NULL DEFAULT 'manual'"),
            (
                "schedule_id",
                "INTEGER REFERENCES regression_schedules(id) ON DELETE SET NULL",
            ),
        ),
    )
    _add_missing_sqlite_columns(
        target_engine,
        "case_results",
        (
            ("coverage_points", "JSON NOT NULL DEFAULT '[]'"),
            ("attempts", "INTEGER NOT NULL DEFAULT 1"),
            ("dataset_row_index", "INTEGER"),
            ("diagnosis_category", "VARCHAR(64)"),
        ),
    )


def _v005_self_healing_and_schedules(_engine: Engine) -> None:
    """V005: Self-healing revisions/proposals and regression schedules tables."""
    return None


def _v006_production_rbac_encryption_audit_usage(target_engine: Engine) -> None:
    """V006: Add environments.secret_vars and encrypt any legacy plaintext llm_configs.api_key."""
    _add_missing_sqlite_columns(
        target_engine,
        "environments",
        (("secret_vars", "JSON NOT NULL DEFAULT '{}'"),),
    )
    inspector = inspect(target_engine)
    if not inspector.has_table("llm_configs"):
        return
    with target_engine.begin() as conn:
        rows = conn.execute(text("SELECT id, api_key FROM llm_configs")).fetchall()
        for row_id, raw_key in rows:
            if isinstance(raw_key, str) and raw_key and not is_encrypted_secret(raw_key):
                encrypted = encrypt_secret_value(raw_key)
                conn.execute(
                    text("UPDATE llm_configs SET api_key = :enc WHERE id = :id"),
                    {"enc": encrypted, "id": row_id},
                )


def _v007_production_security_hardening_and_indexes(target_engine: Engine) -> None:
    """V007: Add users.token_version/must_change_password and hot composite indexes."""
    _add_missing_sqlite_columns(
        target_engine,
        "users",
        (
            ("token_version", "INTEGER NOT NULL DEFAULT 1"),
            ("must_change_password", "BOOLEAN NOT NULL DEFAULT 0"),
        ),
    )
    inspector = inspect(target_engine)
    index_defs = (
        ("test_runs", "ix_test_runs_status_finished_at", "status, finished_at"),
        ("audit_logs", "ix_audit_logs_project_created_at", "project_id, created_at"),
        ("llm_usage_logs", "ix_llm_usage_logs_project_created_at", "project_id, created_at"),
    )
    with target_engine.begin() as conn:
        for table_name, index_name, cols in index_defs:
            if inspector.has_table(table_name):
                conn.execute(
                    text(f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} ({cols})")
                )


MIGRATIONS: tuple[MigrationSpec, ...] = (
    MigrationSpec(
        version="V001",
        name="initial_core_tables",
        description="Initialize core 8 ORM tables for projects, endpoints, cases, suites, runs",
        upgrade_fn=_v001_initial_core,
    ),
    MigrationSpec(
        version="V002",
        name="eight_element_cases_and_ddt",
        description="Add 8-element QA case fields, DDT parameters/data_file, and YAML storage path",
        upgrade_fn=_v002_eight_element_cases_and_ddt,
    ),
    MigrationSpec(
        version="V003",
        name="openapi_deprecation_and_load_profile",
        description="Add endpoint deprecation flag, test case phase, and load_profile",
        upgrade_fn=_v003_openapi_deprecation_and_load_profile,
    ),
    MigrationSpec(
        version="V004",
        name="deep_contract_and_four_state_runs",
        description="Add contract hash/version, coverage_points, depends_on, and skipped 4-state",
        upgrade_fn=_v004_deep_contract_and_four_state_runs,
    ),
    MigrationSpec(
        version="V005",
        name="self_healing_and_schedules",
        description="Add case_revisions, case_repair_proposals, and regression_schedules tables",
        upgrade_fn=_v005_self_healing_and_schedules,
    ),
    MigrationSpec(
        version="V006",
        name="production_rbac_encryption_audit_usage",
        description=(
            "Add RBAC users/members/tokens, audit_logs, llm_usage_logs, and secret encryption"
        ),
        upgrade_fn=_v006_production_rbac_encryption_audit_usage,
    ),
    MigrationSpec(
        version="V007",
        name="production_security_hardening_and_indexes",
        description=(
            "Add users.token_version, users.must_change_password, and composite query indexes"
        ),
        upgrade_fn=_v007_production_security_hardening_and_indexes,
    ),
    MigrationSpec(
        version="V008",
        name="enterprise_distributed_and_governance",
        description=(
            "Add project_data_files table, worker lease queue columns, case review gate, and OIDC"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V009",
        name="endpoint_description_column",
        description="Add nullable description TEXT column to api_endpoints for richer AI context",
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V010",
        name="async_ai_jobs_and_llm_tuning",
        description=(
            "Create ai_generation_jobs table and add nullable LLM tuning columns to llm_configs"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V011",
        name="rest_completeness_and_mock_stubs",
        description=(
            "Add env global headers/TLS/service_urls/auth_config, suite setup/cookies, "
            "case flow control, schedule timezone, and mock_stubs table"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V012",
        name="prod_perf_and_mock_tokens",
        description=(
            "Add project_mock_tokens table for revocable mock tokens and "
            "case_results(run_id, status, id) composite index"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V013",
        name="qa_power_features",
        description=(
            "Add environments.auth_profiles/data_sources and "
            "test_cases.auth_profile/data_checks columns"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V014",
        name="suite_setup_failure_policy",
        description="Add test_suites.setup_failure_policy column (fail_fast | dependents_only)",
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V015",
        name="domain_context_and_llm_task_routes",
        description=(
            "Add projects.domain_context, api_endpoints.domain_context JSON/JSONB columns "
            "and llm_task_routes table for task-level LLM routing"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V016",
        name="pre_vars_and_helper_hooks",
        description=(
            "Add environments.pre_var_presets, environments.helper_hooks, and "
            "test_cases.pre_vars JSON/JSONB columns for declarative preprocessing and helper hooks"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V017",
        name="case_post_vars",
        description=(
            "Add test_cases.post_vars JSON/JSONB column for post-response variable pipeline"
        ),
        upgrade_fn=None,
    ),
    MigrationSpec(
        version="V018",
        name="audit_remediation_hardening",
        description=(
            "Widen audit_logs.resource_id/llm_configs.api_key/test_runs.callback_url, "
            "add unique/partial indexes on case_revisions/test_cases/llm_configs, "
            "and normalize legacy JSON 'null' payloads"
        ),
        upgrade_fn=None,
    ),
)

HEAD_MIGRATION_VERSION = MIGRATIONS[-1].version


def _ensure_migrations_table(target_engine: Engine) -> None:
    with target_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(32) PRIMARY KEY,
                    name VARCHAR(200) NOT NULL,
                    checksum VARCHAR(64) NOT NULL,
                    applied_at VARCHAR(64) NOT NULL
                )
                """
            )
        )


def sync_schema_migrations_ledger(
    conn: Any,
    *,
    up_to_version: str | None = None,
    offline: bool = False,
) -> None:
    """确保 schema_migrations 账本按目标版本精确记录迁移（兼容 Alembic 在线与 --sql 离线模式）。"""
    is_offline = bool(offline or isinstance(conn, MockConnection))
    conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version VARCHAR(32) PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                checksum VARCHAR(64) NOT NULL,
                applied_at VARCHAR(64) NOT NULL
            )
            """
        )
    )
    if is_offline:
        existing: set[str] = set()
    else:
        existing = {
            str(row[0])
            for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }
    now_iso = datetime.now(UTC).isoformat()
    dialect_name = conn.dialect.name
    for spec in MIGRATIONS:
        if spec.version not in existing:
            if dialect_name == "postgresql":
                sql = """
                    INSERT INTO schema_migrations
                    (version, name, checksum, applied_at)
                    VALUES (:version, :name, :checksum, :applied_at)
                    ON CONFLICT (version) DO NOTHING
                """
            elif dialect_name == "sqlite":
                sql = """
                    INSERT OR IGNORE INTO schema_migrations
                    (version, name, checksum, applied_at)
                    VALUES (:version, :name, :checksum, :applied_at)
                """
            else:
                sql = """
                    INSERT INTO schema_migrations
                    (version, name, checksum, applied_at)
                    VALUES (:version, :name, :checksum, :applied_at)
                """
            stmt = text(sql).bindparams(
                bindparam("version", value=spec.version),
                bindparam("name", value=spec.name),
                bindparam("checksum", value=spec.checksum),
                bindparam("applied_at", value=now_iso),
            )
            conn.execute(stmt)
            existing.add(spec.version)
        if up_to_version is not None and spec.version == up_to_version:
            break


def _resolve_alembic_assets() -> tuple[Path, Path]:
    """定位 Alembic 配置与脚本目录；仅当从发行 Wheel 安装且包内资产真实存在时回退。"""
    alembic_ini = _PROJECT_ROOT / "alembic.ini"
    alembic_dir = _PROJECT_ROOT / "alembic"
    if alembic_ini.is_file() and alembic_dir.is_dir():
        return alembic_ini, alembic_dir
    pkg_assets = Path(__file__).resolve().parents[1] / "_alembic_assets"
    pkg_ini = pkg_assets / "alembic.ini"
    pkg_dir = pkg_assets / "alembic"
    if pkg_ini.is_file() and pkg_dir.is_dir():
        return pkg_ini, pkg_dir
    raise FileNotFoundError(
        f"Alembic migration assets missing: ini={alembic_ini}, dir={alembic_dir}"
    )


def _sync_alembic_head(target_engine: Engine, *, existing_versions: set[str]) -> None:
    """保持 alembic_version 与 schema_migrations 单轨一致，缺失迁移脚本时 Fail-Fast。"""
    alembic_ini, alembic_dir = _resolve_alembic_assets()

    inspector = inspect(target_engine)
    current_rev: str | None = None
    if inspector.has_table("alembic_version"):
        with target_engine.begin() as conn:
            row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
            if row is not None:
                current_rev = str(row[0])

    if current_rev == HEAD_MIGRATION_VERSION:
        return

    # 对尚无 alembic_version 表的旧库，按 schema_migrations 最高已应用的 V007+ 版本对齐起点
    stamp_target = "V007"
    if current_rev is None:
        v007_plus = [
            spec.version
            for spec in MIGRATIONS
            if spec.version >= "V007" and spec.version in existing_versions
        ]
        if v007_plus:
            stamp_target = v007_plus[-1]

    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(alembic_dir))
    cfg.attributes["skip_logging_config"] = True
    # 拆分 stamp 与 upgrade 为独立连接，避免残留事务撞上 0006 的 autocommit_block()
    if current_rev is None:
        with target_engine.connect() as stamp_conn:
            cfg.attributes["connection"] = stamp_conn
            alembic_command.stamp(cfg, stamp_target)
            stamp_conn.commit()
    if current_rev != HEAD_MIGRATION_VERSION:
        is_pg = target_engine.dialect.name == "postgresql"
        with target_engine.connect() as upg_conn:
            cfg.attributes["connection"] = upg_conn
            if is_pg:
                upg_conn.execute(text("SET lock_timeout = '5s'"))
                upg_conn.execute(text("SET statement_timeout = 0"))
                upg_conn.commit()
            try:
                alembic_command.upgrade(cfg, "head")
                upg_conn.commit()
            finally:
                if is_pg:
                    with suppress(Exception):
                        upg_conn.rollback()
                    with suppress(Exception):
                        upg_conn.execute(text("RESET statement_timeout"))
                        upg_conn.execute(text("RESET lock_timeout"))
                        upg_conn.commit()


def run_migrations(target_engine: Engine) -> list[str]:
    """统一执行 V001~V007 兼容垫片与 Alembic V008+ 单轨迁移，返回本次新应用版本列表。"""
    with migration_advisory_lock(target_engine):
        _ensure_migrations_table(target_engine)
        with target_engine.begin() as conn:
            before_versions = {
                str(row[0])
                for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
            }

        existing = set(before_versions)
        is_sqlite = target_engine.dialect.name == "sqlite"
        is_pg = target_engine.dialect.name == "postgresql"
        for spec in MIGRATIONS:
            if spec.upgrade_fn is None:
                continue
            # V001~V007：SQLite 允许对存量库幂等补列，PG 空库经 create_all 已建最新表仅登记账本
            if spec.version not in existing or is_sqlite:
                spec.upgrade_fn(target_engine)
            if spec.version not in existing:
                now_iso = datetime.now(UTC).isoformat()
                with target_engine.begin() as conn:
                    if is_pg:
                        insert_sql = """
                            INSERT INTO schema_migrations
                            (version, name, checksum, applied_at)
                            VALUES (:version, :name, :checksum, :applied_at)
                            ON CONFLICT (version) DO NOTHING
                        """
                    elif is_sqlite:
                        insert_sql = """
                            INSERT OR IGNORE INTO schema_migrations
                            (version, name, checksum, applied_at)
                            VALUES (:version, :name, :checksum, :applied_at)
                        """
                    else:
                        insert_sql = """
                            INSERT INTO schema_migrations
                            (version, name, checksum, applied_at)
                            VALUES (:version, :name, :checksum, :applied_at)
                        """
                    conn.execute(
                        text(insert_sql),
                        {
                            "version": spec.version,
                            "name": spec.name,
                            "checksum": spec.checksum,
                            "applied_at": now_iso,
                        },
                    )
                existing.add(spec.version)

        _sync_alembic_head(target_engine, existing_versions=existing)

        with target_engine.begin() as conn:
            after_versions = {
                str(row[0])
                for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
            }

        newly_set = after_versions - before_versions
        return [spec.version for spec in MIGRATIONS if spec.version in newly_set]


def get_migration_status(target_engine: Engine | Connection) -> dict[str, Any]:
    """只读返回当前数据库迁移版本与双账本健康状态（严禁执行任何建表或写 DDL）。"""
    engine_obj = target_engine.engine if isinstance(target_engine, Connection) else target_engine
    inspector = inspect(engine_obj)
    if not inspector.has_table("schema_migrations"):
        return {
            "head_version": HEAD_MIGRATION_VERSION,
            "current_version": None,
            "alembic_version": None,
            "up_to_date": False,
            "total_migrations": len(MIGRATIONS),
            "applied_count": 0,
            "applied": [],
        }
    has_alembic_table = inspector.has_table("alembic_version")
    with engine_obj.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT version, name, checksum, applied_at "
                "FROM schema_migrations ORDER BY version ASC"
            )
        ).fetchall()
        alembic_rows = (
            conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
            if has_alembic_table
            else []
        )
    applied = [
        {
            "version": str(r[0]),
            "name": str(r[1]),
            "checksum": str(r[2]),
            "applied_at": str(r[3]),
        }
        for r in rows
    ]
    current_version = applied[-1]["version"] if applied else None
    alembic_versions = [str(r[0]) for r in alembic_rows]
    alembic_diag: str | list[str] | None
    if not has_alembic_table:
        alembic_diag = None
        alembic_ok = not (current_version is not None and current_version >= "V008")
    elif len(alembic_versions) == 1:
        alembic_diag = alembic_versions[0]
        alembic_ok = alembic_versions[0] == HEAD_MIGRATION_VERSION
    else:
        alembic_diag = alembic_versions
        alembic_ok = False
    return {
        "head_version": HEAD_MIGRATION_VERSION,
        "current_version": current_version,
        "alembic_version": alembic_diag,
        "up_to_date": current_version == HEAD_MIGRATION_VERSION and alembic_ok,
        "total_migrations": len(MIGRATIONS),
        "applied_count": len(applied),
        "applied": applied,
    }
