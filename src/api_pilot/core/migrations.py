"""Versioned database schema migration manager (V001 ~ V011) with checksum tracking."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from alembic.config import Config as AlembicConfig
from sqlalchemy import Connection, Engine, bindparam, inspect, text
from sqlalchemy.engine.mock import MockConnection

from alembic import command as alembic_command
from api_pilot.core.security import encrypt_secret_value, is_encrypted_secret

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
                except Exception:
                    pass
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
    upgrade_fn: Callable[[Engine], None]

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


def _ensure_column_cross_dialect(
    target_engine: Engine,
    table_name: str,
    col_name: str,
    sqlite_ddl: str,
    pg_ddl: str | None = None,
) -> None:
    inspector = inspect(target_engine)
    if not inspector.has_table(table_name):
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if col_name in existing:
        return
    ddl = pg_ddl if (target_engine.dialect.name == "postgresql" and pg_ddl) else sqlite_ddl
    with target_engine.begin() as conn:
        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {ddl}"))


def _v008_enterprise_distributed_and_governance(target_engine: Engine) -> None:
    """V008: 创建 project_data_files 表并补齐分布式队列、审核状态机与 OIDC 字段。"""
    from api_pilot.core.db import Base
    from api_pilot.models.data_file import ProjectDataFile

    inspector = inspect(target_engine)
    if not inspector.has_table(ProjectDataFile.__tablename__):
        Base.metadata.create_all(
            bind=target_engine,
            tables=[Base.metadata.tables[ProjectDataFile.__tablename__]],
        )

    _ensure_column_cross_dialect(
        target_engine,
        "projects",
        "auto_approve_on_trial_pass",
        "BOOLEAN NOT NULL DEFAULT 0",
        "BOOLEAN NOT NULL DEFAULT FALSE",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_cases",
        "review_status",
        "VARCHAR(32) NOT NULL DEFAULT 'approved'",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_cases",
        "reviewed_by",
        "INTEGER REFERENCES users(id) ON DELETE SET NULL",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_cases",
        "reviewed_at",
        "DATETIME",
        "TIMESTAMPTZ",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_suites",
        "parallelism",
        "INTEGER NOT NULL DEFAULT 1",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_suites",
        "timeout_seconds",
        "INTEGER",
    )
    _ensure_column_cross_dialect(target_engine, "test_runs", "worker_id", "VARCHAR(128)")
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "claimed_at", "DATETIME", "TIMESTAMPTZ"
    )
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "heartbeat_at", "DATETIME", "TIMESTAMPTZ"
    )
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "lease_expires_at", "DATETIME", "TIMESTAMPTZ"
    )
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "timeout_seconds", "INTEGER NOT NULL DEFAULT 7200"
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_runs",
        "allow_draft",
        "BOOLEAN NOT NULL DEFAULT 0",
        "BOOLEAN NOT NULL DEFAULT FALSE",
    )
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "case_id_filter", "JSON", "JSONB"
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_runs",
        "parent_run_id",
        "INTEGER REFERENCES test_runs(id) ON DELETE SET NULL",
    )
    _ensure_column_cross_dialect(target_engine, "test_runs", "callback_url", "VARCHAR(1000)")
    _ensure_column_cross_dialect(
        target_engine, "test_runs", "callback_meta", "JSON", "JSONB"
    )
    _ensure_column_cross_dialect(
        target_engine, "users", "auth_provider", "VARCHAR(32) NOT NULL DEFAULT 'local'"
    )
    _ensure_column_cross_dialect(
        target_engine, "users", "external_subject", "VARCHAR(255)"
    )

    inspector = inspect(target_engine)
    index_defs = (
        ("test_cases", "ix_test_cases_review_status", "review_status", False),
        ("test_runs", "ix_test_runs_worker_id", "worker_id", False),
        ("test_runs", "ix_test_runs_lease_expires_at", "lease_expires_at", False),
        ("test_runs", "ix_test_runs_parent_run_id", "parent_run_id", False),
        ("users", "uq_users_provider_subject", "auth_provider, external_subject", True),
    )
    with target_engine.begin() as conn:
        for table_name, index_name, cols, unique in index_defs:
            if inspector.has_table(table_name):
                uniq_kw = "UNIQUE " if unique else ""
                conn.execute(
                    text(
                        f"CREATE {uniq_kw}INDEX IF NOT EXISTS {index_name} "
                        f"ON {table_name} ({cols})"
                    )
                )


def _v009_endpoint_description(target_engine: Engine) -> None:
    """V009: 为 api_endpoints 增补可空 description 文本列（不参与 contract_hash 计算）。"""
    _ensure_column_cross_dialect(target_engine, "api_endpoints", "description", "TEXT")


def _v010_async_ai_jobs_and_llm_tuning(target_engine: Engine) -> None:
    """V010: 创建 ai_generation_jobs 表并向 llm_configs 增补模型级调优列。"""
    from api_pilot.core.db import Base
    from api_pilot.models.ai_generation_job import AiGenerationJob

    inspector = inspect(target_engine)
    if not inspector.has_table(AiGenerationJob.__tablename__):
        Base.metadata.create_all(
            bind=target_engine,
            tables=[Base.metadata.tables[AiGenerationJob.__tablename__]],
        )

    _ensure_column_cross_dialect(target_engine, "llm_configs", "timeout_seconds", "INTEGER")
    _ensure_column_cross_dialect(target_engine, "llm_configs", "reasoning_effort", "VARCHAR(32)")
    _ensure_column_cross_dialect(target_engine, "llm_configs", "max_tokens", "INTEGER")
    _ensure_column_cross_dialect(
        target_engine,
        "llm_configs",
        "temperature",
        "REAL",
        "DOUBLE PRECISION",
    )

    inspector = inspect(target_engine)
    if inspector.has_table(AiGenerationJob.__tablename__):
        index_defs = (
            ("ix_ai_jobs_project_created_at", "project_id, created_at"),
            ("ix_ai_jobs_status_lease", "status, lease_expires_at"),
        )
        with target_engine.begin() as conn:
            for index_name, cols in index_defs:
                conn.execute(
                    text(
                        f"CREATE INDEX IF NOT EXISTS {index_name} "
                        f"ON {AiGenerationJob.__tablename__} ({cols})"
                    )
                )


def _v011_rest_completeness_and_mock_stubs(target_engine: Engine) -> None:
    """V011: 环境全局能力、测试集复用与会话保持、流控列、调度时区与项目契约 Mock 桩表。"""
    from api_pilot.core.db import Base
    from api_pilot.models.mock_stub import MockStub

    inspector = inspect(target_engine)
    if not inspector.has_table(MockStub.__tablename__):
        Base.metadata.create_all(
            bind=target_engine,
            tables=[Base.metadata.tables[MockStub.__tablename__]],
        )

    _ensure_column_cross_dialect(
        target_engine,
        "environments",
        "default_headers",
        "JSON NOT NULL DEFAULT '{}'",
        "JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "environments",
        "verify_tls",
        "BOOLEAN NOT NULL DEFAULT 1",
        "BOOLEAN NOT NULL DEFAULT TRUE",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "environments",
        "service_urls",
        "JSON NOT NULL DEFAULT '{}'",
        "JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "environments",
        "auth_config",
        "JSON",
        "JSONB",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_cases",
        "skip_if",
        "JSON",
        "JSONB",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_cases",
        "for_each",
        "JSON",
        "JSONB",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_suites",
        "setup_suite_id",
        "INTEGER REFERENCES test_suites(id) ON DELETE SET NULL",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "test_suites",
        "persist_cookies",
        "BOOLEAN NOT NULL DEFAULT 0",
        "BOOLEAN NOT NULL DEFAULT FALSE",
    )
    _ensure_column_cross_dialect(
        target_engine,
        "regression_schedules",
        "timezone",
        "VARCHAR(64) NOT NULL DEFAULT 'UTC'",
    )

    inspector = inspect(target_engine)
    if inspector.has_table(MockStub.__tablename__):
        with target_engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_mock_stubs_project_enabled "
                    f"ON {MockStub.__tablename__} (project_id, enabled)"
                )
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
        upgrade_fn=_v008_enterprise_distributed_and_governance,
    ),
    MigrationSpec(
        version="V009",
        name="endpoint_description_column",
        description="Add nullable description TEXT column to api_endpoints for richer AI context",
        upgrade_fn=_v009_endpoint_description,
    ),
    MigrationSpec(
        version="V010",
        name="async_ai_jobs_and_llm_tuning",
        description=(
            "Create ai_generation_jobs table and add nullable LLM tuning columns to llm_configs"
        ),
        upgrade_fn=_v010_async_ai_jobs_and_llm_tuning,
    ),
    MigrationSpec(
        version="V011",
        name="rest_completeness_and_mock_stubs",
        description=(
            "Add env global headers/TLS/service_urls/auth_config, suite setup/cookies, "
            "case flow control, schedule timezone, and mock_stubs table"
        ),
        upgrade_fn=_v011_rest_completeness_and_mock_stubs,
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


def _sync_alembic_head(target_engine: Engine, *, had_v007_before: bool) -> None:
    """保持 alembic_version 与 schema_migrations 账本版本一致。"""
    alembic_ini = _PROJECT_ROOT / "alembic.ini"
    alembic_dir = _PROJECT_ROOT / "alembic"
    if not alembic_ini.is_file() or not alembic_dir.is_dir():
        return

    inspector = inspect(target_engine)
    current_rev: str | None = None
    if inspector.has_table("alembic_version"):
        with target_engine.begin() as conn:
            row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
            if row is not None:
                current_rev = str(row[0])

    if current_rev == HEAD_MIGRATION_VERSION:
        return

    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(alembic_dir))
    cfg.attributes["skip_logging_config"] = True
    with target_engine.connect() as conn:
        cfg.attributes["connection"] = conn
        if current_rev is None and had_v007_before:
            alembic_command.stamp(cfg, "V007")
        alembic_command.upgrade(cfg, "head")
        conn.commit()


def run_migrations(target_engine: Engine) -> list[str]:
    """Apply all pending versioned migrations in order and return newly applied version codes."""
    with migration_advisory_lock(target_engine):
        _ensure_migrations_table(target_engine)
        with target_engine.begin() as conn:
            existing = {
                str(row[0])
                for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
            }

        had_v007_before = "V007" in existing
        is_sqlite = target_engine.dialect.name == "sqlite"
        is_pg = target_engine.dialect.name == "postgresql"
        newly_applied: list[str] = []
        for spec in MIGRATIONS:
            # 仅对未应用版本执行迁移；SQLite 额外允许旧库增量列兜底补全，PG 禁止重复全量跑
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
                newly_applied.append(spec.version)

        _sync_alembic_head(target_engine, had_v007_before=had_v007_before)
        return newly_applied


def get_migration_status(target_engine: Engine | Connection) -> dict[str, Any]:
    """只读返回当前数据库迁移版本与账本历史（严禁执行任何建表或写 DDL）。"""
    engine_obj = target_engine.engine if isinstance(target_engine, Connection) else target_engine
    if not inspect(engine_obj).has_table("schema_migrations"):
        return {
            "head_version": HEAD_MIGRATION_VERSION,
            "current_version": None,
            "up_to_date": False,
            "total_migrations": len(MIGRATIONS),
            "applied_count": 0,
            "applied": [],
        }
    with engine_obj.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT version, name, checksum, applied_at "
                "FROM schema_migrations ORDER BY version ASC"
            )
        ).fetchall()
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
    return {
        "head_version": HEAD_MIGRATION_VERSION,
        "current_version": current_version,
        "up_to_date": current_version == HEAD_MIGRATION_VERSION,
        "total_migrations": len(MIGRATIONS),
        "applied_count": len(applied),
        "applied": applied,
    }
