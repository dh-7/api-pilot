"""Versioned database schema migration manager (V001 ~ V007) with checksum tracking."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection, Engine, inspect, text

from api_pilot.core.security import encrypt_secret_value, is_encrypted_secret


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


def run_migrations(target_engine: Engine) -> list[str]:
    """Apply all pending versioned migrations in order and return newly applied version codes."""
    _ensure_migrations_table(target_engine)
    with target_engine.begin() as conn:
        existing = {
            str(row[0])
            for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }

    newly_applied: list[str] = []
    for spec in MIGRATIONS:
        # Always execute idempotent column backfill on SQLite to heal partial legacy schemas
        spec.upgrade_fn(target_engine)
        if spec.version not in existing:
            now_iso = datetime.now(UTC).isoformat()
            with target_engine.begin() as conn:
                conn.execute(
                    text(
                        """
                        INSERT OR IGNORE INTO schema_migrations
                        (version, name, checksum, applied_at)
                        VALUES (:version, :name, :checksum, :applied_at)
                        """
                    ),
                    {
                        "version": spec.version,
                        "name": spec.name,
                        "checksum": spec.checksum,
                        "applied_at": now_iso,
                    },
                )
            newly_applied.append(spec.version)
    return newly_applied


def get_migration_status(target_engine: Engine | Connection) -> dict[str, Any]:
    """Return current schema migration status and applied history."""
    engine_obj = target_engine.engine if isinstance(target_engine, Connection) else target_engine
    _ensure_migrations_table(engine_obj)
    with engine_obj.begin() as conn:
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
