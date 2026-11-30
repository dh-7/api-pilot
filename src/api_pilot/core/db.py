"""SQLAlchemy 2.0 database engine, session management, and schema initialization."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from api_pilot.core.config import get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def _configure_sqlite(db_engine: Engine) -> None:
    """Enable WAL mode and foreign key constraints on SQLite connections."""

    @event.listens_for(db_engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine for the specified or default URL."""
    url = database_url or get_settings().database_url
    is_sqlite = url.startswith("sqlite")
    connect_args: dict[str, Any] = (
        {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
    )
    db_engine = create_engine(url, connect_args=connect_args, future=True)
    if is_sqlite:
        _configure_sqlite(db_engine)
    return db_engine


engine = create_db_engine()
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def _ensure_sqlite_test_cases_columns(target_engine: Engine) -> None:
    """Backfill new TestCase columns on existing SQLite databases without Alembic."""
    if target_engine.dialect.name != "sqlite":
        return
    inspector = inspect(target_engine)
    if not inspector.has_table("test_cases"):
        return
    existing = {col["name"] for col in inspector.get_columns("test_cases")}
    column_ddls = (
        ("case_code", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("module", "VARCHAR(100) NOT NULL DEFAULT 'default'"),
        ("priority", "VARCHAR(16) NOT NULL DEFAULT 'P1'"),
        ("phase", "VARCHAR(16) NOT NULL DEFAULT 'main'"),
        ("preconditions", "JSON NOT NULL DEFAULT '[]'"),
        ("steps", "JSON NOT NULL DEFAULT '[]'"),
        ("test_data", "JSON NOT NULL DEFAULT '{}'"),
        ("expected_result", "TEXT NOT NULL DEFAULT ''"),
        ("parameters", "JSON NOT NULL DEFAULT '[]'"),
        ("data_file", "VARCHAR(500)"),
        ("load_profile", "JSON"),
        ("coverage_points", "JSON NOT NULL DEFAULT '[]'"),
        ("depends_on", "JSON NOT NULL DEFAULT '[]'"),
        ("version", "INTEGER NOT NULL DEFAULT 1"),
        ("contract_fingerprint", "VARCHAR(64)"),
        ("yaml_path", "VARCHAR(500)"),
    )
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE test_cases ADD COLUMN {col_name} {ddl}"))


def _ensure_sqlite_test_runs_columns(target_engine: Engine) -> None:
    """Backfill new TestRun columns on existing SQLite databases without Alembic."""
    if target_engine.dialect.name != "sqlite":
        return
    inspector = inspect(target_engine)
    if not inspector.has_table("test_runs"):
        return
    existing = {col["name"] for col in inspector.get_columns("test_runs")}
    column_ddls = (
        ("skipped", "INTEGER NOT NULL DEFAULT 0"),
        ("trigger_source", "VARCHAR(32) NOT NULL DEFAULT 'manual'"),
        (
            "schedule_id",
            "INTEGER REFERENCES regression_schedules(id) ON DELETE SET NULL",
        ),
    )
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE test_runs ADD COLUMN {col_name} {ddl}"))


def _ensure_sqlite_case_results_columns(target_engine: Engine) -> None:
    """Backfill new CaseResult columns on existing SQLite databases without Alembic."""
    if target_engine.dialect.name != "sqlite":
        return
    inspector = inspect(target_engine)
    if not inspector.has_table("case_results"):
        return
    existing = {col["name"] for col in inspector.get_columns("case_results")}
    column_ddls = (
        ("coverage_points", "JSON NOT NULL DEFAULT '[]'"),
        ("attempts", "INTEGER NOT NULL DEFAULT 1"),
        ("dataset_row_index", "INTEGER"),
        ("diagnosis_category", "VARCHAR(64)"),
    )
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE case_results ADD COLUMN {col_name} {ddl}"))


def _ensure_sqlite_api_endpoints_columns(target_engine: Engine) -> None:
    """Backfill new ApiEndpoint columns on existing SQLite databases without Alembic."""
    if target_engine.dialect.name != "sqlite":
        return
    inspector = inspect(target_engine)
    if not inspector.has_table("api_endpoints"):
        return
    existing = {col["name"] for col in inspector.get_columns("api_endpoints")}
    column_ddls = (
        ("is_deprecated", "BOOLEAN NOT NULL DEFAULT 0"),
        ("is_spec_deprecated", "BOOLEAN NOT NULL DEFAULT 0"),
        ("contract_hash", "VARCHAR(64)"),
        ("contract_version", "VARCHAR(64)"),
    )
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE api_endpoints ADD COLUMN {col_name} {ddl}"))


def init_db(target_engine: Engine | None = None) -> None:
    """Import all ORM models and create missing database tables."""
    import api_pilot.models  # noqa: F401

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)
    _ensure_sqlite_test_cases_columns(active_engine)
    _ensure_sqlite_api_endpoints_columns(active_engine)
    _ensure_sqlite_test_runs_columns(active_engine)
    _ensure_sqlite_case_results_columns(active_engine)


def get_db() -> Generator[Session, None, None]:
    """Yield a per-request SQLAlchemy database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
