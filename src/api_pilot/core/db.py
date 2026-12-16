"""SQLAlchemy 2.0 database engine, session management, and schema initialization."""

from collections.abc import Generator
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection, Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from api_pilot.core.config import get_settings
from api_pilot.core.migrations import migration_advisory_lock, run_migrations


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


def normalize_database_url(url: str) -> str:
    """将常见 postgresql:// 连接串规范化为 psycopg v3 驱动前缀。"""
    stripped = url.strip()
    if stripped.startswith("postgresql://"):
        return "postgresql+psycopg://" + stripped[len("postgresql://") :]
    if stripped.startswith("postgres://"):
        return "postgresql+psycopg://" + stripped[len("postgres://") :]
    return stripped


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine for the specified or default URL."""
    settings = get_settings()
    url = normalize_database_url(database_url or settings.database_url)
    is_sqlite = url.startswith("sqlite")
    if is_sqlite:
        db_engine = create_engine(
            url,
            connect_args={"check_same_thread": False, "timeout": 30},
            future=True,
        )
        _configure_sqlite(db_engine)
        return db_engine

    db_engine = create_engine(
        url,
        pool_size=max(1, int(settings.db_pool_size)),
        max_overflow=max(0, int(settings.db_max_overflow)),
        pool_pre_ping=True,
        pool_recycle=1800,
        future=True,
    )
    return db_engine


engine = create_db_engine()
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def init_db(target_engine: Engine | None = None) -> None:
    """Import all ORM models, create missing database tables, and run versioned migrations."""
    import api_pilot.models  # noqa: F401

    active_engine = target_engine or engine
    with migration_advisory_lock(active_engine):
        Base.metadata.create_all(bind=active_engine)
        run_migrations(active_engine)


def db_utc_datetime(db: Session, dt: datetime) -> datetime:
    """将时间规范化为匹配当前数据库方言的 UTC 时间（SQLite 去 tzinfo，PG 保留 UTC aware）。"""
    aware_utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        return aware_utc.replace(tzinfo=None)
    return aware_utc


def session_factory_from_db(db: Session) -> sessionmaker[Session]:
    """从请求 Session 提取底层 Engine 构造独立线程安全 Session 工厂（禁止复用 Connection）。"""
    bind = db.get_bind()
    target_engine: Engine = bind.engine if isinstance(bind, Connection) else bind
    return sessionmaker(
        bind=target_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def get_db() -> Generator[Session, None, None]:
    """Yield a per-request SQLAlchemy database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
