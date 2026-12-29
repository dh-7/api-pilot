"""SQLAlchemy 2.0 database engine, session management, and schema initialization."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager, suppress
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


def create_db_engine(
    database_url: str | None = None,
    *,
    apply_statement_timeout: bool = True,
) -> Engine:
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

    connect_args: dict[str, Any] = {
        "connect_timeout": max(1, int(settings.db_connect_timeout_seconds)),
        "keepalives": 1,
        "keepalives_idle": 30,
        "keepalives_interval": 10,
        "keepalives_count": 5,
    }
    if apply_statement_timeout:
        pg_opts: list[str] = []
        stmt_ms = int(settings.db_statement_timeout_ms)
        idle_ms = int(settings.db_idle_in_transaction_timeout_ms)
        if stmt_ms > 0:
            pg_opts.append(f"-c statement_timeout={stmt_ms}")
        if idle_ms > 0:
            pg_opts.append(f"-c idle_in_transaction_session_timeout={idle_ms}")
        if pg_opts:
            connect_args["options"] = " ".join(pg_opts)

    db_engine = create_engine(
        url,
        pool_size=max(1, int(settings.db_pool_size)),
        max_overflow=max(0, int(settings.db_max_overflow)),
        pool_timeout=max(1, int(settings.db_pool_timeout_seconds)),
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args=connect_args,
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


@contextmanager
def open_request_db_session(request: Any) -> Iterator[Session]:
    """打开与请求上下文一致的短生命周期 DB Session，透明兼容 dependency_overrides[get_db]。"""
    overrides = getattr(getattr(request, "app", None), "dependency_overrides", None)
    provider = overrides.get(get_db) if isinstance(overrides, dict) else None
    if provider is None:
        with SessionLocal() as db:
            yield db
        return
    resolved = provider()
    if isinstance(resolved, Iterator):
        normal_exit = False
        try:
            yield next(resolved)
            normal_exit = True
        finally:
            if normal_exit:
                with suppress(StopIteration):
                    next(resolved)
            close_fn = getattr(resolved, "close", None)
            if callable(close_fn):
                close_fn()
        return
    yield resolved


async def run_in_db_thread[T](
    request: Any,
    fn: Callable[[Session], T],
) -> T:
    """在工作线程以独立短生命周期 Session 执行同步 ORM 逻辑，透明兼容 dependency_overrides。"""

    def _run() -> T:
        with open_request_db_session(request) as db:
            return fn(db)

    return await asyncio.to_thread(_run)
