"""Alembic 双方言迁移环境配置（兼容独立 CLI 与运行时绑定连接）。"""

from __future__ import annotations

from contextlib import suppress
from logging.config import fileConfig

from sqlalchemy import Connection, text

import api_pilot.models  # noqa: F401
from alembic import context
from api_pilot.core.config import get_settings
from api_pilot.core.db import Base, create_db_engine, normalize_database_url
from api_pilot.core.migrations import migration_advisory_lock

config = context.config

if config.config_file_name is not None and not config.attributes.get("skip_logging_config"):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _resolve_url() -> str:
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return normalize_database_url(configured)
    return normalize_database_url(get_settings().database_url)


def run_migrations_offline() -> None:
    """以离线模式生成 SQL 脚本。"""
    url = _resolve_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _configure_and_run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        transaction_per_migration=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """以在线模式执行迁移，优先复用外部传入的 SQLAlchemy Connection。"""
    external_conn = config.attributes.get("connection")
    if external_conn is not None:
        _configure_and_run(external_conn)
        return

    engine = create_db_engine(_resolve_url())
    try:
        if engine.dialect.name == "postgresql":
            # 多实例抢跑序列化，并为 DDL 设置会话级 lock_timeout 防锁等待雪崩
            with migration_advisory_lock(engine):
                with engine.connect() as connection:
                    connection.execute(text("SET lock_timeout = '5s'"))
                    connection.commit()
                    try:
                        _configure_and_run(connection)
                        connection.commit()
                    finally:
                        with suppress(Exception):
                            connection.rollback()
                        with suppress(Exception):
                            connection.execute(text("RESET lock_timeout"))
                            connection.commit()
        else:
            with engine.connect() as connection:
                _configure_and_run(connection)
                connection.commit()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
