"""Pytest 全局默认隔离夹具：离线宽松环境与可复用的数据库/HTTP 客户端/本地靶场夹具。"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from helpers import start_uvicorn_server
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import reset_llm_circuit_breakers
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.main import app
from api_pilot.services.auth_service import reset_api_token_touch_cache
from api_pilot.services.oidc_service import clear_oidc_caches
from target_app.main import app as target_app, reset_state as reset_target_state


@pytest.fixture(autouse=True)
def _default_offline_test_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """为单元测试提供离线宽松默认环境变量，显式传参的 Settings(...) 仍优先覆盖。"""
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("AUTH_ENABLED", "false")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    get_settings.cache_clear()
    reset_coordinator()
    reset_llm_circuit_breakers()
    clear_oidc_caches()
    reset_api_token_touch_cache()
    yield
    get_settings.cache_clear()
    reset_coordinator()
    reset_llm_circuit_breakers()
    clear_oidc_caches()
    reset_api_token_touch_cache()


@pytest.fixture
def db_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Engine]:
    """创建隔离的文件型 SQLite 引擎并设置独立的 CASES_DIR。"""
    monkeypatch.setenv("CASES_DIR", str(tmp_path / "cases"))
    get_settings.cache_clear()
    test_engine = create_db_engine(f"sqlite:///{tmp_path / 'test_api_pilot.db'}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()
    get_settings.cache_clear()


@pytest.fixture
def db_session(db_engine: Engine) -> Iterator[Session]:
    """提供绑定到隔离测试引擎的 SQLAlchemy 会话。"""
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    session = factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """提供挂载隔离数据库、工作目录、RUNS_DIR/CASES_DIR 与 mock LLM 的 AsyncClient。"""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir), llm_mode="mock")

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture
def live_target_base_url() -> Iterator[str]:
    """在本地随机空闲端口的后台线程启动 target_app 靶场服务。"""
    reset_target_state()
    try:
        with start_uvicorn_server(target_app) as url:
            yield url
    finally:
        reset_target_state()
