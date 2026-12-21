"""测试公共辅助工具：临时 Uvicorn 服务线程、隔离 Settings/DB 构造、依赖覆写与登录轮询。"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase, TestSuite
from api_pilot.services.auth_service import ensure_initial_admin


@contextmanager
def start_uvicorn_server(asgi_app: Any) -> Iterator[str]:
    """在本地随机空闲端口的后台线程启动任意 ASGI 应用并返回基础 URL。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(asgi_app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


def make_test_settings(
    tmp_path: Path,
    db_name: str = "test.db",
    defaults: dict[str, Any] | None = None,
    **overrides: Any,
) -> Settings:
    """构造指向 tmp_path 隔离目录的测试用 Settings 实例。"""
    base: dict[str, Any] = {
        "database_url": f"sqlite:///{(tmp_path / db_name).as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
    }
    if defaults:
        base.update(defaults)
    base.update(overrides)
    return Settings(**base)


def init_isolated_db(
    settings: Settings,
    *,
    with_admin: bool = False,
) -> tuple[Engine, sessionmaker[Session]]:
    """创建并初始化隔离数据库引擎与 Session 工厂（可选预置初始管理员）。"""
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    if with_admin:
        with factory() as db:
            ensure_initial_admin(db, settings=settings)
    return engine, factory


@contextmanager
def override_app_env(
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> Iterator[None]:
    """统一挂载并自动清理 FastAPI 的 get_db 与 get_settings 依赖覆写。"""

    def _override_db() -> Iterator[Session]:
        sess = session_factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        yield
    finally:
        app.dependency_overrides.clear()


def setup_test_app(
    settings: Settings,
) -> tuple[Settings, sessionmaker[Session], TestClient, Engine]:
    """初始化隔离数据库、初始管理员与挂载依赖覆写的同步 TestClient。"""
    reset_coordinator()
    metrics_registry.reset()
    engine, factory = init_isolated_db(settings, with_admin=True)

    def _override_db() -> Iterator[Session]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return settings, factory, TestClient(app), engine


def login_bearer(
    client: TestClient,
    username: str = "admin",
    password: str = "AdminPassword123!",
) -> dict[str, str]:
    """同步 TestClient 登录并返回 Authorization Bearer 请求头。"""
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def async_login_bearer(
    client: httpx.AsyncClient,
    username: str = "admin",
    password: str = "AdminPassword123!",
) -> dict[str, str]:
    """异步 AsyncClient 登录并返回 Authorization Bearer 请求头。"""
    resp = await client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def poll_run_until_done(
    client: httpx.AsyncClient,
    run_id: int,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """轮询 /api/v1/runs/{run_id} 直至终态并返回详情 JSON。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = await client.get(f"/api/v1/runs/{run_id}")
        assert resp.status_code == 200, resp.text
        data: dict[str, Any] = resp.json()
        if data["status"] not in ("pending", "running"):
            return data
        await asyncio.sleep(0.1)
    raise AssertionError(f"Run {run_id} did not finish within {timeout}s")


def seed_project_bundle(
    db: Session,
    *,
    project_name: str = "Demo Project",
    base_url: str = "http://127.0.0.1:8001",
    env_name: str = "local",
    endpoint: tuple[str, str] | None = None,
    cases: list[dict[str, Any]] | None = None,
    suite_name: str | None = None,
) -> dict[str, Any]:
    """一键在数据库预置项目、环境、可选接口、用例与测试集。"""
    project = Project(name=project_name)
    db.add(project)
    db.flush()
    env = Environment(project_id=project.id, name=env_name, base_url=base_url)
    db.add(env)
    db.flush()
    ep_obj: ApiEndpoint | None = None
    if endpoint is not None:
        method, path = endpoint
        ep_obj = ApiEndpoint(
            project_id=project.id,
            method=method,
            path=path,
            summary=f"{method} {path}",
        )
        db.add(ep_obj)
        db.flush()
    case_objs: list[TestCase] = []
    for item in cases or []:
        tc = TestCase(
            project_id=project.id,
            endpoint_id=ep_obj.id if ep_obj else None,
            **item,
        )
        db.add(tc)
        db.flush()
        case_objs.append(tc)
    suite_obj: TestSuite | None = None
    if suite_name is not None:
        suite_obj = TestSuite(
            project_id=project.id,
            name=suite_name,
            case_ids=[c.id for c in case_objs],
        )
        db.add(suite_obj)
        db.flush()
    db.commit()
    return {
        "project": project,
        "env": env,
        "endpoint": ep_obj,
        "cases": case_objs,
        "suite": suite_obj,
    }
