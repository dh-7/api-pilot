"""R2-A4 回归：API Token 治理隔离、活跃超管判定、APP_ENV 枚举与停机资源回收。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from helpers import init_isolated_db, make_test_settings, override_app_env
from pydantic import ValidationError
from sqlalchemy import select

import api_pilot.main as main_module
from api_pilot.api.deps import require_superadmin
from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import (
    RedisCoordinator,
    close_coordinator,
    get_coordinator,
)
from api_pilot.models import User
from api_pilot.services.auth_service import (
    ensure_initial_admin,
    hash_password,
    issue_project_api_token,
    resolve_bearer_principal,
)


class _FakePool:
    def __init__(self) -> None:
        self.disconnect_calls = 0

    def disconnect(self) -> None:
        self.disconnect_calls += 1


class _FakeRedisClient:
    def __init__(self) -> None:
        self.close_calls = 0
        self.connection_pool = _FakePool()

    def close(self) -> None:
        self.close_calls += 1


def test_p1_11_api_token_never_grants_superadmin_governance(tmp_path: Path) -> None:
    """全局 admin API Token 仍不得获得 superadmin 权限或访问治理路由。"""
    settings = make_test_settings(
        tmp_path,
        "r2_a4_p111.db",
        app_env="test",
        auth_enabled=True,
        initial_admin_password="AdminPassword123!",
        apipilot_secret_key="r2-a4-secret-key-at-least-32-bytes-long",
    )
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        with factory() as db:
            admin = db.scalars(select(User).where(User.username == "admin")).first()
            assert admin is not None
            _token_row, raw_token = issue_project_api_token(
                db,
                project_id=None,
                user_id=admin.id,
                name="global-admin-api-token",
                role="admin",
            )
            principal = resolve_bearer_principal(db, raw_token, settings=settings)

        assert principal.auth_method == "api_token"
        assert principal.token_project_id is None
        assert principal.token_role == "admin"
        assert principal.is_superadmin is False
        with pytest.raises(HTTPException) as exc_info:
            require_superadmin(principal)
        assert exc_info.value.status_code == 403
        assert "API tokens are not allowed" in str(exc_info.value.detail)

        with override_app_env(settings, factory):
            client = TestClient(main_module.app)
            users_resp = client.get(
                "/api/v1/users",
                headers={"Authorization": f"Bearer {raw_token}"},
            )
            assert users_resp.status_code == 403
            assert "API tokens are not allowed" in users_resp.json()["detail"]

            detached_resp = client.post(
                "/api/v1/llm-configs/1/test",
                headers={"Authorization": f"Bearer {raw_token}"},
            )
            assert detached_resp.status_code == 403
            assert "API tokens are not allowed" in detached_resp.json()["detail"]
    finally:
        engine.dispose()


def test_p1_12_active_superadmin_only_and_no_silent_promotion(tmp_path: Path) -> None:
    """停用超管不计入活跃统计；同名普通用户严禁被静默提升为初始超管。"""
    settings = make_test_settings(
        tmp_path,
        "r2_a4_p112.db",
        app_env="test",
        auth_enabled=True,
        initial_admin_password="AdminPassword123!",
    )
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as db:
            admin = User(
                username="admin",
                email="admin@example.com",
                password_hash=hash_password("ExistingPassword123!"),
                is_superadmin=True,
                is_active=False,
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)

            assert main_module.has_active_superadmin(db) is False
            with pytest.raises(RuntimeError, match="disabled superadmin"):
                ensure_initial_admin(db, settings=settings)
            db.refresh(admin)
            assert admin.is_superadmin is True
            assert admin.is_active is False

            admin.is_superadmin = False
            admin.is_active = True
            db.commit()
            original_hash = admin.password_hash
            with pytest.raises(RuntimeError, match="non-superadmin"):
                ensure_initial_admin(db, settings=settings)
            db.refresh(admin)
            assert admin.is_superadmin is False
            assert admin.is_active is True
            assert admin.password_hash == original_hash

            active_admin = User(
                username="root-active",
                email="root@example.com",
                password_hash=hash_password("RootPassword123!"),
                is_superadmin=True,
                is_active=True,
            )
            db.add(active_admin)
            db.commit()
            db.refresh(active_admin)
            assert main_module.has_active_superadmin(db) is True
            assert ensure_initial_admin(db, settings=settings).id == active_admin.id
    finally:
        engine.dispose()


def test_p2_004_app_env_strict_normalization_validation_and_prod_flag() -> None:
    """APP_ENV 必须 strip/lower 后落在白名单枚举内，并由统一属性判定生产环境。"""
    prod_spaced = Settings(app_env=" prod ")
    assert prod_spaced.app_env == "prod"
    assert prod_spaced.is_production_env is True

    prod_upper = Settings(app_env="PRODUCTION")
    assert prod_upper.app_env == "production"
    assert prod_upper.is_production_env is True

    for env_name in ("dev", "development", "test", "testing", "staging"):
        normalized = Settings(app_env=f"  {env_name.upper()} ")
        assert normalized.app_env == env_name
        assert normalized.is_production_env is False

    for invalid_env in ("prdo", "prodution", "   ", "stagingg"):
        with pytest.raises(ValidationError):
            Settings(app_env=invalid_env)


def test_p2_005_redis_coordinator_close_releases_client_and_pool(tmp_path: Path) -> None:
    """RedisCoordinator.close/close_coordinator 释放底层连接并清空缓存单例。"""
    coord = RedisCoordinator("redis://127.0.0.1:6399/0")
    fake_client = _FakeRedisClient()
    coord._client = fake_client  # type: ignore[assignment]
    coord.close()
    assert fake_client.close_calls == 1
    assert fake_client.connection_pool.disconnect_calls == 1

    class _BrokenClient:
        connection_pool = None

        def close(self) -> None:
            raise RuntimeError("close failed")

    coord._client = _BrokenClient()  # type: ignore[assignment]
    coord.close()

    settings = make_test_settings(
        tmp_path,
        "r2_a4_p205.db",
        redis_url="redis://127.0.0.1:6399/0",
    )
    try:
        cached = get_coordinator(settings)
        assert isinstance(cached, RedisCoordinator)
        cached_fake = _FakeRedisClient()
        cached._client = cached_fake  # type: ignore[assignment]
        close_coordinator()
        assert cached_fake.close_calls == 1
        assert cached_fake.connection_pool.disconnect_calls == 1

        replacement = get_coordinator(settings)
        assert isinstance(replacement, RedisCoordinator)
        assert replacement is not cached
        replacement.close()
    finally:
        close_coordinator()


async def test_p2_005_lifespan_shares_deadline_and_releases_runtime_resources(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """lifespan 使用单一共享 deadline 排干任务，并依次释放 LLM/协同器/引擎资源。"""
    settings = make_test_settings(
        tmp_path,
        "r2_a4_p205_lifespan.db",
        app_env="test",
        graceful_shutdown_timeout_seconds=1.0,
    )

    class _NullSessionContext:
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    calls: list[str] = []
    run_timeouts: list[float] = []
    ai_timeouts: list[float] = []

    async def _fake_shutdown_runs(*, timeout_seconds: float) -> int:
        run_timeouts.append(timeout_seconds)
        calls.append("runs")
        await asyncio.sleep(0.8)
        return 0

    async def _fake_shutdown_ai(*, timeout_seconds: float) -> int:
        ai_timeouts.append(timeout_seconds)
        calls.append("ai")
        return 0

    async def _fake_aclose_llm_clients() -> None:
        calls.append("llm")

    def _fake_close_coordinator() -> None:
        calls.append("coordinator")

    class _FakeUrl:
        drivername = "postgresql+psycopg"
        database = "apipilot"

    class _FakeEngine:
        url = _FakeUrl()

        def __init__(self) -> None:
            self.dispose_calls = 0

        def dispose(self) -> None:
            self.dispose_calls += 1
            calls.append("engine")

    fake_engine = _FakeEngine()
    monkeypatch.setattr(main_module, "get_settings", lambda: settings)
    monkeypatch.setattr(main_module, "configure_logging", lambda **_kw: None)
    monkeypatch.setattr(main_module, "validate_production_baseline", lambda *_a, **_kw: None)
    monkeypatch.setattr(main_module, "init_db", lambda: None)
    monkeypatch.setattr(main_module, "SessionLocal", lambda: _NullSessionContext())
    monkeypatch.setattr(main_module, "has_active_superadmin", lambda _db: True)
    monkeypatch.setattr(main_module, "ensure_initial_admin", lambda *_a, **_kw: None)
    monkeypatch.setattr(main_module, "recover_interrupted_runs", lambda **_kw: None)
    monkeypatch.setattr(main_module, "recover_interrupted_ai_jobs", lambda *_a, **_kw: None)
    monkeypatch.setattr(main_module, "shutdown_active_runs", _fake_shutdown_runs)
    monkeypatch.setattr(main_module, "shutdown_active_ai_jobs", _fake_shutdown_ai)
    monkeypatch.setattr(main_module, "aclose_cached_llm_clients", _fake_aclose_llm_clients)
    monkeypatch.setattr(main_module, "close_coordinator", _fake_close_coordinator)
    monkeypatch.setattr(main_module, "engine", fake_engine)

    async with main_module.lifespan(main_module.app):
        pass

    assert 0.5 <= run_timeouts[0] <= 1.1
    assert 0.5 <= ai_timeouts[0] <= 0.6
    assert ai_timeouts[0] < run_timeouts[0]
    assert calls == ["runs", "ai", "llm", "coordinator", "engine"]
    assert fake_engine.dispose_calls == 1


async def test_p2_005_drain_runtime_skips_dispose_for_in_memory_sqlite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SQLite :memory: 引擎在停机时不得 dispose，避免销毁跨 TestClient 共享的库状态。"""
    settings = make_test_settings(
        tmp_path,
        "r2_a4_p205_memory.db",
        graceful_shutdown_timeout_seconds=1.0,
    )
    disposed: list[str] = []

    async def _noop_runs(*, timeout_seconds: float) -> int:
        _ = timeout_seconds
        return 0

    async def _noop_ai(*, timeout_seconds: float) -> int:
        _ = timeout_seconds
        return 0

    async def _noop_aclose() -> None:
        return None

    class _MemoryUrl:
        drivername = "sqlite"
        database = ":memory:"

    class _MemoryEngine:
        url = _MemoryUrl()

        def dispose(self) -> None:
            disposed.append("memory")

    monkeypatch.setattr(main_module, "shutdown_active_runs", _noop_runs)
    monkeypatch.setattr(main_module, "shutdown_active_ai_jobs", _noop_ai)
    monkeypatch.setattr(main_module, "aclose_cached_llm_clients", _noop_aclose)
    monkeypatch.setattr(main_module, "close_coordinator", lambda: None)
    monkeypatch.setattr(main_module, "engine", _MemoryEngine())

    await main_module._drain_runtime(settings)

    assert disposed == []


def test_p2_017_api_token_propagates_must_change_password_and_blocks_requests(
    tmp_path: Path,
) -> None:
    """强制改密标记须由 API Token 同步透传并在受保护路由上拦截。"""
    settings = make_test_settings(
        tmp_path,
        "r2_a4_p217.db",
        app_env="test",
        auth_enabled=True,
        initial_admin_password="AdminPassword123!",
    )
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        with factory() as db:
            user = User(
                username="forced_pwd_user",
                email="forced@example.com",
                password_hash=hash_password("ForcedPassword123!"),
                is_superadmin=False,
                is_active=True,
                must_change_password=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            _token_row, raw_token = issue_project_api_token(
                db,
                project_id=None,
                user_id=user.id,
                name="forced-pwd-token",
                role="viewer",
            )
            principal = resolve_bearer_principal(db, raw_token, settings=settings)

        assert principal.auth_method == "api_token"
        assert principal.must_change_password is True

        with override_app_env(settings, factory):
            client = TestClient(main_module.app)
            projects_resp = client.get(
                "/api/v1/projects",
                headers={"Authorization": f"Bearer {raw_token}"},
            )
            assert projects_resp.status_code == 403
            assert "Password change required" in projects_resp.json()["detail"]

            detached_resp = client.post(
                "/api/v1/llm-configs/1/test",
                headers={"Authorization": f"Bearer {raw_token}"},
            )
            assert detached_resp.status_code == 403
            assert "Password change required" in detached_resp.json()["detail"]
    finally:
        engine.dispose()
