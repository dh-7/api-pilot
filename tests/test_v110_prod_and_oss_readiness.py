"""v1.1.0 生产高可用加固与开源项目标准专项回归测试。"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api.deps import require_superadmin
from api_pilot.cli import main as cli_main
from api_pilot.core import db as db_mod, migrations as mig_mod
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.security import strip_dsn_credentials
from api_pilot.engine.data_checker import (
    DataCheckError,
    _assert_not_platform_pg_target,
    _assert_not_platform_redis_target,
    _resolve_platform_db_files,
)
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import ApiEndpoint, Project, TestCase, TestRun, TestSuite
from api_pilot.services import auth_service
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.isolated_executor import build_raw_env_execution_payload
from api_pilot.services.maintenance_service import (
    create_logical_snapshot_backup,
    prune_local_orphan_run_dirs,
)
from api_pilot.services.runner import subprocess_exec as subexec_mod
from api_pilot.services.runner.context_builder import build_run_execution_context
from api_pilot.services.scheduler_service import MaintenanceTicker

REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE_LLM_PLACEHOLDER = "sk-" + "replace-with-your-key"


def _make_dsn(scheme: str, user: str, pwd: str, host_and_path: str) -> str:
    """构造测试用合成 DSN，避免在测试源码中硬编码凭据字面量。"""
    return f"{scheme}://{user}:{pwd}@{host_and_path}"


# ---------------------------------------------------------------------------
# 1. 子进程 DSN 凭据剥离与自查防线保持
# ---------------------------------------------------------------------------


def test_strip_dsn_credentials_and_self_query_guard() -> None:
    pg_dsn = _make_dsn(
        "postgresql+psycopg2",
        "apipilot",
        "SuperSecret!",
        "pg-prod.internal:5432/apipilot?sslmode=require",
    )
    stripped_pg = strip_dsn_credentials(pg_dsn)
    assert stripped_pg == "postgresql+psycopg2://pg-prod.internal:5432/apipilot"
    assert "SuperSecret" not in (stripped_pg or "")
    assert "apipilot:" not in (stripped_pg or "")
    with pytest.raises(DataCheckError, match="platform database"):
        _assert_not_platform_pg_target(
            "pg-prod.internal",
            5432,
            "apipilot",
            (),
            stripped_pg,
        )

    redis_dsn = _make_dsn(
        "rediss",
        "",
        "RedisTopSecret",
        "redis.internal:6379/2?ssl_cert_reqs=required",
    )
    stripped_redis = strip_dsn_credentials(redis_dsn)
    assert stripped_redis == "rediss://redis.internal:6379/2"
    assert "RedisTopSecret" not in (stripped_redis or "")
    with pytest.raises(DataCheckError, match="platform Redis"):
        _assert_not_platform_redis_target(
            "redis.internal",
            6379,
            2,
            (),
            stripped_redis,
        )

    ipv6_dsn = _make_dsn("postgresql+psycopg", "u", "secret", "[2001:db8::1]:5432/apipilot")
    assert strip_dsn_credentials(ipv6_dsn) == "postgresql+psycopg://[2001:db8::1]:5432/apipilot"

    # 畸形端口不得抛出异常，也不得泄露明文凭据
    malformed = _make_dsn("postgresql", "admin", "LeakMe123", "db.internal:notaport/apipilot")
    assert strip_dsn_credentials(malformed) == ""

    # SQLite 路径不受影响
    assert strip_dsn_credentials("sqlite:///./data/api_pilot.db") == "sqlite:///./data/api_pilot.db"
    assert strip_dsn_credentials(None) is None


def test_execution_payloads_never_leak_platform_dsn_passwords(db_session: Session) -> None:
    secret_settings = Settings(
        database_url=_make_dsn(
            "postgresql+psycopg", "apipilot", "DbPass999", "pg.internal:5432/apipilot"
        ),
        redis_url=_make_dsn("redis", "", "RedisPass888", "redis.internal:6379/0"),
    )
    payload, _ = build_raw_env_execution_payload(
        env_id=1,
        base_url="https://api.example.com",
        global_vars={},
        decrypted_secrets={},
        cases=[],
        settings=secret_settings,
    )
    assert payload["platform_db_path"] == "postgresql+psycopg://pg.internal:5432/apipilot"
    assert payload["platform_redis_url"] == "redis://redis.internal:6379/0"
    assert "DbPass999" not in json.dumps(payload)
    assert "RedisPass888" not in json.dumps(payload)

    proj = Project(name="dsn-strip-proj")
    db_session.add(proj)
    db_session.flush()
    case = TestCase(
        project_id=proj.id,
        name="health",
        request_data={"method": "GET", "path": "/health"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(case)
    db_session.flush()
    suite = TestSuite(project_id=proj.id, name="s", case_ids=[case.id])
    db_session.add(suite)
    db_session.commit()

    from api_pilot.models import Environment

    env = Environment(project_id=proj.id, name="dev", base_url="https://api.example.com")
    db_session.add(env)
    db_session.commit()

    exec_payload, disk_snapshot, _planned, _secrets = build_run_execution_context(
        db_session,
        suite=suite,
        env=env,
        run_id=1,
        settings=secret_settings,
    )
    assert exec_payload["platform_db_path"] == "postgresql+psycopg://pg.internal:5432/apipilot"
    assert exec_payload["platform_redis_url"] == "redis://redis.internal:6379/0"
    assert "DbPass999" not in json.dumps(exec_payload, default=str)
    assert "RedisPass888" not in json.dumps(exec_payload, default=str)
    assert "DbPass999" not in json.dumps(disk_snapshot, default=str)
    assert "RedisPass888" not in json.dumps(disk_snapshot, default=str)


# ---------------------------------------------------------------------------
# 2. PostgreSQL 连接池超时注入、长操作豁免与备份事务释放顺序
# ---------------------------------------------------------------------------


def test_create_db_engine_pg_timeout_injection_and_exemption(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    def _fake_create_engine(url: str, **kwargs: Any) -> Any:
        captured.append({"url": url, "kwargs": kwargs})
        return create_engine("sqlite:///:memory:")

    monkeypatch.setattr(db_mod, "create_engine", _fake_create_engine)
    monkeypatch.setattr(
        db_mod,
        "get_settings",
        lambda: Settings(
            db_pool_timeout_seconds=25,
            db_connect_timeout_seconds=9,
            db_statement_timeout_ms=15000,
            db_idle_in_transaction_timeout_ms=45000,
        ),
    )

    eng_default = create_db_engine("postgresql+psycopg://u:p@127.0.0.1:5432/apipilot")
    eng_default.dispose()
    eng_exempt = create_db_engine(
        "postgresql+psycopg://u:p@127.0.0.1:5432/apipilot",
        apply_statement_timeout=False,
    )
    eng_exempt.dispose()

    assert len(captured) == 2
    default_kw = captured[0]["kwargs"]
    assert default_kw["pool_timeout"] == 25
    ca = default_kw["connect_args"]
    assert ca["connect_timeout"] == 9
    assert ca["keepalives"] == 1
    assert "-c statement_timeout=15000" in ca["options"]
    assert "-c idle_in_transaction_session_timeout=45000" in ca["options"]

    exempt_ca = captured[1]["kwargs"]["connect_args"]
    assert exempt_ca["connect_timeout"] == 9
    assert "options" not in exempt_ca


def test_logical_snapshot_pg_sql_order_and_release_before_tar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 PG 逻辑快照先设隔离级别再 SET LOCAL，且在 tar.gz 压缩前释放只读事务。"""
    events: list[str] = []

    class _FakeDialect:
        name = "postgresql"

    class _FakeBind:
        dialect = _FakeDialect()

    class _FakeResult:
        def mappings(self) -> list[dict[str, Any]]:
            return []

    class _FakeSession:
        def get_bind(self) -> _FakeBind:
            return _FakeBind()

        def in_transaction(self) -> bool:
            return True

        def commit(self) -> None:
            events.append("commit")

        def rollback(self) -> None:
            events.append("rollback")

        def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _FakeResult:
            sql_text = str(stmt)
            if "SET TRANSACTION" in sql_text or "SET LOCAL" in sql_text:
                events.append(sql_text)
            return _FakeResult()

    import tarfile as _tarfile

    real_open = _tarfile.open

    def _traced_tar_open(*args: Any, **kwargs: Any) -> Any:
        events.append("tarfile.open")
        return real_open(*args, **kwargs)

    monkeypatch.setattr(_tarfile, "open", _traced_tar_open)

    create_logical_snapshot_backup(
        _FakeSession(),  # type: ignore[arg-type]
        cases_dir=tmp_path / "cases",
        backups_dir=tmp_path / "backups",
        settings=Settings(backups_dir=str(tmp_path / "backups")),
    )

    tx_idx = events.index("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    stmt_idx = events.index("SET LOCAL statement_timeout = 0")
    idle_idx = events.index("SET LOCAL idle_in_transaction_session_timeout = 0")
    rb_idx = events.index("rollback")
    tar_idx = events.index("tarfile.open")
    assert tx_idx < stmt_idx < idle_idx < rb_idx < tar_idx


# ---------------------------------------------------------------------------
# 3. API Token last_used_at 60s 内存写节流
# ---------------------------------------------------------------------------


def test_api_token_last_used_at_write_throttling(
    db_session: Session,
) -> None:
    auth_service.reset_api_token_touch_cache()
    admin = auth_service.ensure_initial_admin(db_session)
    _tok_row, raw_token = auth_service.issue_project_api_token(
        db_session,
        project_id=None,
        user_id=admin.id,
        name="throttle-ci-token",
        role="maintainer",
    )

    update_statements: list[str] = []
    bind = db_session.get_bind()

    def _before_cursor_execute(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        if "UPDATE API_TOKENS" in statement.upper().replace("`", "").replace('"', ""):
            update_statements.append(statement)

    event.listen(bind, "before_cursor_execute", _before_cursor_execute)
    try:
        p1 = auth_service.resolve_bearer_principal(db_session, raw_token)
        assert p1.auth_method == "api_token"
        assert len(update_statements) == 1

        # 60 秒窗口内高频重复鉴权不应再触发 UPDATE api_tokens
        for _ in range(5):
            p_next = auth_service.resolve_bearer_principal(db_session, raw_token)
            assert p_next.auth_method == "api_token"
        assert len(update_statements) == 1

        # 重置节流缓存后，再次鉴权应允许更新
        auth_service.reset_api_token_touch_cache()
        auth_service.resolve_bearer_principal(db_session, raw_token)
        assert len(update_statements) >= 2
    finally:
        event.remove(bind, "before_cursor_execute", _before_cursor_execute)


# ---------------------------------------------------------------------------
# 4. 异步路由短连接、鉴权前置与 RBAC-先于限流守卫
# ---------------------------------------------------------------------------


def test_async_routes_auth_before_body_and_rbac_before_rate_limit(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "async_guard.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    settings = Settings(
        app_env="test",
        auth_enabled=True,
        database_url=f"sqlite:///{db_file.as_posix()}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
        mock_gateway_allow_anonymous=False,
        rate_limit_llm_per_minute=1,
    )
    with factory() as seed_db:
        auth_service.ensure_initial_admin(seed_db, settings=settings)

    def _override_db() -> Any:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with TestClient(app) as client:
            # mocks 网关与重构后的 HAR 导入路由对未认证请求均须直接返回 401
            unauth_resp = client.post(
                "/mock/999/orders",
                content=b'{"payload":"big"}',
                headers={"Content-Type": "application/json"},
            )
            assert unauth_resp.status_code == 401
            unauth_har = client.post(
                "/api/v1/projects/999/import/har-to-mocks",
                content=b'{"log":{"entries":[]}}',
                headers={"Content-Type": "application/json"},
            )
            assert unauth_har.status_code == 401

            # 登录管理员，调用不存在项目的 AI 生成路由，必须先返 404（不得先扣 429 限流）
            login_resp = client.post(
                "/api/v1/auth/login",
                json={
                    "username": settings.initial_admin_username,
                    "password": settings.initial_admin_password,
                },
            )
            assert login_resp.status_code == 200
            headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}
            for _ in range(3):
                r = client.post(
                    "/api/v1/projects/999999/generate-flow/async",
                    json={"endpoint_ids": [1]},
                    headers=headers,
                )
                assert r.status_code == 404
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_detached_principal_and_expire_on_commit_zero_detached_error(
    tmp_path: Path,
) -> None:
    """启用 expire_on_commit=True 时，短生命周期异步路由也不得抛 DetachedInstanceError。"""
    db_file = tmp_path / "expire_commit.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    strict_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=True,
    )
    settings = Settings(
        app_env="test",
        auth_enabled=False,
        run_dispatch_mode="worker",
        database_url=f"sqlite:///{db_file.as_posix()}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
    )

    def _override_db() -> Any:
        db = strict_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with TestClient(app) as client:
            proj = client.post("/api/v1/projects", json={"name": "expire-test"}).json()
            env = client.post(
                f"/api/v1/projects/{proj['id']}/environments",
                json={"name": "dev", "base_url": "https://api.example.com"},
            ).json()
            ep_id: int
            with strict_factory() as seed_db:
                ep_row = ApiEndpoint(
                    project_id=proj["id"],
                    method="GET",
                    path="/health",
                    summary="health",
                )
                seed_db.add(ep_row)
                seed_db.commit()
                ep_id = ep_row.id
            case_resp = client.post(
                f"/api/v1/projects/{proj['id']}/cases",
                json={
                    "name": "ping",
                    "case_type": "positive",
                    "request": {"method": "GET", "path": "/health"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            )
            assert case_resp.status_code in (200, 201), case_resp.text
            case = case_resp.json()
            suite_resp = client.post(
                f"/api/v1/projects/{proj['id']}/suites",
                json={"name": "s1", "case_ids": [case["id"]]},
            )
            assert suite_resp.status_code in (200, 201), suite_resp.text
            suite = suite_resp.json()
            sched_resp = client.post(
                f"/api/v1/projects/{proj['id']}/schedules",
                json={
                    "name": "daily",
                    "suite_id": suite["id"],
                    "env_id": env["id"],
                    "cron_expr": "0 2 * * *",
                },
            )
            assert sched_resp.status_code in (200, 201), sched_resp.text
            sched = sched_resp.json()

            # 真实调用重构后的短连接异步路由（get_current_principal_detached + run_in_db_thread）
            run_resp = client.post(
                f"/api/v1/suites/{suite['id']}/run",
                json={"env_id": env["id"]},
            )
            assert run_resp.status_code == 202, run_resp.text
            assert run_resp.json()["run_id"] > 0

            trig_resp = client.post(f"/api/v1/schedules/{sched['id']}/trigger-now")
            assert trig_resp.status_code == 202, trig_resp.text
            assert trig_resp.json()["run_id"] > 0

            job_resp = client.post(
                f"/api/v1/projects/{proj['id']}/generate-flow/async",
                json={"endpoint_ids": [ep_id]},
            )
            assert job_resp.status_code == 202, job_resp.text
            job_id = job_resp.json()["id"]

            cancel_resp = client.post(f"/api/v1/ai-jobs/{job_id}/cancel")
            assert cancel_resp.status_code == 200, cancel_resp.text
            assert cancel_resp.json()["status"] == "cancelled"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# 5. 非 RWX 防分裂 503、本地孤儿目录清理与 api-pilot backup CLI
# ---------------------------------------------------------------------------


def test_non_rwx_backup_guard_returns_503_and_skips_ticker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "non_rwx.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    settings = Settings(
        app_env="test",
        auth_enabled=False,
        run_dispatch_mode="worker",
        backup_storage_shared=False,
        database_url=f"sqlite:///{db_file.as_posix()}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
    )

    def _override_db() -> Any:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with TestClient(app) as client:
            assert client.get("/api/v1/admin/backups").status_code == 503
            assert client.post("/api/v1/admin/backups").status_code == 503
            assert (
                client.get("/api/v1/admin/backups/apipilot-backup-test.tar.gz").status_code == 503
            )
    finally:
        app.dependency_overrides.clear()

    # MaintenanceTicker 在 worker + backup_storage_shared=False 下必须跳过本地备份
    called = False

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("backup should not be called when backup_storage_shared=False")

    monkeypatch.setattr("api_pilot.services.scheduler_service.create_online_backup", _boom)
    cron_settings = settings.model_copy(update={"auto_backup_cron": "0 2 * * *"})
    ticker = MaintenanceTicker(cron_settings)
    assert ticker.next_backup_at is not None
    ran = ticker.tick(factory, now=ticker.next_backup_at)
    assert ran["backup"] is False
    assert not called
    engine.dispose()


def test_prune_local_orphan_run_dirs(db_session: Session, tmp_path: Path) -> None:
    proj = Project(name="orphan-proj")
    db_session.add(proj)
    db_session.flush()
    suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
    db_session.add(suite)
    db_session.flush()
    run = TestRun(suite_id=suite.id, status="completed")
    db_session.add(run)
    db_session.commit()

    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    existing_dir = runs_dir / str(run.id)
    orphan_old = runs_dir / "999991"
    orphan_protected = runs_dir / "999992"
    orphan_young = runs_dir / "999993"
    for d in (existing_dir, orphan_old, orphan_protected, orphan_young):
        d.mkdir()
        (d / "result.json").write_text("{}", encoding="utf-8")

    # 将 old 和 protected 目录的 mtime 调早 2 小时
    old_ts = os.path.getmtime(orphan_old) - 7200
    os.utime(orphan_old, (old_ts, old_ts))
    os.utime(orphan_protected, (old_ts, old_ts))

    deleted = prune_local_orphan_run_dirs(
        db_session,
        runs_dir=runs_dir,
        skip_run_ids={999992},
        min_age_seconds=3600.0,
    )
    assert deleted == 1
    assert existing_dir.exists()
    assert not orphan_old.exists()
    assert orphan_protected.exists()
    assert orphan_young.exists()


def test_cli_backup_end_to_end_and_dry_run_restore(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = tmp_path / "cli_backup.db"
    backups_dir = tmp_path / "backups"
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    (cases_dir / "sample.yaml").write_text("name: sample\n", encoding="utf-8")

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    engine.dispose()

    rc = cli_main(
        [
            "backup",
            "--database-url",
            f"sqlite:///{db_file.as_posix()}",
            "--backups-dir",
            str(backups_dir),
            "--cases-dir",
            str(cases_dir),
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    archive_path = Path(out["path"])
    assert archive_path.is_file()
    assert len(out["archive_sha256"]) == 64

    rc_verify = cli_main(
        [
            "restore-backup",
            str(archive_path),
            "--database-url",
            f"sqlite:///{db_file.as_posix()}",
            "--cases-dir",
            str(cases_dir),
            "--dry-run",
        ]
    )
    assert rc_verify == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["dry_run"] is True
    assert verify_out["backup_format"] == "sqlite"


# ---------------------------------------------------------------------------
# 6. 生产启动门禁与 Wheel/Alembic 回退兼容
# ---------------------------------------------------------------------------


def _valid_prod_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "app_env": "prod",
        "auth_enabled": True,
        "apipilot_secret_key": "a" * 40,
        "apipilot_encryption_key": "b" * 40,
        "initial_admin_password": "ProdAdminPassword2026",
        "database_url": _make_dsn(
            "postgresql+psycopg", "apipilot", "realpass", "pg:5432/apipilot"
        ),
        "redis_url": _make_dsn("redis", "", "realredis", "redis:6379/0"),
        "run_dispatch_mode": "worker",
        "cors_allowed_origins": "https://apipilot.example.com",
        "mock_gateway_allow_anonymous": False,
        "llm_mode": "openai_compatible",
        "llm_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


def test_production_baseline_new_fail_fast_and_warning_rules(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # 空 LLM_API_KEY 允许通过（支持纯 Web UI 加密 llm_configs），但须记 warning
    with caplog.at_level("WARNING"):
        validate_production_baseline(_valid_prod_settings(llm_api_key=""))
    assert "encrypted DB llm_configs" in caplog.text

    # CHANGE_ME 占位符必须 Fail-Fast
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        validate_production_baseline(
            _valid_prod_settings(
                database_url=_make_dsn("postgresql+psycopg", "u", "CHANGE_ME", "pg:5432/db")
            )
        )
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_production_baseline(
            _valid_prod_settings(
                redis_url=_make_dsn("redis", "", "CHANGE_ME_REDIS", "redis:6379/0")
            )
        )
    with pytest.raises(RuntimeError, match="LLM_API_KEY"):
        validate_production_baseline(
            _valid_prod_settings(llm_api_key=_TEMPLATE_LLM_PLACEHOLDER)
        )

    # APIPILOT_ENCRYPTION_KEY 校验仍在 worker+sqlite 之后
    with pytest.raises(RuntimeError, match="SQLite is not supported"):
        validate_production_baseline(
            _valid_prod_settings(
                database_url="sqlite:///./prod.db",
                apipilot_encryption_key="",
            )
        )
    with pytest.raises(RuntimeError, match="APIPILOT_ENCRYPTION_KEY"):
        validate_production_baseline(
            _valid_prod_settings(apipilot_encryption_key="a" * 40)
        )


def test_alembic_assets_and_subprocess_cwd_wheel_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. 源码根缺失且无 _alembic_assets 时仍 Fail-Fast（守护 T17-0）
    monkeypatch.setattr(mig_mod, "_PROJECT_ROOT", tmp_path / "missing_root")
    with pytest.raises(FileNotFoundError, match="Alembic migration assets missing"):
        mig_mod._resolve_alembic_assets()

    # 2. 模拟发行 Wheel 内含 _alembic_assets 时成功回退
    fake_pkg_core = tmp_path / "site-packages" / "api_pilot" / "core" / "migrations.py"
    fake_assets = tmp_path / "site-packages" / "api_pilot" / "_alembic_assets"
    (fake_assets / "alembic").mkdir(parents=True)
    (fake_assets / "alembic.ini").write_text("[alembic]\n", encoding="utf-8")
    fake_pkg_core.parent.mkdir(parents=True, exist_ok=True)
    fake_pkg_core.write_text("", encoding="utf-8")
    monkeypatch.setattr(mig_mod, "__file__", str(fake_pkg_core))
    ini_path, dir_path = mig_mod._resolve_alembic_assets()
    assert ini_path == fake_assets / "alembic.ini"
    assert dir_path == fake_assets / "alembic"

    # 3. resolve_subprocess_cwd 在源码树下返回 src/，在 wheel 环境下回退 fallback_dir
    assert Path(subexec_mod.resolve_subprocess_cwd()) == subexec_mod.PROJECT_ROOT
    monkeypatch.setattr(subexec_mod, "_REPO_ROOT", tmp_path / "wheel_root")
    fallback = tmp_path / "run_work"
    fallback.mkdir()
    assert Path(subexec_mod.resolve_subprocess_cwd(fallback)) == fallback


# ---------------------------------------------------------------------------
# 7. K8s / 部署 / 开源社区治理与文档纯净度契约
# ---------------------------------------------------------------------------


def test_k8s_manifests_production_hardening_contracts() -> None:
    ingress_raw = (REPO_ROOT / "deploy" / "k8s" / "ingress.yaml").read_text(encoding="utf-8")
    assert "configuration-snippet" not in ingress_raw
    ingress_docs = [d for d in yaml.safe_load_all(ingress_raw) if d is not None]
    assert len(ingress_docs) == 2
    main_ing, metrics_ing = ingress_docs
    for ing in ingress_docs:
        assert "nginx.ingress.kubernetes.io/configuration-snippet" not in (
            ing["metadata"].get("annotations") or {}
        )
    assert main_ing["metadata"]["name"] == "apipilot-ingress"
    assert "cert-manager.io/cluster-issuer" in main_ing["metadata"]["annotations"]
    assert metrics_ing["metadata"]["name"] == "apipilot-metrics-deny-ingress"
    metrics_annotations = metrics_ing["metadata"]["annotations"]
    assert "cert-manager.io/cluster-issuer" not in metrics_annotations
    assert (
        metrics_annotations["nginx.ingress.kubernetes.io/whitelist-source-range"]
        == "0.0.0.0/32"
    )
    metrics_path = metrics_ing["spec"]["rules"][0]["http"]["paths"][0]
    assert metrics_path["path"] == "/metrics"
    assert metrics_path["pathType"] == "Prefix"

    migrate_doc = yaml.safe_load(
        (REPO_ROOT / "deploy" / "k8s" / "migrate-job.yaml").read_text(encoding="utf-8")
    )
    assert migrate_doc["spec"]["activeDeadlineSeconds"] == 600
    tmp_vol = next(
        v for v in migrate_doc["spec"]["template"]["spec"]["volumes"] if v["name"] == "tmp-dir"
    )
    assert tmp_vol["emptyDir"]["sizeLimit"] == "256Mi"

    backup_docs = [
        d
        for d in yaml.safe_load_all(
            (REPO_ROOT / "deploy" / "k8s" / "backup-cronjob.example.yaml").read_text(
                encoding="utf-8"
            )
        )
        if d is not None
    ]
    assert len(backup_docs) == 2
    by_kind = {d["kind"]: d for d in backup_docs}
    assert set(by_kind.keys()) == {"PersistentVolumeClaim", "CronJob"}
    pvc_doc = by_kind["PersistentVolumeClaim"]
    cron_doc = by_kind["CronJob"]
    assert pvc_doc["spec"]["accessModes"] == ["ReadWriteOnce"]
    pod_spec = cron_doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    assert pod_spec["serviceAccountName"] == "apipilot-sa"
    assert pod_spec["securityContext"]["runAsNonRoot"] is True

    netpol_docs = [
        d
        for d in yaml.safe_load_all(
            (REPO_ROOT / "deploy" / "k8s" / "networkpolicy.yaml").read_text(encoding="utf-8")
        )
        if d is not None
    ]
    netpol_names = {d["metadata"]["name"] for d in netpol_docs}
    assert {
        "apipilot-api-netpol",
        "apipilot-worker-netpol",
        "apipilot-migrate-netpol",
        "apipilot-backup-netpol",
    }.issubset(netpol_names)


def test_open_source_governance_packaging_and_doc_hygiene() -> None:
    # 1. PEP 517/621 与直接依赖完整性
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["build-system"]["build-backend"] == "hatchling.build"
    assert pyproject["project"]["version"] == "1.1.0"
    assert any(dep.startswith("websockets") for dep in pyproject["project"]["dependencies"])
    assert "license" in pyproject["project"]
    assert "urls" in pyproject["project"]

    # 2. 社区治理与跨平台 DX 必备文件
    required_files = [
        "CODE_OF_CONDUCT.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
        ".github/ISSUE_TEMPLATE/config.yml",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/dependabot.yml",
        "scripts/verify.sh",
        "scripts/soak_test.py",
        "Makefile",
    ]
    for rel in required_files:
        assert (REPO_ROOT / rel).is_file(), f"Missing required OSS file: {rel}"

    # 3. 关键跨平台脚本必须纯 LF 无 BOM
    for lf_rel in (".env.production.example", "scripts/verify.sh"):
        raw_bytes = (REPO_ROOT / lf_rel).read_bytes()
        assert not raw_bytes.startswith(b"\xef\xbb\xbf"), f"BOM found in {lf_rel}"
        assert b"\r\n" not in raw_bytes, f"CRLF found in {lf_rel}"

    # 4. 活跃部署与文档零 your-org 占位符（排除 docs/archive/）
    active_scan_paths: list[Path] = [
        REPO_ROOT / "docker-compose.yml",
        REPO_ROOT / ".env.production.example",
        *sorted((REPO_ROOT / "deploy").rglob("*")),
        *sorted((REPO_ROOT / "docs").glob("*.md")),
    ]
    for path in active_scan_paths:
        if path.is_file() and path.name != "PROGRESS.md":
            text = path.read_text(encoding="utf-8")
            assert "your-org" not in text, f"Found unreplaced 'your-org' in {path}"

    # 5. 全仓文档零本机绝对路径泄露，且 docs/SPEC.md 内部链接无断链
    forbidden_local_patterns = (
        re.compile(r"file:///d:/Projects", re.IGNORECASE),
        re.compile(r"D:/Projects/api-pilot", re.IGNORECASE),
        re.compile(r"D:\\dh_blog", re.IGNORECASE),
    )
    for md_path in sorted((REPO_ROOT / "docs").rglob("*.md")):
        if md_path.name == "PROGRESS.md":
            continue
        content = md_path.read_text(encoding="utf-8")
        for pat in forbidden_local_patterns:
            assert not pat.search(content), f"Found local path pattern {pat.pattern} in {md_path}"

    spec_text = (REPO_ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    assert "(docs/MCP_INTEGRATION.md)" not in spec_text
    assert "(MCP_INTEGRATION.md)" in spec_text
    assert "(archive/DOGFOODING_REPORT.md)" in spec_text

    # 6. soak_test.py 可直接响应 --help 且包含真实 Prometheus 指标前缀与 run_id 解析
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "soak_test.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert "--duration-seconds" in proc.stdout
    assert "--report-out" in proc.stdout
    soak_text = (REPO_ROOT / "scripts" / "soak_test.py").read_text(encoding="utf-8")
    assert "apipilot_online_workers" in soak_text
    assert "apipilot_queued_runs" in soak_text
    assert 'payload.get("run_id")' in soak_text

    # 7. P0 防回潮：Dockerfile、PEP 639、全量供应链 SHA 锁定与 digest promote
    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "README_EN.md" in dockerfile_text
    assert any("hatchling>=1.27" in req for req in pyproject["build-system"]["requires"])
    assert not any(
        str(c).startswith("License ::") for c in pyproject["project"].get("classifiers", [])
    )

    workflow_dir = REPO_ROOT / ".github" / "workflows"
    ci_text = (workflow_dir / "ci.yml").read_text(encoding="utf-8")
    release_text = (workflow_dir / "release.yml").read_text(encoding="utf-8")
    assert "actions/download-artifact@v7" not in release_text
    assert "actions/download-artifact@v8" not in release_text
    assert (
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in release_text
    )
    assert "--no-emit-project" in ci_text
    assert "--no-emit-project" in release_text
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in ci_text
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in release_text
    assert "api-pilot migrate --no-backup" in ci_text
    assert "api-pilot migrate --no-backup" in release_text
    verify_sh_text = (REPO_ROOT / "scripts" / "verify.sh").read_text(encoding="utf-8")
    assert 'export LLM_MODE="mock"' in verify_sh_text

    # 7.1 全量 workflow 供应链：所有 uses 锁定 40 位 SHA、checkout 禁凭证持久化、pip-audit 锁版
    workflow_docs = {
        wf_name: yaml.safe_load((workflow_dir / wf_name).read_text(encoding="utf-8"))
        for wf_name in ("ci.yml", "llm-eval.yml", "release.yml")
    }
    pinned_uses_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
    for wf_name, wf_doc in workflow_docs.items():
        for job_name, job_cfg in wf_doc["jobs"].items():
            for step in job_cfg.get("steps", []):
                uses = step.get("uses")
                if uses is not None:
                    assert isinstance(uses, str) and pinned_uses_re.match(uses), (
                        f"Unpinned workflow action {uses!r} in {wf_name}:{job_name}"
                    )
                    if uses.startswith("actions/checkout@"):
                        assert (step.get("with") or {}).get("persist-credentials") is False, (
                            f"actions/checkout must set persist-credentials: false in "
                            f"{wf_name}:{job_name}"
                        )
                run_cmd = step.get("run") or ""
                if "pip-audit" in run_cmd:
                    assert "pip-audit==" in run_cmd, (
                        f"pip-audit must be version-pinned in {wf_name}:{job_name}"
                    )

    # 7.2 ci/release 轮子冒烟同步到 V018 迁移版本
    for wf_text in (ci_text, release_text):
        assert 'd["alembic_version"] == "V018"' in wf_text
        assert 'd["alembic_version"] == "V017"' not in wf_text

    # 7.3 release 单次构建多架构候选镜像，逐平台 Trivy + 只读容器冒烟后再按 digest promote
    release_wf_doc = workflow_docs["release.yml"]
    assert release_wf_doc["permissions"] == {"contents": "read"}
    release_jobs = release_wf_doc["jobs"]
    build_job_cfg = release_jobs["build-and-verify-multiarch"]
    promote_job_cfg = release_jobs["promote-and-release"]
    assert set(build_job_cfg["needs"]) == {
        "verify-before-release",
        "release-security-and-smoke",
    }
    assert build_job_cfg["permissions"] == {"contents": "read", "packages": "write"}
    assert (
        build_job_cfg["outputs"]["image_digest"]
        == "${{ steps.build.outputs.digest }}"
    )
    assert set(promote_job_cfg["needs"]) == {
        "verify-before-release",
        "build-and-verify-multiarch",
    }
    assert promote_job_cfg["permissions"] == {"contents": "write", "packages": "write"}
    assert set(release_jobs["publish-pypi"]["needs"]) == {
        "verify-before-release",
        "release-security-and-smoke",
        "build-and-verify-multiarch",
    }
    assert "apipilot:release-rc" not in release_text

    build_steps = build_job_cfg["steps"]
    build_push_steps = [
        s
        for s in build_steps
        if str(s.get("uses", "")).startswith("docker/build-push-action@")
    ]
    assert len(build_push_steps) == 1
    build_push_step = build_push_steps[0]
    assert build_push_step["id"] == "build"
    assert build_push_step["with"]["platforms"] == "linux/amd64,linux/arm64"
    assert build_push_step["with"]["push"] is True
    assert (
        build_push_step["with"]["tags"]
        == "ghcr.io/${{ github.repository }}:rc-${{ github.run_id }}-${{ github.run_attempt }}"
    )
    all_release_build_push = [
        s
        for job_cfg in release_jobs.values()
        for s in job_cfg.get("steps", [])
        if str(s.get("uses", "")).startswith("docker/build-push-action@")
    ]
    assert len(all_release_build_push) == 1

    promote_steps = promote_job_cfg["steps"]
    assert not any(
        str(s.get("uses", "")).startswith("docker/build-push-action@") for s in promote_steps
    )
    promote_step = next(
        s
        for s in promote_steps
        if s.get("name") == "Promote verified candidate digest to release tags (no rebuild)"
    )
    assert (
        promote_step["env"]["IMAGE_DIGEST"]
        == "${{ needs.build-and-verify-multiarch.outputs.image_digest }}"
    )
    assert "docker buildx imagetools create" in promote_step["run"]
    assert "docker build " not in promote_step["run"]
    assert any(
        s.get("name") == "Create GitHub Release with Changelog & Wheel/Sdist Artifacts"
        for s in promote_steps
    )

    trivy_steps = [
        s
        for s in build_steps
        if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    ]
    assert len(trivy_steps) == 2
    trivy_refs = "\n".join(str(s["with"]["image-ref"]) for s in trivy_steps)
    assert "steps.digests.outputs.amd64_digest" in trivy_refs
    assert "steps.digests.outputs.arm64_digest" in trivy_refs
    for trivy_step in trivy_steps:
        assert trivy_step["with"]["severity"] == "CRITICAL,HIGH"
        assert trivy_step["with"]["exit-code"] == "1"
        assert trivy_step["with"]["ignore-unfixed"] is True
        assert trivy_step["with"]["vuln-type"] == "os,library"

    smoke_step = next(
        s
        for s in build_steps
        if s.get("name")
        == "Read-only container smoke on both architectures by immutable digest"
    )
    smoke_run = smoke_step["run"]
    assert smoke_step["env"]["AMD64_DIGEST"] == "${{ steps.digests.outputs.amd64_digest }}"
    assert smoke_step["env"]["ARM64_DIGEST"] == "${{ steps.digests.outputs.arm64_digest }}"
    assert "run_smoke linux/amd64" in smoke_run
    assert "run_smoke linux/arm64" in smoke_run
    for required_fragment in (
        "--read-only",
        "/health/ready",
        "id -u",
        "/api/v1/projects",
        "/metrics",
        "worker-health --skip-heartbeat-file",
        "/docs",
    ):
        assert required_fragment in smoke_run


def test_p1_remediation_guards_dsn_auth_yaml_mirror_and_pythonpath(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """回归覆盖第二轮红队复审暴露的全部 P1 修复点。"""
    # 1. 多主机 libpq PG DSN、Redis ?db=N、IPv4-mapped IPv6、尾点 FQDN 与 SQLite ?query 防自查
    multi_pg = _make_dsn(
        "postgresql+psycopg",
        "u",
        "TopSecret!",
        "pg1.internal:5432,pg2.internal:5433/apipilot?sslmode=require",
    )
    stripped_multi = strip_dsn_credentials(multi_pg)
    assert stripped_multi == "postgresql+psycopg://pg1.internal:5432,pg2.internal:5433/apipilot"
    assert "TopSecret" not in (stripped_multi or "")
    with pytest.raises(DataCheckError, match="platform database"):
        _assert_not_platform_pg_target("pg2.internal.", 5433, "apipilot", (), stripped_multi)
    with pytest.raises(DataCheckError, match="platform database"):
        _assert_not_platform_pg_target(
            "127.0.0.2",
            5432,
            "apipilot",
            ("::ffff:127.0.0.1",),
            "postgresql://127.0.0.1:5432/apipilot",
        )

    redis_q = strip_dsn_credentials(_make_dsn("redis", "", "Pwd99", "10.0.0.5:6379?db=2&ssl=true"))
    assert redis_q == "redis://10.0.0.5:6379/2"
    with pytest.raises(DataCheckError, match="platform Redis"):
        _assert_not_platform_redis_target(
            "::ffff:10.0.0.5", 6379, 2, ("::ffff:10.0.0.5",), redis_q
        )

    # SQLite 带 ?timeout=30 与 sqlite+pysqlite:/// 必须无崩溃规范化并命中平台库保护
    sqlite_file = (tmp_path / "plat_q.db").resolve()
    sqlite_q_dsn = f"sqlite+pysqlite:///{sqlite_file.as_posix()}?timeout=30&mode=rwc"
    resolved_sqlite = strip_dsn_credentials(sqlite_q_dsn, resolve_sqlite_path=True)
    assert resolved_sqlite == f"sqlite:///{sqlite_file.as_posix()}"
    assert sqlite_file in _resolve_platform_db_files(sqlite_q_dsn)
    assert sqlite_file in _resolve_platform_db_files(resolved_sqlite)

    # 2. API Token last_used_at 写库报错回滚后绝不触发二次 SELECT 500
    from sqlalchemy.exc import OperationalError

    auth_service.reset_api_token_touch_cache()
    admin = auth_service.ensure_initial_admin(db_session)
    _tok, raw_tok = auth_service.issue_project_api_token(
        db_session,
        project_id=None,
        user_id=admin.id,
        name="rollback-safe-token",
        role="admin",
    )
    orig_exec = db_session.execute

    def _flaky_exec(stmt: Any, *args: Any, **kwargs: Any) -> Any:
        if "UPDATE" in str(stmt).upper():
            raise OperationalError("UPDATE api_tokens", {}, Exception("database is locked"))
        return orig_exec(stmt, *args, **kwargs)

    monkeypatch.setattr(db_session, "execute", _flaky_exec)
    principal = auth_service.resolve_bearer_principal(db_session, raw_tok)
    assert principal.auth_method == "api_token"
    assert principal.user_id == admin.id
    assert principal.is_superadmin is False
    with pytest.raises(HTTPException) as exc_info:
        require_superadmin(principal)
    assert exc_info.value.status_code == 403
    monkeypatch.undo()

    # 3. YAML_MIRROR_ENABLED=false 时 portable_yaml 不建目录不写盘
    from api_pilot.services import portable_yaml

    proj = Project(name="no-mirror-proj")
    db_session.add(proj)
    db_session.commit()
    mirror_dir = tmp_path / "ro_cases"
    monkeypatch.setattr(
        portable_yaml,
        "get_settings",
        lambda: Settings(yaml_mirror_enabled=False, cases_dir=str(mirror_dir)),
    )
    portable_yaml.sync_project_environments_yaml(db_session, proj.id, cases_dir=mirror_dir)
    portable_yaml.sync_project_suites_yaml(db_session, proj.id, cases_dir=mirror_dir)
    portable_yaml.sync_project_contracts_yaml(db_session, proj.id, cases_dir=mirror_dir)
    assert not mirror_dir.exists()
    monkeypatch.undo()

    # 4. subprocess_exec PYTHONPATH 指向 src/（非 api_pilot/）并注入 MALLOC_ARENA_MAX=2
    proc_env = subexec_mod._build_subprocess_env(None, tmp_path / "out.json", use_stdin=True)
    assert proc_env["MALLOC_ARENA_MAX"] == "2"
    py_parts = proc_env.get("PYTHONPATH", "").split(os.pathsep)
    assert str(subexec_mod.PROJECT_ROOT) in py_parts
    assert str(subexec_mod.SRC_ROOT) not in py_parts

    # 5. CLI --version 输出当前版本 1.1.0
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--version"])
    assert exc_info.value.code == 0
    assert "1.1.0" in capsys.readouterr().out

    # 6. AI 串联流在 YAML_MIRROR_ENABLED=false 下建套件不得创建目录或写盘
    flow_cases_dir = tmp_path / "flow_ro_cases"
    flow_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/v1/orders",
        summary="List orders",
    )
    db_session.add(flow_ep)
    db_session.commit()
    flow_settings = Settings(
        llm_mode="mock",
        yaml_mirror_enabled=False,
        cases_dir=str(flow_cases_dir),
    )
    flow_result = asyncio.run(
        generate_flow_for_endpoints(
            db_session,
            proj.id,
            [flow_ep],
            probe=False,
            save=True,
            create_suite=True,
            settings=flow_settings,
            cases_dir=flow_cases_dir,
        )
    )
    assert flow_result.suite_id is not None
    assert not flow_cases_dir.exists()

    # 7. soak_test.py 优先采集低基数集群 Gauge 且聚合 HTTP 状态码，不被高基数路由挤占
    soak_spec = importlib.util.spec_from_file_location(
        "soak_test_mod", REPO_ROOT / "scripts" / "soak_test.py"
    )
    assert soak_spec is not None and soak_spec.loader is not None
    soak_mod = importlib.util.module_from_spec(soak_spec)
    sys.modules["soak_test_mod"] = soak_mod
    soak_spec.loader.exec_module(soak_mod)
    prom_lines = [
        f'apipilot_http_requests_total{{method="GET",path="/r/{i}",status="200"}} 5'
        for i in range(20)
    ] + [
        'apipilot_http_requests_total{method="POST",path="/err",status="500"} 1',
        "apipilot_online_workers 3",
        "apipilot_queued_runs 2",
    ]
    highlights = soak_mod._extract_prom_highlights("\n".join(prom_lines))
    assert highlights["apipilot_online_workers"] == "3"
    assert highlights["apipilot_queued_runs"] == "2"
    assert "101" in highlights["http_total"] and "2xx:100" in highlights["http_total"]

    # 8. CI/Release 工作流无缩进 heredoc 语法雷，且 publish-pypi 阻止预发布 Tag 误发正式版
    for wf_name in ("ci.yml", "release.yml"):
        wf_data = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        )
        for job_cfg in wf_data["jobs"].values():
            for step in job_cfg.get("steps", []):
                run_cmd = step.get("run", "")
                if "<<'PY'" in run_cmd:
                    assert "\n  PY\n" not in run_cmd, f"Indented heredoc terminator in {wf_name}"
    release_wf = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    )
    assert "!contains(github.ref_name, '-')" in release_wf["jobs"]["publish-pypi"]["if"]
