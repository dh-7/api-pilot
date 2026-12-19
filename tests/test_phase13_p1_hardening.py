"""Phase 13 (ADR-025) P1 生产级加固全项专项回归测试套件。"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from alembic.config import Config as AlembicConfig
from sqlalchemy import Connection, inspect, select
from sqlalchemy.orm import Session, sessionmaker

from alembic import command as alembic_command
from api_pilot.cli import EXIT_SUCCESS, EXIT_TEST_FAILED, EXIT_TIMEOUT_OR_CANCELLED
from api_pilot.cli import main as cli_main
from api_pilot.core.config import Settings
from api_pilot.core.db import (
    create_db_engine,
    db_utc_datetime,
    get_db,
    init_db,
    session_factory_from_db,
)
from api_pilot.core.llm_client import (
    LLMClient,
    LLMInvocationError,
    sanitize_llm_error_message,
)
from api_pilot.core.migrations import (
    HEAD_MIGRATION_VERSION,
    MIGRATIONS,
    get_migration_status,
    sync_schema_migrations_ledger,
)
from api_pilot.core.observability import configure_logging, metrics_registry
from api_pilot.core.redis_coord import InMemoryCoordinator, reset_coordinator
from api_pilot.core.security import safe_load_yaml_bounded
from api_pilot.engine.extractor import extract_variables, render_template
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import (
    ApiToken,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services import auth_service as auth_service_mod
from api_pilot.services.auth_service import ensure_initial_admin, get_client_ip
from api_pilot.services.case_storage import CaseYamlError, parse_cases_yaml_bytes
from api_pilot.services.maintenance_service import cleanup_expired_runs
from api_pilot.services.scheduler_service import MaintenanceTicker
from api_pilot.services.worker_service import _write_worker_health_file, resolve_worker_health_file


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    db_file = tmp_path / "phase13.db"
    base: dict[str, Any] = {
        "database_url": f"sqlite:///{db_file.as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "auth_enabled": True,
        "apipilot_secret_key": "test-phase13-jwt-signing-secret-key-at-least-32-bytes",
        "apipilot_encryption_key": "phase13-aes-encryption-secret-key-at-least-32-bytes",
        "metrics_auth_token": "phase13-metrics-token-secret",
        "rate_limit_login_per_minute": 20,
        "rate_limit_llm_per_minute": 30,
        "llm_daily_token_quota": 0,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def p13_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    metrics_registry.reset()
    reset_coordinator()
    settings = _make_settings(tmp_path)
    db_engine = create_db_engine(settings.database_url)
    init_db(db_engine)
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    from api_pilot.core.config import get_settings

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        yield settings, factory, tmp_path
    finally:
        app.dependency_overrides.clear()
        reset_coordinator()
        metrics_registry.reset()
        reset_coordinator()
        db_engine.dispose()


async def _login_user(client: httpx.AsyncClient, username: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_p1_a1_alembic_offline_sql_and_version_ledger(tmp_path: Path) -> None:
    """验证 Alembic 离线 --sql（SQLite & PG）零报错、无 NULL 绑定，且账本按目标版本精确同步。"""
    repo_root = Path(__file__).resolve().parents[1]
    for url in (
        f"sqlite:///{(tmp_path / 'offline.db').as_posix()}",
        "postgresql+psycopg://user:pass@localhost:5432/apipilot",
    ):
        buf = io.StringIO()
        cfg = AlembicConfig(str(repo_root / "alembic.ini"))
        cfg.set_main_option("script_location", str(repo_root / "alembic"))
        cfg.set_main_option("sqlalchemy.url", url)
        cfg.attributes["skip_logging_config"] = True
        with contextlib.redirect_stdout(buf):
            alembic_command.upgrade(cfg, "head", sql=True)
        sql_text = buf.getvalue()
        assert "CREATE TABLE" in sql_text
        assert "schema_migrations" in sql_text
        assert "VALUES (NULL" not in sql_text
        assert "'V010'" in sql_text
        assert "'V011'" in sql_text
        v10_section = sql_text.split("-- Running upgrade V009 -> V010")[1].split(
            "-- Running upgrade V010 -> V011"
        )[0]
        assert v10_section.count("CREATE INDEX ix_ai_jobs_project_created_at") == 1
        v11_section = sql_text.split("-- Running upgrade V010 -> V011")[1].split(
            "-- Running upgrade V011 ->"
        )[0]
        assert v11_section.count("CREATE INDEX ix_mock_stubs_project_enabled") == 1

    # 验证 sync_schema_migrations_ledger 按 up_to_version 精确截止，不再虚标 V011
    ledger_engine = create_db_engine(f"sqlite:///{(tmp_path / 'ledger.db').as_posix()}")
    try:
        with ledger_engine.begin() as conn:
            sync_schema_migrations_ledger(conn, up_to_version="V008")
        status_v8 = get_migration_status(ledger_engine)
        assert status_v8["current_version"] == "V008"
        assert status_v8["up_to_date"] is False

        with ledger_engine.begin() as conn:
            sync_schema_migrations_ledger(conn, up_to_version="V011")
        status_v11 = get_migration_status(ledger_engine)
        assert status_v11["current_version"] == "V011"
        assert status_v11["up_to_date"] is ("V011" == HEAD_MIGRATION_VERSION)
    finally:
        ledger_engine.dispose()


def test_p1_a2_a3_db_utc_datetime_and_session_factory_from_db(tmp_path: Path) -> None:
    """验证 SQLite/PG 时间戳时区归一化与从 Connection 安全提取 Engine 的 Session 工厂。"""
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'db_helpers.db').as_posix()}")
    try:
        aware = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
        with engine.connect() as conn:
            sess = Session(bind=conn)
            sqlite_dt = db_utc_datetime(sess, aware)
            assert sqlite_dt.tzinfo is None
            assert sqlite_dt == datetime(2026, 6, 1, 12, 0)

            factory = session_factory_from_db(sess)
            assert not isinstance(factory.kw["bind"], Connection)
            assert factory.kw["bind"] is engine

        fake_pg_db = SimpleNamespace(
            get_bind=lambda: SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
        )
        pg_dt = db_utc_datetime(fake_pg_db, datetime(2026, 6, 1, 12, 0))  # type: ignore[arg-type]
        assert pg_dt.tzinfo == UTC
    finally:
        engine.dispose()


def test_p1_a5_maintenance_ticker_idempotency_renew_lock_and_orphan_cleanup(
    p13_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证 MaintenanceTicker 周期槽位防多节点重入、锁续期边界与孤儿目录清理。"""
    settings, factory, tmp_path = p13_env
    coord = InMemoryCoordinator()
    tok = coord.acquire_lock("job-lock", ttl_seconds=10)
    assert tok is not None
    assert coord.renew_lock("job-lock", tok, ttl_seconds=20) is True
    assert coord.renew_lock("job-lock", "wrong-token", ttl_seconds=20) is False
    # 已过期锁禁止续期
    coord._locks["job-lock"] = (tok, time.monotonic() - 1.0)
    assert coord.renew_lock("job-lock", tok, ttl_seconds=20) is False

    maint_settings = settings.model_copy(
        update={
            "auto_backup_cron": "* * * * *",
            "auto_retention_cron": "* * * * *",
        }
    )
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    t_due = datetime(2026, 6, 1, 10, 1, 5, tzinfo=UTC)
    ticker_a = MaintenanceTicker(maint_settings, now=t0)
    ticker_b = MaintenanceTicker(maint_settings, now=t0)

    res_a = ticker_a.tick(factory, now=t_due)
    res_b = ticker_b.tick(factory, now=t_due + timedelta(seconds=2))
    assert res_a == {"backup": True, "retention": True}
    assert res_b == {"backup": False, "retention": False}

    # 孤儿运行目录应被清理
    orphan_dir = Path(settings.runs_dir) / "999888"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    with factory() as db:
        cleanup = cleanup_expired_runs(db, settings=settings)
    assert cleanup.deleted_run_dirs >= 1
    assert not orphan_dir.exists()


def test_p1_a6_cli_trigger_terminal_statuses_and_timeout_stdin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """验证 CLI trigger 识别超时/中断状态码与 _execute_run_with_timeout stdin 传参。"""
    class _FakeClient:
        def __init__(self, status_text: str, **_kwargs: Any) -> None:
            self._status_text = status_text

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def post(self, _url: str, **_kwargs: Any) -> Any:
            return SimpleNamespace(status_code=202, text="ok", json=lambda: {"run_id": 77})

        def get(self, _url: str, **_kwargs: Any) -> Any:
            status_val = self._status_text
            return SimpleNamespace(
                status_code=200,
                text="ok",
                json=lambda s=status_val: {
                    "id": 77,
                    "status": s,
                    "passed": 0,
                    "total": 1,
                    "failed": 0,
                },
                raise_for_status=lambda: None,
            )

    for remote_status in ("timed_out", "interrupted"):
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda s=remote_status, **kw: _FakeClient(s, **kw),
        )
        rc = cli_main(
            [
                "trigger",
                "--server",
                "http://127.0.0.1:8000",
                "--suite-id",
                "1",
                "--env-id",
                "1",
                "--timeout",
                "5",
            ]
        )
        assert rc == EXIT_TIMEOUT_OR_CANCELLED

    # 验证 _execute_run_with_timeout 通过 stdin 传递 payload 且不写入 input.json
    captured: dict[str, Any] = {}

    def _fake_subprocess_run(cmd: list[str], **kwargs: Any) -> Any:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        out_file = Path(cmd[-1])
        out_file.write_text(
            json.dumps(
                {
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "duration_ms": 1,
                    "case_results": [],
                }
            ),
            encoding="utf-8",
        )
        # 临时目录内不应存在 input.json
        assert not (out_file.parent / "input.json").exists()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)
    from api_pilot.cli import _execute_run_with_timeout

    res = _execute_run_with_timeout({"cases": [], "secret": "s3cr3t"}, timeout_seconds=5.0)
    assert res["total"] == 0
    assert captured["cmd"][-2] == "-"
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert "s3cr3t" in captured["kwargs"]["input"]


async def test_p1_b2_b3_prometheus_histogram_and_readonly_health_ready(
    p13_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 /health/ready 零写 DDL、prod 异常脱敏、worker 模式 online_workers 与 Histogram 指标。"""
    settings, factory, tmp_path = p13_env

    # 1. 空库调用 get_migration_status 不得创建 schema_migrations 表
    empty_engine = create_db_engine(f"sqlite:///{(tmp_path / 'brand_new_empty.db').as_posix()}")
    try:
        mig = get_migration_status(empty_engine)
        assert mig["up_to_date"] is False
        assert mig["total_migrations"] == len(MIGRATIONS)
        assert not inspect(empty_engine).has_table("schema_migrations")
    finally:
        empty_engine.dispose()

    # 2. Prometheus Histogram、gauge 语义与单调计数器
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        assert (await client.get("/health")).status_code == 200
        tok = await _login_user(
            client, settings.initial_admin_username, settings.initial_admin_password
        )
        m_resp = await client.get("/metrics", headers={"Authorization": f"Bearer {tok}"})
        assert m_resp.status_code == 200
        body = m_resp.text
        assert "# TYPE apipilot_http_request_duration_seconds histogram" in body
        assert 'apipilot_http_request_duration_seconds_bucket{le="0.01"}' in body
        assert 'apipilot_http_request_duration_seconds_bucket{le="+Inf"}' in body
        assert "# TYPE apipilot_llm_calls_total gauge" in body
        assert "# TYPE apipilot_llm_tokens_total gauge" in body
        assert "# TYPE apipilot_llm_requests_processed_total counter" in body
        assert "# TYPE apipilot_active_runs gauge" in body

        # 3. prod + worker 模式下 /health/ready 脱敏目录与异常并输出 online_workers
        from api_pilot.core.config import get_settings

        prod_worker_settings = settings.model_copy(
            update={
                "app_env": "prod",
                "run_dispatch_mode": "worker",
                "redis_url": "redis://127.0.0.1:1/0",
            }
        )
        app.dependency_overrides[get_settings] = lambda: prod_worker_settings
        try:
            r_resp = await client.get("/health/ready")
            assert r_resp.status_code == 503
            r_json = r_resp.json()
            assert r_json["online_workers"] == 0
            assert r_json["checks"]["redis"]["ok"] is False
            assert "127.0.0.1" not in json.dumps(r_json)
            assert "path" not in r_json["checks"]["runs_dir"]

            class _ThrowingCoord:
                mode = "redis"

                def ping(self) -> tuple[bool, float]:
                    raise RuntimeError("secret://redis:6379/0")

                def count_online_workers(self) -> int:
                    return 0

            monkeypatch.setattr("api_pilot.main.get_coordinator", lambda _s=None: _ThrowingCoord())
            r_err_resp = await client.get("/health/ready")
            assert r_err_resp.status_code == 503
            r_err_json = r_err_resp.json()
            assert r_err_json["checks"]["redis"]["error"] == "redis_check_failed"
            assert "secret://redis:6379/0" not in json.dumps(r_err_json)
        finally:
            app.dependency_overrides[get_settings] = lambda: settings

    # 4. configure_logging 为 uvicorn loggers 绑定 JsonLogFormatter
    import logging

    uv_logger = logging.getLogger("uvicorn.access")
    uv_handler = logging.StreamHandler()
    uv_logger.addHandler(uv_handler)
    try:
        configure_logging(app_env="prod")
        assert uv_handler.formatter is not None
        assert uv_handler.formatter.__class__.__name__ == "JsonLogFormatter"
    finally:
        uv_logger.removeHandler(uv_handler)


def test_p1_c1_dos_oom_yaml_redos_template_multipart_ddt_and_truncation() -> None:
    """验证 YAML Billion Laughs、ReDoS、1MiB 模板膨胀、坏 multipart、压测xDDT放大与响应截断。"""
    # 1. 平铺超限别名 & 指数 Billion Laughs
    many_aliases = "base: &a [1, 2]\nitems:\n" + "".join("  - *a\n" for _ in range(210))
    with pytest.raises(ValueError, match="limit exceeded"):
        safe_load_yaml_bounded(many_aliases)

    billion_laughs = (
        "a0: &a0 ['x', 'x']\n"
        + "\n".join(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, 20))
        + "\nroot: *a19\n"
    )
    with pytest.raises(ValueError, match="limit exceeded"):
        safe_load_yaml_bounded(billion_laughs)
    with pytest.raises(CaseYamlError):
        parse_cases_yaml_bytes(billion_laughs.encode("utf-8"))

    # 2. ReDoS 嵌套量词拦截
    ctx: dict[str, Any] = {}
    extract_errs: list[str] = []
    extract_variables(
        None,
        [{"var_name": "evil", "source": "regex", "expression": r"(a+)+$", "required": True}],
        ctx,
        response_text="aaaaaaaaaaaaaaaaaaaa!",
        extraction_errors=extract_errs,
    )
    assert "evil" not in ctx
    assert any("unsafe nested quantifiers" in err for err in extract_errs)

    # 3. 模板膨胀 1MiB 限制
    big_chunk = "A" * 300_000
    render_errs: list[str] = []
    rendered = render_template(
        "{{c}}{{c}}{{c}}{{c}}",
        context_vars={"c": big_chunk},
        render_errors=render_errs,
    )
    assert isinstance(rendered, str)
    assert len(rendered) <= 1_048_576
    assert any("exceeded max length" in e for e in render_errs)

    # 4. 非法 multipart base64 转单条用例 error（不崩执行器）+ 压测 x DDT > 5 拒绝
    run_out = execute_run(
        {
            "run_id": 1,
            "base_url": "http://127.0.0.1:9",
            "cases": [
                {
                    "id": 10,
                    "name": "bad-b64",
                    "request": {
                        "method": "POST",
                        "path": "/upload",
                        "multipart_body": {
                            "file": {"filename": "a.bin", "content_base64": "!!!not-base64!!!"}
                        },
                    },
                },
                {
                    "id": 11,
                    "name": "amp-ddt",
                    "load_profile": {"concurrency": 2, "total_requests": 4},
                    "dataset_rows": [{"i": idx} for idx in range(6)],
                    "request": {"method": "GET", "path": "/ping"},
                },
            ],
        }
    )
    assert run_out["failed"] == 2
    assert run_out["case_results"][0]["status"] == "error"
    assert "content_base64" in str(run_out["case_results"][0]["error_msg"])
    assert "amplification" in str(run_out["case_results"][1]["error_msg"])

    # 5. _bound_persisted_json > 512 KiB 截断
    from api_pilot.engine.test_executor import _bound_persisted_json

    huge = {"data": "Z" * (600 * 1024)}
    bounded = _bound_persisted_json(huge, json.dumps(huge))
    assert isinstance(bounded, dict) and bounded.get("_truncated") is True
    assert len(str(bounded.get("preview", ""))) <= 4096


async def test_p1_c2_c3_auth_guards_dummy_hash_must_change_password_and_proxy_ip(
    p13_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 must_change_password 拦截、项目 Token 隔离、密码复杂度、哑哈希与 IPv4-mapped 代理。"""
    settings, factory, _tmp = p13_env
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        admin_tok = await _login_user(
            client, settings.initial_admin_username, settings.initial_admin_password
        )
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        # 1. 创建用户弱密码校验（<8 或缺数字/字母均 422）
        for bad_pw in ("Abc123!", "OnlyLettersHere", "1234567890"):
            weak_resp = await client.post(
                "/api/v1/users",
                headers=admin_hdr,
                json={"username": "weakuser", "password": bad_pw},
            )
            assert weak_resp.status_code == 422

        # 2. 创建用户并强制置 must_change_password=True
        ok_u = await client.post(
            "/api/v1/users",
            headers=admin_hdr,
            json={"username": "alice", "password": "AlicePass123"},
        )
        assert ok_u.status_code == 201
        alice_id = ok_u.json()["id"]
        with factory() as db:
            alice_row = db.get(User, alice_id)
            assert alice_row is not None
            alice_row.must_change_password = True
            db.commit()

        alice_tok = await _login_user(client, "alice", "AlicePass123")
        alice_hdr = {"Authorization": f"Bearer {alice_tok}"}

        # 非白名单接口强制 403，白名单放行
        assert (await client.get("/api/v1/projects", headers=alice_hdr)).status_code == 403
        assert (await client.get("/api/v1/auth/me", headers=alice_hdr)).status_code == 200
        assert (await client.get("/api/v1/auth/status", headers=alice_hdr)).status_code == 200

        cp = await client.post(
            "/api/v1/auth/change-password",
            headers=alice_hdr,
            json={"current_password": "AlicePass123", "new_password": "AliceNew456"},
        )
        assert cp.status_code == 200
        alice_tok2 = cp.json()["access_token"]
        assert (
            await client.get("/api/v1/projects", headers={"Authorization": f"Bearer {alice_tok2}"})
        ).status_code == 200

        # 3. 项目级 API Token 禁止调用个人认证接口
        proj_resp = await client.post(
            "/api/v1/projects",
            headers=admin_hdr,
            json={"name": "P13TokenProj"},
        )
        assert proj_resp.status_code == 201
        pid = proj_resp.json()["id"]
        tok_resp = await client.post(
            f"/api/v1/projects/{pid}/tokens",
            headers=admin_hdr,
            json={"name": "ci-tok", "role": "maintainer"},
        )
        assert tok_resp.status_code == 201
        raw_api_tok = tok_resp.json()["raw_token"]
        tok_hdr = {"Authorization": f"Bearer {raw_api_tok}"}
        assert (await client.get("/api/v1/auth/me", headers=tok_hdr)).status_code == 403
        assert (await client.post("/api/v1/auth/logout", headers=tok_hdr)).status_code == 403
        assert (
            await client.post(
                "/api/v1/auth/change-password",
                headers=tok_hdr,
                json={"current_password": "AliceNew456", "new_password": "AliceNew789"},
            )
        ).status_code == 403
        with factory() as db:
            assert db.scalar(select(ApiToken).where(ApiToken.project_id == pid)) is not None

    # 4. 哑哈希消除枚举侧信道（不存在用户名仍调用 verify_password）
    verify_calls = 0
    orig_verify = auth_service_mod.verify_password

    def _spy_verify(pw: str, stored: str) -> bool:
        nonlocal verify_calls
        verify_calls += 1
        return orig_verify(pw, stored)

    monkeypatch.setattr(auth_service_mod, "verify_password", _spy_verify)
    with factory() as db:
        assert auth_service_mod.authenticate_user(db, "no_such_user_xyz", "anypass") is None
    assert verify_calls == 1

    # 5. Trusted Proxy IPv4-mapped IPv6 与伪造 XFF 过滤
    req_mapped = SimpleNamespace(
        client=SimpleNamespace(host="::ffff:127.0.0.1"),
        headers={"x-forwarded-for": "not-an-ip, 203.0.113.9, bogus-host"},
    )
    assert get_client_ip(req_mapped, trusted_proxies=["127.0.0.1/32"]) == "203.0.113.9"  # type: ignore[arg-type]

    req_all_bogus = SimpleNamespace(
        client=SimpleNamespace(host="::ffff:127.0.0.1"),
        headers={"x-forwarded-for": "evil-header, 999.999.1.1"},
    )
    assert get_client_ip(req_all_bogus, trusted_proxies=["127.0.0.1/32"]) == "127.0.0.1"  # type: ignore[arg-type]


async def test_p1_c4_c5_prod_baseline_secret_redaction_csp_sandbox_and_spa_docs(
    p13_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证生产密钥/CORS校验、LLM 异常脱敏、全局/沙箱 CSP、HSTS、no-store 与 SPA /docs 404。"""
    settings, factory, tmp_path = p13_env

    # 1. prod 启动门禁
    with pytest.raises(RuntimeError, match="APIPILOT_ENCRYPTION_KEY"):
        validate_production_baseline(
            _make_settings(tmp_path, app_env="prod", apipilot_encryption_key="too-short"),
            db_has_superadmin=True,
        )
    with pytest.raises(RuntimeError, match="APIPILOT_ENCRYPTION_KEY"):
        validate_production_baseline(
            _make_settings(
                tmp_path,
                app_env="prod",
                apipilot_encryption_key="CHANGE_ME_TO_AN_INDEPENDENT_64_CHAR_ENCRYPTION_KEY",
            ),
            db_has_superadmin=True,
        )
    with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
        validate_production_baseline(
            _make_settings(tmp_path, app_env="prod", cors_allowed_origins="*"),
            db_has_superadmin=True,
        )

    # 2. LLM 异常密钥脱敏
    raw_secret = "sk-" + "mockSecretApiKey" + "987654"
    sanitized = sanitize_llm_error_message(
        f"Upstream 401 for Bearer {raw_secret} url=?key={raw_secret}",
        api_key=raw_secret,
    )
    assert raw_secret not in sanitized
    assert "***" in sanitized

    # 3. 安全响应头、HTML 报告沙箱 CSP、SPA /docs 404
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text("<html><body>SPA</body></html>", encoding="utf-8")

    with factory() as db:
        proj = Project(name="CspProj")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:8000")
        tc = TestCase(
            project_id=proj.id,
            case_code="TC_CSP_1",
            name="ok",
            case_type="positive",
            request_data={"method": "GET", "path": "/health"},
            assertions=[],
        )
        db.add_all([env, tc])
        db.flush()
        suite = TestSuite(project_id=proj.id, name="S1", case_ids=[tc.id])
        db.add(suite)
        db.flush()
        run = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="completed",
            total=1,
            passed=1,
            failed=0,
            skipped=0,
            duration_ms=5,
        )
        db.add(run)
        db.flush()
        db.add(CaseResult(run_id=run.id, case_id=tc.id, case_name="ok", status="passed"))
        db.commit()
        rid = run.id

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        tok = await _login_user(
            client, settings.initial_admin_username, settings.initial_admin_password
        )
        hdr = {"Authorization": f"Bearer {tok}"}

        status_resp = await client.get("/api/v1/auth/status", headers=hdr)
        assert status_resp.headers.get("Cache-Control") == "no-store"
        csp = status_resp.headers.get("Content-Security-Policy", "")
        assert "style-src 'self' 'unsafe-inline'" in csp
        assert "frame-ancestors 'none'" in csp

        html_resp = await client.get(f"/api/v1/runs/{rid}/report/html", headers=hdr)
        assert html_resp.status_code == 200
        report_csp = html_resp.headers.get("Content-Security-Policy", "")
        assert "sandbox allow-scripts" in report_csp
        assert "allow-same-origin" not in report_csp

        from api_pilot.core.config import get_settings

        prod_spa_settings = settings.model_copy(
            update={
                "app_env": "prod",
                "disable_docs_in_prod": True,
                "frontend_dist_dir": str(dist_dir),
            }
        )
        app.dependency_overrides[get_settings] = lambda: prod_spa_settings
        try:
            docs_resp = await client.get("/docs")
            assert docs_resp.status_code == 404
            assert "Strict-Transport-Security" in (await client.get("/health")).headers
            assert (await client.get("/")).status_code == 200
        finally:
            app.dependency_overrides[get_settings] = lambda: settings

    # LLMClient 调用失败时抛出脱敏后的 LLMInvocationError
    bad_client = LLMClient(
        settings=settings.model_copy(
            update={"llm_mode": "openai_compatible", "llm_max_retries": 0}
        ),
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: (_ for _ in ()).throw(
                        RuntimeError(f"Error with {raw_secret}")
                    )
                )
            )
        ),
    )
    with factory() as db:
        with pytest.raises(LLMInvocationError) as exc_info:
            await bad_client.complete_with_config(
                SimpleNamespace(  # type: ignore[arg-type]
                    config_id=None,
                    name="t",
                    provider="deepseek",
                    base_url="https://api.deepseek.com/v1",
                    api_key=raw_secret,
                    model="deepseek-chat",
                    timeout_seconds=10,
                    source="env_fallback",
                    reasoning_effort=None,
                    max_tokens=None,
                    temperature=None,
                ),
                [{"role": "user", "content": "hi"}],
            )
        assert raw_secret not in str(exc_info.value)


def test_p1_e1_e2_worker_health_cli_and_manifests_static_checks(tmp_path: Path) -> None:
    """验证 worker-health CLI 探针与 K8s/Compose/Dockerfile/Runner 生产规范。"""
    db_url = f"sqlite:///{(tmp_path / 'wh.db').as_posix()}"
    engine = create_db_engine(db_url)
    init_db(engine)
    engine.dispose()

    health_file = tmp_path / "worker-health.json"
    # 1. 心跳文件缺失 -> 返回 1
    assert (
        cli_main(["worker-health", "--health-file", str(health_file), "--database-url", db_url])
        == EXIT_TEST_FAILED
    )
    # 2. 跳过心跳文件 -> 返回 0
    assert (
        cli_main(["worker-health", "--skip-heartbeat-file", "--database-url", db_url])
        == EXIT_SUCCESS
    )
    # 3. 写入新鲜心跳 -> 返回 0
    _write_worker_health_file(health_file, worker_id="w-1")
    assert (
        cli_main(
            [
                "worker-health",
                "--health-file",
                str(health_file),
                "--max-age-seconds",
                "60",
                "--database-url",
                db_url,
            ]
        )
        == EXIT_SUCCESS
    )
    # 4. 过期心跳 -> 返回 1
    health_file.write_text(
        json.dumps({"worker_id": "w-1", "pid": os.getpid(), "updated_at": time.time() - 300}),
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "worker-health",
                "--health-file",
                str(health_file),
                "--max-age-seconds",
                "60",
                "--database-url",
                db_url,
            ]
        )
        == EXIT_TEST_FAILED
    )
    assert resolve_worker_health_file(Settings(worker_health_file=str(health_file))) == health_file

    # 5. K8s & docker-compose YAML 静态语法与安全红线校验
    repo_root = Path(__file__).resolve().parents[1]
    manifest_files = [
        repo_root / "docker-compose.yml",
        *sorted((repo_root / "deploy" / "k8s").glob("*.yaml")),
    ]

    def _assert_no_latest(node: Any, src: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "image" and isinstance(v, str):
                    assert not v.endswith(":latest"), f"Forbidden :latest image in {src}: {v}"
                else:
                    _assert_no_latest(v, src)
        elif isinstance(node, list):
            for item in node:
                _assert_no_latest(item, src)

    for mf in manifest_files:
        docs = list(yaml.safe_load_all(mf.read_text(encoding="utf-8")))
        assert docs, f"Empty YAML: {mf}"
        for d in docs:
            _assert_no_latest(d, str(mf))

    compose_doc = yaml.safe_load((repo_root / "docker-compose.yml").read_text(encoding="utf-8"))
    redis_hc = " ".join(compose_doc["services"]["redis"]["healthcheck"]["test"])
    assert "REDISCLI_AUTH" in redis_hc
    assert " -a " not in f" {redis_hc} "

    dockerfile_text = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "HOME=/tmp" in dockerfile_text
    assert 'CMD ["uvicorn"' in dockerfile_text

    runner_text = (
        repo_root / "src" / "api_pilot" / "services" / "runner" / "background.py"
    ).read_text(encoding="utf-8")
    assert '"no:cacheprovider"' in runner_text
