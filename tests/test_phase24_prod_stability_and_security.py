"""Phase 24 零迁移生产稳定性与安全收尾专项回归测试套件（WP1 ~ WP7）。"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import secrets
import shutil
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx
import pytest
import yaml
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import _run_project_yaml_dir
from api_pilot.core.config import Settings
from api_pilot.core.migrations import (
    HEAD_MIGRATION_VERSION,
    get_migration_status,
)
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.sec import ssrf as ssrf_mod
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
    validate_outbound_url,
    validate_outbound_url_async,
)
from api_pilot.engine.http_transport import _async_send_bounded_request
from api_pilot.engine.load_runner import run_concurrent_load
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import (
    ApiToken,
    CaseRepairProposal,
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services import ai_job_service, oidc_service, worker_service
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    _enforce_repair_invariants,
    apply_repair_proposal,
    verify_repair_proposal,
)
from api_pilot.services.auth_service import (
    create_access_token,
    hash_password,
    issue_project_api_token,
)
from api_pilot.services.maintenance_service import (
    create_online_backup,
    restore_from_backup,
)
from api_pilot.services.notification_service import parse_and_validate_webhook_url_async
from api_pilot.services.portable_yaml import (
    _SECRET_KEY_RE,
    _mask_dsn_userinfo,
    export_environments_yaml,
)
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip
from api_pilot.services.runner.finalize import _ingest_stream_items, _mark_run_cancelled
from api_pilot.services.runner.subprocess_exec import (
    _SUBPROCESS_ENV_ALLOWLIST,
    _build_subprocess_env,
    resolve_subprocess_rlimit_kwargs,
)
from api_pilot.services.runner_service import (
    InvalidRunCancelStateError,
    _active_runs,
    cancel_suite_run,
    shutdown_active_runs,
)
from api_pilot.services.scheduler_service import MaintenanceTicker


def _make_p24_settings(tmp_path: Path, **overrides: Any) -> Settings:
    return make_test_settings(
        tmp_path,
        "phase24.db",
        {
            "auth_enabled": True,
            "apipilot_secret_key": "test-phase24-jwt-signing-secret-key-at-least-32-bytes",
            "apipilot_encryption_key": "test-phase24-aes-encrypt-secret-key-at-least-32-bytes",
            "metrics_auth_token": "phase24-metrics-token-secret",
            "allow_private_network_urls": True,
        },
        **overrides,
    )


def _seed_project_and_users(
    factory: sessionmaker[Session],
) -> dict[str, Any]:
    with factory() as db:
        admin_user = db.query(User).filter(User.username == "admin").first()
        assert admin_user is not None
        proj_admin = User(
            username="p24_admin",
            email="p24_admin@example.com",
            password_hash=hash_password("Pass@123456"),
            is_superadmin=False,
        )
        viewer = User(
            username="p24_viewer",
            email="p24_viewer@example.com",
            password_hash=hash_password("Pass@123456"),
            is_superadmin=False,
        )
        maintainer = User(
            username="p24_maint",
            email="p24_maint@example.com",
            password_hash=hash_password("Pass@123456"),
            is_superadmin=False,
        )
        db.add_all([proj_admin, viewer, maintainer])
        db.flush()

        project = Project(name="P24 Project", description="Phase 24 hardening")
        db.add(project)
        db.flush()

        db.add_all(
            [
                ProjectMember(project_id=project.id, user_id=proj_admin.id, role="admin"),
                ProjectMember(project_id=project.id, user_id=viewer.id, role="viewer"),
                ProjectMember(project_id=project.id, user_id=maintainer.id, role="maintainer"),
            ]
        )
        env = Environment(
            project_id=project.id,
            name="staging",
            base_url="http://127.0.0.1:9000",
            global_vars={
                "api_key": "plain-api-key-val",
                "redis_dsn": "redis://:redis_pwd@redis.internal:6379/0",
                "region": "cn-east",
            },
            default_headers={"X-API-Key": "plain-header-secret", "X-Region": "cn"},
            auth_config={
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/auth/login",
                "password": "plain-login-password",
                "extract_source": "json",
                "extract_expr": "$.token",
            },
            auth_profiles={
                "admin": {
                    "type": "oauth2_client_credentials",
                    "token_url": "https://auth.example.com/token",
                    "client_id": "svc-a",
                    "client_secret": "plain-oauth-secret",
                }
            },
        )
        db.add(env)
        db.flush()

        tc = TestCase(
            project_id=project.id,
            case_code="TC_P24_GET",
            module="items",
            name="查询商品",
            case_type="positive",
            review_status="approved",
            request_data={
                "method": "GET",
                "path": "/items/1",
                "headers": {"X-Auth-Token": "plain-hdr-tok"},
                "cookies": {"JSESSIONID": "plain-jsess", "lang": "zh"},
                "query": {"api_key": "plain-q-key", "page": "1"},
                "raw_body": "password=plain-body-pw",
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add(tc)
        db.flush()
        suite = TestSuite(project_id=project.id, name="P24 Suite", case_ids=[tc.id])
        db.add(suite)
        db.flush()

        token_row, raw_admin_token = issue_project_api_token(
            db,
            project_id=project.id,
            user_id=proj_admin.id,
            name="ci-admin-token",
            role="admin",
            expires_in_days=30,
        )
        db.commit()
        return {
            "project_id": project.id,
            "env_id": env.id,
            "case_id": tc.id,
            "suite_id": suite.id,
            "superadmin_id": admin_user.id,
            "proj_admin_id": proj_admin.id,
            "viewer_id": viewer.id,
            "maintainer_id": maintainer.id,
            "raw_admin_token": raw_admin_token,
            "token_id": token_row.id,
        }


# ---------------------------------------------------------------------------
# WP1: Worker 独立心跳、槽位锁失败释放
# ---------------------------------------------------------------------------


def test_wp1_maintenance_ticker_releases_slot_lock_on_error_and_exec_contention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证自动备份失败或 exec 互斥未执行时均释放分钟槽位锁，允许同窗口其他节点接管。"""
    reset_coordinator()
    settings = _make_p24_settings(
        tmp_path,
        auto_backup_cron="* * * * *",
        auto_retention_cron="* * * * *",
    )
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        from api_pilot.core.redis_coord import get_coordinator

        coord = get_coordinator(settings)
        t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
        t_due = datetime(2026, 6, 1, 10, 1, 5, tzinfo=UTC)

        # 场景 1: backup 内部抛异常 -> slot 锁释放 -> 第二个节点同窗口可重新执行
        def _boom_backup(**_kw: Any) -> Any:
            raise RuntimeError("disk full")

        monkeypatch.setattr(
            "api_pilot.services.scheduler_service.create_online_backup",
            _boom_backup,
        )
        ticker_a = MaintenanceTicker(settings, now=t0)
        res_a = ticker_a.tick(factory, now=t_due)
        assert res_a["backup"] is False
        assert "maintenance:backup:slot:202606011001" not in getattr(coord, "_locks", {})

        # 场景 2: exec 锁被手工备份占用 -> 未运行 backup -> slot 锁释放
        held_tok = coord.acquire_lock("maintenance:backup:exec", ttl_seconds=120)
        assert held_tok is not None
        try:
            ticker_b = MaintenanceTicker(settings, now=t0)
            res_b = ticker_b.tick(factory, now=t_due)
            assert res_b["backup"] is False
            assert "maintenance:backup:slot:202606011001" not in getattr(coord, "_locks", {})
        finally:
            coord.release_lock("maintenance:backup:exec", held_tok)
    finally:
        engine.dispose()


async def test_wp1_worker_writes_initial_health_and_keeps_heartbeat_during_drain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 Worker 先同步写初始健康文件，且退出排干在途任务期间保持心跳任务存活。"""
    reset_coordinator()
    health_path = tmp_path / "worker-health.json"
    settings = _make_p24_settings(
        tmp_path,
        worker_health_file=str(health_path),
        worker_heartbeat_interval_seconds=2.0,
        graceful_shutdown_timeout_seconds=0.3,
    )
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        stop_evt = asyncio.Event()
        seen_health_on_claim: list[bool] = []
        orig_claim = worker_service.claim_next_pending_run

        def _spy_claim(*args: Any, **kwargs: Any) -> int | None:
            seen_health_on_claim.append(health_path.is_file())
            stop_evt.set()
            return orig_claim(*args, **kwargs)

        monkeypatch.setattr(worker_service, "claim_next_pending_run", _spy_claim)
        await worker_service.run_worker_loop(
            factory,
            concurrency=1,
            ai_concurrency=1,
            poll_interval=0.1,
            settings=settings,
            stop_event=stop_evt,
        )
        assert seen_health_on_claim and seen_health_on_claim[0] is True
        # 退出清理后健康文件已删除
        assert not health_path.exists()
    finally:
        engine.dispose()


async def test_wp1_slow_maintenance_does_not_block_heartbeat_refresh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证慢维护任务（如大库 pg_dump）在独立线程运行期间不阻塞 Worker 心跳刷新。"""
    reset_coordinator()
    health_path = tmp_path / "worker-hb-live.json"
    settings = _make_p24_settings(
        tmp_path,
        enable_scheduler=True,
        worker_health_file=str(health_path),
        worker_heartbeat_interval_seconds=2.0,
        graceful_shutdown_timeout_seconds=0.5,
    )
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        loop = asyncio.get_running_loop()
        hb_calls: list[float] = []
        maint_times: dict[str, float] = {}
        orig_write = worker_service._write_worker_health_file
        stop_evt = asyncio.Event()
        maint_started = asyncio.Event()
        maint_finished = asyncio.Event()

        def _spy_write(path: Path, *, worker_id: str) -> None:
            hb_calls.append(time.perf_counter())
            orig_write(path, worker_id=worker_id)

        def _slow_tick(self: Any, _sf: Any, **_kw: Any) -> dict[str, bool]:
            maint_times["start"] = time.perf_counter()
            loop.call_soon_threadsafe(maint_started.set)
            time.sleep(3.0)
            maint_times["end"] = time.perf_counter()
            loop.call_soon_threadsafe(maint_finished.set)
            return {"backup": False, "retention": False}

        monkeypatch.setattr(worker_service, "_write_worker_health_file", _spy_write)
        monkeypatch.setattr(MaintenanceTicker, "tick", _slow_tick)

        worker_task = asyncio.create_task(
            worker_service.run_worker_loop(
                factory,
                concurrency=1,
                ai_concurrency=1,
                poll_interval=0.1,
                settings=settings,
                stop_event=stop_evt,
            )
        )
        await asyncio.wait_for(maint_started.wait(), timeout=3.0)
        await asyncio.wait_for(maint_finished.wait(), timeout=5.0)
        # 慢维护阻塞期间事件循环仍须按心跳周期刷新健康文件，而非被拖延到维护结束
        assert health_path.is_file()
        assert len(hb_calls) >= 2
        t_maint_start = maint_times["start"]
        t_maint_end = maint_times["end"]
        t_hb2 = hb_calls[1]
        assert t_maint_start < t_hb2 < t_maint_end, (
            f"第二次心跳未落在慢维护窗口内：start={t_maint_start}, "
            f"hb2={t_hb2}, end={t_maint_end}"
        )
        stop_evt.set()
        await asyncio.wait_for(worker_task, timeout=5.0)
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# WP2: load_runner 防 OOM / 连接池 limits / error_breakdown / RLIMIT / CLI 透传
# ---------------------------------------------------------------------------


async def test_wp2_load_runner_limits_first_win_discard_and_error_breakdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证压测显式传 limits、首胜回调最多保留 1 ok + 1 err 且流式丢弃其余体、聚合错误分类。"""
    captured_limits: list[httpx.Limits | None] = []
    retained_flags: list[tuple[int, bool]] = []
    seq = 0

    monkeypatch.setattr(
        "api_pilot.engine.http_transport.validate_outbound_url_async",
        lambda url, **_kw: _async_return(url),
    )
    monkeypatch.setattr(
        "api_pilot.engine.http_transport._advance_redirect_async",
        lambda _s, _loc, cur, _kw, **_r: _async_return((False, cur, False)),
    )

    async def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal seq
        seq += 1
        if seq == 5:
            raise httpx.ConnectError("boom", request=request)
        if seq in {3, 4}:
            return httpx.Response(500, content=b"ERR-" * 20)
        return httpx.Response(200, content=b"OK-" * 20)

    def _factory(**kwargs: Any) -> httpx.AsyncClient:
        captured_limits.append(kwargs.get("limits"))
        return httpx.AsyncClient(
            transport=httpx.MockTransport(_handler),
            timeout=kwargs.get("timeout", 10.0),
        )

    def _prepare(
        base_url: str,
        rendered: dict[str, Any],
        _unresolved: list[str],
        **_kw: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        url = f"{base_url}{rendered['path']}"
        return {"method": "GET", "url": url}, {"method": "GET", "url": url}

    async def _send_wrapper(
        client: httpx.AsyncClient,
        req_kwargs: dict[str, Any],
        *,
        allow_private_networks: bool = True,
        allowed_target_hosts: tuple[str, ...] = (),
        max_response_bytes: int = 1024 * 1024,
        should_retain_body: Any = None,
    ) -> httpx.Response:
        def _spy_retain(code: int) -> bool:
            keep = bool(should_retain_body(code)) if should_retain_body else True
            retained_flags.append((code, keep))
            return keep

        return await _async_send_bounded_request(
            client,
            req_kwargs,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            should_retain_body=_spy_retain,
        )

    metrics, _req, sample_resp, _wall = await run_concurrent_load(
        "http://example.test",
        {"method": "GET", "path": "/ping"},
        {},
        {},
        {"concurrency": 150, "total_requests": 10, "timeout_seconds": 5.0},
        async_client_factory=_factory,
        disable_cookie_persistence_fn=lambda _c: None,
        prepare_request_kwargs_fn=_prepare,
        async_send_bounded_request_fn=_send_wrapper,
    )
    assert captured_limits[0] is not None
    assert captured_limits[0].max_connections == 150
    ok_kept = [keep for code, keep in retained_flags if code < 400 and keep]
    err_kept = [keep for code, keep in retained_flags if code >= 400 and keep]
    assert len(ok_kept) == 1
    assert len(err_kept) == 1
    assert sample_resp is not None and len(sample_resp.content) > 0
    assert metrics["error_breakdown"].get("ConnectError") == 1


async def _async_return(val: Any) -> Any:
    return val


def test_wp2_subprocess_env_rlimit_and_proxy_stripped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证子进程环境剥离 HTTP_PROXY 等变量并下发 RLIMIT 环境变量。"""
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("NO_PROXY", "*")
    assert "HTTP_PROXY" not in _SUBPROCESS_ENV_ALLOWLIST
    assert "HTTPS_PROXY" not in _SUBPROCESS_ENV_ALLOWLIST
    assert "NO_PROXY" not in _SUBPROCESS_ENV_ALLOWLIST

    settings = _make_p24_settings(
        tmp_path,
        subprocess_cpu_limit_seconds=0,
        subprocess_max_memory_mb=512,
        subprocess_max_nofile=256,
    )
    kw = resolve_subprocess_rlimit_kwargs(settings, timeout_seconds=40.0)
    assert kw["cpu_seconds"] == 70
    assert kw["max_memory_mb"] == 512
    assert kw["max_nofile"] == 256

    env = _build_subprocess_env(None, tmp_path / "out.json", use_stdin=True, **kw)
    assert "HTTP_PROXY" not in env
    assert env["APIPILOT_SUBPROCESS_CPU_SECONDS"] == "70"
    assert env["APIPILOT_SUBPROCESS_MAX_MEMORY_MB"] == "512"
    assert env["APIPILOT_SUBPROCESS_MAX_NOFILE"] == "256"


def test_wp2_cli_portable_dir_passes_load_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 CLI _run_project_yaml_dir 向执行器透传压测上限配置。"""
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "environments.yaml").write_text(
        yaml.safe_dump({"environments": [{"name": "local", "base_url": "http://127.0.0.1:9"}]}),
        encoding="utf-8",
    )
    (proj_dir / "suites.yaml").write_text(
        yaml.safe_dump({"suites": [{"name": "s1", "case_codes": ["TC_1"]}]}),
        encoding="utf-8",
    )
    (proj_dir / "tc1.yaml").write_text(
        yaml.safe_dump(
            {
                "case_code": "TC_1",
                "module": "sys",
                "name": "ok",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ok"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            }
        ),
        encoding="utf-8",
    )
    captured_payload: dict[str, Any] = {}

    def _fake_exec(
        payload: dict[str, Any],
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        captured_payload.update(payload)
        return {
            "total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "duration_ms": 1,
            "case_results": [],
        }

    monkeypatch.setattr("api_pilot.cli._execute_run_with_timeout", _fake_exec)
    rc = _run_project_yaml_dir(
        proj_dir,
        suite_name="s1",
        env_name="local",
        base_url_override=None,
        cli_vars={},
        timeout_seconds=None,
        junit_out=None,
        html_out=None,
        json_out=None,
    )
    assert rc == 0
    assert captured_payload["max_load_concurrency_limit"] > 0
    assert captured_payload["max_load_requests_limit"] > 0


# ---------------------------------------------------------------------------
# WP3: CAS 防脏写、归属权失配中止与 AI/Run 优雅停机 interrupted
# ---------------------------------------------------------------------------


def test_wp3_cas_cancel_and_ingest_ownership_guard(tmp_path: Path) -> None:
    """验证终态禁止被 cancelled 覆盖、失败 CAS 不广播取消信号、流式入库拦截失配归属权。"""
    reset_coordinator()
    settings = _make_p24_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        ids = _seed_project_and_users(factory)
        with factory() as db:
            run_done = TestRun(suite_id=ids["suite_id"], env_id=ids["env_id"], status="completed")
            run_pending = TestRun(suite_id=ids["suite_id"], env_id=ids["env_id"], status="pending")
            run_owned = TestRun(
                suite_id=ids["suite_id"],
                env_id=ids["env_id"],
                status="running",
                worker_id="worker-a",
            )
            db.add_all([run_done, run_pending, run_owned])
            db.commit()
            done_id, pending_id, owned_id = run_done.id, run_pending.id, run_owned.id

        # 1. _mark_run_cancelled 不覆盖终态
        _mark_run_cancelled(factory, done_id)
        with factory() as db:
            assert db.get(TestRun, done_id).status == "completed"  # type: ignore[union-attr]

        # 2. cancel_suite_run 遇终态抛 InvalidRunCancelStateError 且不广播取消信号
        with factory() as db:
            with pytest.raises(InvalidRunCancelStateError):
                cancel_suite_run(db, done_id, settings=settings)
        from api_pilot.core.redis_coord import get_coordinator

        coord = get_coordinator(settings)
        assert not coord.is_cancel_signaled(done_id)

        # 3. _ingest_stream_items 拦截 pending 态与错误 worker_id
        sample_item = [
            {
                "case_id": ids["case_id"],
                "case_name": "查询商品",
                "status": "passed",
                "duration_ms": 10,
            }
        ]
        assert _ingest_stream_items(factory, pending_id, sample_item) == -1
        assert _ingest_stream_items(factory, owned_id, sample_item, worker_id="worker-b") == -1
        assert _ingest_stream_items(factory, owned_id, sample_item, worker_id="worker-a") == 1
    finally:
        engine.dispose()


async def test_wp3_shutdown_sets_interrupted_flag_not_cancel() -> None:
    """验证优雅停机仅置位 shutdown_requested 而非 cancel_requested。"""
    ai_handle = ai_job_service._ActiveAiJobHandle(job_id=99901)
    ai_job_service._active_ai_jobs[99901] = ai_handle
    try:
        await ai_job_service.shutdown_active_ai_jobs(timeout_seconds=0.1)
        assert ai_handle.shutdown_requested is True
        assert ai_handle.cancel_requested is False
    finally:
        ai_job_service._active_ai_jobs.pop(99901, None)

    from api_pilot.services.runner.subprocess_exec import _ActiveRunHandle

    run_handle = _ActiveRunHandle(run_id=99902)
    _active_runs[99902] = run_handle
    try:
        await shutdown_active_runs(timeout_seconds=0.1)
        assert run_handle.shutdown_requested is True
        assert run_handle.cancel_requested is False
    finally:
        _active_runs.pop(99902, None)


# ---------------------------------------------------------------------------
# WP4: pg_restore 参数、SQLite 挂载点安全恢复与手工备份 409 互斥
# ---------------------------------------------------------------------------


def test_wp4_pg_dump_restore_flags_and_sqlite_mountpoint_restore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 pg_dump/pg_restore 双端参数含 --no-comments/单事务与挂载点安全替换。"""
    settings = _make_p24_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        # 1. SQLite 在线备份并在模拟挂载点场景下无外部副本报错恢复
        cases_dir = Path(settings.cases_dir)
        cases_dir.mkdir(parents=True, exist_ok=True)
        (cases_dir / "marker.txt").write_text("v1", encoding="utf-8")
        record = create_online_backup(settings=settings)
        # Windows 下恢复 SQLite 前需先释放当前进程池持有的 WAL 句柄
        engine.dispose()
        (cases_dir / "marker.txt").write_text("v2-dirty", encoding="utf-8")

        monkeypatch.setattr(os.path, "ismount", lambda _p: True)
        archive_path = Path(settings.backups_dir) / record.filename
        res = restore_from_backup(
            archive_path,
            database_url=settings.database_url,
            cases_dir=cases_dir,
            dry_run=False,
        )
        assert res["restored"] is True
        assert res["pre_restore_cases_dir"] is None
        assert (cases_dir / "marker.txt").read_text(encoding="utf-8") == "v1"

        # 2. 验证 PG dump/restore 参数
        recorded_cmds: list[list[str]] = []

        def _fake_which(name: str) -> str:
            return f"/usr/bin/{name}"

        def _fake_run(cmd: list[str], **_kw: Any) -> Any:
            recorded_cmds.append(cmd)
            for arg in cmd:
                if arg.startswith("--file="):
                    Path(arg.split("=", 1)[1]).write_bytes(b"PGDMP")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("api_pilot.services.maintenance_service.shutil.which", _fake_which)
        monkeypatch.setattr("api_pilot.services.maintenance_service.subprocess.run", _fake_run)
        pg_rec = create_online_backup(
            database_url="postgresql+psycopg://u:p@127.0.0.1:5432/apipilot",
            backups_dir=tmp_path / "pg_backups",
            cases_dir=cases_dir,
            settings=settings,
        )
        assert "--no-comments" in recorded_cmds[0]

        restore_from_backup(
            tmp_path / "pg_backups" / pg_rec.filename,
            database_url="postgresql+psycopg://u:p@127.0.0.1:5432/apipilot",
            cases_dir=tmp_path / "pg_cases_restored",
            dry_run=False,
        )
        restore_cmd = recorded_cmds[1]
        for flag in ("--no-comments", "--single-transaction", "--exit-on-error"):
            assert flag in restore_cmd
    finally:
        engine.dispose()


def _issue_jwt(factory: sessionmaker[Session], user_id: int, settings: Settings) -> str:
    with factory() as db:
        user = db.get(User, user_id)
        assert user is not None
        token, _ttl = create_access_token(user, settings=settings)
        return token


def test_wp4_manual_backup_returns_409_when_locked(tmp_path: Path) -> None:
    """验证手工触发备份与定时备份共用分布式互斥锁并返回 409 Conflict。"""
    from fastapi.testclient import TestClient

    reset_coordinator()
    settings = _make_p24_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        ids = _seed_project_and_users(factory)
        super_tok = _issue_jwt(factory, ids["superadmin_id"], settings)
        from api_pilot.core.redis_coord import get_coordinator

        coord = get_coordinator(settings)
        lock_tok = coord.acquire_lock("maintenance:backup:exec", ttl_seconds=120)
        assert lock_tok is not None
        try:
            with override_app_env(settings, factory):
                client = TestClient(app)
                resp = client.post(
                    "/api/v1/admin/backups",
                    headers={"Authorization": f"Bearer {super_tok}"},
                )
                assert resp.status_code == 409
        finally:
            coord.release_lock("maintenance:backup:exec", lock_tok)
    finally:
        engine.dispose()


def _pg_libpq_url(url: str) -> str:
    """将 SQLAlchemy 风格 PostgreSQL DSN 转为 psycopg/libpq 可直接解析的连接串。"""
    parts = urlsplit(url)
    scheme = parts.scheme.split("+", 1)[0]
    return urlunsplit((scheme, parts.netloc, parts.path, parts.query, parts.fragment))


def _pg_replace_database(url: str, database: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment)
    )


def test_wp4_real_pg16_dump_and_restore_roundtrip(tmp_path: Path) -> None:
    """在具备真实 PostgreSQL 16 与 pg_dump/pg_restore 的 CI 环境验证备份恢复往返。"""
    pg_url = (os.environ.get("APIPILOT_TEST_PG_URL") or "").strip()
    if not pg_url:
        pytest.skip("APIPILOT_TEST_PG_URL not configured")
    source_parts = urlsplit(pg_url)
    if source_parts.scheme.split("+", 1)[0] not in {"postgresql", "postgres"}:
        pytest.skip("APIPILOT_TEST_PG_URL is not a PostgreSQL URL")
    if not (shutil.which("pg_dump") and shutil.which("pg_restore")):
        pytest.skip("pg_dump/pg_restore not installed in PATH")
    source_db = unquote(source_parts.path.lstrip("/"))
    assert source_db, "APIPILOT_TEST_PG_URL 缺少数据库名"
    assert "test" in source_db.lower(), (
        f"APIPILOT_TEST_PG_URL 源库名必须包含 'test' 防误伤非测试库: {source_db!r}"
    )
    settings = _make_p24_settings(tmp_path, database_url=pg_url)
    record = create_online_backup(
        database_url=pg_url,
        backups_dir=tmp_path / "pg_rt_backups",
        cases_dir=Path(settings.cases_dir),
        settings=settings,
    )
    admin_url = _pg_libpq_url(pg_url)
    tmp_db = f"apipilot_restore_tmp_{secrets.token_hex(4)}"
    restore_url = _pg_replace_database(pg_url, tmp_db)

    import psycopg
    from psycopg import sql as pg_sql

    with psycopg.connect(admin_url, autocommit=True) as admin_conn:
        with admin_conn.cursor() as cur:
            cur.execute(
                pg_sql.SQL("CREATE DATABASE {}").format(pg_sql.Identifier(tmp_db))
            )
    try:
        with psycopg.connect(admin_url, autocommit=True) as src_conn:
            with src_conn.cursor() as cur:
                cur.execute("SELECT current_database()")
                row = cur.fetchone()
                assert row is not None and row[0] == source_db
                cur.execute(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_schema = 'public'"
                )
                count_row = cur.fetchone()
                assert count_row is not None
                source_tables_before = int(count_row[0])

        res = restore_from_backup(
            tmp_path / "pg_rt_backups" / record.filename,
            database_url=restore_url,
            cases_dir=tmp_path / "pg_rt_cases",
            dry_run=False,
        )
        assert res["restored"] is True

        with psycopg.connect(
            _pg_libpq_url(restore_url), autocommit=True
        ) as dst_conn:
            with dst_conn.cursor() as cur:
                cur.execute("SELECT current_database()")
                row = cur.fetchone()
                assert row is not None and row[0] == tmp_db
                cur.execute(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_schema = 'public'"
                )
                count_row = cur.fetchone()
                assert count_row is not None
                assert int(count_row[0]) == source_tables_before

        with psycopg.connect(admin_url, autocommit=True) as src_conn:
            with src_conn.cursor() as cur:
                cur.execute("SELECT current_database()")
                row = cur.fetchone()
                assert row is not None and row[0] == source_db
                cur.execute(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_schema = 'public'"
                )
                count_row = cur.fetchone()
                assert count_row is not None
                assert int(count_row[0]) == source_tables_before
    finally:
        with psycopg.connect(admin_url, autocommit=True) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()",
                    (tmp_db,),
                )
                cur.execute(
                    pg_sql.SQL("DROP DATABASE IF EXISTS {}").format(
                        pg_sql.Identifier(tmp_db)
                    )
                )


# ---------------------------------------------------------------------------
# WP5: 异步 DNS 校验与 OIDC monkeypatch 穿透
# ---------------------------------------------------------------------------


async def test_wp5_async_dns_and_oidc_monkeypatch_passthrough(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证异步 URL/Webhook 校验与 OIDC 模块级 validate_outbound_url monkeypatch 兼容。"""
    out = await validate_outbound_url_async("http://127.0.0.1:8000/ok", allow_private_networks=True)
    assert out == "http://127.0.0.1:8000/ok"
    target = await parse_and_validate_webhook_url_async(
        "http://127.0.0.1:8000/hook#on=fail",
        allow_private_networks=True,
    )
    assert target.trigger == "fail"

    called: list[str] = []
    monkeypatch.setattr(
        oidc_service,
        "validate_outbound_url",
        lambda url, **_kw: called.append(url) or url,
    )

    class _FakeAsyncClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeAsyncClient:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def get(self, _url: str) -> Any:
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "issuer": "https://idp.example.com",
                    "authorization_endpoint": "https://idp.example.com/auth",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks",
                },
            )

    monkeypatch.setattr(
        oidc_service,
        "_build_oidc_http_client",
        lambda *_a, **_kw: _FakeAsyncClient(),
    )
    meta = await oidc_service._fetch_oidc_discovery(
        Settings(oidc_discovery_url="https://idp.example.com/.well-known/openid-configuration"),
        force_refresh=True,
    )
    assert meta["issuer"] == "https://idp.example.com"
    assert called == ["https://idp.example.com/.well-known/openid-configuration"]


# ---------------------------------------------------------------------------
# WP6: AI 自愈锁字段/高危阻断、SSRF 纵深、脱敏全链路、ApiToken 治理禁令、生产 Fail-Fast
# ---------------------------------------------------------------------------


def test_wp6_ssrf_trust_env_false_and_loopback_domain_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 SSRF 客户端默认 trust_env=False 且域名不能豁免回环 IP（含 ::ffff:127.0.0.1）。"""
    sync_client = create_ssrf_safe_httpx_client()
    async_client = create_ssrf_safe_async_httpx_client()
    try:
        assert sync_client.trust_env is False
        assert async_client.trust_env is False
    finally:
        sync_client.close()

    def _fake_getaddrinfo_v4(_h: str, _p: int, type: int = 0) -> list[Any]:
        return [(2, type, 6, "", ("127.0.0.1", 0))]

    def _fake_getaddrinfo_mapped(_h: str, _p: int, type: int = 0) -> list[Any]:
        return [(10, type, 6, "", ("::ffff:127.0.0.1", 0, 0, 0))]

    monkeypatch.setattr(ssrf_mod.socket, "getaddrinfo", _fake_getaddrinfo_v4)
    for allow in (("*.corp.example",), ("app.corp.example",)):
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url(
                "https://app.corp.example/api",
                allow_private_networks=False,
                allowed_hosts=allow,
            )

    monkeypatch.setattr(ssrf_mod.socket, "getaddrinfo", _fake_getaddrinfo_mapped)
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(
            "https://app.corp.example/api",
            allow_private_networks=False,
            allowed_hosts=("app.corp.example",),
        )

    # 显式 IP 白名单仍允许放行
    assert (
        validate_outbound_url(
            "http://127.0.0.1:8080/ok",
            allow_private_networks=False,
            allowed_hosts=("127.0.0.1",),
        )
        == "http://127.0.0.1:8080/ok"
    )


def test_wp6_repair_invariants_and_high_risk_escalation_blocked(tmp_path: Path) -> None:
    """验证 AI 自愈锁定高敏字段与 HTTP 方法，并在高危升级时拒绝直批并回滚。"""
    orig = {
        "case_code": "TC_SAFE",
        "module": "users",
        "name": "安全读取",
        "case_type": "positive",
        "request": {"method": "GET", "path": "/api/users/1"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    tampered = {
        **orig,
        "auth_profile": "admin",
        "data_checks": [{"type": "sql", "query": "SELECT 1"}],
        "load_profile": {"concurrency": 50, "total_requests": 500},
        "request": {"method": "DELETE", "path": "/api/users/1"},
    }
    locked = _enforce_repair_invariants(orig, tampered)
    assert "auth_profile" not in locked
    assert "data_checks" not in locked
    assert "load_profile" not in locked
    assert locked["request"]["method"] == "GET"

    settings = _make_p24_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        ids = _seed_project_and_users(factory)
        with factory() as db:
            # 模拟一条由安全的 POST /api/items 改路径为 POST /api/users/reset-password 的提案
            safe_case = TestCase(
                project_id=ids["project_id"],
                case_code="TC_ESC",
                module="items",
                name="创建条目",
                case_type="positive",
                review_status="approved",
                request_data={"method": "POST", "path": "/api/items"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add(safe_case)
            db.flush()
            run = TestRun(suite_id=ids["suite_id"], env_id=ids["env_id"], status="completed")
            db.add(run)
            db.flush()
            cr = CaseResult(
                run_id=run.id,
                case_id=safe_case.id,
                case_name=safe_case.name,
                status="failed",
                duration_ms=10,
            )
            db.add(cr)
            db.flush()
            proposal = CaseRepairProposal(
                case_result_id=cr.id,
                case_id=safe_case.id,
                diagnosis_category="contract_change",
                status="verified",
                target_scope="case_spec",
                summary="escalate test",
                patch_json={
                    "patched_case": {
                        "case_code": "TC_ESC",
                        "module": "items",
                        "name": "重置管理员密码",
                        "case_type": "positive",
                        "request": {"method": "POST", "path": "/api/admin/users/1/reset-password"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    }
                },
            )
            db.add(proposal)
            db.commit()
            prop_id = proposal.id
            esc_case_id = safe_case.id

        with factory() as db:
            with pytest.raises(RepairNotAllowedError, match="high risk"):
                apply_repair_proposal(
                    db,
                    prop_id,
                    force=False,
                    operator="maint",
                    cases_dir=Path(settings.cases_dir),
                )
        with factory() as db:
            reloaded = db.get(TestCase, esc_case_id)
            assert reloaded is not None
            assert reloaded.request_data["path"] == "/api/items"

        # verify_repair_proposal 锁定 request.method 与 load_profile
        captured_verify_payloads: list[dict[str, Any]] = []

        async def _fake_exec_sub(payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            captured_verify_payloads.append(payload)
            return {
                "total": 1,
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "case_results": [{"case_id": esc_case_id, "status": "passed"}],
            }

        import api_pilot.services.ai_repairer as repairer_mod

        with factory() as db:
            prop_v = db.get(CaseRepairProposal, prop_id)
            assert prop_v is not None
            prop_v.patch_json = {
                "patched_case": {
                    "case_code": "TC_ESC",
                    "module": "items",
                    "name": "创建条目",
                    "case_type": "positive",
                    "load_profile": {"concurrency": 20, "total_requests": 100},
                    "request": {"method": "DELETE", "path": "/api/items"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            }
            db.commit()

        orig_exec_sub = repairer_mod._run_isolated_executor_subprocess
        repairer_mod._run_isolated_executor_subprocess = _fake_exec_sub  # type: ignore[assignment]
        try:
            with factory() as db:
                asyncio.run(
                    verify_repair_proposal(
                        db,
                        prop_id,
                        env_id=ids["env_id"],
                        cases_dir=Path(settings.cases_dir),
                        settings=settings,
                    )
                )
        finally:
            repairer_mod._run_isolated_executor_subprocess = orig_exec_sub  # type: ignore[assignment]
        assert captured_verify_payloads
        verified_target = captured_verify_payloads[0]["cases"][-1]
        assert verified_target["request"]["method"] == "POST"
        assert "load_profile" not in verified_target or verified_target["load_profile"] is None

        # data_file 路径高危升级阻断且不脏写外部文件
        from api_pilot.services.case_storage import save_project_data_file

        with factory() as db:
            save_project_data_file(
                ids["project_id"],
                "ddt_esc.yaml",
                [{"row_name": "safe_row", "req_path": "/api/items"}],
                db=db,
                cases_dir=Path(settings.cases_dir),
            )
            ddt_case = TestCase(
                project_id=ids["project_id"],
                case_code="TC_DDT_ESC",
                module="items",
                name="DDT 创建条目",
                case_type="positive",
                review_status="approved",
                data_file="data/ddt_esc.yaml",
                request_data={"method": "POST", "path": "{{req_path}}"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add(ddt_case)
            db.flush()
            run_ddt = TestRun(suite_id=ids["suite_id"], env_id=ids["env_id"], status="completed")
            db.add(run_ddt)
            db.flush()
            cr_ddt = CaseResult(
                run_id=run_ddt.id,
                case_id=ddt_case.id,
                case_name=ddt_case.name,
                status="failed",
                duration_ms=5,
            )
            db.add(cr_ddt)
            db.flush()
            prop_ddt = CaseRepairProposal(
                case_result_id=cr_ddt.id,
                case_id=ddt_case.id,
                diagnosis_category="invalid_test_data",
                status="verified",
                target_scope="data_file",
                dataset_row_index=0,
                summary="ddt escalate",
                patch_json={
                    "dataset_row_patch": {
                        "row_name": "bad_row",
                        "req_path": "/api/admin/users/1/reset-password",
                    }
                },
            )
            db.add(prop_ddt)
            db.commit()
            prop_ddt_id = prop_ddt.id

        with factory() as db:
            with pytest.raises(RepairNotAllowedError, match="high risk"):
                apply_repair_proposal(
                    db,
                    prop_ddt_id,
                    force=False,
                    operator="maint",
                    cases_dir=Path(settings.cases_dir),
                )
        from api_pilot.services.case_storage import read_project_data_file

        with factory() as db:
            rows_after = read_project_data_file(
                ids["project_id"],
                "ddt_esc.yaml",
                db=db,
                cases_dir=Path(settings.cases_dir),
            )
            assert rows_after[0]["req_path"] == "/api/items"

        # 非匿名登录态调用 apply/reject 路由忽略客户端伪造 operator
        from fastapi.testclient import TestClient

        maint_tok = _issue_jwt(factory, ids["maintainer_id"], settings)
        with override_app_env(settings, factory):
            api_client = TestClient(app)
            r_rej = api_client.post(
                f"/api/v1/repair-proposals/{prop_ddt_id}/reject",
                json={"reason": "bad", "operator": "fake-boss"},
                headers={"Authorization": f"Bearer {maint_tok}"},
            )
            assert r_rej.status_code == 200
            audit_entries = r_rej.json()["audit_log"]
            assert audit_entries[-1]["operator"] == "p24_maint"
    finally:
        engine.dispose()


def test_wp6_export_redaction_api_token_governance_and_diff_url_rbac(tmp_path: Path) -> None:
    """验证 DSN/密钥头/Pytest ZIP 脱敏、默认及 viewer 强制脱敏、ApiToken 禁令与 diff-url 鉴权。"""
    from fastapi.testclient import TestClient

    assert _mask_dsn_userinfo("redis://:s3cr3t@redis:6379/0") == "redis://:***@redis:6379/0"
    assert _SECRET_KEY_RE.search("X-API-Key") is not None
    assert _SECRET_KEY_RE.search("private-key") is not None
    assert _SECRET_KEY_RE.search("credential") is not None

    settings = _make_p24_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        ids = _seed_project_and_users(factory)
        pid = ids["project_id"]

        # 1. Pytest 导出 ZIP 全链路脱敏（auth_config / auth_profiles / cookies / query / raw_body）
        with factory() as db:
            env = db.get(Environment, ids["env_id"])
            tc = db.get(TestCase, ids["case_id"])
            assert env is not None and tc is not None
            zip_bytes, _fname = export_cases_as_pytest_zip(db, [tc], env=env)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            cfg = json.loads(zf.read("config.json").decode("utf-8"))
            cases_data = json.loads(zf.read("cases_data.json").decode("utf-8"))
        assert cfg["global_vars"]["api_key"] == "***"
        assert cfg["auth_config"]["password"] == "***"
        assert cfg["auth_profiles"]["admin"]["client_secret"] == "***"
        assert cfg["auth_config"]["extract_expr"] == "$.token"
        exported_req = cases_data[0]["request"]
        assert exported_req["cookies"]["JSESSIONID"] == "{{cookie_jsessionid}}"
        assert "cookie_jsessionid" in cfg["secret_keys"]
        assert exported_req["cookies"]["lang"] == "zh"
        assert exported_req["query"]["api_key"] == "***"
        assert exported_req["raw_body"] == "***"
        assert "plain-hdr-tok" not in json.dumps(exported_req["headers"])

        # 2. export_environments_yaml 脱敏 Redis DSN
        with factory() as db:
            env_yaml = export_environments_yaml(db, pid, mask_secrets=True)
        assert "redis_pwd" not in env_yaml
        assert "redis://:***@" in env_yaml

        viewer_tok = _issue_jwt(factory, ids["viewer_id"], settings)
        maint_tok = _issue_jwt(factory, ids["maintainer_id"], settings)
        admin_tok = _issue_jwt(factory, ids["proj_admin_id"], settings)
        ci_tok = ids["raw_admin_token"]

        with override_app_env(settings, factory):
            client = TestClient(app)

            # 默认脱敏 + viewer 显式传 mask_secrets=false 仍强制脱敏
            r_bundle = client.get(
                f"/api/v1/projects/{pid}/export-bundle",
                params={"mask_secrets": "false"},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert r_bundle.status_code == 200
            assert "plain-api-key-val" not in r_bundle.text

            r_env_def = client.get(
                f"/api/v1/projects/{pid}/environments/export-yaml",
                headers={"Authorization": f"Bearer {maint_tok}"},
            )
            assert r_env_def.status_code == 200
            assert "plain-api-key-val" not in r_env_def.text

            # diff-url 拒绝 viewer
            r_diff = client.post(
                f"/api/v1/projects/{pid}/openapi/diff-url",
                json={"url": "http://127.0.0.1:9999/openapi.json"},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert r_diff.status_code == 403

            # ApiToken(admin) 禁止调 tokens/members/PUT/DELETE project
            for method, path, body in (
                ("GET", f"/api/v1/projects/{pid}/tokens", None),
                ("POST", f"/api/v1/projects/{pid}/tokens", {"name": "x", "role": "viewer"}),
                ("DELETE", f"/api/v1/projects/{pid}/tokens/{ids['token_id']}", None),
                (
                    "POST",
                    f"/api/v1/projects/{pid}/members",
                    {"username": "p24_viewer", "role": "admin"},
                ),
                ("PUT", f"/api/v1/projects/{pid}", {"auto_approve_on_trial_pass": True}),
                ("DELETE", f"/api/v1/projects/{pid}", None),
            ):
                resp = client.request(
                    method,
                    path,
                    json=body,
                    headers={"Authorization": f"Bearer {ci_tok}"},
                )
                assert resp.status_code == 403, (
                    f"{method} {path} expected 403 got {resp.status_code}"
                )

            # add_project_member 更新已有成员角色同步降级关联 ApiToken
            r_up = client.post(
                f"/api/v1/projects/{pid}/members",
                json={"username": "p24_admin", "role": "viewer"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert r_up.status_code == 201
            with factory() as db:
                tok_after = db.get(ApiToken, ids["token_id"])
                assert tok_after is not None and tok_after.role == "viewer"

        # 3. 生产环境禁止签发永不过期或超 365 天 ApiToken
        prod_settings = _make_p24_settings(
            tmp_path,
            app_env="prod",
            allow_private_network_urls=False,
        )
        super_tok = _issue_jwt(factory, ids["superadmin_id"], prod_settings)
        with override_app_env(prod_settings, factory):
            prod_client = TestClient(app)
            for bad_days in (None, 400):
                r_tok = prod_client.post(
                    f"/api/v1/projects/{pid}/tokens",
                    json={"name": "bad-ttl", "role": "viewer", "expires_in_days": bad_days},
                    headers={"Authorization": f"Bearer {super_tok}"},
                )
                assert r_tok.status_code == 422
    finally:
        engine.dispose()


def test_wp6_validate_production_baseline_four_new_gates() -> None:
    """验证生产启动基线 4 项新增 Fail-Fast 门禁且不破坏 SQLite 报错顺序。"""
    base_kw: dict[str, Any] = {
        "app_env": "prod",
        "auth_enabled": True,
        "database_url": "postgresql+psycopg://u:p@db:5432/apipilot",
        "apipilot_secret_key": "S" * 40,
        "apipilot_encryption_key": "E" * 40,
        "initial_admin_password": "StrongPassword123",
        "run_dispatch_mode": "worker",
        "redis_url": "redis://redis:6379/0",
    }
    validate_production_baseline(Settings(**base_kw), db_has_superadmin=True)

    with pytest.raises(RuntimeError, match="APIPILOT_ENCRYPTION_KEY"):
        validate_production_baseline(
            Settings(**{**base_kw, "apipilot_encryption_key": ""}),
            db_has_superadmin=True,
        )

    with pytest.raises(RuntimeError, match="APIPILOT_ENCRYPTION_KEY"):
        validate_production_baseline(
            Settings(**{**base_kw, "apipilot_encryption_key": "S" * 40}),
            db_has_superadmin=True,
        )

    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_production_baseline(
            Settings(**{**base_kw, "redis_url": ""}),
            db_has_superadmin=True,
        )

    with pytest.raises(RuntimeError, match="OIDC_DISCOVERY_URL"):
        validate_production_baseline(
            Settings(
                **{
                    **base_kw,
                    "oidc_enabled": True,
                    "oidc_client_id": "cid",
                    "oidc_discovery_url": "http://insecure.example.com/.well-known/openid-configuration",
                    "oidc_redirect_uri": "https://app.example.com/cb",
                }
            ),
            db_has_superadmin=True,
        )

    with pytest.raises(RuntimeError, match="MOCK_GATEWAY_ALLOW_ANONYMOUS"):
        validate_production_baseline(
            Settings(**{**base_kw, "mock_gateway_allow_anonymous": True}),
            db_has_superadmin=True,
        )


# ---------------------------------------------------------------------------
# WP7: Alembic 0001~0008 全链防假降级与 get_migration_status 双账本校验
# ---------------------------------------------------------------------------


def test_wp7_all_alembic_downgrades_raise_and_dual_ledger_status(tmp_path: Path) -> None:
    """验证全部迁移 downgrade 均抛 NotImplementedError，且双账本分裂判 up_to_date=False。"""
    versions_dir = Path(__file__).resolve().parent.parent / "alembic" / "versions"
    files = sorted(versions_dir.glob("000*.py"))
    assert len(files) >= 9
    for vf in files:
        spec = importlib.util.spec_from_file_location(vf.stem, vf)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with pytest.raises(NotImplementedError):
            mod.downgrade()

    settings = _make_p24_settings(tmp_path)
    engine, _factory = init_isolated_db(settings, with_admin=False)
    try:
        ok_status = get_migration_status(engine)
        assert ok_status["up_to_date"] is True
        assert ok_status["alembic_version"] == HEAD_MIGRATION_VERSION

        # 篡改 alembic_version 为旧版 -> up_to_date=False
        with engine.begin() as conn:
            conn.execute(text("UPDATE alembic_version SET version_num = 'V013'"))
        assert get_migration_status(engine)["up_to_date"] is False

        # 清空 alembic_version（0 行）-> up_to_date=False
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM alembic_version"))
        assert get_migration_status(engine)["up_to_date"] is False

        # 多行 alembic_version -> up_to_date=False
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO alembic_version (version_num) "
                    f"VALUES ('{HEAD_MIGRATION_VERSION}')"
                )
            )
            conn.execute(text("INSERT INTO alembic_version (version_num) VALUES ('V013')"))
        assert get_migration_status(engine)["up_to_date"] is False

        # 删除 alembic_version 表（current_version >= V008）-> up_to_date=False
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE alembic_version"))
        assert get_migration_status(engine)["up_to_date"] is False
    finally:
        engine.dispose()
