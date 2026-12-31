"""Phase 12 (ADR-024): 生产级 P0 阻断项清零专项回归测试。"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
import redis
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from helpers import make_test_settings, start_uvicorn_server
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api import cases as cases_api, endpoints as endpoints_api
from api_pilot.api.deps import get_db
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMQuotaExceededError,
    LLMServiceUnavailableError,
    check_daily_token_quota,
)
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status, run_migrations
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import RedisCoordinator, get_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    SSRFSafeSyncBackend,
    redact_sensitive_payload,
    resolve_and_pin_host,
    validate_outbound_url,
)
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    CaseResult,
    Environment,
    LLMUsageLog,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services import ai_diagnoser, oidc_service
from api_pilot.services.ai_diagnoser import build_diagnosis_messages, diagnose_run_failed_cases
from api_pilot.services.ai_job_service import _finalize_ai_job, reap_expired_ai_job_leases
from api_pilot.services.auth_service import ensure_initial_admin
from api_pilot.services.maintenance_service import (
    _build_pg_cli_args_and_env,
    _replace_directory_atomically,
    create_logical_snapshot_backup,
    restore_logical_snapshot_backup,
)
from api_pilot.services.runner_service import (
    _active_runs,
    _ActiveRunHandle,
    _execute_run_in_background,
    _finalize_streamed_run,
    _persist_run_result,
    recover_interrupted_runs,
)
from api_pilot.services.worker_service import reap_expired_leases


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    return make_test_settings(
        tmp_path,
        "phase12.db",
        {
            "redis_url": "",
            "auth_enabled": True,
            "allow_private_network_urls": True,
            "apipilot_secret_key": "phase12-test-secret-key-at-least-32-bytes",
            "rate_limit_login_per_minute": 50,
            "rate_limit_llm_per_minute": 50,
        },
        **overrides,
    )


_temp_http_server = start_uvicorn_server


def _process_is_alive(pid: int) -> bool:
    """跨平台探测 PID 是否存活（Windows 使用 OpenProcess 避免 os.kill(pid, 0) 语义差异）。"""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return bool(exit_code.value == 259)
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def _login_user(
    client: httpx.AsyncClient,
    username: str,
    password: str,
) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_p0_a1_recover_interrupted_runs_skips_worker_mode(tmp_path: Path) -> None:
    """P0-A1: worker 模式下启动 recover_interrupted_runs 绝不误杀集群 pending/running 批次。"""
    worker_settings = _make_settings(tmp_path, run_dispatch_mode="worker")
    engine = create_db_engine(worker_settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        with factory() as db:
            proj = Project(name="Worker Mode Recovery Proj")
            db.add(proj)
            db.flush()
            suite = TestSuite(project_id=proj.id, name="Suite", case_ids=[])
            db.add(suite)
            db.flush()
            r1 = TestRun(suite_id=suite.id, status="pending")
            r2 = TestRun(suite_id=suite.id, status="running")
            db.add_all([r1, r2])
            db.commit()
            ids = (r1.id, r2.id)

        stale_dir = Path(worker_settings.runs_dir) / str(ids[1])
        stale_dir.mkdir(parents=True, exist_ok=True)
        stale_input = stale_dir / "input.json"
        stale_input.write_text(
            json.dumps(
                {
                    "secret_keys": ["API_SECRET"],
                    "sensitive_values": ["top-secret-xyz"],
                    "global_vars": {"API_SECRET": "top-secret-xyz"},
                }
            ),
            encoding="utf-8",
        )

        # worker 模式跳过 DB 误杀，但仍清理本地残留敏感文件
        assert (
            recover_interrupted_runs(
                factory,
                runs_dir=Path(worker_settings.runs_dir),
                settings=worker_settings,
            )
            == 0
        )
        cleaned = json.loads(stale_input.read_text(encoding="utf-8"))
        assert cleaned["sensitive_values"] == []
        assert cleaned["global_vars"]["API_SECRET"] == "***"
        with factory() as db:
            assert db.get(TestRun, ids[0]).status == "pending"  # type: ignore[union-attr]
            assert db.get(TestRun, ids[1]).status == "running"  # type: ignore[union-attr]

        # embedded 模式正常回收
        emb_settings = _make_settings(tmp_path, run_dispatch_mode="embedded")
        assert (
            recover_interrupted_runs(
                factory,
                runs_dir=Path(emb_settings.runs_dir),
                settings=emb_settings,
            )
            == 2
        )
    finally:
        engine.dispose()


def test_p0_a2_concurrent_init_db_and_migrations(tmp_path: Path) -> None:
    """P0-A2: 多线程并发 init_db 与 run_migrations 串行安全无冲突。"""
    settings = _make_settings(tmp_path)
    engine = create_db_engine(settings.database_url)
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(init_db, engine) for _ in range(4)]
            futs.extend(pool.submit(run_migrations, engine) for _ in range(4))
            for fut in futs:
                fut.result()
        status_info = get_migration_status(engine)
        assert status_info["current_version"] == HEAD_MIGRATION_VERSION
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_p0_a3_reap_cas_and_split_brain_ownership(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-A3: 并发租约回收唯一 CAS 与终态写入 worker_id 防脑裂覆盖。"""
    settings = _make_settings(tmp_path, run_dispatch_mode="worker")
    get_coordinator(settings).reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    callbacks: list[int] = []

    async def _fake_cb(_sf: Any, rid: int, *_args: Any, **_kw: Any) -> None:
        callbacks.append(rid)

    monkeypatch.setattr("api_pilot.services.worker_service._dispatch_run_callback", _fake_cb)

    try:
        with factory() as db:
            proj = Project(name="CAS Proj")
            db.add(proj)
            db.flush()
            env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:19999")
            db.add(env)
            tc = TestCase(project_id=proj.id, name="Case 1")
            db.add(tc)
            db.flush()
            suite = TestSuite(project_id=proj.id, name="Suite", case_ids=[tc.id])
            db.add(suite)
            db.flush()
            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="running",
                worker_id="worker-a",
                lease_expires_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=30),
                callback_url="http://127.0.0.1:19999/cb",
                total=1,
            )
            db.add(run)
            job = AiGenerationJob(
                project_id=proj.id,
                job_type="endpoint",
                title="AI CAS Job",
                status="running",
                worker_id="worker-a",
                lease_expires_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=30),
            )
            db.add(job)
            db.commit()
            rid = run.id
            jid = job.id

        reaped_runs = await asyncio.gather(
            reap_expired_leases(factory, settings=settings),
            reap_expired_leases(factory, settings=settings),
        )
        assert sum(reaped_runs) == 1
        assert callbacks == [rid]

        # 脑裂防护：原 Worker 试图覆盖已收割的 interrupted 状态必须被拦截
        _finalize_streamed_run(
            factory,
            rid,
            result_payload={"duration_ms": 50},
            worker_id="worker-a",
        )
        _persist_run_result(
            factory,
            rid,
            {"total": 1, "passed": 1, "failed": 0, "skipped": 0, "case_results": []},
            worker_id="worker-a",
        )
        with factory() as db:
            run_row = db.get(TestRun, rid)
            assert run_row is not None
            assert run_row.status == "interrupted"
            assert len(db.scalars(select(CaseResult).where(CaseResult.run_id == rid)).all()) == 1

        reaped_jobs = await asyncio.gather(
            reap_expired_ai_job_leases(factory, settings=settings),
            reap_expired_ai_job_leases(factory, settings=settings),
        )
        assert sum(reaped_jobs) == 1
        _finalize_ai_job(
            factory,
            jid,
            status="completed",
            stage_message="brain split",
            expected_worker_id="worker-a",
        )
        with factory() as db:
            jrow = db.get(AiGenerationJob, jid)
            assert jrow is not None
            assert jrow.status == "interrupted"
    finally:
        engine.dispose()


def test_p0_a5_redis_coordinator_graceful_fallback_on_redis_error() -> None:
    """P0-A5: Redis 闪断抛出 RedisError 时心跳、取消检测、锁与限流全部优雅降级不崩溃。"""
    coord = RedisCoordinator("redis://127.0.0.1:6399/0")

    class _BrokenRedisClient:
        def eval(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def set(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.TimeoutError("redis timeout")

        def exists(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def delete(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def publish(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def zadd(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def zremrangebyscore(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def zrem(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

        def zcard(self, *_args: Any, **_kwargs: Any) -> Any:
            raise redis.exceptions.ConnectionError("redis down")

    coord._client = _BrokenRedisClient()  # type: ignore[assignment]
    coord.heartbeat_worker("w1")
    coord.remove_worker("w1")
    coord.publish_run_cancel(10)
    assert coord.is_cancel_signaled(10) is False
    assert coord.is_ai_job_cancel_signaled(10) is False
    assert coord.count_online_workers() == 0
    assert coord.acquire_lock("reaper:test_runs") is None
    coord.clear_cancel_signal(10)

    # 限流降级为内存滑动窗口（仍能拦截超限请求，不会返 500）
    coord.check_rate_limit("login", "u1", limit_per_minute=1, window_seconds=60.0)
    with pytest.raises(Exception) as exc_info:
        coord.check_rate_limit("login", "u1", limit_per_minute=1, window_seconds=60.0)
    assert getattr(exc_info.value, "status_code", None) == 429


@pytest.mark.asyncio
async def test_p0_a6_worker_shutdown_terminates_subprocess_and_marks_interrupted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-A6: Worker 优雅停机取消协程时彻底杀灭子进程并标为 interrupted（非 cancelled）。"""
    from api_pilot.services.runner import (
        background as runner_background,
        subprocess_exec as runner_subprocess_exec,
    )

    terminated_targets: list[Any] = []
    real_terminate = runner_subprocess_exec._terminate_subprocess_tree

    def _spy_terminate_subprocess_tree(proc: Any) -> None:
        terminated_targets.append(proc)
        real_terminate(proc)

    monkeypatch.setattr(
        runner_subprocess_exec,
        "_terminate_subprocess_tree",
        _spy_terminate_subprocess_tree,
    )
    monkeypatch.setattr(
        runner_background,
        "_terminate_subprocess_tree",
        _spy_terminate_subprocess_tree,
    )

    slow_app = FastAPI()

    @slow_app.get("/slow")
    async def _slow() -> dict[str, str]:
        await asyncio.sleep(30.0)
        return {"ok": "late"}

    settings = _make_settings(tmp_path, run_dispatch_mode="worker")
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        with _temp_http_server(slow_app) as base_url:
            with factory() as db:
                proj = Project(name="Shutdown Proj")
                db.add(proj)
                db.flush()
                env = Environment(project_id=proj.id, name="slow", base_url=base_url)
                db.add(env)
                tc = TestCase(
                    project_id=proj.id,
                    name="Slow Case",
                    request_data={"method": "GET", "path": "/slow", "timeout_ms": 35000},
                    assertions=[{"type": "status_code", "target": "", "expected": 200}],
                )
                db.add(tc)
                db.flush()
                suite = TestSuite(project_id=proj.id, name="Slow Suite", case_ids=[tc.id])
                db.add(suite)
                db.flush()
                run = TestRun(
                    suite_id=suite.id,
                    env_id=env.id,
                    status="running",
                    worker_id="w-shut",
                    total=1,
                )
                db.add(run)
                db.commit()
                rid = run.id

            run_dir = tmp_path / "runs" / str(rid)
            run_dir.mkdir(parents=True, exist_ok=True)
            out_path = run_dir / "result.json"
            stream_path = run_dir / "stream.ndjson"
            payload = {
                "run_id": rid,
                "base_url": base_url,
                "global_vars": {},
                "cases": [
                    {
                        "case_id": tc.id,
                        "case_code": "TC_SLOW_1",
                        "name": "Slow Case",
                        "request": {"method": "GET", "path": "/slow", "timeout_ms": 35000},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    }
                ],
            }
            handle = _ActiveRunHandle(run_id=rid)
            _active_runs[rid] = handle
            bg_task = asyncio.create_task(
                _execute_run_in_background(
                    run_id=rid,
                    input_path=None,
                    output_path=out_path,
                    session_factory=factory,
                    handle=handle,
                    timeout_seconds=40.0,
                    stdin_payload_json=json.dumps(payload),
                    stream_path=stream_path,
                    planned_items=[
                        {
                            "case_id": tc.id,
                            "case_name": "Slow Case",
                            "coverage_points": [],
                            "dataset_row_index": None,
                        }
                    ],
                    worker_id="w-shut",
                    use_local_semaphore=False,
                    settings=settings,
                )
            )
            proc: asyncio.subprocess.Process | None = None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                current_proc = handle.async_proc
                if current_proc is not None and current_proc.pid is not None:
                    proc = current_proc
                    break
                assert not bg_task.done(), "后台任务在子进程拉起前已异常结束"
                await asyncio.sleep(0.02)
            assert proc is not None, "真实 pytest 子进程未在 10 秒内拉起"
            pid = int(proc.pid)
            t_cancel = time.perf_counter()
            handle.request_shutdown()
            bg_task.cancel()
            await asyncio.gather(bg_task, return_exceptions=True)

            if proc.returncode is None:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            elapsed = time.perf_counter() - t_cancel
            assert proc.returncode is not None, "子进程未真实退出"
            assert proc.returncode != 0, f"子进程疑似自然退出（returncode={proc.returncode}）"
            assert elapsed < 8.0, (
                f"强杀子进程耗时 {elapsed:.2f}s 超出 8s，疑似未真实终止 30s 慢响应子进程"
            )
            assert any(target is proc for target in terminated_targets), (
                f"未通过 _terminate_subprocess_tree 终止子进程 PID={pid}"
            )
            alive_deadline = time.monotonic() + 5.0
            while _process_is_alive(pid) and time.monotonic() < alive_deadline:
                await asyncio.sleep(0.05)
            assert not _process_is_alive(pid), f"子进程 PID={pid} 仍存活"
            assert handle.async_proc is None

            with factory() as db:
                row = db.get(TestRun, rid)
                assert row is not None
                assert row.status == "interrupted"
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_p0_a7_quota_lock_fail_closed_stale_pending_and_batch_diagnose(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-A7: 配额锁竞争失败 Fail-Closed 返回 503、过期 pending 清理、批量诊断受配额约束。"""
    settings = _make_settings(tmp_path, llm_daily_token_quota=500, llm_timeout_seconds=60)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        with factory() as db:
            proj = Project(name="Quota P0 Proj")
            db.add(proj)
            db.flush()
            # 插入过期 pending 预占行（超过 timeout+120 和 600s）
            stale_row = LLMUsageLog(
                project_id=proj.id,
                provider="deepseek",
                model="deepseek-chat",
                operation_type="generate",
                prompt_tokens=480,
                completion_tokens=0,
                total_tokens=480,
                status="pending",
                created_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=1200),
            )
            db.add(stale_row)
            db.commit()
            pid = proj.id
            stale_id = stale_row.id

            # 统计配额时忽略过期 pending 行
            check_daily_token_quota(db, project_id=pid, settings=settings)

            # 正常预占时自动回收过期 pending 为 abandoned
            client = LLMClient(settings=settings)
            res = await client.chat_completion(
                db,
                [{"role": "user", "content": "hello"}],
                project_id=pid,
                operation_type="test",
            )
            assert res.content
            db.expire_all()
            refreshed_stale = db.get(LLMUsageLog, stale_id)
            assert refreshed_stale is not None
            assert refreshed_stale.status == "abandoned"
            assert refreshed_stale.total_tokens == 0

            # 模拟分布式锁抢占耗尽 -> Fail-Closed 503
            coord = get_coordinator(settings)
            monkeypatch.setattr(coord, "acquire_lock", lambda *_a, **_kw: None)
            monkeypatch.setattr("api_pilot.core.llm_client.asyncio.sleep", asyncio.sleep)
            with pytest.raises(LLMServiceUnavailableError) as exc_503:
                await client.chat_completion(
                    db,
                    [{"role": "user", "content": "blocked"}],
                    project_id=pid,
                )
            assert exc_503.value.status_code == 503
            monkeypatch.undo()

            # 批量诊断同样走 chat_completion 配额门禁
            suite = TestSuite(project_id=pid, name="Diag Suite", case_ids=[])
            db.add(suite)
            db.flush()
            run = TestRun(suite_id=suite.id, status="completed", total=1, failed=1)
            db.add(run)
            db.flush()
            cr = CaseResult(run_id=run.id, case_name="Fail 1", status="failed", error_msg="boom")
            db.add(cr)
            db.add(
                LLMUsageLog(
                    project_id=pid,
                    provider="deepseek",
                    model="deepseek-chat",
                    operation_type="manual",
                    total_tokens=500,
                    status="success",
                )
            )
            db.commit()
            with pytest.raises(LLMQuotaExceededError):
                await diagnose_run_failed_cases(db, run.id, llm_client=client)
    finally:
        engine.dispose()


def test_p0_b1_ssrf_cgnat_metadata_gaierror_and_pinning(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-B1: 拦截 CGNAT/阿里云/IPv6 IMDS/内嵌 IP/DNS 失败，并在建连期防 DNS Rebinding。"""
    for blocked in (
        "http://100.100.100.200/latest/meta-data/",
        "http://100.64.0.1/internal",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest",
        "http://[64:ff9b::169.254.169.254]/latest",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url(blocked, allow_private_networks=False)

    # 元数据地址即使在 allow_private_networks=True 时也永久封禁
    for meta_url in (
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest",
        "http://[64:ff9b::169.254.169.254]/latest",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url(meta_url, allow_private_networks=True)

    # socket.gaierror Fail-Closed
    def _raise_gai(*_args: Any, **_kwargs: Any) -> Any:
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(socket, "getaddrinfo", _raise_gai)
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("https://nonexistent.invalid/spec.json", allow_private_networks=False)

    # 模拟 DNS Rebinding：建连期 connect_tcp 解析到内网元数据 IP 时直接阻断
    def _rebind_to_imds(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebind_to_imds)
    backend = SSRFSafeSyncBackend(allow_private_networks=False)
    with pytest.raises(SSRFBlockedError):
        backend.connect_tcp("evil-rebind.example", 80)
    with pytest.raises(SSRFBlockedError):
        resolve_and_pin_host("evil-rebind.example", 80, allow_private_networks=False)


@pytest.mark.asyncio
async def test_p0_b2_api_token_revoked_and_downgraded_on_member_change(tmp_path: Path) -> None:
    """P0-B2: 项目成员被降权或移出后，其既有项目 API Token 同步降权或立即失效。"""
    settings = _make_settings(tmp_path)
    get_coordinator(settings).reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            admin_jwt = await _login_user(
                client, settings.initial_admin_username, settings.initial_admin_password
            )
            admin_hdr = {"Authorization": f"Bearer {admin_jwt}"}

            u_resp = await client.post(
                "/api/v1/users",
                headers=admin_hdr,
                json={
                    "username": "bob_member",
                    "password": "BobPassword!23",
                    "is_superadmin": False,
                },
            )
            assert u_resp.status_code == 201
            bob_id = u_resp.json()["id"]

            p_resp = await client.post(
                "/api/v1/projects",
                headers=admin_hdr,
                json={"name": "Token Scope Proj"},
            )
            assert p_resp.status_code == 201
            pid = p_resp.json()["id"]

            add_mem = await client.post(
                f"/api/v1/projects/{pid}/members",
                headers=admin_hdr,
                json={"user_id": bob_id, "role": "admin"},
            )
            assert add_mem.status_code == 201

            bob_jwt = await _login_user(client, "bob_member", "BobPassword!23")
            tok_resp = await client.post(
                f"/api/v1/projects/{pid}/tokens",
                headers={"Authorization": f"Bearer {bob_jwt}"},
                json={"name": "bob-ci", "role": "admin", "expires_in_days": 365},
            )
            assert tok_resp.status_code == 201
            bob_api_token = tok_resp.json()["raw_token"]
            tok_hdr = {"Authorization": f"Bearer {bob_api_token}"}

            # 降权为 viewer -> 写操作立即返回 403，读操作仍 200
            upd_mem = await client.put(
                f"/api/v1/projects/{pid}/members/{bob_id}",
                headers=admin_hdr,
                json={"role": "viewer"},
            )
            assert upd_mem.status_code == 200
            write_denied = await client.post(
                f"/api/v1/projects/{pid}/cases",
                headers=tok_hdr,
                json={
                    "name": "Blocked Case",
                    "case_type": "positive",
                    "request": {"method": "GET", "path": "/x"},
                },
            )
            assert write_denied.status_code == 403
            read_allowed = await client.get(f"/api/v1/projects/{pid}/cases", headers=tok_hdr)
            assert read_allowed.status_code == 200

            # 移出项目 -> Token 已被物理吊销，认证层立即返回 401
            del_mem = await client.delete(
                f"/api/v1/projects/{pid}/members/{bob_id}",
                headers=admin_hdr,
            )
            assert del_mem.status_code == 200
            revoked_resp = await client.get(f"/api/v1/projects/{pid}/cases", headers=tok_hdr)
            assert revoked_resp.status_code == 401
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_p0_b3_secret_redaction_cross_origin_strip_and_prompt_mask() -> None:
    """P0-B3: 响应/断言/报错敏感凭据脱敏、跨源重定向剥头与 LLM Prompt 二次脱敏。"""
    final_app = FastAPI()
    captured_headers: dict[str, str] = {}
    final_hits: list[str] = []
    redirect_hits: list[str] = []

    @final_app.get("/final")
    def _final(request: Request) -> JSONResponse:
        final_hits.append(str(request.url))
        captured_headers.clear()
        captured_headers.update({k.lower(): v for k, v in request.headers.items()})
        return JSONResponse(
            content={"echo_secret": "super-secret-value-99", "ok": True},
            headers={"Set-Cookie": "sid=super-secret-value-99; HttpOnly"},
        )

    with ExitStack() as stack:
        final_base = stack.enter_context(_temp_http_server(final_app))
        final_parsed = urlparse(final_base)
        redirect_app = FastAPI()

        @redirect_app.get("/redir")
        def _redir(request: Request) -> RedirectResponse:
            redirect_hits.append(str(request.url))
            return RedirectResponse(url=f"{final_base}/final", status_code=302)

        redirect_base = stack.enter_context(_temp_http_server(redirect_app))
        redirect_parsed = urlparse(redirect_base)
        assert redirect_parsed.hostname == "127.0.0.1"
        assert final_parsed.hostname == "127.0.0.1"
        assert redirect_parsed.port is not None
        assert final_parsed.port is not None
        assert redirect_parsed.port != final_parsed.port
        assert redirect_parsed.netloc != final_parsed.netloc

        secret = "super-secret-value-99"
        result = execute_run(
            {
                "run_id": 101,
                "base_url": redirect_base,
                "global_vars": {"MY_SECRET": secret},
                "sensitive_values": [secret],
                "mask_request_headers": True,
                "allow_private_network_urls": True,
                "cases": [
                    {
                        "case_id": 1,
                        "case_code": "TC_SEC_REDACT",
                        "name": "Secret Redact & Cross-Origin Strip",
                        "request": {
                            "method": "GET",
                            "path": "/redir?k={{MY_SECRET}}",
                            "headers": {"Authorization": f"Bearer {secret}"},
                        },
                        "assertions": [
                            {
                                "type": "jsonpath_eq",
                                "target": "$.echo_secret",
                                "expected": "wrong-expected-value",
                            }
                        ],
                    }
                ],
            }
        )
        cr = result["case_results"][0]
        serialized = json.dumps(cr, ensure_ascii=False)
        assert secret not in serialized
        assert len(redirect_hits) == 1
        assert urlparse(redirect_hits[0]).port == redirect_parsed.port
        assert final_hits == [f"{final_base}/final"]
        assert captured_headers, "跨源重定向后 /final 未收到请求或未捕获任何请求头"
        assert "host" in captured_headers
        assert captured_headers["host"] == final_parsed.netloc
        assert "authorization" not in captured_headers
        assert "cookie" not in captured_headers
        assert cr["status"] == "failed"
        assert cr["actual_response"]["status_code"] == 200
        assert cr["actual_response"]["json"] == {"echo_secret": "***", "ok": True}
        assert len(cr["assertion_results"]) == 1
        assertion_detail = cr["assertion_results"][0]
        assert assertion_detail["type"] == "jsonpath_eq"
        assert assertion_detail["target"] == "$.echo_secret"
        assert assertion_detail["passed"] is False
        assert assertion_detail["expected"] == "wrong-expected-value"
        assert assertion_detail["actual"] == "***"
        assert "wrong-expected-value" in (assertion_detail["error"] or "")
        assert secret not in (assertion_detail["error"] or "")

    # 外部 LLM 诊断/自愈上下文二次键名脱敏
    ctx = ai_diagnoser.DiagnosisContext(
        case_result_id=1,
        run_id=1,
        case_id=1,
        endpoint_id=None,
        case_code="TC_1",
        module="auth",
        case_name="Auth Fail",
        case_type="negative",
        priority="P0",
        preconditions=[],
        expected_result="401",
        status="failed",
        endpoint_known=True,
        endpoint_method="POST",
        endpoint_path="/login",
        endpoint_summary="login",
        request_schema={},
        response_schema={},
        expected_assertions=[],
        actual_request={"headers": {"Authorization": "Bearer raw-jwt-token-leak"}},
        actual_response={"json": {"access_token": "raw-access-token-leak", "password": "pw123456"}},
        assertion_results=[
            {
                "type": "jsonpath_eq",
                "target": "$.access_token",
                "expected": "ok",
                "actual": {"access_token": "raw-access-token-leak"},
            }
        ],
        error_msg="bad",
        attempts=1,
        endpoint_description=None,
    )
    msgs = build_diagnosis_messages(ctx)
    prompt_body = msgs[1]["content"]
    assert "raw-jwt-token-leak" not in prompt_body
    assert "raw-access-token-leak" not in prompt_body
    assert "pw123456" not in prompt_body
    masked = redact_sensitive_payload({"api_key": "abc12345"}, mask_sensitive_keys=True)
    assert masked["api_key"] == "***"


@pytest.mark.asyncio
async def test_p0_b4_oidc_alg_redirect_uri_csrf_and_exchange_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-B4: 校验 OIDC 算法白名单、禁止改 redirect_uri、Cookie 防 CSRF 与交换码。"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "k1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"

    issuer = "https://idp.example.com"
    client_id = "apipilot-web"
    redirect_uri = "http://testserver/api/v1/auth/oidc/callback"
    settings = _make_settings(
        tmp_path,
        oidc_enabled=True,
        oidc_discovery_url=f"{issuer}/.well-known/openid-configuration",
        oidc_client_id=client_id,
        oidc_redirect_uri=redirect_uri,
    )
    get_coordinator(settings).reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        s = factory()
        try:
            yield s
        finally:
            s.close()

    issued_nonce: dict[str, str] = {}
    forced_alg = {"alg": "RS256"}

    async def _idp_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/oauth2/authorize",
                    "token_endpoint": f"{issuer}/oauth2/token",
                    "jwks_uri": f"{issuer}/oauth2/jwks",
                },
            )
        if request.url.path == "/oauth2/token":
            now = int(time.time())
            claims = {
                "iss": issuer,
                "aud": client_id,
                "sub": "sub-1",
                "nonce": issued_nonce.get("nonce", ""),
                "iat": now,
                "exp": now + 300,
            }
            if forced_alg["alg"] == "HS256":
                id_tok = jwt.encode(
                    claims,
                    "symmetric-key-attacker-at-least-32-bytes",
                    algorithm="HS256",
                    headers={"kid": "k1"},
                )
            else:
                id_tok = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "k1"})
            return httpx.Response(200, json={"id_token": id_tok})
        if request.url.path == "/oauth2/jwks":
            return httpx.Response(200, json={"keys": [public_jwk]})
        return httpx.Response(404)

    idp_transport = httpx.MockTransport(_idp_handler)
    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        oidc_service.httpx,
        "AsyncClient",
        lambda *a, **kw: real_async_client(transport=idp_transport),
    )
    monkeypatch.setattr(oidc_service, "validate_outbound_url", lambda url, **_kw: url)
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        async with real_async_client(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # 1. 禁止覆盖 redirect_uri
            bad_redir = await client.get(
                "/api/v1/auth/oidc/authorize?redirect_uri=https://evil.example/cb"
            )
            assert bad_redir.status_code == 400

            # 2. 正常授权下发 apipilot_oidc_bind Cookie；缺 Cookie 回调触发 Login CSRF 401
            auth_resp = await client.get("/api/v1/auth/oidc/authorize")
            assert auth_resp.status_code == 200
            qs = parse_qs(urlparse(auth_resp.json()["authorize_url"]).query)
            issued_nonce["nonce"] = qs["nonce"][0]
            state_val = qs["state"][0]

            async with real_async_client(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as attacker_client:
                csrf_cb = await attacker_client.get(
                    f"/api/v1/auth/oidc/callback?code=c1&state={state_val}",
                    follow_redirects=False,
                )
                assert csrf_cb.status_code == 401

            # 3. 拒绝 HS256 对称算法攻击
            auth_resp2 = await client.get("/api/v1/auth/oidc/authorize")
            qs2 = parse_qs(urlparse(auth_resp2.json()["authorize_url"]).query)
            issued_nonce["nonce"] = qs2["nonce"][0]
            state_val2 = qs2["state"][0]
            forced_alg["alg"] = "HS256"
            hs_cb = await client.get(
                f"/api/v1/auth/oidc/callback?code=c2&state={state_val2}",
                follow_redirects=False,
            )
            assert hs_cb.status_code == 401
            forced_alg["alg"] = "RS256"

            # 4. 正常回调返回 oidc_code 并通过 POST /exchange 原子换 JWT
            auth_resp3 = await client.get("/api/v1/auth/oidc/authorize")
            qs3 = parse_qs(urlparse(auth_resp3.json()["authorize_url"]).query)
            issued_nonce["nonce"] = qs3["nonce"][0]
            state_val3 = qs3["state"][0]
            ok_cb = await client.get(
                f"/api/v1/auth/oidc/callback?code=c3&state={state_val3}",
                follow_redirects=False,
            )
            assert ok_cb.status_code == 302
            loc = ok_cb.headers["location"]
            assert "oidc_token=" not in loc
            exch_code = parse_qs(urlparse(loc).query)["oidc_code"][0]
            exch = await client.post("/api/v1/auth/oidc/exchange", json={"code": exch_code})
            assert exch.status_code == 200
            assert exch.json()["access_token"]
            replay = await client.post("/api/v1/auth/oidc/exchange", json={"code": exch_code})
            assert replay.status_code == 401
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("overrides", "discovery_doc", "expect_callback"),
    [
        (
            {
                "oidc_discovery_url": "http://169.254.169.254/latest/meta-data/",
                "allow_private_network_urls": True,
            },
            {},
            False,
        ),
        (
            {
                "oidc_discovery_url": "http://10.0.0.1/.well-known/openid-configuration",
                "allow_private_network_urls": False,
            },
            {},
            False,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18080/.well-known/openid-configuration",
                "allow_private_network_urls": True,
            },
            {
                "issuer": "http://127.0.0.1:18080",
                "authorization_endpoint": "http://127.0.0.1:18080/oauth2/authorize",
                "token_endpoint": "http://169.254.169.254/latest/meta-data/",
                "jwks_uri": "http://127.0.0.1:18080/oauth2/jwks",
            },
            True,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18080/.well-known/openid-configuration",
                "allow_private_network_urls": False,
                "allowed_target_hosts": "127.0.0.1",
            },
            {
                "issuer": "http://127.0.0.1:18080",
                "authorization_endpoint": "http://127.0.0.1:18080/oauth2/authorize",
                "token_endpoint": "http://127.0.0.1:18080/oauth2/token",
                "jwks_uri": "http://10.0.0.1/oauth2/jwks",
            },
            True,
        ),
    ],
)
async def test_p0_b4_oidc_ssrf_blocks_metadata_and_private_targets(
    overrides: dict[str, Any],
    discovery_doc: dict[str, Any],
    expect_callback: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-B4 负例：真实 SSRF 校验阻断元数据/私网 OIDC 目标且不发起外发请求。"""
    oidc_service.clear_oidc_caches()
    outbound_requests: list[str] = []
    client_builds: list[bool] = []
    real_async_client = httpx.AsyncClient

    async def _handler(request: httpx.Request) -> httpx.Response:
        outbound_requests.append(str(request.url))
        return httpx.Response(200, json=discovery_doc)

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        client_builds.append(True)
        if kwargs.get("transport") is None:
            kwargs["transport"] = httpx.MockTransport(_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(oidc_service.httpx, "AsyncClient", _patched_async_client)
    settings = _make_settings(
        tmp_path,
        oidc_enabled=True,
        oidc_client_id="apipilot-ssrf-test",
        oidc_redirect_uri="http://testserver/api/v1/auth/oidc/callback",
        **overrides,
    )
    get_coordinator(settings).reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        async with real_async_client(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            auth_resp = await client.get("/api/v1/auth/oidc/authorize")
            if not expect_callback:
                assert auth_resp.status_code == 400, auth_resp.text
                assert "Blocked OIDC" in auth_resp.json()["detail"]
                assert outbound_requests == []
                assert client_builds == []
            else:
                assert auth_resp.status_code == 200, auth_resp.text
                assert outbound_requests == [str(overrides["oidc_discovery_url"])]
                assert len(client_builds) == 1
                outbound_requests.clear()
                client_builds.clear()
                state = parse_qs(urlparse(auth_resp.json()["authorize_url"]).query)["state"][0]
                callback_resp = await client.get(
                    f"/api/v1/auth/oidc/callback?code=ssrf-code&state={state}",
                    follow_redirects=False,
                )
                assert callback_resp.status_code == 400, callback_resp.text
                assert "Blocked OIDC" in callback_resp.json()["detail"]
                assert outbound_requests == []
                assert client_builds == []
    finally:
        app.dependency_overrides.clear()
        oidc_service.clear_oidc_caches()
        get_coordinator(settings).reset()
        engine.dispose()


def test_p0_c1_pg_env_password_self_ref_restore_and_atomic_cases_dir(tmp_path: Path) -> None:
    """P0-C1: pg_dump/pg_restore 密码不进命令行、自引用外键链恢复及 cases/ 原子切换回滚。"""
    safe_url, env = _build_pg_cli_args_and_env(
        "postgresql+psycopg://apipilot:TopSecretPg!@db.internal:5432/apipilot"
    )
    assert "TopSecretPg!" not in safe_url
    assert safe_url.startswith("postgresql://apipilot@db.internal:5432/apipilot")
    assert env["PGPASSWORD"] == "TopSecretPg!"

    # 自引用 TestRun.parent_run_id 快照备份恢复
    settings = _make_settings(tmp_path)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        with factory() as db:
            proj = Project(name="Snapshot SelfRef")
            db.add(proj)
            db.flush()
            suite = TestSuite(project_id=proj.id, name="S1", case_ids=[])
            db.add(suite)
            db.flush()
            r1 = TestRun(suite_id=suite.id, status="completed")
            db.add(r1)
            db.flush()
            r2 = TestRun(suite_id=suite.id, parent_run_id=r1.id, status="completed")
            db.add(r2)
            db.commit()
            r1_id, r2_id = r1.id, r2.id

            rec = create_logical_snapshot_backup(
                db,
                cases_dir=tmp_path / "cases",
                backups_dir=tmp_path / "backups",
                settings=settings,
            )
            res = restore_logical_snapshot_backup(
                db,
                tmp_path / "backups" / rec.filename,
                cases_dir=tmp_path / "cases_out",
                settings=settings,
            )
            assert res["restored"] is True
            restored_r2 = db.get(TestRun, r2_id)
            assert restored_r2 is not None
            assert restored_r2.parent_run_id == r1_id
    finally:
        engine.dispose()

    # 原子替换失败时自动回滚原目录
    orig_dir = tmp_path / "orig_cases"
    orig_dir.mkdir()
    (orig_dir / "keep.yaml").write_text("old: 1", encoding="utf-8")
    src_dir = tmp_path / "src_cases"
    src_dir.mkdir()
    (src_dir / "new.yaml").write_text("new: 2", encoding="utf-8")

    orig_rename = Path.rename

    def _fail_second_rename(self: Path, target: Any) -> Path:
        if ".restoring." in self.name:
            raise OSError("simulated disk error")
        return orig_rename(self, target)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Path, "rename", _fail_second_rename)
        with pytest.raises(OSError, match="simulated disk error"):
            _replace_directory_atomically(src_dir, orig_dir)

    assert (orig_dir / "keep.yaml").read_text(encoding="utf-8") == "old: 1"


@pytest.mark.asyncio
async def test_p0_d2_sql_pagination_filters_and_cors_expose_headers(tmp_path: Path) -> None:
    """P0-D2: 验证 /endpoints 与 /cases 过滤+分页 X-Total-Count 及 CORS 暴露头。"""
    settings = _make_settings(
        tmp_path,
        auth_enabled=False,
        cors_allowed_origins="https://ui.example.com",
    )
    metrics_registry.reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db() -> Iterator[Session]:
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            proj = (await client.post("/api/v1/projects", json={"name": "Paged Proj"})).json()
            pid = proj["id"]
            with factory() as db:
                db.add_all(
                    [
                        ApiEndpoint(project_id=pid, method="GET", path="/orders/1", summary="one"),
                        ApiEndpoint(project_id=pid, method="GET", path="/orders/2", summary="two"),
                        ApiEndpoint(
                            project_id=pid, method="POST", path="/orders/3", summary="three"
                        ),
                        TestCase(
                            project_id=pid,
                            case_code="TC_NEG_AUTH_1",
                            name="Auth Neg 1",
                            case_type="negative",
                            request_data={"method": "GET", "path": "/orders/1"},
                        ),
                        TestCase(
                            project_id=pid,
                            case_code="TC_NEG_AUTH_2",
                            name="Auth Neg 2",
                            case_type="negative",
                            request_data={"method": "GET", "path": "/orders/2"},
                        ),
                        TestCase(
                            project_id=pid,
                            case_code="TC_POS_1",
                            name="Order Pos",
                            case_type="positive",
                            request_data={"method": "POST", "path": "/orders/3"},
                        ),
                    ]
                )
                db.commit()

            ep_page = await client.get(
                f"/api/v1/projects/{pid}/endpoints?keyword=orders&limit=2&offset=1"
            )
            assert ep_page.status_code == 200
            assert ep_page.headers.get("X-Total-Count") == "3"
            assert len(ep_page.json()) == 2
            assert ep_page.json()[0]["path"] == "/orders/2"

            case_page = await client.get(
                f"/api/v1/projects/{pid}/cases?case_type=negative&keyword=auth&limit=1&offset=1&hydrate_yaml=false"
            )
            assert case_page.status_code == 200
            assert case_page.headers.get("X-Total-Count") == "2"
            assert len(case_page.json()) == 1
            assert case_page.json()[0]["case_code"] == "TC_NEG_AUTH_2"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


@pytest.mark.asyncio
async def test_p0_d2_cors_middleware_exposes_headers_for_allowed_origin(
    tmp_path: Path,
) -> None:
    """P0-D2 补强：真实 CORSMiddleware 仅对白名单 Origin 暴露 X-Total-Count 等响应头。"""
    settings = _make_settings(
        tmp_path,
        auth_enabled=False,
        cors_allowed_origins="https://ui.example.com",
    )
    metrics_registry.reset()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    cors_app = FastAPI()
    cors_app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://ui.example.com"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "X-Request-ID",
            "X-Webhook-Token",
            "X-ApiPilot-Mock-Token",
        ],
        expose_headers=["X-Total-Count", "X-Request-ID"],
    )
    cors_app.include_router(endpoints_api.router, prefix="/api/v1")
    cors_app.include_router(cases_api.router, prefix="/api/v1")

    def _override_db() -> Iterator[Session]:
        s = factory()
        try:
            yield s
        finally:
            s.close()

    cors_app.dependency_overrides[get_db] = _override_db
    cors_app.dependency_overrides[get_settings] = lambda: settings

    try:
        with factory() as db:
            proj = Project(name="CORS Middleware Proj")
            db.add(proj)
            db.commit()
            pid = proj.id

        allowed_origin = "https://ui.example.com"
        blocked_origin = "https://evil.example.com"
        paths = [
            f"/api/v1/projects/{pid}/endpoints",
            f"/api/v1/projects/{pid}/cases?hydrate_yaml=false",
        ]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=cors_app),
            base_url="http://testserver",
        ) as client:
            for path in paths:
                allowed = await client.get(path, headers={"Origin": allowed_origin})
                assert allowed.status_code == 200, allowed.text
                assert allowed.headers.get("X-Total-Count") == "0"
                assert (
                    allowed.headers.get("Access-Control-Allow-Origin")
                    == allowed_origin
                )
                expose = allowed.headers.get("Access-Control-Expose-Headers", "")
                exposed_names = {
                    item.strip().lower() for item in expose.split(",") if item.strip()
                }
                assert "x-total-count" in exposed_names
                assert "x-request-id" in exposed_names

                blocked = await client.get(path, headers={"Origin": blocked_origin})
                assert blocked.status_code == 200, blocked.text
                assert "Access-Control-Allow-Origin" not in blocked.headers
    finally:
        engine.dispose()


def test_replace_directory_atomically_handles_mountpoint_and_ebusy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归验证：目标目录为挂载点或 rename 报 EBUSY 时原地安全替换并清理备份目录。"""
    import errno
    import os

    from api_pilot.services.maintenance_service import _replace_directory_atomically

    src = tmp_path / "src_cases"
    dst = tmp_path / "mount_cases"
    (src / "sub").mkdir(parents=True)
    (src / "new.yaml").write_text("case: new\n", encoding="utf-8")
    (src / "shared.yaml").write_text("case: updated\n", encoding="utf-8")
    (src / "sub" / "nested.yaml").write_text("case: nested\n", encoding="utf-8")

    # 场景 1：os.path.ismount 返回 True -> 直接原地替换
    (dst / "old_dir").mkdir(parents=True)
    (dst / "stale.yaml").write_text("case: stale\n", encoding="utf-8")
    (dst / "shared.yaml").write_text("case: old\n", encoding="utf-8")

    real_ismount = os.path.ismount
    monkeypatch.setattr(os.path, "ismount", lambda p: Path(p) == dst or real_ismount(p))
    _replace_directory_atomically(src, dst)
    assert (dst / "new.yaml").read_text(encoding="utf-8") == "case: new\n"
    assert (dst / "shared.yaml").read_text(encoding="utf-8") == "case: updated\n"
    assert (dst / "sub" / "nested.yaml").read_text(encoding="utf-8") == "case: nested\n"
    assert not (dst / "stale.yaml").exists()
    assert not (dst / "old_dir").exists()
    assert not any(p.name.startswith(".pre-restore.") for p in dst.iterdir())

    # 场景 2：ismount 为 False 但 rename(backup_dir) 抛 EBUSY -> 降级原地替换
    monkeypatch.setattr(os.path, "ismount", real_ismount)
    dst2 = tmp_path / "busy_cases"
    dst2.mkdir()
    (dst2 / "obsolete.yaml").write_text("old\n", encoding="utf-8")
    real_rename = Path.rename

    def _busy_rename(self: Path, target: str | os.PathLike[str]) -> Path:
        if self == dst2:
            raise OSError(errno.EBUSY, "Device or resource busy")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", _busy_rename)
    _replace_directory_atomically(src, dst2)
    assert (dst2 / "new.yaml").read_text(encoding="utf-8") == "case: new\n"
    assert not (dst2 / "obsolete.yaml").exists()
    assert not any(p.name.startswith(".pre-restore.") for p in dst2.iterdir())
    assert not any(".restoring." in p.name for p in tmp_path.iterdir())
