"""Phase 11 专项测试：持久化异步 AI 生成引擎、控量提速、Worker 调度、即时取消与模型治理。"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from openai import BadRequestError
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from api_pilot import cli
from api_pilot.api.deps import get_llm_client
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import LLMClient, ResolvedLLMConfig
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    Environment,
    LLMConfig,
    LLMUsageLog,
    Project,
    ProjectMember,
    TestCase,
    TestSuite,
    User,
)
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import AssertionRule, ExtractRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_generator import (
    enforce_flow_case_budget,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.ai_job_service import (
    claim_next_pending_ai_job,
    execute_ai_generation_job,
    reap_expired_ai_job_leases,
    recover_interrupted_ai_jobs,
)
from api_pilot.services.auth_service import ensure_initial_admin, hash_password
from api_pilot.services.maintenance_service import (
    cleanup_expired_runs,
    create_logical_snapshot_backup,
    restore_logical_snapshot_backup,
)
from api_pilot.services.runner_service import _db_time


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    db_file = tmp_path / "phase11.db"
    base: dict[str, Any] = {
        "database_url": f"sqlite:///{db_file.as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "allow_private_network_urls": True,
        "auth_enabled": False,
        "apipilot_secret_key": "test-phase11-secret-key-at-least-32-bytes-long",
        "rate_limit_login_per_minute": 100,
        "rate_limit_llm_per_minute": 100,
        "max_concurrent_ai_jobs": 2,
        "ai_batch_endpoint_concurrency": 2,
        "ai_batch_max_endpoints": 20,
        "ai_project_max_active_jobs": 10,
        "ai_job_lease_seconds": 60,
        "ai_job_heartbeat_interval_seconds": 5.0,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def isolated_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    reset_coordinator()
    settings = _make_settings(tmp_path)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_llm_client] = lambda: LLMClient(settings=settings)
    try:
        yield settings, factory, tmp_path
    finally:
        app.dependency_overrides.clear()
        reset_coordinator()
        reset_coordinator()
        engine.dispose()


@pytest.fixture
async def client(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> AsyncIterator[httpx.AsyncClient]:
    _settings, _factory, _tmp = isolated_env
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _poll_job_terminal(
    ac: httpx.AsyncClient,
    job_id: int,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + timeout_s
    terminal = {"completed", "partial_completed", "failed", "cancelled", "interrupted"}
    last_data: dict[str, Any] = {}
    while asyncio.get_running_loop().time() < deadline:
        resp = await ac.get(f"/api/v1/ai-jobs/{job_id}", headers=headers or {})
        assert resp.status_code == 200, resp.text
        last_data = resp.json()
        if last_data["status"] in terminal:
            return last_data
        await asyncio.sleep(0.05)
    raise AssertionError(f"AI job {job_id} did not reach terminal state: {last_data}")


def _seed_project_with_endpoints(
    factory: sessionmaker[Session],
    *,
    ep_count: int = 4,
) -> tuple[int, list[int], int]:
    with factory() as db:
        proj = Project(name="AsyncAIProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)

        env = Environment(
            project_id=proj.id,
            name="dev",
            base_url="http://127.0.0.1:8001",
            global_vars={"tenant": "demo"},
            secret_vars={"API_KEY": "super-secret-value-xyz"},
        )
        db.add(env)
        db.commit()
        db.refresh(env)

        ep_ids: list[int] = []
        specs = [
            ("POST", "/orders", "创建订单"),
            ("GET", "/orders", "订单列表"),
            ("GET", "/products", "商品列表"),
            ("POST", "/auth/login", "用户登录"),
            ("GET", "/orders/{order_id}", "订单详情"),
        ]
        for idx in range(ep_count):
            m, p, summ = specs[idx % len(specs)]
            if idx >= len(specs):
                p = f"{p}/v{idx}"
            ep = ApiEndpoint(
                project_id=proj.id,
                method=m,
                path=p,
                summary=summ,
                tags=["orders"],
                request_schema={
                    "body": {
                        "required": True,
                        "schema": {
                            "type": "object",
                            "required": ["product_id", "quantity"],
                            "properties": {
                                "product_id": {"type": "integer", "example": 1},
                                "quantity": {"type": "integer", "minimum": 1, "example": 2},
                            },
                        },
                    }
                    if m == "POST"
                    else {}
                },
                response_schema={
                    "responses": {
                        "200": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "code": {"type": "integer"},
                                    "data": {"type": "object"},
                                },
                            }
                        }
                    }
                },
            )
            db.add(ep)
            db.commit()
            db.refresh(ep)
            ep_ids.append(ep.id)
        return proj.id, ep_ids, env.id


# ---------------------------------------------------------------------------
# 1. V009 -> V010 迁移、逻辑备份恢复与保留清理
# ---------------------------------------------------------------------------


def test_v009_to_v010_migration_backup_and_retention(
    tmp_path: Path,
    capsys: Any,
) -> None:
    """验证 V009 存量库升至 V010、logical_snapshot 往返及过期 AI 任务清理。"""
    db_file = tmp_path / "legacy_v009.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(200) NOT NULL,
            description TEXT,
            auto_approve_on_trial_pass BOOLEAN NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username VARCHAR(100) NOT NULL UNIQUE,
            email VARCHAR(255) NOT NULL DEFAULT '',
            password_hash VARCHAR(255) NOT NULL DEFAULT 'x',
            is_superadmin BOOLEAN NOT NULL DEFAULT 0,
            is_active BOOLEAN NOT NULL DEFAULT 1,
            token_version INTEGER NOT NULL DEFAULT 1,
            must_change_password BOOLEAN NOT NULL DEFAULT 0,
            auth_provider VARCHAR(32) NOT NULL DEFAULT 'local',
            external_subject VARCHAR(255),
            last_login_at DATETIME,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE llm_configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(200) NOT NULL,
            provider VARCHAR(100) NOT NULL,
            base_url VARCHAR(500) NOT NULL,
            api_key VARCHAR(500) NOT NULL,
            model VARCHAR(200) NOT NULL,
            is_default BOOLEAN NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO projects (name) VALUES ('V009 Proj');
        INSERT INTO llm_configs (name, provider, base_url, api_key, model, is_default)
        VALUES (
            'LegacyCfg',
            'deepseek',
            'https://api.deepseek.com/v1',
            'sk-legacy-1234',
            'deepseek-chat',
            1
        );
        CREATE TABLE schema_migrations (
            version VARCHAR(32) PRIMARY KEY,
            name VARCHAR(200) NOT NULL,
            checksum VARCHAR(64) NOT NULL,
            applied_at VARCHAR(64) NOT NULL
        );
        """
    )
    for ver in ("V001", "V002", "V003", "V004", "V005", "V006", "V007", "V008", "V009"):
        conn.execute(
            "INSERT INTO schema_migrations VALUES (?, ?, 'abc', '2026-01-01T00:00:00Z')",
            (ver, f"m_{ver}"),
        )
    conn.commit()
    conn.close()

    rc = cli.main(["migrate", "--no-backup", "--database-url", db_url])
    assert rc == 0
    mig_out = json.loads(capsys.readouterr().out)
    expected_applied = [
        spec.version
        for spec in __import__(
            "api_pilot.core.migrations", fromlist=["MIGRATIONS"]
        ).MIGRATIONS
        if spec.version > "V009"
    ]
    assert mig_out["current_version"] == HEAD_MIGRATION_VERSION
    assert mig_out["newly_applied"] == expected_applied

    engine = create_db_engine(db_url)
    try:
        init_db(engine)
        insp = inspect(engine)
        assert insp.has_table("ai_generation_jobs")
        assert insp.has_table("mock_stubs")
        llm_cols = {c["name"] for c in insp.get_columns("llm_configs")}
        assert {"timeout_seconds", "reasoning_effort", "max_tokens", "temperature"}.issubset(
            llm_cols
        )
        assert get_migration_status(engine)["head_version"] == HEAD_MIGRATION_VERSION

        factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        settings = _make_settings(tmp_path, database_url=db_url)
        with factory() as db:
            old_cfg = db.scalar(select(LLMConfig).where(LLMConfig.name == "LegacyCfg"))
            assert old_cfg is not None
            assert old_cfg.timeout_seconds is None

            now = utc_now()
            old_dt = _db_time(db, now - timedelta(days=45))
            j_old = AiGenerationJob(
                project_id=1,
                job_type="endpoint",
                title="Old Partial Job",
                status="partial_completed",
                current_stage="done",
                stage_message="完成",
                finished_at=old_dt,
            )
            j_keep = AiGenerationJob(
                project_id=1,
                job_type="endpoint",
                title="Recent Job",
                status="completed",
                current_stage="done",
                stage_message="完成",
                finished_at=_db_time(db, now - timedelta(hours=1)),
            )
            db.add_all([j_old, j_keep])
            db.commit()

            bak = create_logical_snapshot_backup(
                db,
                cases_dir=tmp_path / "cases",
                backups_dir=tmp_path / "backups",
                settings=settings,
            )
            res_cleanup = cleanup_expired_runs(
                db,
                runs_dir=tmp_path / "runs",
                max_days=30,
                settings=settings,
            )
            assert res_cleanup.deleted_ai_jobs == 1
            remaining_titles = [j.title for j in db.scalars(select(AiGenerationJob)).all()]
            assert remaining_titles == ["Recent Job"]

            # 恢复 logical_snapshot 验证 AiGenerationJob 两行完整恢复
            restore_res = restore_logical_snapshot_backup(
                db,
                tmp_path / "backups" / bak.filename,
                cases_dir=tmp_path / "cases",
                settings=settings,
            )
            assert restore_res["restored"] is True
            assert len(list(db.scalars(select(AiGenerationJob)).all())) == 2
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 2. 三类异步任务全生命周期、save=False 预览与批量 case_code 防重名
# ---------------------------------------------------------------------------


async def test_async_endpoint_flow_and_batch_lifecycle(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证单接口、串联流、多选批量异步任务 202 返回、阶段落库与并发 case_code 零重名。"""
    _settings, factory, _tmp = isolated_env
    pid, ep_ids, env_id = _seed_project_with_endpoints(factory, ep_count=4)

    # 1) 单接口异步提交 (fast 模式)
    r_ep = await client.post(
        f"/api/v1/endpoints/{ep_ids[0]}/generate-cases/async",
        json={"coverage_level": "fast", "max_cases": 4, "env_id": env_id, "probe": False},
    )
    assert r_ep.status_code == 202, r_ep.text
    job_ep = await _poll_job_terminal(client, r_ep.json()["id"])
    assert job_ep["status"] == "completed"
    assert job_ep["current_stage"] == "done"
    assert 1 <= job_ep["result_summary"]["total_cases"] <= 4
    saved_ep_ids = job_ep["result_summary"]["saved_case_ids"]
    assert len(saved_ep_ids) == job_ep["result_summary"]["total_cases"]

    # 2) save=False 预览任务保留 preview_specs
    r_prev = await client.post(
        f"/api/v1/endpoints/{ep_ids[1]}/generate-cases/async",
        json={"coverage_level": "fast", "save": False, "probe": False},
    )
    assert r_prev.status_code == 202
    job_prev = await _poll_job_terminal(client, r_prev.json()["id"])
    assert job_prev["status"] == "completed"
    assert job_prev["result_summary"]["saved_case_ids"] == []
    assert len(job_prev["result_summary"]["preview_specs"]) >= 1

    # 3) 多接口串联流异步任务
    r_flow = await client.post(
        f"/api/v1/projects/{pid}/generate-flow/async",
        json={
            "endpoint_ids": [ep_ids[3], ep_ids[0]],
            "flow_mode": "functional",
            "auto_order": True,
            "save": True,
            "create_suite": True,
            "probe": False,
        },
    )
    assert r_flow.status_code == 202, r_flow.text
    job_flow = await _poll_job_terminal(client, r_flow.json()["id"])
    assert job_flow["status"] == "completed"
    assert job_flow["result_summary"]["suite_id"] is not None

    # 4) 批量异步生成（故意传入 concurrency=8 测试服务端封顶至 2，同时验证 case_code 零冲突）
    r_batch = await client.post(
        f"/api/v1/projects/{pid}/ai-jobs/batch-generate",
        json={
            "endpoint_ids": ep_ids,
            "coverage_level": "fast",
            "max_cases": 3,
            "concurrency": 8,
            "save": True,
            "create_suite": True,
            "probe": False,
        },
    )
    assert r_batch.status_code == 202, r_batch.text
    assert r_batch.json()["request_payload"]["concurrency"] == 2
    job_batch = await _poll_job_terminal(client, r_batch.json()["id"])
    assert job_batch["status"] == "completed"
    assert job_batch["progress_completed"] == 4
    assert job_batch["progress_total"] == 4
    assert len(job_batch["result_summary"]["items"]) == 4
    assert job_batch["result_summary"]["suite_id"] is not None

    # 校验同项目全部落库用例均为 draft 且 case_code 严格唯一
    with factory() as db:
        all_cases = list(db.scalars(select(TestCase).where(TestCase.project_id == pid)).all())
        codes = [c.case_code for c in all_cases]
        assert len(codes) == len(set(codes))
        assert all(c.review_status == "draft" for c in all_cases)
        suite = db.get(TestSuite, job_batch["result_summary"]["suite_id"])
        assert suite is not None and len(suite.case_ids) > 0

    # 列表查询支持筛选与 X-Total-Count
    list_resp = await client.get(
        f"/api/v1/projects/{pid}/ai-jobs",
        params={"job_type": "batch_endpoints"},
    )
    assert list_resp.status_code == 200
    assert int(list_resp.headers["X-Total-Count"]) == 1
    assert len(list_resp.json()) == 1


# ---------------------------------------------------------------------------
# 3. 批量部分失败隔离（partial_completed）与单项目活跃上限 429
# ---------------------------------------------------------------------------


async def test_batch_partial_failure_isolation_and_active_limit(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证批量生成中单接口失败不中断其余接口（终态 partial_completed）与活跃任务上限。"""
    settings, factory, _tmp = isolated_env
    pid, ep_ids, _env_id = _seed_project_with_endpoints(factory, ep_count=4)

    from api_pilot.core.mock_llm import generate_mock_completion

    def _flaky_mock(
        messages: list[dict[str, str]],
        resolved: ResolvedLLMConfig,
        mock_context: dict[str, Any] | None,
    ) -> str:
        if mock_context and mock_context.get("task") == "generate_cases":
            ep_info = mock_context.get("endpoint") or {}
            if ep_info.get("id") == ep_ids[1]:
                raise RuntimeError("Simulated single endpoint generation failure")
        return generate_mock_completion(messages, resolved, mock_context=mock_context)

    app.dependency_overrides[get_llm_client] = lambda: LLMClient(
        settings=settings,
        mock_handler=_flaky_mock,
    )

    r_batch = await client.post(
        f"/api/v1/projects/{pid}/ai-jobs/batch-generate",
        json={
            "endpoint_ids": ep_ids,
            "coverage_level": "fast",
            "probe": False,
        },
    )
    assert r_batch.status_code == 202
    job = await _poll_job_terminal(client, r_batch.json()["id"])
    assert job["status"] == "partial_completed"
    assert job["progress_completed"] == 4
    items = job["result_summary"]["items"]
    assert sum(1 for i in items if i["status"] == "completed") == 3
    assert sum(1 for i in items if i["status"] == "failed") == 1
    assert any(
        i["endpoint_id"] == ep_ids[1] and "Simulated" in (i["error_msg"] or "")
        for i in items
    )

    # 验证单项目活跃任务数上限 429（预填 10 个 pending 状态记录）
    with factory() as db:
        for i in range(settings.ai_project_max_active_jobs):
            db.add(
                AiGenerationJob(
                    project_id=pid,
                    job_type="endpoint",
                    title=f"Active #{i}",
                    status="pending",
                )
            )
        db.commit()

    r_limit = await client.post(
        f"/api/v1/endpoints/{ep_ids[0]}/generate-cases/async",
        json={"coverage_level": "fast", "probe": False},
    )
    assert r_limit.status_code == 429


# ---------------------------------------------------------------------------
# 4. 即时取消（pending + 阻塞中的 running）与配额预占回滚
# ---------------------------------------------------------------------------


async def test_instant_cancel_and_quota_rollback(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证慢速 LLM 运行中发起 /cancel 能在 < 1.5s 内中断释放槽位，并清理 pending 配额记录。"""
    settings, factory, tmp_path = isolated_env
    pid, ep_ids, _env_id = _seed_project_with_endpoints(factory, ep_count=2)

    # 1) worker 模式下提交 pending 任务 -> 直接 cancel
    worker_settings = _make_settings(tmp_path, run_dispatch_mode="worker")
    app.dependency_overrides[get_settings] = lambda: worker_settings
    r_pend = await client.post(
        f"/api/v1/endpoints/{ep_ids[0]}/generate-cases/async",
        json={"coverage_level": "fast", "probe": False},
    )
    assert r_pend.status_code == 202
    jid_pend = r_pend.json()["id"]
    r_cancel_pend = await client.post(f"/api/v1/ai-jobs/{jid_pend}/cancel")
    assert r_cancel_pend.status_code == 200
    assert r_cancel_pend.json()["status"] == "cancelled"

    # 重复取消终态返回 400
    r_cancel_again = await client.post(f"/api/v1/ai-jobs/{jid_pend}/cancel")
    assert r_cancel_again.status_code == 400

    # 2) embedded 模式下开启每日配额 + 慢速阻塞 transport -> /cancel 秒级掐断且无悬空 pending 配额
    quota_settings = _make_settings(
        tmp_path,
        run_dispatch_mode="embedded",
        llm_daily_token_quota=5000,
    )
    started_event = asyncio.Event()

    async def _slow_transport(_msgs: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        started_event.set()
        await asyncio.sleep(30.0)
        return '{"cases": []}'

    app.dependency_overrides[get_settings] = lambda: quota_settings
    app.dependency_overrides[get_llm_client] = lambda: LLMClient(
        settings=quota_settings,
        transport=_slow_transport,
    )

    r_run = await client.post(
        f"/api/v1/endpoints/{ep_ids[0]}/generate-cases/async",
        json={"coverage_level": "fast", "probe": False},
    )
    assert r_run.status_code == 202
    jid_run = r_run.json()["id"]

    await asyncio.wait_for(started_event.wait(), timeout=3.0)
    t0 = asyncio.get_running_loop().time()
    r_cancel_run = await client.post(f"/api/v1/ai-jobs/{jid_run}/cancel")
    assert r_cancel_run.status_code == 200
    final = await _poll_job_terminal(client, jid_run, timeout_s=2.0)
    elapsed = asyncio.get_running_loop().time() - t0
    assert final["status"] == "cancelled"
    assert elapsed < 1.5

    # 验证 llm_usage_logs 中不存在残留 status='pending' 预占行
    with factory() as db:
        logs = list(db.scalars(select(LLMUsageLog)).all())
        assert len(logs) == 1
        assert logs[0].status == "cancelled"
        assert logs[0].total_tokens == 0


# ---------------------------------------------------------------------------
# 5. Worker 分布式抢占、租约回收与集群重启不误杀
# ---------------------------------------------------------------------------


async def test_worker_claim_lease_reap_and_restart_isolation(
    tmp_path: Path,
) -> None:
    """验证 Worker 抢占、租约超时回收（含已取消优先归为 cancelled）及 worker 模式启动不误杀。"""
    worker_settings = _make_settings(tmp_path, run_dispatch_mode="worker")
    engine = create_db_engine(worker_settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        pid, ep_ids, _env_id = _seed_project_with_endpoints(factory, ep_count=2)
        with factory() as db:
            j1 = AiGenerationJob(
                project_id=pid,
                job_type="endpoint",
                title="Worker Job 1",
                status="pending",
                request_payload={
                    "endpoint_id": ep_ids[0],
                    "coverage_level": "fast",
                    "probe": False,
                },
            )
            now = utc_now()
            expired_dt = _db_time(db, now - timedelta(minutes=5))
            j_zombie = AiGenerationJob(
                project_id=pid,
                job_type="endpoint",
                title="Zombie Job",
                status="running",
                worker_id="dead-worker",
                lease_expires_at=expired_dt,
            )
            j_zombie_cancelled = AiGenerationJob(
                project_id=pid,
                job_type="endpoint",
                title="Zombie Cancelled Job",
                status="running",
                worker_id="dead-worker",
                lease_expires_at=expired_dt,
                cancel_requested_at=_db_time(db, now - timedelta(minutes=2)),
            )
            db.add_all([j1, j_zombie, j_zombie_cancelled])
            db.commit()
            db.refresh(j1)
            db.refresh(j_zombie)
            db.refresh(j_zombie_cancelled)
            j1_id, z1_id, z2_id = j1.id, j_zombie.id, j_zombie_cancelled.id

        # worker 模式下 API 启动恢复不得误杀 pending/running 任务
        assert recover_interrupted_ai_jobs(factory, settings=worker_settings) == 0

        # 抢占并发安全性
        claimed = claim_next_pending_ai_job(factory, worker_id="w-1", lease_seconds=60)
        assert claimed == j1_id
        assert claim_next_pending_ai_job(factory, worker_id="w-2", lease_seconds=60) is None

        await execute_ai_generation_job(
            factory,
            j1_id,
            worker_id="w-1",
            settings=worker_settings,
            llm_client=LLMClient(settings=worker_settings),
        )
        with factory() as db:
            done_j1 = db.get(AiGenerationJob, j1_id)
            assert done_j1 is not None and done_j1.status == "completed"

        # 租约回收
        reaped = await reap_expired_ai_job_leases(factory, settings=worker_settings)
        assert reaped == 2
        with factory() as db:
            z1 = db.get(AiGenerationJob, z1_id)
            z2 = db.get(AiGenerationJob, z2_id)
            assert z1 is not None and z1.status == "interrupted"
            assert z2 is not None and z2.status == "cancelled"

        # embedded 模式下启动恢复清理残留 running
        with factory() as db:
            db.add(
                AiGenerationJob(
                    project_id=pid,
                    job_type="endpoint",
                    title="Embedded Leftover",
                    status="running",
                )
            )
            db.commit()
        emb_settings = _make_settings(tmp_path, run_dispatch_mode="embedded")
        assert recover_interrupted_ai_jobs(factory, settings=emb_settings) == 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 6. RBAC 权限隔离、跨项目越权防护与密钥零泄露
# ---------------------------------------------------------------------------


async def test_ai_jobs_rbac_isolation_and_secret_safety(
    tmp_path: Path,
) -> None:
    """验证非成员 404/403、viewer 403、跨项目 env/endpoint 404 及响应零密钥泄露。"""
    reset_coordinator()
    reset_coordinator()
    settings = _make_settings(tmp_path, auth_enabled=True)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    with factory() as db:
        ensure_initial_admin(db, settings=settings)
        u_viewer = User(username="v_user", email="v@x.com", password_hash=hash_password("Pass123!"))
        u_maint = User(username="m_user", email="m@x.com", password_hash=hash_password("Pass123!"))
        u_out = User(username="out_user", email="o@x.com", password_hash=hash_password("Pass123!"))
        db.add_all([u_viewer, u_maint, u_out])
        db.commit()
        for u in (u_viewer, u_maint, u_out):
            db.refresh(u)

        pid_a, ep_ids_a, env_a = _seed_project_with_endpoints(factory, ep_count=1)
        pid_b, ep_ids_b, env_b = _seed_project_with_endpoints(factory, ep_count=1)

        db.add_all(
            [
                ProjectMember(project_id=pid_a, user_id=u_viewer.id, role="viewer"),
                ProjectMember(project_id=pid_a, user_id=u_maint.id, role="maintainer"),
            ]
        )
        db.commit()

    def _override_db() -> Iterator[Session]:
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_llm_client] = lambda: LLMClient(settings=settings)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            async def _tok(u: str, p: str) -> dict[str, str]:
                r = await ac.post("/api/v1/auth/login", json={"username": u, "password": p})
                assert r.status_code == 200
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            h_viewer = await _tok("v_user", "Pass123!")
            h_maint = await _tok("m_user", "Pass123!")
            h_out = await _tok("out_user", "Pass123!")

            # 未授权 401
            assert (await ac.get(f"/api/v1/projects/{pid_a}/ai-jobs")).status_code == 401

            # viewer 无权提交
            assert (
                await ac.post(
                    f"/api/v1/endpoints/{ep_ids_a[0]}/generate-cases/async",
                    headers=h_viewer,
                    json={"coverage_level": "fast", "probe": False},
                )
            ).status_code == 403

            # maintainer 跨项目 env_id / endpoint_id 返回 404
            assert (
                await ac.post(
                    f"/api/v1/endpoints/{ep_ids_a[0]}/generate-cases/async",
                    headers=h_maint,
                    json={"coverage_level": "fast", "env_id": env_b, "probe": False},
                )
            ).status_code == 404
            assert (
                await ac.post(
                    f"/api/v1/projects/{pid_a}/ai-jobs/batch-generate",
                    headers=h_maint,
                    json={"endpoint_ids": [ep_ids_b[0]], "probe": False},
                )
            ).status_code == 404

            # maintainer 正常提交
            sub = await ac.post(
                f"/api/v1/endpoints/{ep_ids_a[0]}/generate-cases/async",
                headers=h_maint,
                json={"coverage_level": "fast", "env_id": env_a, "probe": False},
            )
            assert sub.status_code == 202
            jid = sub.json()["id"]
            assert "super-secret-value-xyz" not in sub.text

            # 非成员查询详情 / 取消均返回 404，列表返回 403
            assert (await ac.get(f"/api/v1/ai-jobs/{jid}", headers=h_out)).status_code == 404
            assert (
                await ac.post(f"/api/v1/ai-jobs/{jid}/cancel", headers=h_out)
            ).status_code == 404
            assert (
                await ac.get(f"/api/v1/projects/{pid_a}/ai-jobs", headers=h_out)
            ).status_code == 403

            # viewer 可以查看列表与详情，但取消返回 403
            assert (await ac.get(f"/api/v1/ai-jobs/{jid}", headers=h_viewer)).status_code == 200
            assert (
                await ac.get(f"/api/v1/projects/{pid_a}/ai-jobs", headers=h_viewer)
            ).status_code == 200
            assert (
                await ac.post(f"/api/v1/ai-jobs/{jid}/cancel", headers=h_viewer)
            ).status_code == 403

            await _poll_job_terminal(ac, jid, headers=h_viewer)
    finally:
        app.dependency_overrides.clear()
        reset_coordinator()
        reset_coordinator()
        engine.dispose()


# ---------------------------------------------------------------------------
# 7. fast 控量裁剪与串联流断链保护
# ---------------------------------------------------------------------------


async def test_fast_mode_budget_and_flow_dependency_preserving_trim(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证 fast 档位控量、max_cases 硬上限裁剪以及串联流裁剪不破坏 extract 依赖链。"""
    settings, factory, _tmp = isolated_env
    _pid, ep_ids, _env_id = _seed_project_with_endpoints(factory, ep_count=1)

    with factory() as db:
        ep = db.get(ApiEndpoint, ep_ids[0])
        assert ep is not None
        res = await generate_test_cases_for_endpoint(
            db,
            ep,
            coverage_level="fast",
            max_cases=3,
            probe=False,
            save=False,
            settings=settings,
            llm_client=LLMClient(settings=settings),
        )
        assert len(res.specs) == 3

    # 验证串联流裁剪：保留 setup + 被下游引用的 extract 步骤 + 正向步骤，仅裁去无依赖探测
    def _mk_spec(
        code: str,
        case_type: str,
        *,
        phase: str = "main",
        extract_var: str | None = None,
        use_var: str | None = None,
    ) -> TestCaseSpec:
        return TestCaseSpec(
            case_code=code,
            module="orders",
            name=code,
            case_type=case_type,  # type: ignore[arg-type]
            priority="P0" if case_type == "positive" else "P2",
            phase=phase,  # type: ignore[arg-type]
            request=RequestSpec(
                method="POST",
                path="/orders",
                headers={"Authorization": f"Bearer {{{{{use_var}}}}}"} if use_var else {},
            ),
            extract=[ExtractRule(var_name=extract_var, jsonpath="$.id")] if extract_var else [],
            assertions=[AssertionRule(type="status_code", expected=200)],
        )

    flow_specs = [
        _mk_spec("TC_SETUP", "negative", phase="setup"),
        _mk_spec("TC_LOGIN", "positive", extract_var="auth_token"),
        _mk_spec("TC_ORDER", "positive", use_var="auth_token"),
        _mk_spec("TC_PROBE_1", "negative"),
        _mk_spec("TC_PROBE_2", "boundary"),
    ]
    trimmed = enforce_flow_case_budget(flow_specs, 3)
    trimmed_codes = [s.case_code for s in trimmed]
    assert trimmed_codes == ["TC_SETUP", "TC_LOGIN", "TC_ORDER"]


# ---------------------------------------------------------------------------
# 8. 模型级参数透传、null 清空重置与 reasoning_effort 自动降级
# ---------------------------------------------------------------------------


async def test_llm_config_tuning_null_reset_and_reasoning_downgrade(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证 LLMConfig 4 个调优列 CRUD/null 重置，及上游 400 拒绝 reasoning_effort 时降级重试。"""
    _settings, factory, _tmp = isolated_env

    create_resp = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "ReasoningModel",
            "provider": "openai",
            "base_url": "http://127.0.0.1:18082/v1",
            "api_key": "sk-tuning-test-1234",
            "model": "o3-mini",
            "is_default": True,
            "timeout_seconds": 120,
            "reasoning_effort": "medium",
            "max_tokens": 4096,
            "temperature": 0.4,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    assert created["timeout_seconds"] == 120
    assert created["reasoning_effort"] == "medium"
    assert created["max_tokens"] == 4096
    assert created["temperature"] == 0.4
    cid = created["id"]

    # 模拟 AsyncOpenAI 调用捕获透传参数并在带 reasoning_effort 时首轮抛 400
    seen_calls: list[dict[str, Any]] = []

    class _FakeCompletions:
        async def create(self, **kwargs: Any) -> Any:
            seen_calls.append(dict(kwargs))
            if "reasoning_effort" in kwargs:
                req = httpx.Request("POST", "http://127.0.0.1:18082/v1/chat/completions")
                resp = httpx.Response(
                    400,
                    request=req,
                    json={"error": "unsupported reasoning_effort"},
                )
                raise BadRequestError(
                    "Unsupported parameter: reasoning_effort",
                    response=resp,
                    body={"error": "unsupported"},
                )
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    class _FakeAsyncClient:
        def __init__(self) -> None:
            self.chat = SimpleNamespace(completions=_FakeCompletions())

    oa_settings = _make_settings(
        isolated_env[2],
        llm_mode="openai_compatible",
        llm_max_retries=0,
    )
    oa_client = LLMClient(
        settings=oa_settings,
        client_factory=lambda _cfg: _FakeAsyncClient(),
    )
    with factory() as db:
        result = await oa_client.chat_completion(
            db,
            [{"role": "user", "content": "hi"}],
            llm_config_id=cid,
        )
        assert result.content == '{"ok": true}'
        assert result.config.timeout_seconds == 120

    assert len(seen_calls) == 2
    assert seen_calls[0]["reasoning_effort"] == "medium"
    assert seen_calls[0]["max_tokens"] == 4096
    assert seen_calls[0]["temperature"] == 0.4
    assert "reasoning_effort" not in seen_calls[1]

    # 显式传 null 重置为 None
    upd_resp = await client.put(
        f"/api/v1/llm-configs/{cid}",
        json={
            "timeout_seconds": None,
            "reasoning_effort": None,
            "max_tokens": None,
            "temperature": None,
        },
    )
    assert upd_resp.status_code == 200
    upd_data = upd_resp.json()
    assert upd_data["timeout_seconds"] is None
    assert upd_data["reasoning_effort"] is None
    assert upd_data["max_tokens"] is None
    assert upd_data["temperature"] is None

    # 确认没有在工作区产生任何残留文件（简单查询 table）
    with factory() as db:
        assert db.execute(text("SELECT COUNT(*) FROM llm_configs")).scalar() == 1
