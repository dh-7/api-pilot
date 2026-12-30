"""R1-WP12b 回归测试：持久化锁 fail-closed/续期、批量防孤儿、提交锁与预览幂等入库。"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.redis_coord import (
    CoordinatorUnavailableError,
    InMemoryCoordinator,
    reset_coordinator,
)
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    AuditLog,
    CaseResult,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    GenerateCasesRequest,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_jobs import (
    executors as executors_mod,
    locks as locks_mod,
    submitters as submitters_mod,
)
from api_pilot.services.ai_jobs.exceptions import (
    AiJobActiveLimitError,
    AiJobConflictError,
)
from api_pilot.services.ai_jobs.executors import (
    _JobExecutionContext,
    _run_batch_endpoints_job,
    _run_batch_one,
)
from api_pilot.services.ai_jobs.locks import (
    ProjectPersistLockError,
    _ActiveAiJobHandle,
    _DistributedProjectPersistLock,
)
from api_pilot.services.ai_jobs.submitters import (
    submit_diagnose_run_job,
    submit_endpoint_generation_job,
)


def _make_preview_spec(
    case_code: str,
    *,
    method: str = "GET",
    path: str = "/api/items",
    expected: int = 200,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="preview",
        name=f"预览用例 {case_code}",
        case_type="positive",
        priority="P1",
        preconditions=["服务可用"],
        steps=["发送请求"],
        expected_result=f"返回 {expected}",
        request=RequestSpec(method=method, path=path),
        assertions=[AssertionRule(type="status_code", target="", expected=expected)],
    )


def _make_exec_ctx(tmp_path: Path, *, payload: dict[str, Any]) -> _JobExecutionContext:
    class _FakeSessionCM:
        def __enter__(self) -> SimpleNamespace:
            return SimpleNamespace()

        def __exit__(self, *_exc: object) -> bool:
            return False

    async def _on_stage(_stage: str, _message: str) -> None:
        return None

    return _JobExecutionContext(
        session_factory=lambda: _FakeSessionCM(),
        job_id=9001,
        worker_id="test-worker",
        project_id=1,
        payload=payload,
        settings=Settings(llm_mode="mock"),
        llm_client=SimpleNamespace(),
        cases_dir=tmp_path,
        handle=_ActiveAiJobHandle(job_id=9001),
        persist_lock=nullcontext(),
        on_stage=_on_stage,
        is_cancelled=lambda: False,
    )


@pytest.fixture
def isolated_env(
    tmp_path: Path,
) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    settings = make_test_settings(
        tmp_path,
        "r1_ai_jobs_wp12b.db",
        {
            "allow_private_network_urls": True,
            "auth_enabled": False,
            "apipilot_secret_key": "test-r1-wp12b-key-material-0123456789abcdef",
            "rate_limit_login_per_minute": 100,
            "rate_limit_llm_per_minute": 100,
            "max_concurrent_ai_jobs": 2,
            "ai_batch_endpoint_concurrency": 2,
            "ai_batch_max_endpoints": 20,
            "ai_project_max_active_jobs": 10,
            "llm_mode": "mock",
        },
    )
    engine, factory = init_isolated_db(settings)
    with override_app_env(settings, factory):
        try:
            yield settings, factory, tmp_path
        finally:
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


# ---------------------------------------------------------------------------
# 1. FINAL-P1-47：持久化锁 fail-closed、后台续期与 flow 默认注入
# ---------------------------------------------------------------------------


async def test_p1_47_persist_lock_fails_closed_on_timeout_and_coordinator_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coord = InMemoryCoordinator()
    held_key = "ai_job:persist:project:7101"
    assert coord.acquire_lock(held_key, ttl_seconds=60) is not None
    monkeypatch.setattr(locks_mod, "get_coordinator", lambda _settings=None: coord)
    monkeypatch.setattr(locks_mod, "_PERSIST_LOCK_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(locks_mod, "_PERSIST_LOCK_RETRY_DELAY_SECONDS", 0.0)

    timeout_lock = _DistributedProjectPersistLock(7101, settings=Settings(llm_mode="mock"))
    with pytest.raises(
        ProjectPersistLockError,
        match="Timed out waiting for project persist lock",
    ):
        async with timeout_lock:
            pass
    assert not locks_mod._get_project_persist_lock(7101).locked()

    class _UnavailableCoord:
        def acquire_lock(self, *_args: Any, **_kwargs: Any) -> str | None:
            raise CoordinatorUnavailableError("redis down")

    monkeypatch.setattr(
        locks_mod, "get_coordinator", lambda _settings=None: _UnavailableCoord()
    )
    unavailable_lock = _DistributedProjectPersistLock(7102, settings=Settings(llm_mode="mock"))
    with pytest.raises(
        ProjectPersistLockError,
        match="Distributed persist lock unavailable",
    ):
        async with unavailable_lock:
            pass
    assert not locks_mod._get_project_persist_lock(7102).locked()


async def test_p1_47_persist_lock_renews_lock_during_long_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coord = InMemoryCoordinator()
    renew_calls: list[tuple[str, str, int]] = []
    orig_renew = coord.renew_lock

    def _tracking_renew(lock_key: str, token: str, *, ttl_seconds: int = 30) -> bool:
        renew_calls.append((lock_key, token, ttl_seconds))
        return orig_renew(lock_key, token, ttl_seconds=ttl_seconds)

    monkeypatch.setattr(coord, "renew_lock", _tracking_renew)
    monkeypatch.setattr(locks_mod, "get_coordinator", lambda _settings=None: coord)
    monkeypatch.setattr(locks_mod, "_PERSIST_LOCK_RENEW_INTERVAL_SECONDS", 0.02)
    settings = Settings(llm_mode="mock")
    async with _DistributedProjectPersistLock(7201, settings=settings):
        await asyncio.sleep(0.12)
    assert renew_calls
    assert all(ttl == 60 for _key, _token, ttl in renew_calls)
    assert renew_calls[0][0] == "ai_job:persist:project:7201"
    assert "ai_job:persist:project:7201" not in coord._locks


async def test_p1_47_flow_auto_injects_distributed_persist_lock(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proj = Project(name="FlowLockProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/flow-lock",
        response_schema={"status_code": "200"},
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)

    events: list[tuple[str, int]] = []
    lock_kwargs: dict[str, Any] = {}

    class _SpyPersistLock:
        def __init__(self, project_id: int, settings: Settings | None = None) -> None:
            lock_kwargs["project_id"] = project_id
            lock_kwargs["settings"] = settings
            self.project_id = project_id
            events.append(("init", project_id))

        async def __aenter__(self) -> None:
            events.append(("enter", self.project_id))

        async def __aexit__(self, *_exc: object) -> None:
            events.append(("exit", self.project_id))

    monkeypatch.setattr(
        "api_pilot.services.ai_jobs.locks._DistributedProjectPersistLock",
        _SpyPersistLock,
    )

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_FLOW_LOCK_001",
                        "module": "flow_lock",
                        "name": "查询接口正常返回",
                        "case_type": "positive",
                        "priority": "P1",
                        "preconditions": ["服务正常"],
                        "steps": ["发送 GET /api/flow-lock"],
                        "expected_result": "返回 200",
                        "request": {"method": "GET", "path": "/api/flow-lock"},
                        "extract": [],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200}
                        ],
                    }
                ]
            },
            ensure_ascii=False,
        )

    settings = Settings(llm_mode="mock")
    result = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [ep],
        probe=False,
        save=True,
        create_suite=False,
        persist_lock=None,
        cases_dir=tmp_path / "cases",
        llm_client=LLMClient(transport=_transport),
        settings=settings,
    )
    assert result.saved is True
    assert lock_kwargs["project_id"] == proj.id
    assert lock_kwargs["settings"] is settings
    assert events == [("init", proj.id), ("enter", proj.id), ("exit", proj.id)]


# ---------------------------------------------------------------------------
# 2. FINAL-P1-48：批量任务进度刷新容错与异常时取消等待兄弟任务
# ---------------------------------------------------------------------------


async def test_p1_48_flush_progress_exception_does_not_fail_batch_item(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_generate(*_args: Any, **_kwargs: Any) -> SimpleNamespace:
        return SimpleNamespace(
            saved=True,
            saved_cases=[SimpleNamespace(id=101)],
            specs=[],
            dropped_cases=[],
            quality_warnings=[],
            probe_observations=[],
            llm_mode="mock",
            llm_provider="mock",
            llm_model="mock",
        )

    def _flush_boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("simulated progress db failure")

    monkeypatch.setattr(executors_mod, "generate_test_cases_for_endpoint", _fake_generate)
    monkeypatch.setattr(executors_mod, "_flush_batch_progress", _flush_boom)

    ctx = _make_exec_ctx(tmp_path, payload={"save": True})
    ep_obj = SimpleNamespace(id=5, method="GET", path="/ping")
    ctx.batch_item_slots = [None]
    meta_info: dict[str, str | None] = {
        "llm_mode": None,
        "llm_provider": None,
        "llm_model": None,
    }
    await _run_batch_one(
        ctx,
        0,
        ep_obj,
        indexed_eps=[(0, ep_obj)],
        batch_sem=asyncio.Semaphore(1),
        item_lock=asyncio.Lock(),
        meta_info=meta_info,
    )
    assert ctx.batch_item_slots[0] is not None
    assert ctx.batch_item_slots[0]["status"] == "completed"
    assert ctx.batch_item_slots[0]["saved_case_ids"] == [101]
    assert meta_info["llm_mode"] == "mock"


async def test_p1_48_batch_failure_cancels_and_awaits_siblings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    endpoints = [
        SimpleNamespace(id=1, method="GET", path="/e1"),
        SimpleNamespace(id=2, method="GET", path="/e2"),
        SimpleNamespace(id=3, method="GET", path="/e3"),
    ]
    monkeypatch.setattr(
        executors_mod,
        "_load_project_endpoints_ordered",
        lambda *_args, **_kwargs: endpoints,
    )
    started: set[int] = set()
    cancelled: set[int] = set()
    cleaned: list[int] = []

    async def _fake_batch_one(
        _ctx: Any,
        idx: int,
        _ep_obj: Any,
        **_kwargs: Any,
    ) -> None:
        if idx == 0:
            while len(started) < 2:
                await asyncio.sleep(0.005)
            raise RuntimeError("batch sibling boom")
        started.add(idx)
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.add(idx)
            await asyncio.sleep(0.02)
            cleaned.append(idx)
            raise

    monkeypatch.setattr(executors_mod, "_run_batch_one", _fake_batch_one)
    ctx = _make_exec_ctx(
        tmp_path,
        payload={"endpoint_ids": [1, 2, 3], "save": False},
    )
    with pytest.raises(RuntimeError, match="batch sibling boom"):
        await _run_batch_endpoints_job(ctx)
    assert cancelled == {1, 2}
    assert sorted(cleaned) == [1, 2]


# ---------------------------------------------------------------------------
# 3. FINAL-P1-50：项目级提交锁串行化活跃上限与 diagnose_run 去重
# ---------------------------------------------------------------------------


def test_p1_50_submit_lock_unavailable_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _UnavailableCoord:
        def acquire_lock(self, *_args: Any, **_kwargs: Any) -> str | None:
            raise CoordinatorUnavailableError("redis down")

    monkeypatch.setattr(
        submitters_mod, "get_coordinator", lambda _settings=None: _UnavailableCoord()
    )
    with pytest.raises(AiJobConflictError, match="unavailable"):
        with submitters_mod._project_submit_lock(9100, Settings(llm_mode="mock")):
            pass


def test_p1_50_endpoint_submit_serializes_active_limit_under_project_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = make_test_settings(
        tmp_path,
        "p1_50_active.db",
        {"llm_mode": "mock", "ai_project_max_active_jobs": 1},
    )
    engine, factory = init_isolated_db(settings)
    with factory() as db:
        proj = Project(name="ActiveLimitProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/api/limit",
            response_schema={"status_code": "200"},
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)
        project_id = int(proj.id)
        endpoint_id = int(ep.id)

    coord = InMemoryCoordinator()
    keys: list[str] = []
    guard = threading.Lock()
    orig_acquire = coord.acquire_lock

    def _tracking_acquire(
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        with guard:
            keys.append(lock_key)
        return orig_acquire(lock_key, ttl_seconds=ttl_seconds, raise_on_error=raise_on_error)

    monkeypatch.setattr(coord, "acquire_lock", _tracking_acquire)
    monkeypatch.setattr(submitters_mod, "get_coordinator", lambda _settings=None: coord)
    barrier = threading.Barrier(2)

    def _worker(_idx: int) -> str:
        barrier.wait(timeout=5)
        with factory() as db:
            ep = db.get(ApiEndpoint, endpoint_id)
            assert ep is not None
            try:
                job = submit_endpoint_generation_job(
                    db,
                    ep,
                    GenerateCasesRequest(save=False),
                    settings=settings,
                    auto_schedule=False,
                )
                return f"ok:{job.id}"
            except AiJobActiveLimitError:
                return "active_limit"

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_worker, [0, 1]))
        with factory() as db:
            jobs = list(
                db.scalars(
                    select(AiGenerationJob).where(
                        AiGenerationJob.project_id == project_id,
                        AiGenerationJob.status == "pending",
                    )
                ).all()
            )
            assert len(jobs) == 1
    finally:
        engine.dispose()
    assert sum(1 for item in results if item.startswith("ok:")) == 1
    assert results.count("active_limit") == 1
    assert f"ai_job:submit:project:{project_id}" in keys


def test_p1_50_diagnose_run_submit_dedups_under_project_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = make_test_settings(
        tmp_path,
        "p1_50_diagnose.db",
        {"llm_mode": "mock", "ai_project_max_active_jobs": 5},
    )
    engine, factory = init_isolated_db(settings)
    with factory() as db:
        proj = Project(name="DiagnoseDedupProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        suite = TestSuite(project_id=proj.id, name="RunSuite", case_ids=[])
        db.add(suite)
        db.commit()
        db.refresh(suite)
        run = TestRun(suite_id=suite.id, status="completed", total=1, failed=1)
        db.add(run)
        db.commit()
        db.refresh(run)
        cr = CaseResult(
            run_id=run.id,
            case_name="Failed case",
            status="failed",
            error_msg="assertion failed",
        )
        db.add(cr)
        db.commit()
        db.refresh(cr)
        project_id = int(proj.id)
        run_id = int(run.id)

    coord = InMemoryCoordinator()
    keys: list[str] = []
    guard = threading.Lock()
    orig_acquire = coord.acquire_lock

    def _tracking_acquire(
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        with guard:
            keys.append(lock_key)
        return orig_acquire(lock_key, ttl_seconds=ttl_seconds, raise_on_error=raise_on_error)

    monkeypatch.setattr(coord, "acquire_lock", _tracking_acquire)
    monkeypatch.setattr(submitters_mod, "get_coordinator", lambda _settings=None: coord)
    barrier = threading.Barrier(2)

    def _worker(_idx: int) -> str:
        barrier.wait(timeout=5)
        with factory() as db:
            try:
                job = submit_diagnose_run_job(
                    db,
                    run_id=run_id,
                    project_id=project_id,
                    settings=settings,
                    auto_schedule=False,
                )
                return f"ok:{job.id}"
            except AiJobConflictError:
                return "conflict"

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_worker, [0, 1]))
        with factory() as db:
            jobs = list(
                db.scalars(
                    select(AiGenerationJob).where(
                        AiGenerationJob.project_id == project_id,
                        AiGenerationJob.job_type == "diagnose_run",
                    )
                ).all()
            )
            assert len(jobs) == 1
    finally:
        engine.dispose()
    assert sum(1 for item in results if item.startswith("ok:")) == 1
    assert results.count("conflict") == 1
    assert keys.count(f"ai_job:submit:project:{project_id}") >= 2


# ---------------------------------------------------------------------------
# 4. FINAL-P1-85：save-preview 幂等原子入库契约
# ---------------------------------------------------------------------------


async def test_p1_85_save_preview_is_atomic_and_idempotent(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
) -> None:
    _settings, factory, _tmp = isolated_env
    specs = [
        _make_preview_spec("TC_PREV_001"),
        _make_preview_spec(
            "TC_PREV_002",
            method="DELETE",
            path="/api/admin/users/1",
        ),
    ]
    with factory() as db:
        proj = Project(name="PreviewSaveProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/api/items",
            response_schema={"status_code": "200"},
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)
        job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="Preview job",
            status="completed",
            current_stage="done",
            stage_message="生成完成",
            progress_completed=1,
            progress_total=1,
            request_payload={"endpoint_id": int(ep.id), "save": False},
            result_summary={
                "total_cases": 2,
                "saved_case_ids": [],
                "items": [],
                "preview_specs": [s.model_dump(mode="json") for s in specs],
            },
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        project_id = int(proj.id)
        job_id = int(job.id)

    first = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert first.status_code == 200, first.text
    first_data = first.json()
    assert first_data["already_saved"] is False
    assert first_data["saved_count"] == 2
    assert len(first_data["saved_case_ids"]) == 2

    second = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert second.status_code == 200, second.text
    second_data = second.json()
    assert second_data["already_saved"] is True
    assert second_data["saved_count"] == 2
    assert second_data["saved_case_ids"] == first_data["saved_case_ids"]

    detail = await client.get(f"/api/v1/ai-jobs/{job_id}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["result_summary"]["preview_saved"] is True

    with factory() as db:
        cases = list(
            db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
        )
        assert len(cases) == 2
        assert {int(case.id) for case in cases} == set(first_data["saved_case_ids"])
        assert all(case.review_status == "draft" for case in cases)
        assert all(case.is_ai_generated for case in cases)
        stored_job = db.get(AiGenerationJob, job_id)
        assert stored_job is not None
        assert stored_job.result_summary["preview_saved"] is True
        assert stored_job.result_summary["saved_case_ids"] == first_data["saved_case_ids"]
        assert stored_job.result_summary["saved_count"] == 2
        audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "ai_job.save_preview")).all()
        )
        assert len(audits) == 1


async def test_p1_85_save_preview_validation_and_404(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
) -> None:
    _settings, factory, _tmp = isolated_env
    with factory() as db:
        proj = Project(name="PreviewInvalidProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        pending_job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="Pending job",
            status="running",
            request_payload={},
            result_summary={"preview_specs": []},
        )
        completed_job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="No preview job",
            status="completed",
            request_payload={},
            result_summary={"preview_specs": []},
        )
        db.add_all([pending_job, completed_job])
        db.commit()
        db.refresh(pending_job)
        db.refresh(completed_job)
        pending_id = int(pending_job.id)
        completed_id = int(completed_job.id)

    missing = await client.post("/api/v1/ai-jobs/999999/save-preview")
    assert missing.status_code == 404
    assert missing.json()["detail"] == "Not found"

    not_completed = await client.post(f"/api/v1/ai-jobs/{pending_id}/save-preview")
    assert not_completed.status_code == 400

    no_preview = await client.post(f"/api/v1/ai-jobs/{completed_id}/save-preview")
    assert no_preview.status_code == 400
