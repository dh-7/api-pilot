"""R2-C2a 回归测试：Runner/Worker 停机收口、收割锁单飞与线程安全取消。"""

from __future__ import annotations

import asyncio
import threading
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from helpers import init_isolated_db, make_test_settings
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import get_coordinator, reset_coordinator
from api_pilot.models import CaseResult, Environment, Project, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services import runner_service, worker_service
from api_pilot.services.runner import background as bg_module
from api_pilot.services.runner.finalize import _db_time
from api_pilot.services.runner.subprocess_exec import _ActiveRunHandle
from api_pilot.services.runner_service import shutdown_active_runs
from api_pilot.services.worker_service import (
    claim_next_pending_run,
    execute_claimed_run,
    reap_expired_leases,
)


def _make_settings(tmp_path: Path, db_name: str, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "redis_url": "",
        "auth_enabled": False,
        "allow_private_network_urls": True,
        "apipilot_secret_key": "r2-c2a-unit-master-key-material-0123456789abcdef",
    }
    defaults.update(overrides)
    return make_test_settings(tmp_path, db_name, defaults)


def _seed_suite(factory: sessionmaker[Session]) -> dict[str, Any]:
    with factory() as db:
        project = Project(name="R2-C2a Project")
        db.add(project)
        db.flush()
        env = Environment(
            project_id=project.id,
            name="local",
            base_url="http://127.0.0.1:9",
        )
        db.add(env)
        db.flush()
        case = TestCase(
            project_id=project.id,
            case_code="TC_R2C2A_1",
            name="Case A",
            case_type="positive",
            request_data={"method": "GET", "path": "/health"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add(case)
        db.flush()
        suite = TestSuite(
            project_id=project.id,
            name="R2-C2a Suite",
            case_ids=[case.id],
        )
        db.add(suite)
        db.commit()
        return {
            "project_id": project.id,
            "env_id": env.id,
            "suite_id": suite.id,
            "case_id": case.id,
            "case_name": case.name,
        }


def _planned_from_seed(seeded: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "case_id": seeded["case_id"],
            "case_name": seeded["case_name"],
            "coverage_points": [],
            "dataset_row_index": None,
        }
    ]


class _FakeLoop:
    """记录跨线程投递的回调，用于验证跨线程取消不会直接操作 Task。"""

    def __init__(self) -> None:
        self.scheduled: list[tuple[Any, tuple[Any, ...]]] = []
        self.closed = False

    def is_closed(self) -> bool:
        return self.closed

    def call_soon_threadsafe(self, callback: Any, *args: Any) -> None:
        self.scheduled.append((callback, args))

    def run_scheduled(self) -> None:
        while self.scheduled:
            callback, args = self.scheduled.pop(0)
            callback(*args)


class _FakeTask:
    """记录 cancel() 调用线程，验证仅在事件循环线程真正取消任务。"""

    def __init__(self) -> None:
        self.done_flag = False
        self.cancel_threads: list[threading.Thread] = []

    def done(self) -> bool:
        return self.done_flag

    def cancel(self) -> bool:
        self.cancel_threads.append(threading.current_thread())
        self.done_flag = True
        return True


@pytest.mark.asyncio
async def test_p2_060_shutdown_finalizes_queued_pending_run(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "p2_060.db", run_dispatch_mode="embedded")
    engine, factory = init_isolated_db(settings)
    rid: int | None = None
    task: asyncio.Task[None] | None = None
    sem: asyncio.Semaphore | None = None
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=1,
            )
            db.add(run)
            db.commit()
            rid = int(run.id)

        sem = bg_module._get_run_semaphore(1)
        await sem.acquire()
        handle = _ActiveRunHandle(run_id=rid)
        runner_service._active_runs[rid] = handle
        task = asyncio.create_task(
            bg_module._execute_run_in_background(
                run_id=rid,
                input_path=None,
                output_path=tmp_path / "p2_060_result.json",
                session_factory=factory,
                handle=handle,
                timeout_seconds=30.0,
                planned_items=_planned_from_seed(seeded),
                worker_id="embedded",
                max_concurrent_runs=1,
                use_local_semaphore=True,
                settings=settings,
            )
        )
        handle.bind_task(task)
        runner_service._background_tasks.add(task)
        task.add_done_callback(runner_service._background_tasks.discard)

        await asyncio.sleep(0.05)
        assert not task.done()
        terminated = await shutdown_active_runs(timeout_seconds=0.1)
        assert terminated >= 1
        await asyncio.wait_for(asyncio.shield(task), timeout=5.0)

        assert rid not in runner_service._active_runs
        with factory() as db:
            row = db.get(TestRun, rid)
            assert row is not None
            assert row.status == "interrupted"
            assert (row.total, row.passed, row.failed, row.skipped) == (1, 0, 0, 1)
    finally:
        if sem is not None:
            sem.release()
        if rid is not None:
            runner_service._active_runs.pop(rid, None)
        if task is not None:
            runner_service._background_tasks.discard(task)
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        reset_coordinator()
        engine.dispose()


@pytest.mark.asyncio
async def test_p2_061_background_coordinator_failure_cleans_handle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "p2_061_bg.db", run_dispatch_mode="embedded")
    engine, factory = init_isolated_db(settings)
    rid: int | None = None
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="w-bg",
                total=1,
            )
            db.add(run)
            db.commit()
            rid = int(run.id)

        handle = _ActiveRunHandle(run_id=rid)
        runner_service._active_runs[rid] = handle

        def _boom_coordinator(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("coordinator unavailable")

        monkeypatch.setattr(bg_module, "get_coordinator", _boom_coordinator)
        await bg_module._execute_run_in_background(
            run_id=rid,
            input_path=None,
            output_path=tmp_path / "p2_061_bg_result.json",
            session_factory=factory,
            handle=handle,
            timeout_seconds=10.0,
            planned_items=_planned_from_seed(seeded),
            worker_id="w-bg",
            use_local_semaphore=False,
            settings=settings,
        )

        assert rid not in runner_service._active_runs
        with factory() as db:
            row = db.get(TestRun, rid)
            assert row is not None
            assert row.status == "failed"
            assert (row.total, row.passed, row.failed, row.skipped) == (1, 0, 0, 1)
            rows = list(db.scalars(select(CaseResult).where(CaseResult.run_id == rid)).all())
            assert len(rows) == 1 and rows[0].status == "skipped"
    finally:
        if rid is not None:
            runner_service._active_runs.pop(rid, None)
        reset_coordinator()
        engine.dispose()


@pytest.mark.asyncio
async def test_p2_061_worker_startup_failure_finalizes_claimed_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "p2_061_worker.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        runs_dir = Path(settings.runs_dir)

        with factory() as db:
            run_write = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=1,
            )
            db.add(run_write)
            db.commit()
            rid_write = int(run_write.id)
        wid_write = "w-write"
        assert (
            claim_next_pending_run(factory, worker_id=wid_write, lease_seconds=30)
            == rid_write
        )
        blocked_input = runs_dir / str(rid_write) / "input.json"
        blocked_input.mkdir(parents=True, exist_ok=True)

        await execute_claimed_run(factory, rid_write, worker_id=wid_write, settings=settings)
        assert rid_write not in runner_service._active_runs
        with factory() as db:
            row_write = db.get(TestRun, rid_write)
            assert row_write is not None
            assert row_write.status == "failed"
            assert (row_write.total, row_write.passed, row_write.failed, row_write.skipped) == (
                1,
                0,
                0,
                1,
            )

        with factory() as db:
            run_bg = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=1,
            )
            db.add(run_bg)
            db.commit()
            rid_bg = int(run_bg.id)
        wid_bg = "w-bg-raise"
        assert (
            claim_next_pending_run(factory, worker_id=wid_bg, lease_seconds=30) == rid_bg
        )

        async def _boom_background(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("simulated background startup failure")

        monkeypatch.setattr(worker_service, "_execute_run_in_background", _boom_background)
        await execute_claimed_run(factory, rid_bg, worker_id=wid_bg, settings=settings)
        assert rid_bg not in runner_service._active_runs
        with factory() as db:
            row_bg = db.get(TestRun, rid_bg)
            assert row_bg is not None
            assert row_bg.status == "failed"
            assert (row_bg.total, row_bg.passed, row_bg.failed, row_bg.skipped) == (
                1,
                0,
                0,
                1,
            )
    finally:
        runner_service._active_runs.clear()
        reset_coordinator()
        engine.dispose()


@pytest.mark.asyncio
async def test_p2_062_reaper_dispatches_callbacks_after_releasing_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "p2_062.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            expired_at = _db_time(db, utc_now() - timedelta(seconds=120))
            run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="dead-worker",
                total=1,
                lease_expires_at=expired_at,
                callback_url="http://127.0.0.1:9/callback",
                callback_meta={"source": "r2-c2a"},
            )
            db.add(run)
            db.commit()
            rid = int(run.id)

        coord = get_coordinator(settings)
        events: list[str] = []
        real_release = coord.release_lock

        def _spy_release(lock_key: str, token: str) -> None:
            events.append("release_lock")
            real_release(lock_key, token)

        async def _fake_dispatch_callback(
            session_factory: Any,
            run_id: int,
            callback_url: str,
            callback_meta: dict[str, Any] | None = None,
            **_kwargs: Any,
        ) -> None:
            events.append("callback")
            assert run_id == rid
            assert callback_url == "http://127.0.0.1:9/callback"
            assert callback_meta == {"source": "r2-c2a"}

        monkeypatch.setattr(coord, "release_lock", _spy_release)
        monkeypatch.setattr(worker_service, "_dispatch_run_callback", _fake_dispatch_callback)

        reaped = await reap_expired_leases(factory, settings=settings)
        assert reaped == 1
        assert events == ["release_lock", "callback"]
        with factory() as db:
            row = db.get(TestRun, rid)
            assert row is not None
            assert row.status == "interrupted"
    finally:
        reset_coordinator()
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "flag_name"),
    (
        ("request_cancel", "cancel_requested"),
        ("request_shutdown", "shutdown_requested"),
    ),
)
async def test_p2_065_cross_thread_cancel_uses_call_soon_threadsafe(
    method_name: str,
    flag_name: str,
) -> None:
    running_loop = asyncio.get_running_loop()
    handle = _ActiveRunHandle(run_id=650)
    assert handle.loop is running_loop
    fake_loop = _FakeLoop()
    fake_task = _FakeTask()
    handle.loop = fake_loop  # type: ignore[assignment]
    handle.task = fake_task  # type: ignore[assignment]
    worker_threads: list[threading.Thread] = []

    def _invoke_from_worker() -> None:
        worker_threads.append(threading.current_thread())
        getattr(handle, method_name)()

    await asyncio.to_thread(_invoke_from_worker)
    assert getattr(handle, flag_name) is True
    assert len(fake_loop.scheduled) == 1
    assert fake_task.cancel_threads == []
    fake_loop.run_scheduled()
    assert fake_task.cancel_threads == [threading.current_thread()]
    assert fake_task.cancel_threads[0] is not worker_threads[0]
