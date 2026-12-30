"""Phase F tests (T24~T25): Cron scheduler, atomic anti-reentry, SSRF, trends & Flaky analytics."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from helpers import start_uvicorn_server
from httpx import ASGITransport
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.main import app as api_app
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    RegressionSchedule,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.services import scheduler_service
from api_pilot.services.cron_utils import CronExpressionError, next_run_time, parse_cron_expr
from api_pilot.services.scheduler_service import dispatch_due_schedules


def _create_phase_f_target() -> FastAPI:
    app = FastAPI(title="Phase F Scheduler Target")

    @app.get("/ping")
    def ping() -> dict[str, Any]:
        return {"pong": True}

    return app


@pytest.fixture
def phase_f_server() -> Iterator[str]:
    with start_uvicorn_server(_create_phase_f_target()) as base_url:
        yield base_url

@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def _override_settings() -> Settings:
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
            allow_private_network_urls=False,
        )

    api_app.dependency_overrides[get_db] = _override_db
    api_app.dependency_overrides[get_settings] = _override_settings
    try:
        transport = ASGITransport(app=api_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
    finally:
        api_app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_cron_parser_and_next_run_time_edge_cases() -> None:
    """T24 unit: pure-Python 5-field Cron syntax, steps, ranges, Sunday 7, and errors."""
    parsed = parse_cron_expr("*/15 2-4 * * 0,7")
    assert parsed.minutes == frozenset({0, 15, 30, 45})
    assert parsed.hours == frozenset({2, 3, 4})
    assert parsed.days_of_week == frozenset({0})

    base = datetime(2026, 5, 1, 10, 7, 30, tzinfo=UTC)
    nxt = next_run_time("*/15 * * * *", after=base)
    assert nxt == datetime(2026, 5, 1, 10, 15, 0, tzinfo=UTC)

    # Invalid cron expressions rejected cleanly
    for bad in ("* * *", "60 * * * *", "*/0 * * * *", "10-5 * * * *", "abc * * * *"):
        with pytest.raises(CronExpressionError):
            parse_cron_expr(bad)


async def test_scheduler_crud_ssrf_atomic_dispatch_and_analytics_trends_flaky(
    client: httpx.AsyncClient,
    phase_f_server: str,
    db_engine: Engine,
    tmp_path: Path,
) -> None:
    """T24 & T25 E2E: schedule CRUD, SSRF block, due dispatch anti-reentry, trends & flaky APIs."""
    proj = (await client.post("/api/v1/projects", json={"name": "QualityOpsProj"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": phase_f_server, "global_vars": {}},
        )
    ).json()
    tc = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_PING",
                "module": "health",
                "name": "Ping check",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
    ).json()
    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "Nightly Ping", "case_ids": [tc["id"]]},
        )
    ).json()

    # SSRF guard blocks private webhook URL when allow_private_network_urls=False
    bad_hook = await client.post(
        f"/api/v1/projects/{pid}/schedules",
        json={
            "name": "SSRF Hook",
            "suite_id": suite["id"],
            "env_id": env["id"],
            "cron_expr": "*/5 * * * *",
            "notify_webhook_url": "http://169.254.169.254/latest/meta-data/",
        },
    )
    assert bad_hook.status_code == 400

    # Invalid cron rejected with 400
    bad_cron = await client.post(
        f"/api/v1/projects/{pid}/schedules",
        json={
            "name": "Bad Cron",
            "suite_id": suite["id"],
            "env_id": env["id"],
            "cron_expr": "99 * * * *",
        },
    )
    assert bad_cron.status_code == 400

    # Create valid schedule
    sched = (
        await client.post(
            f"/api/v1/projects/{pid}/schedules",
            json={
                "name": "Every 5 Min",
                "suite_id": suite["id"],
                "env_id": env["id"],
                "cron_expr": "*/5 * * * *",
                "enabled": True,
            },
        )
    ).json()
    sid = sched["id"]
    assert sched["next_run_at"] is not None

    # Force schedule due in DB and invoke atomic dispatch twice -> second call must not double-fire
    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    past = utc_now() - timedelta(minutes=2)
    with session_factory() as db:
        s_row = db.get(RegressionSchedule, sid)
        assert s_row is not None
        s_row.next_run_at = past
        db.commit()

    run_settings = Settings(
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        llm_mode="mock",
    )
    first_ids = dispatch_due_schedules(session_factory, settings=run_settings)
    second_ids = dispatch_due_schedules(session_factory, settings=run_settings)
    assert len(first_ids) == 1
    assert second_ids == []

    # Wait for dispatched run to finish
    run_id = first_ids[0]
    detail: dict[str, Any] = {}
    for _ in range(150):
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.1)
    assert detail["status"] == "completed"
    assert detail["trigger_source"] == "schedule"
    assert detail["schedule_id"] == sid

    # Seed historical runs & CaseResults for Trends & Flaky analytics verification
    with session_factory() as db:
        now = utc_now()
        statuses_flaky = [
            ("passed", 1),
            ("failed", 1),
            ("passed", 2),
            ("failed", 1),
            ("passed", 1),
        ]
        for idx, (st, att) in enumerate(statuses_flaky):
            r = TestRun(
                suite_id=suite["id"],
                env_id=env["id"],
                status="completed",
                total=2,
                passed=2 if st == "passed" else 1,
                failed=0 if st == "passed" else 1,
                skipped=0,
                duration_ms=100 + idx * 20,
                trigger_source="manual",
                started_at=now - timedelta(hours=10 - idx),
                finished_at=now - timedelta(hours=10 - idx) + timedelta(seconds=1),
            )
            db.add(r)
            db.flush()
            db.add(
                CaseResult(
                    run_id=r.id,
                    case_id=tc["id"],
                    case_name="Flaky Payment Check",
                    status=st,
                    duration_ms=50,
                    attempts=att,
                    actual_request={},
                    actual_response={},
                    assertion_results=[],
                )
            )
            db.add(
                CaseResult(
                    run_id=r.id,
                    case_id=None,
                    case_name="Always Stable Check",
                    status="passed",
                    duration_ms=20,
                    attempts=1,
                    actual_request={},
                    actual_response={},
                    assertion_results=[],
                )
            )
        db.commit()

    # T25: Verify Trends API
    trends_resp = await client.get(f"/api/v1/projects/{pid}/analytics/trends", params={"days": 7})
    assert trends_resp.status_code == 200
    trends = trends_resp.json()
    assert trends["total_runs"] >= 6
    assert len(trends["daily"]) >= 1
    assert len(trends["recent_runs"]) >= 6
    assert 0.0 < trends["overall_pass_rate"] <= 100.0

    # T25: Verify Flaky API detects flipping & retry-recovered case above stable case
    flaky_resp = await client.get(f"/api/v1/projects/{pid}/analytics/flaky")
    assert flaky_resp.status_code == 200
    flaky = flaky_resp.json()
    assert flaky["flaky_count"] >= 1
    top_case = flaky["cases"][0]
    assert top_case["case_name"] == "Flaky Payment Check"
    assert top_case["stability"] == "flaky"
    assert top_case["transitions"] == 4
    assert top_case["retry_recovered_count"] == 1
    assert top_case["flaky_score"] > 50.0

    # Deleting project cascades schedules & runs cleanly without SQLite FK errors
    del_resp = await client.delete(f"/api/v1/projects/{pid}")
    assert del_resp.status_code == 200
    with session_factory() as db:
        assert list(db.scalars(select(RegressionSchedule)).all()) == []


def test_scheduler_concurrent_dispatch_from_two_sessions_creates_single_run(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """双 Session 绕过内存锁并发竞争，验证条件 UPDATE 原子抢占仅触发 1 次。"""
    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    runs_dir.mkdir(parents=True, exist_ok=True)
    cases_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        runs_dir=str(runs_dir),
        cases_dir=str(cases_dir),
        llm_mode="mock",
        run_dispatch_mode="worker",
    )
    fixed_now = datetime(2026, 6, 1, 10, 2, 0, tzinfo=UTC)
    old_next = fixed_now - timedelta(minutes=2)
    expected_next = datetime(2026, 6, 1, 10, 5, 0)
    with session_factory() as db:
        proj = Project(name="ConcurrentSchedulerProj")
        db.add(proj)
        db.flush()
        env = Environment(
            project_id=proj.id,
            name="local",
            base_url="http://127.0.0.1:8000",
            global_vars={},
        )
        db.add(env)
        db.flush()
        tc = TestCase(
            project_id=proj.id,
            case_code="TC_SCHED_U",
            name="Scheduler unit",
            case_type="positive",
            request_data={"method": "GET", "path": "/ping"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add(tc)
        db.flush()
        suite = TestSuite(project_id=proj.id, name="SchedSuite", case_ids=[tc.id])
        db.add(suite)
        db.flush()
        sched = RegressionSchedule(
            project_id=proj.id,
            suite_id=suite.id,
            env_id=env.id,
            name="Concurrent Schedule",
            cron_expr="*/5 * * * *",
            timezone="UTC",
            enabled=True,
            next_run_at=old_next,
        )
        db.add(sched)
        db.commit()
        sid = sched.id

    start_barrier = threading.Barrier(2)
    select_barrier = threading.Barrier(2)
    real_next_run_time = scheduler_service.next_run_time

    def _gated_next_run_time(*args: Any, **kwargs: Any) -> datetime:
        result = real_next_run_time(*args, **kwargs)
        # 等待两线程均已读到到期候选行后，再同时竞争条件 UPDATE
        select_barrier.wait(timeout=10.0)
        return result

    monkeypatch.setattr(scheduler_service, "next_run_time", _gated_next_run_time)

    def _worker(_idx: int) -> list[int]:
        start_barrier.wait(timeout=10.0)
        triggered, _deferred = scheduler_service._dispatch_due_schedules_locked(
            session_factory,
            now=fixed_now,
            active_settings=settings,
        )
        return triggered

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_worker, [0, 1]))
    assert sorted(len(ids) for ids in results) == [0, 1]
    assert results.count([]) == 1
    run_ids = [rid for ids in results for rid in ids]
    assert len(run_ids) == 1
    with session_factory() as db:
        runs = list(
            db.scalars(select(TestRun).where(TestRun.schedule_id == sid)).all()
        )
        assert len(runs) == 1
        assert runs[0].id == run_ids[0]
        assert runs[0].status == "pending"
        s_row = db.get(RegressionSchedule, sid)
        assert s_row is not None
        assert s_row.next_run_at is not None
        assert s_row.next_run_at == expected_next
        assert s_row.next_run_at - old_next.replace(tzinfo=None) == timedelta(minutes=5)
