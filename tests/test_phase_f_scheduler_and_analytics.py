"""Phase F tests (T24~T25): Cron scheduler, atomic anti-reentry, SSRF, trends & Flaky analytics."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from httpx import ASGITransport
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app as api_app
from api_pilot.models import CaseResult, RegressionSchedule, TestRun
from api_pilot.models.base import utc_now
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
    srv_app = _create_phase_f_target()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(srv_app, host="127.0.0.1", port=port, log_level="warning")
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


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    db_file = tmp_path / "phase_f.db"
    eng = create_db_engine(f"sqlite:///{db_file}")
    init_db(eng)
    yield eng
    eng.dispose()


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
