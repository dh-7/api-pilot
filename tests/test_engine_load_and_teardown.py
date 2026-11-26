"""Tests for teardown phase guarantees, repeat replay, error_responses, and load_profile."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.engine.extractor import evaluate_assertions
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_engine_load.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to isolated DB, RUNS_DIR, CASES_DIR, and mock LLM."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
        )

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture
def live_target_base_url() -> Iterator[str]:
    """Start target_app on a free local port in a background thread."""
    reset_target_state()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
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
        reset_target_state()


def test_json_schema_matches_error_responses() -> None:
    """Verify json_schema assertion resolves non-2xx error_responses when expected is omitted."""
    endpoint_response_schema = {
        "status_code": "201",
        "responses": {"201": {"schema": {"type": "object"}}},
        "error_responses": {
            "422": {
                "schema": {
                    "type": "object",
                    "required": ["detail"],
                    "properties": {"detail": {"type": "string"}},
                }
            }
        },
    }
    res_ok = evaluate_assertions(
        [{"type": "json_schema", "target": "$", "expected": None}],
        status_code=422,
        response_json={"detail": "Validation failed"},
        duration_ms=10,
        endpoint_response_schema=endpoint_response_schema,
    )
    assert res_ok[0]["passed"] is True


def test_execute_run_phase_ordering_teardown_and_repeat(live_target_base_url: str) -> None:
    """Verify setup -> main -> teardown phase ordering and repeat replay in execute_run."""
    result = execute_run(
        {
            "run_id": 101,
            "base_url": live_target_base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "Teardown health probe (listed first but runs last)",
                    "phase": "teardown",
                    "request": {"method": "GET", "path": "/health", "headers": {}, "query": {}},
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "name": "Main repeat probe",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": "/products",
                        "headers": {},
                        "query": {},
                        "repeat": 3,
                        "delay_before_ms": 10,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 3,
                    "name": "Setup health check (listed last but runs first)",
                    "phase": "setup",
                    "request": {"method": "GET", "path": "/health", "headers": {}, "query": {}},
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert result["total"] == 3
    assert result["passed"] == 3
    assert [r["case_id"] for r in result["case_results"]] == [3, 2, 1]
    assert result["case_results"][1]["actual_response"]["repeat_count"] == 3
    assert result["case_results"][1]["actual_response"]["repeat_statuses"] == [200, 200, 200]


async def test_load_profile_concurrent_execution_via_suite_run(
    client: httpx.AsyncClient,
    live_target_base_url: str,
) -> None:
    """Verify load_profile concurrent execution & metrics assertions via Pytest subprocess."""
    proj = (await client.post("/api/v1/projects", json={"name": "Load Test Proj"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()

    # Create a concurrent load test case on /health
    load_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "name": "Health 接口并发负载测试",
                "case_type": "positive",
                "load_profile": {
                    "concurrency": 4,
                    "total_requests": 12,
                    "timeout_seconds": 15.0,
                },
                "request": {"method": "GET", "path": "/health"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "p95_latency_lt", "target": "", "expected": 5000},
                    {"type": "p99_latency_lt", "target": "", "expected": 5000},
                    {"type": "error_rate_lt", "target": "", "expected": 0.05},
                    {"type": "rps_gt", "target": "", "expected": 1},
                    {"type": "success_count_lte", "target": "", "expected": 12},
                ],
            },
        )
    ).json()
    assert load_case["load_profile"]["concurrency"] == 4
    assert load_case["load_profile"]["total_requests"] == 12

    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "Load Suite", "case_ids": [load_case["id"]]},
        )
    ).json()

    run_resp = (
        await client.post(
            f"/api/v1/suites/{suite['id']}/run",
            json={"env_id": env["id"]},
        )
    ).json()
    run_id = run_resp["run_id"]

    deadline = time.monotonic() + 20.0
    detail: dict[str, Any] = {}
    while time.monotonic() < deadline:
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.15)

    assert detail["status"] == "completed"
    assert detail["total"] == 1
    assert detail["passed"] == 1
    metrics = detail["case_results"][0]["actual_response"]["load_metrics"]
    assert metrics["total_requests"] == 12
    assert metrics["success_count"] == 12
    assert metrics["error_rate"] == 0.0
    assert metrics["rps"] > 1.0
