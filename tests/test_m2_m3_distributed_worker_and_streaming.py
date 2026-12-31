"""M2/M3 专项测试：分布式 Worker 互斥抢占、stdin 凭据注入、流式落库与安全并发。"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from helpers import start_uvicorn_server
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.redis_coord import get_coordinator, reset_coordinator
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import CaseResult, Environment, Project, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.runner_service import _db_time, cancel_suite_run
from api_pilot.services.worker_service import (
    claim_next_pending_run,
    execute_claimed_run,
    reap_expired_leases,
)

_EXPECTED_WORKER_SECRET = "super-secret-worker-token-999"


def _start_slow_echo_server() -> tuple[str, uvicorn.Server, threading.Thread]:
    srv_app = FastAPI()
    state_lock = threading.Lock()
    state = {"active": 0, "peak": 0}

    @srv_app.get("/fast")
    def fast_ep(request: Request, idx: int = 0, require_token: bool = False) -> Any:
        token = request.headers.get("x-token")
        if require_token or token is not None:
            if token != _EXPECTED_WORKER_SECRET:
                return JSONResponse(
                    status_code=403,
                    content={"code": 403, "msg": "invalid worker token"},
                )
        return {"code": 0, "idx": idx}

    @srv_app.get("/slow")
    async def slow_ep(delay_ms: int = 120) -> dict[str, Any]:
        with state_lock:
            state["active"] += 1
            if state["active"] > state["peak"]:
                state["peak"] = state["active"]
        try:
            await asyncio.sleep(max(0.0, delay_ms / 1000.0))
        finally:
            with state_lock:
                state["active"] -= 1
        return {"code": 0, "delayed": delay_ms}

    @srv_app.get("/slow-stats")
    def slow_stats() -> dict[str, int]:
        with state_lock:
            return dict(state)

    @srv_app.post("/reset-stats")
    def reset_stats() -> dict[str, bool]:
        with state_lock:
            state["active"] = 0
            state["peak"] = 0
        return {"ok": True}

    @srv_app.get("/fail")
    def fail_ep() -> dict[str, Any]:
        return {"code": 500, "msg": "boom"}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(srv_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/fast", timeout=1.0).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    return base_url, server, thread


@contextmanager
def _running_probe_server() -> Iterator[str]:
    """启动独立探测服务，记录并发峰值、路由命中计数与请求时间线事件。"""
    srv_app = FastAPI()
    state_lock = threading.Lock()
    barriers: dict[int, threading.Barrier] = {}
    state: dict[str, Any] = {
        "active": 0,
        "peak": 0,
        "hits": {},
        "group_active": {},
        "group_peak": {},
        "events": [],
    }

    @srv_app.post("/probe/reset")
    def reset_probe() -> dict[str, bool]:
        with state_lock:
            state["active"] = 0
            state["peak"] = 0
            state["hits"].clear()
            state["group_active"].clear()
            state["group_peak"].clear()
            state["events"].clear()
        return {"ok": True}

    @srv_app.get("/probe/stats")
    def probe_stats() -> dict[str, Any]:
        with state_lock:
            events: list[tuple[str, float]] = state["events"]
            return {
                "active": state["active"],
                "peak": state["peak"],
                "hits": dict(state["hits"]),
                "group_peak": dict(state["group_peak"]),
                "events": [[key, ts] for key, ts in events],
            }

    @srv_app.get("/slow")
    def slow_probe(
        delay_ms: int = 120,
        label: str = "/slow",
        group: str = "",
        barrier: int = 0,
        status: int = 200,
    ) -> Any:
        with state_lock:
            state["active"] += 1
            if state["active"] > state["peak"]:
                state["peak"] = state["active"]
            hits: dict[str, int] = state["hits"]
            hits[label] = hits.get(label, 0) + 1
            group_active: dict[str, int] = state["group_active"]
            if group:
                group_now = group_active.get(group, 0) + 1
                group_active[group] = group_now
                group_peak: dict[str, int] = state["group_peak"]
                if group_now > group_peak.get(group, 0):
                    group_peak[group] = group_now
            shared_barrier: threading.Barrier | None = None
            if barrier > 1:
                shared_barrier = barriers.get(barrier)
                if shared_barrier is None:
                    shared_barrier = threading.Barrier(barrier)
                    barriers[barrier] = shared_barrier
            events: list[tuple[str, float]] = state["events"]
            events.append((f"start:{label}", time.perf_counter()))
        try:
            if shared_barrier is not None:
                shared_barrier.wait(timeout=5.0)
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
            if status != 200:
                return JSONResponse(status_code=status, content={"code": status})
            return {"code": 0, "label": label}
        finally:
            with state_lock:
                state["active"] -= 1
                if group:
                    group_active[group] -= 1
                events.append((f"end:{label}", time.perf_counter()))

    with start_uvicorn_server(srv_app) as base_url:
        yield base_url


@pytest.fixture(scope="module")
def slow_server_url() -> Iterator[str]:
    base_url, server, thread = _start_slow_echo_server()
    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.fixture
def worker_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Engine]]:
    reset_coordinator()
    db_file = tmp_path / "m2_m3.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    settings = Settings(
        database_url=f"sqlite:///{db_file}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
        llm_mode="mock",
        auth_enabled=False,
        allow_private_network_urls=True,
        run_dispatch_mode="worker",
    )
    yield settings, factory, engine
    reset_coordinator()
    engine.dispose()


@pytest.fixture
async def worker_client(
    worker_env: tuple[Settings, sessionmaker[Session], Engine],
) -> AsyncIterator[httpx.AsyncClient]:
    from api_pilot.main import app

    settings, factory, _engine = worker_env

    def _override_db() -> Iterator[Session]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


async def test_worker_claim_stdin_secret_isolation_and_rerun_incomplete(
    worker_client: httpx.AsyncClient,
    worker_env: tuple[Settings, sessionmaker[Session], Engine],
    slow_server_url: str,
) -> None:
    """验证 worker 模式入队、并发互斥抢占、stdin 零明文落盘与失败/跳过局部重跑。"""
    settings, factory, _engine = worker_env
    pid = (await worker_client.post("/api/v1/projects", json={"name": "WorkerQueue"})).json()["id"]
    secret_val = _EXPECTED_WORKER_SECRET
    env_id = (
        await worker_client.post(
            f"/api/v1/projects/{pid}/environments",
            json={
                "name": "local",
                "base_url": slow_server_url,
                "global_vars": {"env_tag": "ci"},
                "secret_vars": {"API_SECRET": secret_val},
            },
        )
    ).json()["id"]

    setup_case = (
        await worker_client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_SETUP_1",
                "name": "前置初始化",
                "case_type": "positive",
                "phase": "setup",
                "request": {"method": "GET", "path": "/fast?idx=1"},
                "extract": [{"var_name": "init_idx", "jsonpath": "$.idx"}],
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )
    ).json()
    pass_case = (
        await worker_client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_PASS_1",
                "name": "独立通过用例",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/fast?idx={{init_idx}}&require_token=1",
                    "headers": {"X-Token": "{{API_SECRET}}"},
                },
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )
    ).json()
    fail_case = (
        await worker_client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_FAIL_1",
                "name": "预期失败用例",
                "case_type": "negative",
                "depends_on": ["TC_PASS_1"],
                "request": {"method": "GET", "path": "/fail"},
                "assertions": [{"type": "jsonpath_eq", "target": "$.code", "expected": 0}],
            },
        )
    ).json()

    suite_id = (
        await worker_client.post(
            f"/api/v1/projects/{pid}/suites",
            json={
                "name": "Worker Suite",
                "case_ids": [setup_case["id"], pass_case["id"], fail_case["id"]],
            },
        )
    ).json()["id"]

    # 1) worker 模式下触发运行，API 仅落库 pending，不创建 input.json
    run_resp = await worker_client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_id},
    )
    assert run_resp.status_code == 202
    rid = run_resp.json()["run_id"]
    assert run_resp.json()["status"] == "pending"
    assert not (Path(settings.runs_dir) / str(rid) / "input.json").exists()

    # 2) 两个 Worker 线程并发抢占同一个 pending 批次，仅能有一个抢到
    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(claim_next_pending_run, factory, worker_id="worker-a", lease_seconds=30)
        f2 = pool.submit(claim_next_pending_run, factory, worker_id="worker-b", lease_seconds=30)
        claims = [c for c in (f1.result(), f2.result()) if c is not None]
    assert claims == [rid]

    # 3) Worker 执行：通过 stdin 注入真实密钥，磁盘 input.json 全程脱敏
    with factory() as db:
        claimed_run = db.get(TestRun, rid)
        assert claimed_run is not None
        wid = str(claimed_run.worker_id)
    await execute_claimed_run(factory, rid, worker_id=wid, settings=settings)

    run_dir = Path(settings.runs_dir) / str(rid)
    input_disk = (run_dir / "input.json").read_text(encoding="utf-8")
    assert secret_val not in input_disk
    assert json.loads(input_disk)["global_vars"]["API_SECRET"] == "***"
    assert (run_dir / "stream.ndjson").is_file()
    assert (run_dir / "result.json").is_file()

    # 遍历所有产物文件，确认全链路零明文落盘
    artifact_files = sorted(path for path in run_dir.rglob("*") if path.is_file())
    artifact_names = {path.name for path in artifact_files}
    assert artifact_files, "未生成任何运行产物文件"
    assert {"input.json", "stream.ndjson", "result.json"}.issubset(artifact_names)
    for artifact in artifact_files:
        artifact_text = artifact.read_text(encoding="utf-8")
        assert secret_val not in artifact_text, f"产物文件 {artifact.name} 泄露明文密钥"

    detail = (await worker_client.get(f"/api/v1/runs/{rid}")).json()
    assert detail["status"] == "completed"
    assert detail["passed"] == 2
    assert detail["failed"] == 1
    assert secret_val not in json.dumps(detail, ensure_ascii=False)

    with factory() as db:
        result_rows = (
            db.query(CaseResult).filter_by(run_id=rid).order_by(CaseResult.id).all()
        )
        assert len(result_rows) == 3
        pass_row = next(row for row in result_rows if row.case_name == "独立通过用例")
        assert pass_row.status == "passed"
        for row in result_rows:
            snapshot = json.dumps(
                {
                    "case_name": row.case_name,
                    "actual_request": row.actual_request,
                    "actual_response": row.actual_response,
                    "assertion_results": row.assertion_results,
                    "coverage_points": row.coverage_points,
                    "error_msg": row.error_msg,
                    "ai_diagnosis": row.ai_diagnosis,
                    "diagnosis_category": row.diagnosis_category,
                },
                ensure_ascii=False,
                default=str,
            )
            assert secret_val not in snapshot, f"CaseResult {row.case_name} 快照泄露明文密钥"

    # 4) 调用 /rerun-incomplete：重跑失败项并自动纳入 setup 与 depends_on 前置用例
    rerun_resp = await worker_client.post(f"/api/v1/runs/{rid}/rerun-incomplete")
    assert rerun_resp.status_code == 202
    rerun_id = rerun_resp.json()["run_id"]
    with factory() as db:
        rerun_row = db.get(TestRun, rerun_id)
        assert rerun_row is not None
        assert rerun_row.parent_run_id == rid
        assert rerun_row.case_id_filter == [setup_case["id"], pass_case["id"], fail_case["id"]]


async def test_streaming_timeout_preserves_partial_results_and_lease_reaper(
    worker_env: tuple[Settings, sessionmaker[Session], Engine],
    slow_server_url: str,
) -> None:
    """验证流式运行超时保留已完成用例结果（timed_out）及僵尸租约回收（interrupted）。"""
    settings, factory, _engine = worker_env
    with factory() as db:
        proj = Project(name="PartialPreserve")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        env = Environment(project_id=proj.id, name="local", base_url=slow_server_url)
        c1 = TestCase(
            project_id=proj.id,
            case_code="TC_FAST",
            name="快速通过用例",
            case_type="positive",
            request_data={"method": "GET", "path": "/fast"},
            assertions=[{"type": "status_code", "expected": 200}],
        )
        c2 = TestCase(
            project_id=proj.id,
            case_code="TC_SLOW",
            name="超时慢用例",
            case_type="performance",
            request_data={"method": "GET", "path": "/slow?delay_ms=60000"},
            assertions=[{"type": "status_code", "expected": 200}],
        )
        db.add_all([env, c1, c2])
        db.commit()
        db.refresh(env)
        db.refresh(c1)
        db.refresh(c2)

        suite = TestSuite(
            project_id=proj.id,
            name="Timeout Suite",
            case_ids=[c1.id, c2.id],
            timeout_seconds=15,
        )
        db.add(suite)
        db.commit()
        db.refresh(suite)

        run_timeout = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="running",
            total=2,
            timeout_seconds=15,
        )
        db.add(run_timeout)
        db.commit()
        db.refresh(run_timeout)
        tr_id = run_timeout.id

    await execute_claimed_run(factory, tr_id, worker_id="w-timeout", settings=settings)

    with factory() as db:
        done_run = db.get(TestRun, tr_id)
        assert done_run is not None
        assert done_run.status == "timed_out"
        assert done_run.total == 2
        assert done_run.passed == 1
        assert done_run.skipped == 1
        rows = db.query(CaseResult).filter_by(run_id=tr_id).order_by(CaseResult.id).all()
        assert [r.status for r in rows] == ["passed", "skipped"]
        assert "timed out" in (rows[1].error_msg or "").lower()

        # 模拟租约超时的僵尸运行批次（已流式入库 1 条结果）
        stale_run = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="running",
            worker_id="dead-worker",
            total=2,
            passed=1,
            lease_expires_at=_db_time(db, utc_now() - timedelta(seconds=120)),
        )
        db.add(stale_run)
        db.commit()
        db.refresh(stale_run)
        db.add(
            CaseResult(
                run_id=stale_run.id,
                case_id=c1.id,
                case_name=c1.name,
                status="passed",
                duration_ms=10,
            )
        )
        db.commit()
        stale_id = stale_run.id

    reaped = await reap_expired_leases(factory, settings=settings)
    assert reaped == 1
    with factory() as db:
        reaped_run = db.get(TestRun, stale_id)
        assert reaped_run is not None
        assert reaped_run.status == "interrupted"
        assert reaped_run.passed == 1
        assert reaped_run.skipped == 1


def test_cross_node_cancel_signal_and_safe_parallelism(
    worker_env: tuple[Settings, sessionmaker[Session], Engine],
    slow_server_url: str,
    tmp_path: Path,
) -> None:
    """验证跨节点取消信号广播，以及 parallelism=4 下独立用例并发与依赖拓扑保序。"""
    settings, factory, _engine = worker_env
    with factory() as db:
        proj = Project(name="CancelProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        env = Environment(project_id=proj.id, name="local", base_url=slow_server_url)
        tc = TestCase(
            project_id=proj.id,
            name="C1",
            case_type="positive",
            request_data={"method": "GET", "path": "/fast"},
        )
        db.add_all([env, tc])
        db.commit()
        db.refresh(env)
        db.refresh(tc)
        suite = TestSuite(project_id=proj.id, name="CS", case_ids=[tc.id])
        db.add(suite)
        db.commit()
        db.refresh(suite)
        run_row = TestRun(suite_id=suite.id, env_id=env.id, status="running", total=1)
        db.add(run_row)
        db.commit()
        db.refresh(run_row)
        cancel_suite_run(db, run_row.id, settings=settings)
        assert get_coordinator(settings).is_cancel_signaled(run_row.id) is True

    # 独立探测服务隔离统计：验证 4 路并发峰值与纯 depends_on 下游拓扑保序
    with _running_probe_server() as probe_url:
        reset_resp = httpx.post(f"{probe_url}/probe/reset", timeout=5.0)
        assert reset_resp.status_code == 200
        stream_file = tmp_path / "parallel_stream.ndjson"
        cases = [
            *[
                {
                    "case_id": i + 10,
                    "case_code": f"TC_PAR_{i}",
                    "name": f"Parallel-{i}",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": f"/slow?delay_ms=200&label=par_{i}&group=par&barrier=4",
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "expected": 200}],
                }
                for i in range(4)
            ],
            {
                "case_id": 90,
                "case_code": "TC_UPSTREAM",
                "name": "Upstream",
                "phase": "main",
                "request": {"method": "GET", "path": "/slow?delay_ms=500&label=upstream"},
                "extract": [],
                "assertions": [{"type": "status_code", "expected": 200}],
            },
            {
                "case_id": 99,
                "case_code": "TC_DEP_PURE",
                "name": "PureDependent",
                "phase": "main",
                "depends_on": ["TC_UPSTREAM"],
                "request": {"method": "GET", "path": "/slow?delay_ms=10&label=dep_pure"},
                "extract": [],
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        ]
        started_at = time.perf_counter()
        res = execute_run(
            {
                "run_id": 999,
                "base_url": probe_url,
                "global_vars": {},
                "parallelism": 4,
                "cases": cases,
            },
            stream_path=stream_file,
        )
        elapsed = time.perf_counter() - started_at
        # 墙钟仅作防死锁上限，并发性以服务端实测峰值与事件时间线因果顺序为主断言
        assert elapsed < 10.0, f"并行批次执行耗时 {elapsed:.2f}s，疑似阻塞或死锁"
        assert res["passed"] == 6
        assert res["failed"] == 0
        assert res["skipped"] == 0
        stats = httpx.get(f"{probe_url}/probe/stats", timeout=5.0).json()
        assert stats["group_peak"]["par"] == 4
        assert stats["peak"] >= max(2, stats["group_peak"]["par"])
        assert stats["hits"] == {
            "par_0": 1,
            "par_1": 1,
            "par_2": 1,
            "par_3": 1,
            "upstream": 1,
            "dep_pure": 1,
        }
        event_keys = [key for key, _ts in stats["events"]]
        event_ts = {key: ts for key, ts in stats["events"]}
        for label in ("par_0", "par_1", "par_2", "par_3", "upstream", "dep_pure"):
            assert event_keys.index(f"start:{label}") < event_keys.index(f"end:{label}")
            assert event_ts[f"start:{label}"] < event_ts[f"end:{label}"]
        earliest_parallel_end = min(
            event_keys.index(f"end:par_{i}") for i in range(4)
        )
        for i in range(4):
            assert event_keys.index(f"start:par_{i}") < earliest_parallel_end
        assert event_keys.index("end:upstream") < event_keys.index("start:dep_pure")
        assert event_ts["start:dep_pure"] >= event_ts["end:upstream"]
        assert [c["case_name"] for c in res["case_results"]] == [
            "Parallel-0",
            "Parallel-1",
            "Parallel-2",
            "Parallel-3",
            "Upstream",
            "PureDependent",
        ]
        streamed_lines = [
            line
            for line in stream_file.read_text(encoding="utf-8").splitlines()
            if line
        ]
        assert len(streamed_lines) == 6


def test_parallel_pure_depends_on_failure_skips_downstream(tmp_path: Path) -> None:
    """上游失败时，未引用变量的纯 depends_on 下游在并行模式下必须跳过且零请求。"""
    with _running_probe_server() as probe_url:
        stream_file = tmp_path / "parallel_dep_fail.ndjson"
        cases = [
            *[
                {
                    "case_id": i + 10,
                    "case_code": f"TC_PAR_{i}",
                    "name": f"Parallel-{i}",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": f"/slow?delay_ms=50&label=par_b_{i}",
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "expected": 200}],
                }
                for i in range(4)
            ],
            {
                "case_id": 90,
                "case_code": "TC_UPSTREAM",
                "name": "Upstream",
                "phase": "main",
                "request": {
                    "method": "GET",
                    "path": "/slow?delay_ms=100&label=upstream_b&status=500",
                },
                "extract": [],
                "assertions": [{"type": "status_code", "expected": 200}],
            },
            {
                "case_id": 99,
                "case_code": "TC_DEP_PURE",
                "name": "PureDependent",
                "phase": "main",
                "depends_on": ["TC_UPSTREAM"],
                "request": {
                    "method": "GET",
                    "path": "/slow?delay_ms=10&label=dep_pure_b",
                },
                "extract": [],
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        ]
        res = execute_run(
            {
                "run_id": 1000,
                "base_url": probe_url,
                "global_vars": {},
                "parallelism": 4,
                "cases": cases,
            },
            stream_path=stream_file,
        )
        status_by_name = {c["case_name"]: c for c in res["case_results"]}
        assert res["passed"] == 4
        assert res["failed"] == 1
        assert res["skipped"] == 1
        assert status_by_name["Upstream"]["status"] == "failed"
        skipped = status_by_name["PureDependent"]
        assert skipped["status"] == "skipped"
        assert "TC_UPSTREAM" in str(skipped.get("error_msg") or "")
        stats = httpx.get(f"{probe_url}/probe/stats", timeout=5.0).json()
        assert stats["hits"].get("dep_pure_b", 0) == 0
        assert stats["hits"].get("upstream_b", 0) == 1
        for i in range(4):
            assert stats["hits"].get(f"par_b_{i}", 0) == 1
        event_keys = {key for key, _ts in stats["events"]}
        assert not any("dep_pure_b" in key for key in event_keys)


async def test_rerun_incomplete_works_in_embedded_mode(
    tmp_path: Path,
    slow_server_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归测试：embedded 模式下 POST /runs/{rid}/rerun-incomplete 不应因缺少事件循环报 500。"""
    db_file = tmp_path / "embedded_rerun.db"
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    runs_dir.mkdir(parents=True, exist_ok=True)
    cases_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("RUN_DISPATCH_MODE", "embedded")
    monkeypatch.setenv("AUTH_ENABLED", "false")
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db() -> Iterator[Session]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    def _override_settings() -> Settings:
        return get_settings()

    with factory() as db:
        proj = Project(name="EmbeddedRerunProj")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="local", base_url=slow_server_url)
        tc_fail = TestCase(
            project_id=proj.id,
            case_code="TC_FAIL_1",
            name="Fail once",
            case_type="positive",
            request_data={"method": "GET", "path": "/fast"},
            assertions=[{"type": "status_code", "expected": 404}],
        )
        db.add_all([env, tc_fail])
        db.flush()
        suite = TestSuite(project_id=proj.id, name="S_EMBED", case_ids=[tc_fail.id])
        db.add(suite)
        db.flush()
        source_run = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="completed",
            total=1,
            passed=0,
            failed=1,
        )
        db.add(source_run)
        db.flush()
        db.add(
            CaseResult(
                run_id=source_run.id,
                case_id=tc_fail.id,
                case_name=tc_fail.name,
                status="failed",
                error_msg="Expected 404, got 200",
            )
        )
        db.commit()
        rid = source_run.id

    from api_pilot.main import app as fastapi_app

    fastapi_app.dependency_overrides[get_db] = _override_db
    fastapi_app.dependency_overrides[get_settings] = _override_settings
    try:
        async with httpx.AsyncClient(
            transport=ASGITransport(app=fastapi_app),
            base_url="http://test",
        ) as client:
            resp = await client.post(f"/api/v1/runs/{rid}/rerun-incomplete")
            assert resp.status_code == 202, resp.text
            new_run_id = resp.json()["run_id"]
            for _ in range(40):
                detail = await client.get(f"/api/v1/runs/{new_run_id}")
                assert detail.status_code == 200
                if detail.json()["status"] in {"completed", "failed"}:
                    break
                await asyncio.sleep(0.1)
    finally:
        fastapi_app.dependency_overrides.clear()
        get_settings.cache_clear()
        engine.dispose()
