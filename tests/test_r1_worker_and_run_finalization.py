"""R1-WP13b 回归测试：Worker 抢占容错、skipped 补齐、坏密文隔离与空过滤区分。"""

from __future__ import annotations

import asyncio
import base64
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.sec.crypto import SecretDecryptionError
from api_pilot.main import app
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.services import worker_service
from api_pilot.services.runner.context_builder import (
    build_run_execution_context,
    build_run_planned_items,
)
from api_pilot.services.runner.finalize import (
    _mark_run_cancelled,
    _persist_run_result,
    backfill_cancelled_run_skipped,
)
from api_pilot.services.runner_service import (
    SuiteRunValidationError,
    _db_time,
    cancel_suite_run,
    prepare_suite_run_for_dispatch,
    recover_interrupted_runs,
)


def _make_settings(tmp_path: Path, db_name: str = "wp13b.db", **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "redis_url": "",
        "auth_enabled": False,
        "allow_private_network_urls": True,
        "apipilot_secret_key": "r1-wp13b-unit-master-key-material-0123456789abcdef",
    }
    defaults.update(overrides)
    return make_test_settings(tmp_path, db_name, defaults)


def _seed_suite(
    factory: sessionmaker[Session],
    *,
    case_names: tuple[str, ...] = ("Case A", "Case B"),
    env_name: str = "local",
) -> dict[str, Any]:
    with factory() as db:
        proj = Project(name="WP13B Project")
        db.add(proj)
        db.flush()
        env = Environment(
            project_id=proj.id,
            name=env_name,
            base_url="http://127.0.0.1:18080",
        )
        db.add(env)
        db.flush()
        cases = [
            TestCase(
                project_id=proj.id,
                name=name,
                case_type="positive",
                request_data={"method": "GET", "path": "/health"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            for name in case_names
        ]
        db.add_all(cases)
        db.flush()
        suite = TestSuite(
            project_id=proj.id,
            name="WP13B Suite",
            case_ids=[c.id for c in cases],
        )
        db.add(suite)
        db.commit()
        return {
            "project_id": proj.id,
            "env_id": env.id,
            "suite_id": suite.id,
            "case_ids": [c.id for c in cases],
            "case_names": [c.name for c in cases],
        }


def _corrupt_ciphertext() -> str:
    """构造合法 base64 但 MAC 不匹配的密文，必然触发 SecretDecryptionError。"""
    raw = base64.urlsafe_b64encode(b"\x00" * 48).decode("ascii")
    return f"enc:v1:{raw}"


def _planned_from_seed(seeded: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "case_id": cid,
            "case_name": cname,
            "coverage_points": [],
            "dataset_row_index": None,
        }
        for cid, cname in zip(seeded["case_ids"], seeded["case_names"], strict=True)
    ]


@pytest.mark.asyncio
async def test_p1_53_worker_loop_survives_transient_claim_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-53: 抢占瞬错触发退避重试，不退出主循环且不中断在途任务。"""
    reset_coordinator()
    settings = _make_settings(
        tmp_path,
        "p1_53.db",
        run_dispatch_mode="worker",
        worker_health_file=str(tmp_path / "worker-health.json"),
    )
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            first = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=2,
            )
            second = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=2,
            )
            db.add_all([first, second])
            db.commit()
            run_ids = (first.id, second.id)

        real_claim = worker_service.claim_next_pending_run
        attempts = {"count": 0}

        def _flaky_claim(*args: Any, **kwargs: Any) -> int | None:
            attempts["count"] += 1
            if attempts["count"] <= 2:
                raise RuntimeError("transient db error")
            return real_claim(*args, **kwargs)

        monkeypatch.setattr(worker_service, "claim_next_pending_run", _flaky_claim)

        started: list[int] = []
        finished: list[int] = []
        release = asyncio.Event()
        all_started = asyncio.Event()

        async def _fake_execute(
            session_factory: sessionmaker[Session],
            run_id: int,
            **_kwargs: Any,
        ) -> None:
            started.append(run_id)
            if len(started) >= 2:
                all_started.set()
            await release.wait()
            with session_factory() as db:
                row = db.get(TestRun, run_id)
                if row is not None:
                    row.status = "completed"
                    row.total = 2
                    row.passed = 2
                    db.commit()
            finished.append(run_id)

        monkeypatch.setattr(worker_service, "execute_claimed_run", _fake_execute)

        async def _noop_reap(*_args: Any, **_kwargs: Any) -> int:
            return 0

        monkeypatch.setattr(worker_service, "reap_expired_leases", _noop_reap)
        monkeypatch.setattr(worker_service, "reap_expired_ai_job_leases", _noop_reap)
        stop_event = asyncio.Event()
        worker_task = asyncio.create_task(
            worker_service.run_worker_loop(
                factory,
                concurrency=2,
                ai_concurrency=1,
                poll_interval=0.05,
                worker_id="wp13b-worker",
                settings=settings,
                stop_event=stop_event,
            )
        )
        try:
            await asyncio.wait_for(all_started.wait(), timeout=5.0)
            assert attempts["count"] >= 4
            assert sorted(started) == sorted(run_ids)
            assert not worker_task.done()
            release.set()
            deadline = time.monotonic() + 5.0
            while len(finished) < 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert sorted(finished) == sorted(run_ids)
            stop_event.set()
            await asyncio.wait_for(worker_task, timeout=5.0)
        finally:
            stop_event.set()
            release.set()
            if not worker_task.done():
                worker_task.cancel()
                await asyncio.gather(worker_task, return_exceptions=True)

        with factory() as db:
            rows = [db.get(TestRun, rid) for rid in run_ids]
            assert all(row is not None and row.status == "completed" for row in rows)
    finally:
        reset_coordinator()
        engine.dispose()


@pytest.mark.asyncio
async def test_p1_54_cancel_backfills_skipped_and_rerun_incomplete(tmp_path: Path) -> None:
    """P1-54: 取消 pending/running 批次补齐 skipped 且 rerun-incomplete 立即可用。"""
    reset_coordinator()
    settings = _make_settings(tmp_path, "p1_54_cancel.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            run_pending = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                total=2,
            )
            run_running = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="wp13b-worker",
                total=2,
                passed=1,
            )
            db.add_all([run_pending, run_running])
            db.flush()
            db.add(
                CaseResult(
                    run_id=run_running.id,
                    case_id=seeded["case_ids"][0],
                    case_name=seeded["case_names"][0],
                    status="passed",
                    duration_ms=12,
                )
            )
            db.commit()
            pending_id, running_id = run_pending.id, run_running.id

        with factory() as db:
            assert cancel_suite_run(db, pending_id, settings=settings).status == "cancelled"
        with factory() as db:
            assert cancel_suite_run(db, running_id, settings=settings).status == "cancelled"

        with factory() as db:
            p_run = db.get(TestRun, pending_id)
            r_run = db.get(TestRun, running_id)
            assert p_run is not None and r_run is not None
            assert p_run.status == "cancelled"
            assert (p_run.total, p_run.passed, p_run.failed, p_run.skipped) == (2, 0, 0, 2)
            assert p_run.total == p_run.passed + p_run.failed + p_run.skipped
            assert r_run.status == "cancelled"
            assert (r_run.total, r_run.passed, r_run.failed, r_run.skipped) == (2, 1, 0, 1)
            assert r_run.total == r_run.passed + r_run.failed + r_run.skipped
            p_rows = list(
                db.scalars(select(CaseResult).where(CaseResult.run_id == pending_id)).all()
            )
            assert sorted(r.status for r in p_rows) == ["skipped", "skipped"]
            assert all(r.case_id is not None for r in p_rows)
            r_rows = list(
                db.scalars(select(CaseResult).where(CaseResult.run_id == running_id)).all()
            )
            assert sorted(r.status for r in r_rows) == ["passed", "skipped"]

        # 后台取消收敛幂等：对已 cancelled 批次重复收敛不产生重复 skipped 行
        planned = _planned_from_seed(seeded)
        assert _mark_run_cancelled(factory, pending_id, planned_items=planned) is False
        assert (
            backfill_cancelled_run_skipped(factory, pending_id, planned_items=planned) is True
        )
        with factory() as db:
            rows = list(
                db.scalars(select(CaseResult).where(CaseResult.run_id == pending_id)).all()
            )
            assert len(rows) == 2

        new_run_id: int | None = None
        with override_app_env(settings, factory):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.post(f"/api/v1/runs/{pending_id}/rerun-incomplete")
                assert resp.status_code == 202, resp.text
                new_run_id = int(resp.json()["run_id"])
        assert new_run_id is not None
        with factory() as db:
            rerun_row = db.get(TestRun, new_run_id)
            assert rerun_row is not None
            assert rerun_row.parent_run_id == pending_id
            assert rerun_row.case_id_filter == seeded["case_ids"]
    finally:
        reset_coordinator()
        engine.dispose()


def test_p1_54_persist_run_result_without_valid_payload_backfills_skipped(
    tmp_path: Path,
) -> None:
    """P1-54: 无有效 result.json 且无流式条目时落 failed 并补齐 skipped 计数守恒。"""
    settings = _make_settings(tmp_path, "p1_54_persist.db")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="wp13b-worker",
                total=2,
            )
            db.add(run)
            db.flush()
            suite = db.get(TestSuite, seeded["suite_id"])
            assert suite is not None
            planned = build_run_planned_items(
                db,
                suite,
                cases_dir=Path(settings.cases_dir),
                allow_draft=True,
                case_id_filter=None,
            )
            db.commit()
            rid = run.id

        assert _persist_run_result(factory, rid, None, planned_items=planned) is True
        with factory() as db:
            row = db.get(TestRun, rid)
            assert row is not None
            assert row.status == "failed"
            assert (row.total, row.passed, row.failed, row.skipped) == (2, 0, 0, 2)
            assert row.total == row.passed + row.failed + row.skipped
            rows = list(db.scalars(select(CaseResult).where(CaseResult.run_id == rid)).all())
            assert len(rows) == 2
            assert all(r.status == "skipped" for r in rows)
            assert all((r.error_msg or "").startswith("Skipped:") for r in rows)
    finally:
        engine.dispose()


def test_p1_54_recover_interrupted_runs_backfills_skipped(tmp_path: Path) -> None:
    """P1-54: 启动恢复遗留 running 批次保留 passed 并补齐缺失 skipped。"""
    settings = _make_settings(
        tmp_path,
        "p1_54_recover.db",
        run_dispatch_mode="embedded",
    )
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="dead-worker",
                total=2,
                passed=1,
            )
            db.add(run)
            db.flush()
            db.add(
                CaseResult(
                    run_id=run.id,
                    case_id=seeded["case_ids"][0],
                    case_name=seeded["case_names"][0],
                    status="passed",
                    duration_ms=8,
                )
            )
            db.commit()
            rid = run.id

        recovered = recover_interrupted_runs(
            factory,
            runs_dir=Path(settings.runs_dir),
            settings=settings,
        )
        assert recovered == 1
        with factory() as db:
            row = db.get(TestRun, rid)
            assert row is not None
            assert row.status == "failed"
            assert (row.total, row.passed, row.failed, row.skipped) == (2, 1, 0, 1)
            assert row.total == row.passed + row.failed + row.skipped
            rows = list(db.scalars(select(CaseResult).where(CaseResult.run_id == rid)).all())
            assert sorted(r.status for r in rows) == ["passed", "skipped"]
            skipped = next(r for r in rows if r.status == "skipped")
            assert skipped.case_id == seeded["case_ids"][1]
            assert skipped.error_msg
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_p1_56_reaper_isolates_corrupt_secret_and_backfills_all(tmp_path: Path) -> None:
    """P1-56: 坏密文环境不阻断租约收割，两条过期批次均回收并补齐 skipped。"""
    reset_coordinator()
    settings = _make_settings(tmp_path, "p1_56_reap.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory, case_names=("Reap A", "Reap B"))
        with factory() as db:
            bad_env = db.get(Environment, seeded["env_id"])
            assert bad_env is not None
            bad_env.secret_vars = {"API_TOKEN": _corrupt_ciphertext()}
            good_env = Environment(
                project_id=seeded["project_id"],
                name="clean-env",
                base_url="http://127.0.0.1:18080",
            )
            db.add(good_env)
            db.flush()
            expired_at = _db_time(db, utc_now() - timedelta(seconds=300))
            bad_run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="dead-worker-1",
                total=2,
                lease_expires_at=expired_at,
            )
            ok_run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=good_env.id,
                status="running",
                worker_id="dead-worker-2",
                total=2,
                passed=1,
                lease_expires_at=expired_at,
            )
            db.add_all([bad_run, ok_run])
            db.flush()
            db.add(
                CaseResult(
                    run_id=ok_run.id,
                    case_id=seeded["case_ids"][0],
                    case_name=seeded["case_names"][0],
                    status="passed",
                    duration_ms=5,
                )
            )
            db.commit()
            bad_id, ok_id = bad_run.id, ok_run.id
            suite = db.get(TestSuite, seeded["suite_id"])
            assert suite is not None
            with pytest.raises(SecretDecryptionError):
                _ = bad_env.decrypted_secret_vars
            planned = build_run_planned_items(db, suite, case_id_filter=None)
            assert len(planned) == 2

        reaped = await worker_service.reap_expired_leases(factory, settings=settings)
        assert reaped == 2
        with factory() as db:
            bad_row = db.get(TestRun, bad_id)
            ok_row = db.get(TestRun, ok_id)
            assert bad_row is not None and ok_row is not None
            assert bad_row.status == "interrupted"
            assert ok_row.status == "interrupted"
            assert (bad_row.total, bad_row.passed, bad_row.failed, bad_row.skipped) == (
                2,
                0,
                0,
                2,
            )
            assert bad_row.total == bad_row.passed + bad_row.failed + bad_row.skipped
            assert (ok_row.total, ok_row.passed, ok_row.failed, ok_row.skipped) == (
                2,
                1,
                0,
                1,
            )
            assert ok_row.total == ok_row.passed + ok_row.failed + ok_row.skipped
            bad_rows = list(
                db.scalars(select(CaseResult).where(CaseResult.run_id == bad_id)).all()
            )
            assert sorted(r.status for r in bad_rows) == ["skipped", "skipped"]
            ok_rows = list(
                db.scalars(select(CaseResult).where(CaseResult.run_id == ok_id)).all()
            )
            assert sorted(r.status for r in ok_rows) == ["passed", "skipped"]
    finally:
        reset_coordinator()
        engine.dispose()


def test_p1_41_case_id_filter_distinguishes_none_from_empty(tmp_path: Path) -> None:
    """P1-41: 服务层严格区分 None（全量）与 []（报错），空过滤不落库退化全量。"""
    settings = _make_settings(tmp_path, "p1_41_filter.db")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        with factory() as db:
            suite = db.get(TestSuite, seeded["suite_id"])
            env = db.get(Environment, seeded["env_id"])
            assert suite is not None and env is not None
            with pytest.raises(SuiteRunValidationError, match="matches no cases"):
                build_run_execution_context(
                    db,
                    suite,
                    env,
                    run_id=1,
                    cases_dir=Path(settings.cases_dir),
                    case_id_filter=[],
                )
            with pytest.raises(SuiteRunValidationError, match="matches no cases"):
                build_run_planned_items(
                    db,
                    suite,
                    cases_dir=Path(settings.cases_dir),
                    case_id_filter=[],
                )
            input_payload, _sanitized, planned_items, _secret_keys = (
                build_run_execution_context(
                    db,
                    suite,
                    env,
                    run_id=2,
                    cases_dir=Path(settings.cases_dir),
                    case_id_filter=None,
                )
            )
            assert len(input_payload["cases"]) == 2
            assert len(planned_items) == 2
            planned_none = build_run_planned_items(
                db,
                suite,
                cases_dir=Path(settings.cases_dir),
                case_id_filter=None,
            )
            assert len(planned_none) == 2
            with pytest.raises(SuiteRunValidationError):
                prepare_suite_run_for_dispatch(
                    db,
                    suite,
                    env,
                    runs_dir=Path(settings.runs_dir),
                    cases_dir=Path(settings.cases_dir),
                    case_id_filter=[],
                    settings=settings,
                )
            assert db.scalars(select(TestRun)).all() == []
    finally:
        engine.dispose()
