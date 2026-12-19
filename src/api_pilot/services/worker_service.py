"""独立分布式执行 Worker 服务：SKIP LOCKED 任务抢占、租约巡检回收与多 Worker 循环。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import tempfile
import time
import uuid
from contextlib import suppress
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_job_service import (
    claim_next_pending_ai_job,
    execute_ai_generation_job,
    reap_expired_ai_job_leases,
)
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.runner_service import (
    SuiteRunValidationError,
    _active_runs,
    _ActiveRunHandle,
    _db_time,
    _dispatch_run_callback,
    _execute_run_in_background,
    _mark_run_failed,
    build_run_execution_context,
    finalize_incomplete_run,
)
from api_pilot.services.scheduler_service import MaintenanceTicker, dispatch_due_schedules

logger = logging.getLogger(__name__)


def default_worker_id() -> str:
    """生成可读的分布式 Worker 节点唯一标识。"""
    host = socket.gethostname()[:32]
    return f"worker-{host}-{os.getpid()}-{uuid.uuid4().hex[:6]}"


def resolve_worker_health_file(settings: Settings | None = None) -> Path:
    """解析 Worker 本地健康心跳文件路径（未配置时默认置于系统临时目录）。"""
    active = settings or get_settings()
    raw = (active.worker_health_file or "").strip()
    if raw:
        return Path(raw)
    return Path(tempfile.gettempdir()) / "apipilot-worker-health.json"


def _write_worker_health_file(path: Path, *, worker_id: str) -> None:
    """原子更新 Worker 健康心跳文件，供 Kubernetes/Docker 探针离线核查。"""
    payload = json.dumps(
        {
            "worker_id": worker_id,
            "pid": os.getpid(),
            "updated_at": time.time(),
        },
        ensure_ascii=False,
    )
    with suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=str(path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_path, path)
        except Exception:
            with suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise


def claim_next_pending_run(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    lease_seconds: int = 45,
) -> int | None:
    """原子抢占一条待执行 TestRun（PostgreSQL 用 SKIP LOCKED，SQLite 用条件 UPDATE）。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))

    with session_factory() as session:
        bind = session.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)

        if is_pg:
            run = session.scalars(
                select(TestRun)
                .where(TestRun.status == "pending")
                .order_by(TestRun.id.asc())
                .with_for_update(skip_locked=True)
                .limit(1)
            ).first()
            if run is None:
                return None
            run.status = "running"
            run.worker_id = worker_id
            run.claimed_at = db_now
            run.heartbeat_at = db_now
            run.lease_expires_at = db_lease
            if run.started_at is None:
                run.started_at = db_now
            session.commit()
            return run.id

        candidate_id = session.scalar(
            select(TestRun.id)
            .where(TestRun.status == "pending")
            .order_by(TestRun.id.asc())
            .limit(1)
        )
        if candidate_id is None:
            return None
        res = session.execute(
            update(TestRun)
            .where(TestRun.id == candidate_id, TestRun.status == "pending")
            .values(
                status="running",
                worker_id=worker_id,
                claimed_at=db_now,
                heartbeat_at=db_now,
                lease_expires_at=db_lease,
                started_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(candidate_id) if int(getattr(res, "rowcount", 0) or 0) == 1 else None


async def execute_claimed_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str,
    settings: Settings | None = None,
    runs_dir: Path | None = None,
    cases_dir: Path | None = None,
) -> None:
    """在独立 Worker 进程中从数据库加载载荷、注入 stdin 凭据并流式完成该批次执行。"""
    active_settings = settings or get_settings()
    active_runs_dir = (runs_dir or Path(active_settings.runs_dir)).resolve()
    active_cases_dir = cases_dir or resolve_cases_dir(active_settings)

    def _prepare() -> (
        tuple[
            dict[str, Any],
            dict[str, Any],
            list[dict[str, Any]],
            tuple[str, ...],
            TestRun,
        ]
        | None
    ):
        with session_factory() as db:
            run = db.get(TestRun, run_id)
            if run is None or run.status == "cancelled":
                return None
            suite = db.get(TestSuite, run.suite_id)
            env = db.get(Environment, run.env_id) if run.env_id is not None else None
            if suite is None or env is None:
                return None
            input_payload, sanitized_payload, planned_items, secret_keys = (
                build_run_execution_context(
                    db,
                    suite,
                    env,
                    run_id=run.id,
                    cases_dir=active_cases_dir,
                    mask_request_headers=active_settings.mask_request_headers,
                    allow_private_network_urls=active_settings.allow_private_network_urls,
                    allow_draft=bool(run.allow_draft),
                    case_id_filter=run.case_id_filter,
                    settings=active_settings,
                )
            )
            db.expunge(run)
            return input_payload, sanitized_payload, planned_items, secret_keys, run

    try:
        prepared = await asyncio.to_thread(_prepare)
    except SuiteRunValidationError as exc:
        logger.warning("Worker failed to prepare run %s: %s", run_id, exc)
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id, worker_id=worker_id)
        return

    if prepared is None:
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id, worker_id=worker_id)
        return

    input_payload, sanitized_payload, planned_items, secret_keys, run = prepared
    run_dir = active_runs_dir / str(run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"
    stream_path = run_dir / "stream.ndjson"
    input_path.write_text(
        json.dumps(sanitized_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    stdin_payload_json = json.dumps(input_payload, ensure_ascii=False)

    handle = _ActiveRunHandle(run_id=run_id)
    _active_runs[run_id] = handle
    await _execute_run_in_background(
        run_id=run_id,
        input_path=input_path,
        output_path=output_path,
        session_factory=session_factory,
        handle=handle,
        timeout_seconds=float(run.timeout_seconds or active_settings.max_run_timeout_seconds),
        callback_url=run.callback_url,
        callback_meta=run.callback_meta,
        max_concurrent_runs=active_settings.max_concurrent_runs,
        allow_private_network_urls=active_settings.allow_private_network_urls,
        secret_keys=secret_keys,
        stdin_payload_json=stdin_payload_json,
        stream_path=stream_path,
        planned_items=planned_items,
        worker_id=worker_id,
        lease_seconds=active_settings.worker_lease_seconds,
        heartbeat_interval_seconds=active_settings.worker_heartbeat_interval_seconds,
        use_local_semaphore=False,
        settings=active_settings,
    )


async def reap_expired_leases(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings | None = None,
) -> int:
    """回收心跳超时的僵尸运行批次，保留已流式写入的用例结果并补齐 skipped。"""
    active_settings = settings or get_settings()
    active_cases_dir = resolve_cases_dir(active_settings)
    coord = get_coordinator(active_settings)
    lock_token = await asyncio.to_thread(coord.acquire_lock, "reaper:test_runs", ttl_seconds=15)
    if lock_token is None:
        return 0
    now = utc_now()

    try:
        def _find_expired() -> list[
            tuple[int, list[dict[str, Any]] | None, str | None, dict[str, Any] | None]
        ]:
            expired_items: list[
                tuple[int, list[dict[str, Any]] | None, str | None, dict[str, Any] | None]
            ] = []
            with session_factory() as db:
                db_now = _db_time(db, now)
                runs = list(
                    db.scalars(
                        select(TestRun).where(
                            TestRun.status == "running",
                            TestRun.lease_expires_at.is_not(None),
                            TestRun.lease_expires_at < db_now,
                        )
                    ).all()
                )
                for run in runs:
                    planned: list[dict[str, Any]] | None = None
                    suite = db.get(TestSuite, run.suite_id)
                    env = db.get(Environment, run.env_id) if run.env_id is not None else None
                    if suite is not None and env is not None:
                        with suppress(SuiteRunValidationError):
                            _inp, _san, planned, _sk = build_run_execution_context(
                                db,
                                suite,
                                env,
                                run_id=run.id,
                                cases_dir=active_cases_dir,
                                allow_draft=bool(run.allow_draft),
                                case_id_filter=run.case_id_filter,
                                settings=active_settings,
                            )
                    expired_items.append((run.id, planned, run.callback_url, run.callback_meta))
            return expired_items

        expired_runs = await asyncio.to_thread(_find_expired)
        reaped = 0
        for run_id, planned, cb_url, cb_meta in expired_runs:
            did_reap = await asyncio.to_thread(
                finalize_incomplete_run,
                session_factory,
                run_id,
                terminal_status="interrupted",
                skip_reason_msg="Skipped: execution interrupted (worker lease expired)",
                planned_items=planned,
                expected_status="running",
                require_expired_before=now,
            )
            if not did_reap:
                continue
            reaped += 1
            if cb_url:
                await _dispatch_run_callback(
                    session_factory,
                    run_id,
                    cb_url,
                    callback_meta=cb_meta,
                    allow_private_networks=active_settings.allow_private_network_urls,
                    settings=active_settings,
                )
        if reaped > 0:
            logger.warning("Reaped %d expired-lease test run(s) as interrupted", reaped)
        return reaped
    finally:
        await asyncio.to_thread(coord.release_lock, "reaper:test_runs", lock_token)


async def run_worker_loop(
    session_factory: sessionmaker[Session],
    *,
    concurrency: int = 4,
    ai_concurrency: int | None = None,
    poll_interval: float = 0.5,
    worker_id: str | None = None,
    settings: Settings | None = None,
    stop_event: asyncio.Event | None = None,
) -> None:
    """独立 Worker 主循环：抢占队列、监控心跳、回收僵尸租约并可选承担定时调度。"""
    active_settings = settings or get_settings()
    wid = worker_id or default_worker_id()
    coord = get_coordinator(active_settings)
    max_slots = max(1, int(concurrency))
    resolved_ai_conc = (
        ai_concurrency if ai_concurrency is not None else active_settings.max_concurrent_ai_jobs
    )
    max_ai_slots = max(1, int(resolved_ai_conc))
    in_flight: set[asyncio.Task[None]] = set()
    ai_in_flight: set[asyncio.Task[None]] = set()
    claimed_run_ids: set[int] = set()
    maintenance_ticker = (
        MaintenanceTicker(active_settings) if active_settings.enable_scheduler else None
    )
    last_reap_at = 0.0
    last_sched_at = 0.0
    poll_s = max(0.1, float(poll_interval))
    health_file = resolve_worker_health_file(active_settings)

    logger.info(
        "ApiPilot worker %s started (concurrency=%d, ai_concurrency=%d, coord=%s)",
        wid,
        max_slots,
        max_ai_slots,
        coord.mode,
    )
    try:
        _write_worker_health_file(health_file, worker_id=wid)
        while stop_event is None or not stop_event.is_set():
            await asyncio.to_thread(
                coord.heartbeat_worker,
                wid,
                ttl_seconds=max(20, int(active_settings.worker_lease_seconds)),
            )
            _write_worker_health_file(health_file, worker_id=wid)

            now_mono = asyncio.get_running_loop().time()
            if now_mono - last_reap_at >= 10.0:
                try:
                    await reap_expired_leases(session_factory, settings=active_settings)
                except Exception as exc:
                    logger.warning("Worker reap_expired_leases failed: %s", exc, exc_info=True)
                try:
                    await reap_expired_ai_job_leases(session_factory, settings=active_settings)
                except Exception as exc:
                    logger.warning(
                        "Worker reap_expired_ai_job_leases failed: %s", exc, exc_info=True
                    )
                last_reap_at = now_mono

            if active_settings.enable_scheduler and now_mono - last_sched_at >= 15.0:
                try:
                    await asyncio.to_thread(
                        dispatch_due_schedules,
                        session_factory,
                        settings=active_settings,
                    )
                    if maintenance_ticker is not None:
                        await asyncio.to_thread(maintenance_ticker.tick, session_factory)
                except Exception as exc:
                    logger.warning(
                        "Worker scheduler/maintenance tick failed: %s", exc, exc_info=True
                    )
                last_sched_at = now_mono

            while len(in_flight) < max_slots:
                claimed_id = await asyncio.to_thread(
                    claim_next_pending_run,
                    session_factory,
                    worker_id=wid,
                    lease_seconds=active_settings.worker_lease_seconds,
                )
                if claimed_id is None:
                    break
                claimed_run_ids.add(claimed_id)
                task = asyncio.create_task(
                    execute_claimed_run(
                        session_factory,
                        claimed_id,
                        worker_id=wid,
                        settings=active_settings,
                    )
                )
                in_flight.add(task)
                task.add_done_callback(in_flight.discard)

                def _discard_claimed(_t: asyncio.Task[None], rid: int = claimed_id) -> None:
                    claimed_run_ids.discard(rid)

                task.add_done_callback(_discard_claimed)

            while len(ai_in_flight) < max_ai_slots:
                claimed_ai_id = await asyncio.to_thread(
                    claim_next_pending_ai_job,
                    session_factory,
                    worker_id=wid,
                    lease_seconds=active_settings.ai_job_lease_seconds,
                )
                if claimed_ai_id is None:
                    break
                ai_task = asyncio.create_task(
                    execute_ai_generation_job(
                        session_factory,
                        claimed_ai_id,
                        worker_id=wid,
                        use_local_semaphore=False,
                        settings=active_settings,
                    )
                )
                ai_in_flight.add(ai_task)
                ai_task.add_done_callback(ai_in_flight.discard)

            await asyncio.sleep(poll_s)
    finally:
        all_tasks = in_flight | ai_in_flight
        if all_tasks:
            await asyncio.wait(all_tasks, timeout=active_settings.graceful_shutdown_timeout_seconds)
            for rid in list(claimed_run_ids):
                handle = _active_runs.get(rid)
                if handle is not None:
                    handle.request_shutdown()
            for t in list(all_tasks):
                if not t.done():
                    t.cancel()
            await asyncio.gather(*all_tasks, return_exceptions=True)
        await asyncio.to_thread(coord.remove_worker, wid)
        with suppress(OSError):
            health_file.unlink(missing_ok=True)
        logger.info("ApiPilot worker %s stopped cleanly", wid)
