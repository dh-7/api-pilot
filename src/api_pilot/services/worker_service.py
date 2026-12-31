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
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_job_service import (
    _active_ai_jobs,
    claim_next_pending_ai_job,
    execute_ai_generation_job,
    reap_expired_ai_job_leases,
)
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.maintenance_service import prune_local_orphan_run_dirs
from api_pilot.services.runner_service import (
    SuiteRunValidationError,
    _active_runs,
    _ActiveRunHandle,
    _db_time,
    _dispatch_run_callback,
    _execute_run_in_background,
    _mark_run_failed,
    build_run_execution_context,
    build_run_planned_items,
    finalize_incomplete_run,
)
from api_pilot.services.scheduler_service import (
    MaintenanceTicker,
    _dispatch_due_schedules_prepare,
    _run_deferred_embedded_dispatches,
)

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
    from api_pilot.core.async_utils import claim_next_pending_row

    return claim_next_pending_row(
        session_factory,
        TestRun,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        min_lease_seconds=10,
        now=utc_now(),
        db_time_fn=_db_time,
    )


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
    except Exception:
        logger.exception("Worker encountered unexpected error preparing run %s", run_id)
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id, worker_id=worker_id)
        return

    if prepared is None:
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id, worker_id=worker_id)
        return

    input_payload, sanitized_payload, planned_items, secret_keys, run = prepared
    run_dir = active_runs_dir / str(run_id)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"
    stream_path = run_dir / "stream.ndjson"

    def _write_sanitized_input() -> None:
        run_dir.mkdir(parents=True, exist_ok=True)
        input_path.write_text(
            json.dumps(sanitized_payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    handle: _ActiveRunHandle | None = None
    try:
        await asyncio.to_thread(_write_sanitized_input)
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
    except BaseException as exc:
        if handle is not None and _active_runs.get(run_id) is handle:
            _active_runs.pop(run_id, None)
        if isinstance(exc, asyncio.CancelledError):
            with suppress(Exception):
                await asyncio.shield(
                    asyncio.to_thread(
                        finalize_incomplete_run,
                        session_factory,
                        run_id,
                        terminal_status="interrupted",
                        skip_reason_msg="Skipped: worker shutting down",
                        planned_items=planned_items,
                        expected_status=("pending", "running"),
                        expected_worker_id=worker_id,
                    )
                )
            raise
        if isinstance(exc, Exception):
            with suppress(Exception):
                await asyncio.to_thread(
                    _mark_run_failed,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    planned_items=planned_items,
                    skip_reason_msg="Skipped: worker execution failed before background run",
                )
            logger.error(
                "Worker failed to execute run %s: %s",
                run_id,
                exc,
                exc_info=exc,
            )
            return
        raise


async def reap_expired_leases(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings | None = None,
) -> int:
    """回收心跳超时的僵尸运行批次，保留已流式写入的用例结果并补齐 skipped。"""
    active_settings = settings or get_settings()
    active_cases_dir = resolve_cases_dir(active_settings)
    coord = get_coordinator(active_settings)
    lock_token = await asyncio.to_thread(coord.acquire_lock, "reaper:test_runs", ttl_seconds=30)
    if lock_token is None:
        return 0
    now = utc_now()
    reaped = 0
    pending_callbacks: list[tuple[int, str, dict[str, Any] | None]] = []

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
                    try:
                        suite = db.get(TestSuite, run.suite_id)
                        if suite is not None:
                            planned = build_run_planned_items(
                                db,
                                suite,
                                cases_dir=active_cases_dir,
                                allow_draft=bool(run.allow_draft),
                                case_id_filter=run.case_id_filter,
                            )
                    except Exception as exc:
                        logger.warning(
                            "Reaper failed to build planned items for run %s: %s",
                            run.id,
                            exc,
                        )
                        planned = None
                    expired_items.append((run.id, planned, run.callback_url, run.callback_meta))
            return expired_items

        expired_runs = await asyncio.to_thread(_find_expired)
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
                pending_callbacks.append((run_id, cb_url, cb_meta))
        if reaped > 0:
            logger.warning("Reaped %d expired-lease test run(s) as interrupted", reaped)
    finally:
        await asyncio.to_thread(coord.release_lock, "reaper:test_runs", lock_token)

    for run_id, cb_url, cb_meta in pending_callbacks:
        await _dispatch_run_callback(
            session_factory,
            run_id,
            cb_url,
            callback_meta=cb_meta,
            allow_private_networks=active_settings.allow_private_network_urls,
            settings=active_settings,
        )
    return reaped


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
    claimed_ai_job_ids: set[int] = set()
    maintenance_ticker = (
        MaintenanceTicker(active_settings) if active_settings.enable_scheduler else None
    )
    maintenance_task: asyncio.Task[Any] | None = None
    heartbeat_task: asyncio.Task[None] | None = None
    reaper_task: asyncio.Task[None] | None = None
    schedule_task: asyncio.Task[None] | None = None
    local_cleanup_task: asyncio.Task[None] | None = None
    poll_s = max(0.1, float(poll_interval))
    hb_interval = min(10.0, max(2.0, float(active_settings.worker_heartbeat_interval_seconds)))
    hb_ttl = max(20, int(active_settings.worker_lease_seconds))
    reap_interval = max(5.0, min(float(active_settings.worker_lease_seconds) / 3.0, 15.0))
    health_file = resolve_worker_health_file(active_settings)

    async def _heartbeat_loop() -> None:
        while True:
            await asyncio.sleep(hb_interval)
            try:
                await asyncio.to_thread(coord.heartbeat_worker, wid, ttl_seconds=hb_ttl)
                await asyncio.to_thread(_write_worker_health_file, health_file, worker_id=wid)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Worker heartbeat refresh failed: %s", exc)

    async def _reaper_loop() -> None:
        while True:
            try:
                await reap_expired_leases(session_factory, settings=active_settings)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Worker reap_expired_leases failed: %s", exc, exc_info=True)
            try:
                await reap_expired_ai_job_leases(session_factory, settings=active_settings)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "Worker reap_expired_ai_job_leases failed: %s", exc, exc_info=True
                )
            await asyncio.sleep(reap_interval)

    async def _schedule_loop() -> None:
        nonlocal maintenance_task
        while True:
            try:
                triggered_ids, deferred = await asyncio.to_thread(
                    _dispatch_due_schedules_prepare,
                    session_factory,
                    settings=active_settings,
                )
                if deferred:
                    _run_deferred_embedded_dispatches(triggered_ids, deferred)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Worker schedule dispatch failed: %s", exc, exc_info=True)

            if maintenance_ticker is not None and (
                maintenance_task is None or maintenance_task.done()
            ):
                async def _run_maintenance() -> None:
                    try:
                        await asyncio.to_thread(maintenance_ticker.tick, session_factory)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.warning(
                            "Worker maintenance tick failed: %s", exc, exc_info=True
                        )

                # 单飞后台维护协程，防止大库 pg_dump 阻塞心跳刷新与任务抢占
                maintenance_task = asyncio.create_task(_run_maintenance())
            await asyncio.sleep(15.0)

    async def _local_orphan_cleanup_loop() -> None:
        # 每台 Worker 独立回收本机 /data/runs 孤儿目录（无 RWX 存储时防止 emptyDir 膨胀）
        while True:
            await asyncio.sleep(1800.0)
            try:
                skip_ids = set(claimed_run_ids)

                def _prune_once(protected: set[int] = skip_ids) -> int:
                    with session_factory() as cleanup_db:
                        return prune_local_orphan_run_dirs(
                            cleanup_db,
                            runs_dir=Path(active_settings.runs_dir),
                            skip_run_ids=protected,
                            min_age_seconds=3600.0,
                        )

                removed = await asyncio.to_thread(_prune_once)
                if removed > 0:
                    logger.info(
                        "Worker %s pruned %d local orphan run dir(s)",
                        wid,
                        removed,
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Worker local orphan cleanup failed: %s", exc)

    logger.info(
        "ApiPilot worker %s started (concurrency=%d, ai_concurrency=%d, coord=%s)",
        wid,
        max_slots,
        max_ai_slots,
        coord.mode,
    )
    try:
        # 启动后台心跳协程前先同步落盘首次健康文件与 Redis 心跳，避免探针冷启动误判
        await asyncio.to_thread(_write_worker_health_file, health_file, worker_id=wid)
        await asyncio.to_thread(coord.heartbeat_worker, wid, ttl_seconds=hb_ttl)
        heartbeat_task = asyncio.create_task(_heartbeat_loop())
        reaper_task = asyncio.create_task(_reaper_loop())
        local_cleanup_task = asyncio.create_task(_local_orphan_cleanup_loop())
        if active_settings.enable_scheduler:
            schedule_task = asyncio.create_task(_schedule_loop())

        consecutive_errors = 0
        while stop_event is None or not stop_event.is_set():
            while len(in_flight) < max_slots:
                try:
                    claimed_id = await asyncio.to_thread(
                        claim_next_pending_run,
                        session_factory,
                        worker_id=wid,
                        lease_seconds=active_settings.worker_lease_seconds,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    consecutive_errors += 1
                    logger.warning(
                        "Worker claim_next_pending_run failed (consecutive_errors=%d): %s",
                        consecutive_errors,
                        exc,
                    )
                    break
                consecutive_errors = 0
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

                def _on_run_task_done(
                    done_task: asyncio.Task[None],
                    rid: int = claimed_id,
                ) -> None:
                    in_flight.discard(done_task)
                    claimed_run_ids.discard(rid)
                    if done_task.cancelled():
                        return
                    exc = done_task.exception()
                    if exc is not None:
                        logger.error(
                            "Worker run task %s failed with unhandled exception: %s",
                            rid,
                            exc,
                            exc_info=exc,
                        )

                task.add_done_callback(_on_run_task_done)

            while len(ai_in_flight) < max_ai_slots:
                try:
                    claimed_ai_id = await asyncio.to_thread(
                        claim_next_pending_ai_job,
                        session_factory,
                        worker_id=wid,
                        lease_seconds=active_settings.ai_job_lease_seconds,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    consecutive_errors += 1
                    logger.warning(
                        "Worker claim_next_pending_ai_job failed (consecutive_errors=%d): %s",
                        consecutive_errors,
                        exc,
                    )
                    break
                consecutive_errors = 0
                if claimed_ai_id is None:
                    break
                claimed_ai_job_ids.add(claimed_ai_id)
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

                def _on_ai_task_done(
                    done_task: asyncio.Task[None],
                    jid: int = claimed_ai_id,
                ) -> None:
                    ai_in_flight.discard(done_task)
                    claimed_ai_job_ids.discard(jid)
                    if done_task.cancelled():
                        return
                    exc = done_task.exception()
                    if exc is not None:
                        logger.error(
                            "Worker AI job task %s failed with unhandled exception: %s",
                            jid,
                            exc,
                            exc_info=exc,
                        )

                ai_task.add_done_callback(_on_ai_task_done)

            if consecutive_errors > 0:
                sleep_seconds = min(5.0, poll_s * (2 ** min(consecutive_errors, 4)))
            else:
                sleep_seconds = poll_s
            await asyncio.sleep(sleep_seconds)
    finally:
        # 停机序：先停巡检与调度派发 → 保持心跳存活期间排干在途任务 → 最后收尾维护与心跳
        bg_stop_tasks = [
            t for t in (reaper_task, schedule_task, local_cleanup_task) if t is not None
        ]
        for t in bg_stop_tasks:
            t.cancel()
        if bg_stop_tasks:
            await asyncio.gather(*bg_stop_tasks, return_exceptions=True)

        all_tasks = in_flight | ai_in_flight
        if all_tasks:
            await asyncio.wait(all_tasks, timeout=active_settings.graceful_shutdown_timeout_seconds)
            for rid in list(claimed_run_ids):
                handle = _active_runs.get(rid)
                if handle is not None:
                    handle.request_shutdown()
            for jid in list(claimed_ai_job_ids):
                ai_handle = _active_ai_jobs.get(jid)
                if ai_handle is not None:
                    ai_handle.request_shutdown()
            for t in list(all_tasks):
                if not t.done():
                    t.cancel()
            await asyncio.gather(*all_tasks, return_exceptions=True)

        if maintenance_task is not None and not maintenance_task.done():
            maint_timeout = min(
                5.0,
                max(1.0, float(active_settings.graceful_shutdown_timeout_seconds) / 4.0),
            )
            _done, pending_maint = await asyncio.wait({maintenance_task}, timeout=maint_timeout)
            for mt in pending_maint:
                mt.cancel()
            if pending_maint:
                await asyncio.gather(*pending_maint, return_exceptions=True)

        if heartbeat_task is not None:
            heartbeat_task.cancel()
            with suppress(asyncio.CancelledError):
                await heartbeat_task

        await asyncio.to_thread(coord.remove_worker, wid)
        with suppress(OSError):
            health_file.unlink(missing_ok=True)
        logger.info("ApiPilot worker %s stopped cleanly", wid)
