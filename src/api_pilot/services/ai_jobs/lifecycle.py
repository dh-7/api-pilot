"""AI 异步任务状态机与租约维护：抢占、心跳续约、终态收尾、取消、恢复与回收。"""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from datetime import timedelta
from typing import Any

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.async_utils import claim_next_pending_row
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import AiGenerationJob
from api_pilot.models.base import utc_now
from api_pilot.services.ai_jobs.exceptions import (
    AiJobCancelConflictError,
    AiJobNotFoundError,
)
from api_pilot.services.ai_jobs.locks import (
    _active_ai_jobs,
    _background_ai_tasks,
)
from api_pilot.services.runner_service import _db_time

logger = logging.getLogger(__name__)

_TERMINAL_AI_JOB_STATUSES = frozenset(
    {"completed", "partial_completed", "failed", "cancelled", "interrupted"}
)
_ACTIVE_AI_JOB_STATUSES = ("pending", "running")


def claim_next_pending_ai_job(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    lease_seconds: int = 90,
) -> int | None:
    """原子抢占一条待执行 AI 生成任务（PostgreSQL SKIP LOCKED / SQLite 条件 UPDATE）。"""
    return claim_next_pending_row(
        session_factory,
        AiGenerationJob,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        min_lease_seconds=15,
        now=utc_now(),
        db_time_fn=_db_time,
        touch_updated_at=True,
    )


def _load_job_snapshot(
    session_factory: sessionmaker[Session],
    job_id: int,
) -> tuple[int, str, dict[str, Any], str] | None:
    with session_factory() as session:
        job = session.get(AiGenerationJob, job_id)
        if job is None:
            return None
        return (
            int(job.project_id),
            str(job.job_type),
            dict(job.request_payload or {}),
            str(job.status),
        )


def _mark_ai_job_running(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str,
    lease_seconds: int,
) -> bool:
    """使用条件原子 UPDATE 将 AI 任务转为 running，防止覆盖并发取消/终态。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(15, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        upd = session.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
                AiGenerationJob.cancel_requested_at.is_(None),
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == worker_id,
                ),
            )
            .values(
                status="running",
                worker_id=case(
                    (
                        or_(
                            AiGenerationJob.worker_id.is_(None),
                            AiGenerationJob.worker_id == "",
                        ),
                        worker_id,
                    ),
                    else_=AiGenerationJob.worker_id,
                ),
                claimed_at=func.coalesce(AiGenerationJob.claimed_at, db_now),
                started_at=func.coalesce(AiGenerationJob.started_at, db_now),
                heartbeat_at=db_now,
                lease_expires_at=db_lease,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _renew_ai_job_lease(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int,
) -> bool:
    """原子条件续约 AI 任务租约，若已取消、终态或被其他 Worker 接管则返回 False。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(15, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        conds: list[Any] = [
            AiGenerationJob.id == job_id,
            AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
            AiGenerationJob.cancel_requested_at.is_(None),
        ]
        if worker_id:
            conds.append(
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == worker_id,
                )
            )
        upd = session.execute(
            update(AiGenerationJob)
            .where(*conds)
            .values(
                heartbeat_at=db_now,
                lease_expires_at=db_lease,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _update_ai_job_stage(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    stage: str,
    message: str,
) -> None:
    now = utc_now()
    with session_factory() as session:
        db_now = _db_time(session, now)
        session.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status == "running",
            )
            .values(
                current_stage=stage,
                stage_message=message[:500],
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()


def _finalize_ai_job(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    status: str,
    stage: str = "done",
    stage_message: str,
    progress_completed: int | None = None,
    result_summary: dict[str, Any] | None = None,
    error_msg: str | None = None,
    expected_worker_id: str | None = None,
) -> bool:
    now = utc_now()
    with session_factory() as session:
        db_now = _db_time(session, now)
        conds: list[Any] = [
            AiGenerationJob.id == job_id,
            AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
        ]
        if expected_worker_id:
            conds.append(
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == expected_worker_id,
                )
            )
        values: dict[str, Any] = {
            "started_at": func.coalesce(AiGenerationJob.started_at, db_now),
            "status": status,
            "current_stage": stage,
            "stage_message": stage_message[:500],
            "error_msg": error_msg[:2000] if isinstance(error_msg, str) else error_msg,
            "lease_expires_at": None,
            "finished_at": func.coalesce(AiGenerationJob.finished_at, db_now),
            "updated_at": db_now,
        }
        if progress_completed is not None:
            values["progress_completed"] = progress_completed
        if result_summary is not None:
            values["result_summary"] = result_summary
        upd = session.execute(
            update(AiGenerationJob)
            .where(*conds)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        won = int(getattr(upd, "rowcount", 0) or 0) == 1
        if not won:
            logger.warning(
                "Skipping terminal update for AI job %s (already terminal or owned by another)",
                job_id,
            )
        return won


def mark_ai_job_cancel_requested_db(
    db: Session,
    job_id: int,
) -> tuple[bool, AiGenerationJob]:
    """同步写入 AI 任务取消状态（pending 直终态、running 标记中止），返回 (wait_running, job)。"""
    job = db.get(AiGenerationJob, job_id)
    if job is None:
        raise AiJobNotFoundError(f"AI generation job {job_id} not found")
    if job.status in _TERMINAL_AI_JOB_STATUSES:
        raise AiJobCancelConflictError(
            f"AI generation job {job_id} is already in terminal state '{job.status}'"
        )

    now = utc_now()
    db_now = _db_time(db, now)

    if job.status == "pending":
        res = db.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status == "pending",
            )
            .values(
                status="cancelled",
                current_stage="done",
                stage_message="任务已在排队阶段取消",
                cancel_requested_at=db_now,
                finished_at=db_now,
                lease_expires_at=None,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        db.commit()
        if int(getattr(res, "rowcount", 0) or 0) == 1:
            db.expire_all()
            refreshed = db.get(AiGenerationJob, job_id)
            assert refreshed is not None
            return False, refreshed

    running_upd = db.execute(
        update(AiGenerationJob)
        .where(
            AiGenerationJob.id == job_id,
            AiGenerationJob.status == "running",
        )
        .values(
            cancel_requested_at=db_now,
            stage_message="正在中止运行中的生成任务...",
            updated_at=db_now,
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if int(getattr(running_upd, "rowcount", 0) or 0) != 1:
        db.expire_all()
        latest = db.get(AiGenerationJob, job_id)
        if latest is None:
            raise AiJobNotFoundError(f"AI generation job {job_id} not found")
        if latest.status in _TERMINAL_AI_JOB_STATUSES:
            raise AiJobCancelConflictError(
                f"AI generation job {job_id} is already in terminal state '{latest.status}'"
            )
    db.expire_all()
    refreshed = db.get(AiGenerationJob, job_id)
    assert refreshed is not None
    return True, refreshed


async def dispatch_ai_job_cancel_signal(
    job_id: int,
    *,
    wait_running_task: bool,
    settings: Settings | None = None,
) -> None:
    """在主事件循环中广播分布式取消信号并中断本地在途 embedded 任务句柄。"""
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    await asyncio.to_thread(coord.publish_ai_job_cancel, job_id)
    handle = _active_ai_jobs.get(job_id)
    if handle is not None:
        handle.request_cancel()
        if wait_running_task and handle.outer_task is not None and not handle.outer_task.done():
            with suppress(Exception):
                await asyncio.wait({handle.outer_task}, timeout=0.35)


async def cancel_ai_generation_job(
    db: Session,
    job_id: int,
    *,
    settings: Settings | None = None,
) -> AiGenerationJob:
    """取消排队中或运行中的异步 AI 生成任务并触发即时中断信号。"""
    active_settings = settings or get_settings()
    wait_running_task, _marked = mark_ai_job_cancel_requested_db(db, job_id)
    await dispatch_ai_job_cancel_signal(
        job_id,
        wait_running_task=wait_running_task,
        settings=active_settings,
    )
    db.expire_all()
    refreshed = db.get(AiGenerationJob, job_id)
    assert refreshed is not None
    return refreshed


def recover_interrupted_ai_jobs(
    session_factory: sessionmaker[Session] | None = None,
    *,
    settings: Settings | None = None,
) -> int:
    """仅在 embedded 模式下于服务启动时清理单机遗留的未完成 AI 生成任务。"""
    active_settings = settings or get_settings()
    if active_settings.run_dispatch_mode != "embedded":
        return 0

    from api_pilot.core.db import SessionLocal

    active_factory = session_factory or SessionLocal
    now = utc_now()
    with active_factory() as session:
        stale = list(
            session.scalars(
                select(AiGenerationJob).where(
                    AiGenerationJob.status.in_(_ACTIVE_AI_JOB_STATUSES)
                )
            ).all()
        )
        if not stale:
            return 0
        db_now = _db_time(session, now)
        for job in stale:
            if job.started_at is None:
                job.started_at = db_now
            if job.cancel_requested_at is not None:
                job.status = "cancelled"
                job.stage_message = "任务已取消（服务重启收尾）"
            else:
                job.status = "interrupted"
                job.stage_message = "执行中断（服务重启前未完成）"
                job.error_msg = job.error_msg or "Service restarted before AI generation finished"
            job.current_stage = "done"
            job.lease_expires_at = None
            job.finished_at = db_now
            job.updated_at = db_now
        session.commit()
        logger.warning(
            "Recovered %d interrupted AI generation job(s) on embedded startup",
            len(stale),
        )
        return len(stale)


async def reap_expired_ai_job_leases(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings | None = None,
) -> int:
    """回收心跳超时的僵尸 AI 生成任务（分布式锁 + 原子条件更新防多 Worker 重复回收）。"""
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    lock_token = await asyncio.to_thread(coord.acquire_lock, "reaper:ai_jobs", ttl_seconds=15)
    if lock_token is None:
        return 0
    now = utc_now()

    def _reap() -> int:
        with session_factory() as db:
            db_now = _db_time(db, now)
            expired = list(
                db.scalars(
                    select(AiGenerationJob).where(
                        AiGenerationJob.status == "running",
                        AiGenerationJob.lease_expires_at.is_not(None),
                        AiGenerationJob.lease_expires_at < db_now,
                    )
                ).all()
            )
            if not expired:
                return 0
            reaped_count = 0
            for job in expired:
                if job.cancel_requested_at is not None:
                    term_status = "cancelled"
                    stage_msg = "任务已取消（租约回收）"
                    err_msg = job.error_msg
                else:
                    term_status = "interrupted"
                    stage_msg = "执行中断（Worker 租约超时）"
                    err_msg = job.error_msg or "Worker lease expired before completion"
                upd = db.execute(
                    update(AiGenerationJob)
                    .where(
                        AiGenerationJob.id == job.id,
                        AiGenerationJob.status == "running",
                        AiGenerationJob.lease_expires_at.is_not(None),
                        AiGenerationJob.lease_expires_at < db_now,
                    )
                    .values(
                        status=term_status,
                        current_stage="done",
                        stage_message=stage_msg,
                        error_msg=err_msg,
                        lease_expires_at=None,
                        finished_at=db_now,
                        updated_at=db_now,
                    )
                    .execution_options(synchronize_session=False)
                )
                if int(getattr(upd, "rowcount", 0) or 0) == 1:
                    reaped_count += 1
            db.commit()
            return reaped_count

    try:
        reaped = await asyncio.to_thread(_reap)
        if reaped > 0:
            logger.warning("Reaped %d expired-lease AI generation job(s)", reaped)
        return reaped
    finally:
        await asyncio.to_thread(coord.release_lock, "reaper:ai_jobs", lock_token)


def get_active_ai_job_count() -> int:
    """返回当前进程中活跃或排队的 AI 生成任务数。"""
    return len(_active_ai_jobs)


async def shutdown_active_ai_jobs(*, timeout_seconds: float = 10.0) -> int:
    """停机时优雅等待在途 AI 生成协程，超时后主动取消释放资源。"""
    pending_tasks = [task for task in list(_background_ai_tasks) if not task.done()]
    active_handles = list(_active_ai_jobs.values())
    if not pending_tasks and not active_handles:
        return 0

    wait_budget = max(0.1, float(timeout_seconds))
    if pending_tasks:
        _done, still_pending = await asyncio.wait(pending_tasks, timeout=wait_budget)
    else:
        still_pending = set()

    terminated = 0
    for handle in list(_active_ai_jobs.values()):
        handle.request_shutdown()
        terminated += 1

    if still_pending:
        for task in still_pending:
            if not task.done():
                task.cancel()
        await asyncio.gather(*still_pending, return_exceptions=True)

    return terminated
