"""Lightweight single-process Cron regression scheduler with SQLite atomic claim & SSRF guards."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import validate_outbound_url
from api_pilot.models import Environment, RegressionSchedule, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.cron_utils import next_run_time, parse_cron_expr
from api_pilot.services.maintenance_service import cleanup_expired_runs, create_online_backup
from api_pilot.services.runner_service import (
    SuiteRunValidationError,
    create_and_schedule_suite_run,
)

logger = logging.getLogger(__name__)


class ScheduleNotFoundError(LookupError):
    """Raised when a regression schedule or its target suite/env does not exist."""


class ScheduleValidationError(ValueError):
    """Raised when Cron expression, cross-project reference, or webhook URL is invalid."""


def _validate_schedule_targets(
    db: Session,
    *,
    project_id: int,
    suite_id: int,
    env_id: int,
    cron_expr: str,
    notify_webhook_url: str | None,
    allow_private_networks: bool,
) -> None:
    try:
        parse_cron_expr(cron_expr)
    except ValueError as exc:
        raise ScheduleValidationError(str(exc)) from exc

    suite = db.get(TestSuite, suite_id)
    if suite is None or suite.project_id != project_id:
        raise ScheduleValidationError(
            f"Test suite {suite_id} not found in project {project_id}"
        )
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise ScheduleValidationError(
            f"Environment {env_id} not found in project {project_id}"
        )

    if notify_webhook_url and notify_webhook_url.strip():
        try:
            validate_outbound_url(
                notify_webhook_url.strip(),
                allow_private_networks=allow_private_networks,
            )
        except ValueError as exc:
            raise ScheduleValidationError(f"Invalid notify_webhook_url: {exc}") from exc


def create_schedule(
    db: Session,
    *,
    project_id: int,
    name: str,
    suite_id: int,
    env_id: int,
    cron_expr: str,
    enabled: bool = True,
    notify_webhook_url: str | None = None,
    settings: Settings | None = None,
) -> RegressionSchedule:
    """创建轻量级定时回归任务并计算首次 next_run_at。"""
    active_settings = settings or get_settings()
    _validate_schedule_targets(
        db,
        project_id=project_id,
        suite_id=suite_id,
        env_id=env_id,
        cron_expr=cron_expr,
        notify_webhook_url=notify_webhook_url,
        allow_private_networks=active_settings.allow_private_network_urls,
    )
    clean_cron = " ".join(cron_expr.strip().split())
    clean_hook = (
        notify_webhook_url.strip()
        if isinstance(notify_webhook_url, str) and notify_webhook_url.strip()
        else None
    )
    sched = RegressionSchedule(
        project_id=project_id,
        suite_id=suite_id,
        env_id=env_id,
        name=name.strip(),
        cron_expr=clean_cron,
        enabled=enabled,
        notify_webhook_url=clean_hook,
        next_run_at=next_run_time(clean_cron) if enabled else None,
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


def update_schedule(
    db: Session,
    schedule_id: int,
    *,
    name: str | None = None,
    suite_id: int | None = None,
    env_id: int | None = None,
    cron_expr: str | None = None,
    enabled: bool | None = None,
    notify_webhook_url: str | None = None,
    update_webhook: bool = False,
    settings: Settings | None = None,
) -> RegressionSchedule:
    """更新定时回归配置并重新计算 next_run_at。"""
    sched = db.get(RegressionSchedule, schedule_id)
    if sched is None:
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")

    active_settings = settings or get_settings()
    target_suite_id = suite_id if suite_id is not None else sched.suite_id
    target_env_id = env_id if env_id is not None else sched.env_id
    target_cron = " ".join(cron_expr.strip().split()) if cron_expr is not None else sched.cron_expr
    target_hook = (
        (
            notify_webhook_url.strip()
            if isinstance(notify_webhook_url, str) and notify_webhook_url.strip()
            else None
        )
        if update_webhook
        else sched.notify_webhook_url
    )
    target_enabled = enabled if enabled is not None else sched.enabled

    _validate_schedule_targets(
        db,
        project_id=sched.project_id,
        suite_id=target_suite_id,
        env_id=target_env_id,
        cron_expr=target_cron,
        notify_webhook_url=target_hook,
        allow_private_networks=active_settings.allow_private_network_urls,
    )

    if name is not None:
        sched.name = name.strip()
    sched.suite_id = target_suite_id
    sched.env_id = target_env_id
    sched.cron_expr = target_cron
    sched.enabled = target_enabled
    sched.notify_webhook_url = target_hook
    sched.next_run_at = next_run_time(target_cron) if target_enabled else None

    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


def trigger_schedule_now(
    db: Session,
    schedule_id: int,
    *,
    settings: Settings | None = None,
) -> TestRun:
    """手工立即触发一次指定的定时回归任务。"""
    sched = db.get(RegressionSchedule, schedule_id)
    if sched is None:
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")
    suite = db.get(TestSuite, sched.suite_id)
    env = db.get(Environment, sched.env_id)
    if suite is None or env is None:
        raise ScheduleValidationError("Schedule references missing suite or environment")

    active_settings = settings or get_settings()
    run = create_and_schedule_suite_run(
        db,
        suite,
        env,
        runs_dir=Path(active_settings.runs_dir),
        cases_dir=resolve_cases_dir(active_settings),
        callback_url=sched.notify_webhook_url,
        callback_meta={
            "trigger_source": "schedule",
            "schedule_id": sched.id,
            "schedule_name": sched.name,
        },
        max_concurrent_runs=active_settings.max_concurrent_runs,
        mask_request_headers=active_settings.mask_request_headers,
        allow_private_network_urls=active_settings.allow_private_network_urls,
        trigger_source="schedule",
        schedule_id=sched.id,
        allow_draft=False,
        settings=active_settings,
    )
    sched.last_run_id = run.id
    sched.last_triggered_at = utc_now()
    db.add(sched)
    db.commit()
    return run


def dispatch_due_schedules(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
    settings: Settings | None = None,
) -> list[int]:
    """扫描到期调度并通过分布式锁与原子条件 UPDATE 防重入触发回归，返回本次启动的 run_id 列表。"""
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    lock_token = coord.acquire_lock("scheduler:dispatch", ttl_seconds=30)
    if lock_token is None:
        return []
    try:
        return _dispatch_due_schedules_locked(
            session_factory,
            now=now,
            active_settings=active_settings,
        )
    finally:
        coord.release_lock("scheduler:dispatch", lock_token)


def _dispatch_due_schedules_locked(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
    active_settings: Settings,
) -> list[int]:
    current_time = now if now is not None else utc_now()
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    else:
        current_time = current_time.astimezone(UTC)

    triggered_run_ids: list[int] = []
    with session_factory() as db:
        is_sqlite = db.get_bind() is not None and db.get_bind().dialect.name == "sqlite"
        # SQLite 将 DateTime 存储为无时区字符串，统一按 UTC naive 比较；PostgreSQL 保留 aware UTC
        db_now = current_time.replace(tzinfo=None) if is_sqlite else current_time
        candidates = list(
            db.scalars(
                select(RegressionSchedule)
                .where(
                    RegressionSchedule.enabled.is_(True),
                    RegressionSchedule.next_run_at.is_not(None),
                    RegressionSchedule.next_run_at <= db_now,
                )
                .order_by(RegressionSchedule.next_run_at, RegressionSchedule.id)
            ).all()
        )
        for sched in candidates:
            try:
                upcoming_dt = next_run_time(sched.cron_expr, after=current_time)
                upcoming = upcoming_dt.replace(tzinfo=None) if is_sqlite else upcoming_dt
            except ValueError as exc:
                logger.warning("Disabling schedule %s with invalid cron: %s", sched.id, exc)
                sched.enabled = False
                sched.next_run_at = None
                db.commit()
                continue

            # 原子条件更新抢占本次触发槽位，禁用 ORM 内存 evaluate 避免 naive/aware 比较冲突
            claim = db.execute(
                update(RegressionSchedule)
                .where(
                    RegressionSchedule.id == sched.id,
                    RegressionSchedule.enabled.is_(True),
                    RegressionSchedule.next_run_at <= db_now,
                )
                .values(next_run_at=upcoming, last_triggered_at=db_now)
                .execution_options(synchronize_session=False)
            )
            db.commit()
            rowcount = int(getattr(claim, "rowcount", 0) or 0)
            if rowcount != 1:
                continue

            # 若同 suite 仍有在途执行批次，跳过本次以防任务堆积
            active_run = db.scalars(
                select(TestRun).where(
                    TestRun.suite_id == sched.suite_id,
                    TestRun.status.in_(("pending", "running")),
                )
            ).first()
            if active_run is not None:
                logger.info(
                    "Skipping schedule %s because suite %s already has active run %s",
                    sched.id,
                    sched.suite_id,
                    active_run.id,
                )
                continue

            suite = db.get(TestSuite, sched.suite_id)
            env = db.get(Environment, sched.env_id)
            if suite is None or env is None:
                continue

            try:
                run = create_and_schedule_suite_run(
                    db,
                    suite,
                    env,
                    runs_dir=Path(active_settings.runs_dir),
                    cases_dir=resolve_cases_dir(active_settings),
                    callback_url=sched.notify_webhook_url,
                    callback_meta={
                        "trigger_source": "schedule",
                        "schedule_id": sched.id,
                        "schedule_name": sched.name,
                    },
                    max_concurrent_runs=active_settings.max_concurrent_runs,
                    mask_request_headers=active_settings.mask_request_headers,
                    allow_private_network_urls=active_settings.allow_private_network_urls,
                    trigger_source="schedule",
                    schedule_id=sched.id,
                    allow_draft=False,
                    settings=active_settings,
                )
                refreshed = db.get(RegressionSchedule, sched.id)
                if refreshed is not None:
                    refreshed.last_run_id = run.id
                    db.commit()
                triggered_run_ids.append(run.id)
            except SuiteRunValidationError as exc:
                logger.warning("Schedule %s skipped due to suite validation: %s", sched.id, exc)
            except Exception:
                logger.exception("Unexpected error dispatching schedule %s", sched.id)

    return triggered_run_ids


class MaintenanceTicker:
    """基于 Cron 表达式的轻量自动备份与数据保留清理调度器。"""

    def __init__(self, settings: Settings, *, now: datetime | None = None) -> None:
        self._settings = settings
        base_now = now or datetime.now(UTC)
        self.next_backup_at = self._init_next(settings.auto_backup_cron, base_now)
        self.next_retention_at = self._init_next(settings.auto_retention_cron, base_now)

    @staticmethod
    def _init_next(cron_expr: str, now: datetime) -> datetime | None:
        cleaned = (cron_expr or "").strip()
        if not cleaned:
            return None
        try:
            return next_run_time(cleaned, after=now)
        except ValueError as exc:
            logger.warning("Ignoring invalid maintenance cron %r: %s", cleaned, exc)
            return None

    def tick(
        self,
        session_factory: sessionmaker[Session],
        *,
        now: datetime | None = None,
    ) -> dict[str, bool]:
        """检查并执行到期的自动备份与清理任务。"""
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        ran = {"backup": False, "retention": False}

        if self.next_backup_at is not None and current >= self.next_backup_at:
            self.next_backup_at = self._init_next(self._settings.auto_backup_cron, current)
            coord = get_coordinator(self._settings)
            lock_token = coord.acquire_lock("maintenance:backup", ttl_seconds=120)
            if lock_token is not None:
                try:
                    record = create_online_backup(settings=self._settings)
                    logger.info("Scheduled online backup created: %s", record.filename)
                    ran["backup"] = True
                except Exception:
                    logger.exception("Scheduled online backup failed")
                finally:
                    coord.release_lock("maintenance:backup", lock_token)

        if self.next_retention_at is not None and current >= self.next_retention_at:
            self.next_retention_at = self._init_next(self._settings.auto_retention_cron, current)
            coord = get_coordinator(self._settings)
            lock_token = coord.acquire_lock("maintenance:retention", ttl_seconds=120)
            if lock_token is not None:
                try:
                    with session_factory() as db:
                        res = cleanup_expired_runs(db, settings=self._settings)
                    logger.info(
                        "Scheduled retention cleanup finished: runs=%d dirs=%d audit=%d llm=%d",
                        res.deleted_runs,
                        res.deleted_run_dirs,
                        res.deleted_audit_logs,
                        res.deleted_llm_usage_logs,
                    )
                    ran["retention"] = True
                except Exception:
                    logger.exception("Scheduled retention cleanup failed")
                finally:
                    coord.release_lock("maintenance:retention", lock_token)

        return ran


async def scheduler_loop(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings | None = None,
    interval_seconds: float = 15.0,
) -> None:
    """后台轻量化定时调度协程，配合 FastAPI lifespan 启动与取消回收。"""
    active_settings = settings or get_settings()
    maintenance_ticker = MaintenanceTicker(active_settings)
    logger.info("ApiPilot lightweight regression scheduler started (poll=%ss)", interval_seconds)
    try:
        while True:
            try:
                await asyncio.to_thread(
                    dispatch_due_schedules,
                    session_factory,
                    settings=active_settings,
                )
                await asyncio.to_thread(maintenance_ticker.tick, session_factory)
            except Exception:
                logger.exception("Error during scheduler tick")
            await asyncio.sleep(max(1.0, interval_seconds))
    except asyncio.CancelledError:
        logger.info("ApiPilot lightweight regression scheduler stopped cleanly")
        raise
