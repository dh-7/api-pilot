"""Lightweight single-process Cron regression scheduler with SQLite atomic claim & SSRF guards."""

from __future__ import annotations

import asyncio
import inspect
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import CoordinatorBackend, get_coordinator
from api_pilot.core.security import parse_csv_list
from api_pilot.models import Environment, RegressionSchedule, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.cron_utils import next_run_time, parse_cron_expr, validate_timezone
from api_pilot.services.maintenance_service import cleanup_expired_runs, create_online_backup
from api_pilot.services.notification_service import parse_and_validate_webhook_url
from api_pilot.services.runner_service import (
    SuiteRunValidationError,
    create_and_schedule_suite_run,
    create_and_schedule_suite_run_async,
    prepare_suite_run_for_dispatch,
)

logger = logging.getLogger(__name__)


class ScheduleNotFoundError(LookupError):
    """Raised when a regression schedule or its target suite/env does not exist."""


class ScheduleValidationError(ValueError):
    """Raised when Cron expression, cross-project reference, or webhook URL is invalid."""


def _is_valid_db_id(value: object) -> bool:
    """校验主键位于 DB Integer 正数范围内，防止越界值进入 SQLite/PostgreSQL 绑定。"""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_DB_INT32_ID
    )


def _validate_schedule_targets(
    db: Session,
    *,
    project_id: int,
    suite_id: int,
    env_id: int,
    cron_expr: str,
    timezone: str = "UTC",
    notify_webhook_url: str | None,
    allow_private_networks: bool,
) -> None:
    try:
        parse_cron_expr(cron_expr)
        validate_timezone(timezone)
    except ValueError as exc:
        raise ScheduleValidationError(str(exc)) from exc

    if not _is_valid_db_id(project_id) or not _is_valid_db_id(suite_id):
        raise ScheduleNotFoundError(
            f"Test suite {suite_id} not found in project {project_id}"
        )
    suite = db.get(TestSuite, suite_id)
    if suite is None or suite.project_id != project_id:
        raise ScheduleValidationError(
            f"Test suite {suite_id} not found in project {project_id}"
        )
    if not _is_valid_db_id(env_id):
        raise ScheduleNotFoundError(
            f"Environment {env_id} not found in project {project_id}"
        )
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise ScheduleValidationError(
            f"Environment {env_id} not found in project {project_id}"
        )

    if notify_webhook_url and notify_webhook_url.strip():
        try:
            parse_and_validate_webhook_url(
                notify_webhook_url.strip(),
                allow_private_networks=allow_private_networks,
                allowed_hosts=parse_csv_list(get_settings().allowed_target_hosts),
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
    timezone: str = "UTC",
    enabled: bool = True,
    notify_webhook_url: str | None = None,
    settings: Settings | None = None,
) -> RegressionSchedule:
    """创建轻量级定时回归任务并计算首次 next_run_at。"""
    active_settings = settings or get_settings()
    clean_tz = (timezone or "UTC").strip() or "UTC"
    _validate_schedule_targets(
        db,
        project_id=project_id,
        suite_id=suite_id,
        env_id=env_id,
        cron_expr=cron_expr,
        timezone=clean_tz,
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
        timezone=clean_tz,
        enabled=enabled,
        notify_webhook_url=clean_hook,
        next_run_at=next_run_time(clean_cron, tz_name=clean_tz) if enabled else None,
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
    timezone: str | None = None,
    enabled: bool | None = None,
    notify_webhook_url: str | None = None,
    update_webhook: bool = False,
    settings: Settings | None = None,
) -> RegressionSchedule:
    """更新定时回归配置并重新计算 next_run_at。"""
    if not _is_valid_db_id(schedule_id):
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")
    sched = db.get(RegressionSchedule, schedule_id)
    if sched is None:
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")

    active_settings = settings or get_settings()
    target_suite_id = suite_id if suite_id is not None else sched.suite_id
    target_env_id = env_id if env_id is not None else sched.env_id
    target_cron = " ".join(cron_expr.strip().split()) if cron_expr is not None else sched.cron_expr
    target_tz = (
        (timezone.strip() or "UTC")
        if timezone is not None
        else (getattr(sched, "timezone", None) or "UTC")
    )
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
        timezone=target_tz,
        notify_webhook_url=target_hook,
        allow_private_networks=active_settings.allow_private_network_urls,
    )

    if name is not None:
        sched.name = name.strip()
    sched.suite_id = target_suite_id
    sched.env_id = target_env_id
    sched.cron_expr = target_cron
    sched.timezone = target_tz
    sched.enabled = target_enabled
    sched.notify_webhook_url = target_hook
    sched.next_run_at = (
        next_run_time(target_cron, tz_name=target_tz) if target_enabled else None
    )

    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


def _prepare_schedule_trigger(
    db: Session, schedule_id: int, settings: Settings | None
) -> tuple[RegressionSchedule, TestSuite, Environment, Settings, dict[str, Any]]:
    if not _is_valid_db_id(schedule_id):
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")
    sched = db.get(RegressionSchedule, schedule_id)
    if sched is None:
        raise ScheduleNotFoundError(f"Regression schedule {schedule_id} not found")
    if not _is_valid_db_id(sched.suite_id) or not _is_valid_db_id(sched.env_id):
        raise ScheduleValidationError("Schedule references missing suite or environment")
    suite = db.get(TestSuite, sched.suite_id)
    env = db.get(Environment, sched.env_id)
    if suite is None or env is None:
        raise ScheduleValidationError("Schedule references missing suite or environment")
    active = settings or get_settings()
    run_kw: dict[str, Any] = {
        "runs_dir": Path(active.runs_dir),
        "cases_dir": resolve_cases_dir(active),
        "callback_url": sched.notify_webhook_url,
        "callback_meta": {
            "trigger_source": "schedule", "schedule_id": sched.id, "schedule_name": sched.name
        },
        "max_concurrent_runs": active.max_concurrent_runs,
        "mask_request_headers": active.mask_request_headers,
        "allow_private_network_urls": active.allow_private_network_urls,
        "trigger_source": "schedule",
        "schedule_id": sched.id,
        "allow_draft": False,
        "settings": active,
    }
    return sched, suite, env, active, run_kw


def _record_schedule_triggered(db: Session, sched: RegressionSchedule, run: TestRun) -> TestRun:
    sched.last_run_id = run.id
    sched.last_triggered_at = utc_now()
    db.add(sched)
    db.commit()
    return run


def trigger_schedule_now(
    db: Session, schedule_id: int, *, settings: Settings | None = None
) -> TestRun:
    """手工立即触发一次指定的定时回归任务。"""
    sched, suite, env, _active, run_kw = _prepare_schedule_trigger(db, schedule_id, settings)
    run = create_and_schedule_suite_run(db, suite, env, **run_kw)
    return _record_schedule_triggered(db, sched, run)


def prepare_schedule_trigger_for_dispatch(
    db: Session,
    schedule_id: int,
    *,
    settings: Settings | None = None,
) -> tuple[TestRun, Callable[[], None] | None]:
    """在同步短 Session 内完成定时回归校验、入队落盘与触发记录，返回待主循环调用的调度回调。"""
    sched, suite, env, _active, run_kw = _prepare_schedule_trigger(db, schedule_id, settings)
    run, schedule_fn = prepare_suite_run_for_dispatch(db, suite, env, **run_kw)
    _record_schedule_triggered(db, sched, run)
    return run, schedule_fn


async def trigger_schedule_now_async(
    db: Session, schedule_id: int, *, settings: Settings | None = None
) -> TestRun:
    """异步路由专用的手工立即触发定时回归入口。"""
    sched, suite, env, _active, run_kw = _prepare_schedule_trigger(db, schedule_id, settings)
    run = await create_and_schedule_suite_run_async(db, suite, env, **run_kw)
    return _record_schedule_triggered(db, sched, run)


def _dispatch_due_schedules_prepare(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
    settings: Settings | None = None,
) -> tuple[list[int], list[tuple[int, int, Callable[[], None]]]]:
    """在工作线程内安全执行分布式锁抢占与 DB 入队，返回待主事件循环派发的 embedded 回调清单。"""
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    lock_token = coord.acquire_lock("scheduler:dispatch", ttl_seconds=30)
    if lock_token is None:
        return [], []
    try:
        return _dispatch_due_schedules_locked(
            session_factory,
            now=now,
            active_settings=active_settings,
        )
    finally:
        coord.release_lock("scheduler:dispatch", lock_token)


def _run_deferred_embedded_dispatches(
    triggered_run_ids: list[int],
    deferred_dispatches: list[tuple[int, int, Callable[[], None]]],
) -> list[int]:
    """在具备 running event loop 的主协程中触发 embedded 异步运行，投递失败自动剔除。"""
    failed_run_ids: set[int] = set()
    for sched_id, run_id, schedule_fn in deferred_dispatches:
        try:
            schedule_fn()
        except Exception:
            failed_run_ids.add(run_id)
            logger.exception(
                "Failed to schedule embedded run %s for schedule %s",
                run_id,
                sched_id,
            )
    if not failed_run_ids:
        return triggered_run_ids
    return [rid for rid in triggered_run_ids if rid not in failed_run_ids]


def dispatch_due_schedules(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
    settings: Settings | None = None,
) -> list[int]:
    """扫描到期调度并通过分布式锁与原子条件 UPDATE 防重入触发回归，返回本次启动的 run_id 列表。"""
    triggered_run_ids, deferred = _dispatch_due_schedules_prepare(
        session_factory,
        now=now,
        settings=settings,
    )
    return _run_deferred_embedded_dispatches(triggered_run_ids, deferred)


def _dispatch_due_schedules_locked(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
    active_settings: Settings,
) -> tuple[list[int], list[tuple[int, int, Callable[[], None]]]]:
    current_time = now if now is not None else utc_now()
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    else:
        current_time = current_time.astimezone(UTC)

    triggered_run_ids: list[int] = []
    deferred_dispatches: list[tuple[int, int, Callable[[], None]]] = []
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
                upcoming_dt = next_run_time(
                    sched.cron_expr,
                    after=current_time,
                    tz_name=getattr(sched, "timezone", "UTC") or "UTC",
                )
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
            if not _is_valid_db_id(sched.suite_id) or not _is_valid_db_id(sched.env_id):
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
                run, schedule_fn = prepare_suite_run_for_dispatch(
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
                if schedule_fn is not None:
                    deferred_dispatches.append((sched.id, run.id, schedule_fn))
            except SuiteRunValidationError as exc:
                logger.warning("Schedule %s skipped due to suite validation: %s", sched.id, exc)
            except Exception:
                logger.exception("Unexpected error dispatching schedule %s", sched.id)

    return triggered_run_ids, deferred_dispatches


def run_with_renewed_lock(
    coord: CoordinatorBackend,
    exec_lock_key: str,
    *,
    ttl_seconds: int,
    fn: Callable[[], None],
) -> bool:
    """持有分布式互斥锁执行维护任务，并启后台守护线程每 ttl/3 自动续期防长任务锁过期。"""
    return _run_with_renewed_lock(
        coord,
        exec_lock_key,
        ttl_seconds=ttl_seconds,
        fn=fn,
    )


def _renew_lock_supports_raise_on_error(coord: CoordinatorBackend) -> bool:
    """检测协调器 renew_lock 是否支持 raise_on_error（兼容旧自定义/mock 实现）。"""
    try:
        params = inspect.signature(coord.renew_lock).parameters
    except (TypeError, ValueError):
        return False
    if "raise_on_error" in params:
        return True
    return any(param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values())


def _renew_lock_call(
    coord: CoordinatorBackend,
    lock_key: str,
    token: str,
    *,
    ttl_seconds: int,
    supports_raise_on_error: bool,
) -> bool:
    if supports_raise_on_error:
        return bool(
            coord.renew_lock(
                lock_key,
                token,
                ttl_seconds=ttl_seconds,
                raise_on_error=True,
            )
        )
    return bool(coord.renew_lock(lock_key, token, ttl_seconds=ttl_seconds))


def _run_with_renewed_lock(
    coord: CoordinatorBackend,
    exec_lock_key: str,
    *,
    ttl_seconds: int,
    fn: Callable[[], None],
) -> bool:
    """持有分布式互斥锁执行维护任务，并启后台守护线程每 ttl/3 自动续期防长任务锁过期。"""
    lock_token = coord.acquire_lock(exec_lock_key, ttl_seconds=ttl_seconds)
    if lock_token is None:
        return False

    stop_event = threading.Event()
    renew_interval = max(0.05, float(ttl_seconds) / 3.0)
    backoff_cap = max(0.05, min(5.0, renew_interval))

    def _renew_loop() -> None:
        supports_raise_on_error = _renew_lock_supports_raise_on_error(coord)
        consecutive_errors = 0
        first_error_at: float | None = None
        wait_seconds = renew_interval
        while not stop_event.wait(wait_seconds):
            wait_seconds = renew_interval
            try:
                renewed = _renew_lock_call(
                    coord,
                    exec_lock_key,
                    lock_token,
                    ttl_seconds=ttl_seconds,
                    supports_raise_on_error=supports_raise_on_error,
                )
            except Exception as exc:
                # 区分瞬时通信异常与真实失锁：在完整 TTL 时间窗内持续退避重试
                now = time.monotonic()
                if first_error_at is None:
                    first_error_at = now
                consecutive_errors += 1
                elapsed = max(0.0, now - first_error_at)
                logger.warning(
                    "Transient error renewing maintenance lock %s "
                    "(attempt %d, elapsed %.2fs/%.2fs): %s",
                    exec_lock_key,
                    consecutive_errors,
                    elapsed,
                    float(ttl_seconds),
                    exc,
                )
                if elapsed >= float(ttl_seconds):
                    logger.error(
                        "Giving up renewing maintenance lock %s after %.2fs "
                        "of consecutive errors",
                        exec_lock_key,
                        elapsed,
                    )
                    break
                backoff = min(
                    backoff_cap,
                    0.5 * (2 ** min(consecutive_errors, 6)),
                )
                remaining = max(0.0, float(ttl_seconds) - elapsed)
                wait_seconds = min(backoff, remaining)
                continue
            if not renewed:
                logger.error(
                    "Maintenance lock %s lost (renew returned False); stopping renewer",
                    exec_lock_key,
                )
                break
            consecutive_errors = 0
            first_error_at = None

    renewer = threading.Thread(
        target=_renew_loop,
        name=f"apipilot-lock-renew-{exec_lock_key}",
        daemon=True,
    )
    renewer.start()
    try:
        fn()
        return True
    finally:
        stop_event.set()
        renewer.join(timeout=2.0)
        coord.release_lock(exec_lock_key, lock_token)


class MaintenanceTicker:
    """基于 Cron 表达式的轻量自动备份与数据保留清理调度器。"""

    def __init__(self, settings: Settings, *, now: datetime | None = None) -> None:
        self._settings = settings
        base_now = now or datetime.now(UTC)
        self._non_shared_backup_warned = False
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

    @staticmethod
    def _slot_key(due_at: datetime) -> str:
        aware = due_at.replace(tzinfo=UTC) if due_at.tzinfo is None else due_at.astimezone(UTC)
        return aware.strftime("%Y%m%d%H%M")

    def tick(
        self,
        session_factory: sessionmaker[Session],
        *,
        now: datetime | None = None,
    ) -> dict[str, bool]:
        """检查并执行到期的自动备份与清理任务（按计划分钟槽位幂等防多节点重入）。"""
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        ran = {"backup": False, "retention": False}

        if self.next_backup_at is not None and current >= self.next_backup_at:
            due_backup_at = self.next_backup_at
            self.next_backup_at = self._init_next(self._settings.auto_backup_cron, current)
            if (
                self._settings.run_dispatch_mode == "worker"
                and not self._settings.backup_storage_shared
            ):
                if not self._non_shared_backup_warned:
                    self._non_shared_backup_warned = True
                    logger.warning(
                        "Skipping scheduled local AUTO_BACKUP_CRON because "
                        "RUN_DISPATCH_MODE=worker and BACKUP_STORAGE_SHARED=false; "
                        "use standalone backup CronJob (`api-pilot backup`)."
                    )
            else:
                coord = get_coordinator(self._settings)
                slot_key = self._slot_key(due_backup_at)
                slot_lock_name = f"maintenance:backup:slot:{slot_key}"
                slot_token = coord.acquire_lock(slot_lock_name, ttl_seconds=3600)
                if slot_token is not None:
                    def _do_backup() -> None:
                        try:
                            record = create_online_backup(settings=self._settings)
                            logger.info("Scheduled online backup created: %s", record.filename)
                            ran["backup"] = True
                        except Exception:
                            logger.exception("Scheduled online backup failed")

                    try:
                        _run_with_renewed_lock(
                            coord,
                            "maintenance:backup:exec",
                            ttl_seconds=120,
                            fn=_do_backup,
                        )
                    finally:
                        # 抛错或被手工备份阻塞时释放槽位锁，允许同窗口其他节点接手
                        if not ran["backup"]:
                            coord.release_lock(slot_lock_name, slot_token)

        if self.next_retention_at is not None and current >= self.next_retention_at:
            due_retention_at = self.next_retention_at
            self.next_retention_at = self._init_next(self._settings.auto_retention_cron, current)
            coord = get_coordinator(self._settings)
            slot_key = self._slot_key(due_retention_at)
            slot_lock_name = f"maintenance:retention:slot:{slot_key}"
            slot_token = coord.acquire_lock(slot_lock_name, ttl_seconds=3600)
            if slot_token is not None:
                def _do_retention() -> None:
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

                try:
                    _run_with_renewed_lock(
                        coord,
                        "maintenance:retention:exec",
                        ttl_seconds=120,
                        fn=_do_retention,
                    )
                finally:
                    if not ran["retention"]:
                        coord.release_lock(slot_lock_name, slot_token)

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
                triggered_run_ids, deferred = await asyncio.to_thread(
                    _dispatch_due_schedules_prepare,
                    session_factory,
                    settings=active_settings,
                )
                # 回到主事件循环协程派发 embedded 异步任务，避免工作线程无 running loop 崩溃
                if deferred:
                    _run_deferred_embedded_dispatches(triggered_run_ids, deferred)
                await asyncio.to_thread(maintenance_ticker.tick, session_factory)
            except Exception:
                logger.exception("Error during scheduler tick")
            await asyncio.sleep(max(1.0, interval_seconds))
    except asyncio.CancelledError:
        logger.info("ApiPilot lightweight regression scheduler stopped cleanly")
        raise
