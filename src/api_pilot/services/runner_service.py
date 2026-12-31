"""异步测试集执行调度服务 Facade（保留全量公共与内部符号重导出）。"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import session_factory_from_db
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.runner.background import (
    _SUBPROCESS_TIMEOUT_SECONDS as _SUBPROCESS_TIMEOUT_SECONDS,
    EXECUTOR_PATH as EXECUTOR_PATH,
    PROJECT_ROOT as PROJECT_ROOT,
    _active_runs as _active_runs,
    _dispatch_run_callback as _dispatch_run_callback,
    _execute_run_in_background as _execute_run_in_background,
)
from api_pilot.services.runner.context_builder import (
    build_planned_items as build_planned_items,
    build_run_execution_context as build_run_execution_context,
    build_run_planned_items as build_run_planned_items,
    expand_suite_execution_cases as expand_suite_execution_cases,
)
from api_pilot.services.runner.finalize import (
    InvalidRunCancelStateError as InvalidRunCancelStateError,
    SuiteRunValidationError as SuiteRunValidationError,
    TestRunNotFoundError as TestRunNotFoundError,
    _backfill_missing_skipped_and_recompute as _backfill_missing_skipped_and_recompute,
    _db_time as _db_time,
    _finalize_streamed_run as _finalize_streamed_run,
    _ingest_stream_items as _ingest_stream_items,
    _mark_run_cancelled as _mark_run_cancelled,
    _mark_run_failed as _mark_run_failed,
    _mark_run_running as _mark_run_running,
    _persist_run_result as _persist_run_result,
    _renew_run_lease as _renew_run_lease,
    backfill_cancelled_run_skipped as backfill_cancelled_run_skipped,
    finalize_incomplete_run as finalize_incomplete_run,
)
from api_pilot.services.runner.stream_reader import (
    _read_new_stream_lines as _read_new_stream_lines,
    _sanitize_run_input_file as _sanitize_run_input_file,
    sanitize_stale_run_inputs as sanitize_stale_run_inputs,
)
from api_pilot.services.runner.subprocess_exec import (
    _SUBPROCESS_ENV_ALLOWLIST as _SUBPROCESS_ENV_ALLOWLIST,
    _ActiveRunHandle as _ActiveRunHandle,
    _build_subprocess_env as _build_subprocess_env,
    _close_async_subprocess_transport as _close_async_subprocess_transport,
    _compute_subprocess_timeout,
    _run_pytest_subprocess_sync as _run_pytest_subprocess_sync,
    _subprocess_group_kwargs as _subprocess_group_kwargs,
    _terminate_subprocess_tree as _terminate_subprocess_tree,
)

_TERMINAL_RUN_STATUSES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "interrupted"}
)
_background_tasks: set[asyncio.Task[None]] = set()
logger = logging.getLogger(__name__)


async def wait_for_run_completion(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    timeout_seconds: float = 120.0,
) -> TestRun | None:
    """Poll a TestRun until it reaches a terminal status or timeout expires."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        def _fetch() -> TestRun | None:
            with session_factory() as session:
                return session.get(TestRun, run_id)

        run = await asyncio.to_thread(_fetch)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return run
        if time.monotonic() >= deadline:
            return run
        await asyncio.sleep(0.15)


def cancel_suite_run(
    db: Session,
    run_id: int,
    *,
    settings: Settings | None = None,
) -> TestRun:
    """原子 CAS 取消在途测试批次，并在同一事务内补齐未执行项为 skipped 后广播取消信号。"""
    from sqlalchemy import func, update

    active_settings = settings or get_settings()
    now = _db_time(db, utc_now())
    stmt = (
        update(TestRun)
        .where(TestRun.id == run_id, TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)))
        .values(
            status="cancelled",
            lease_expires_at=None,
            started_at=func.coalesce(TestRun.started_at, now),
            finished_at=func.coalesce(TestRun.finished_at, now),
        )
        .execution_options(synchronize_session=False)
    )
    result = db.execute(stmt)
    if int(getattr(result, "rowcount", 0) or 0) == 0:
        db.rollback()
        db.expire_all()
        existing = db.get(TestRun, run_id)
        if existing is None:
            raise TestRunNotFoundError(f"Test run {run_id} not found")
        raise InvalidRunCancelStateError(
            f"Test run {run_id} is already in terminal state '{existing.status}'"
        )

    db.expire_all()
    run = db.get(TestRun, run_id)
    if run is not None:
        suite = db.get(TestSuite, run.suite_id)
        if suite is not None:
            try:
                planned_items = build_run_planned_items(
                    db,
                    suite,
                    cases_dir=resolve_cases_dir(active_settings),
                    allow_draft=bool(run.allow_draft),
                    case_id_filter=run.case_id_filter,
                )
            except Exception as exc:
                logger.warning("Cancel planned item build skipped for run %s: %s", run_id, exc)
            else:
                _backfill_missing_skipped_and_recompute(
                    db,
                    run,
                    planned_items,
                    skip_reason_msg="Skipped: run cancelled",
                )
    db.commit()

    get_coordinator(settings).publish_run_cancel(run_id)
    handle = _active_runs.get(run_id)
    if handle is not None:
        handle.request_cancel()

    db.expire_all()
    refreshed = db.get(TestRun, run_id)
    assert refreshed is not None
    return refreshed


def _write_sanitized_input_sync(input_path: Path, sanitized_payload: dict[str, Any]) -> None:
    input_path.parent.mkdir(parents=True, exist_ok=True)
    input_path.write_text(
        json.dumps(sanitized_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _prepare_pending_suite_run(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    cases_dir: Path | None,
    callback_url: str | None,
    callback_meta: dict[str, Any] | None,
    mask_request_headers: bool,
    allow_private_network_urls: bool,
    trigger_source: str,
    schedule_id: int | None,
    allow_draft: bool,
    case_id_filter: list[int] | None,
    timeout_seconds: int | None,
    parent_run_id: int | None,
    runtime_settings: Settings,
) -> tuple[TestRun, dict[str, Any], dict[str, Any], list[dict[str, Any]], tuple[str, ...], float]:
    input_payload, sanitized_payload, planned_items, secret_keys_tuple = (
        build_run_execution_context(
            db,
            suite,
            env,
            run_id=0,
            cases_dir=cases_dir,
            mask_request_headers=mask_request_headers,
            allow_private_network_urls=allow_private_network_urls,
            allow_draft=allow_draft,
            case_id_filter=case_id_filter,
            settings=runtime_settings,
        )
    )
    computed_timeout = _compute_subprocess_timeout(
        input_payload["cases"],
        max_timeout_seconds=runtime_settings.max_run_timeout_seconds,
    )
    effective_timeout = int(suite.timeout_seconds or timeout_seconds or computed_timeout)
    max_cap = max(120, runtime_settings.max_run_timeout_seconds)
    effective_timeout = max(10, min(effective_timeout, max_cap))

    test_run = TestRun(
        suite_id=suite.id,
        env_id=env.id,
        status="pending",
        total=len(planned_items),
        passed=0,
        failed=0,
        skipped=0,
        duration_ms=0,
        trigger_source=trigger_source,
        schedule_id=schedule_id,
        timeout_seconds=effective_timeout,
        allow_draft=allow_draft,
        case_id_filter=list(case_id_filter) if case_id_filter is not None else None,
        parent_run_id=parent_run_id,
        callback_url=callback_url,
        callback_meta=callback_meta,
    )
    db.add(test_run)
    db.commit()
    db.refresh(test_run)

    input_payload["run_id"] = test_run.id
    sanitized_payload["run_id"] = test_run.id
    return (
        test_run,
        input_payload,
        sanitized_payload,
        planned_items,
        secret_keys_tuple,
        float(effective_timeout),
    )


def _schedule_embedded_run_task_with_factory(
    session_factory: sessionmaker[Session],
    *,
    test_run_id: int,
    runs_dir: Path,
    input_payload: dict[str, Any],
    planned_items: list[dict[str, Any]],
    secret_keys_tuple: tuple[str, ...],
    timeout_seconds: float,
    callback_url: str | None,
    callback_meta: dict[str, Any] | None,
    max_concurrent_runs: int,
    allow_private_network_urls: bool,
    runtime_settings: Settings,
) -> None:
    run_dir = runs_dir / str(test_run_id)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"
    stream_path = run_dir / "stream.ndjson"
    handle = _ActiveRunHandle(run_id=test_run_id)
    _active_runs[test_run_id] = handle
    stdin_json = json.dumps(input_payload, ensure_ascii=False)
    try:
        coro = _execute_run_in_background(
            run_id=test_run_id,
            input_path=input_path,
            output_path=output_path,
            session_factory=session_factory,
            handle=handle,
            timeout_seconds=timeout_seconds,
            callback_url=callback_url,
            callback_meta=callback_meta,
            max_concurrent_runs=max_concurrent_runs,
            allow_private_network_urls=allow_private_network_urls,
            secret_keys=secret_keys_tuple,
            stdin_payload_json=stdin_json,
            stream_path=stream_path,
            planned_items=planned_items,
            worker_id="embedded",
            lease_seconds=runtime_settings.worker_lease_seconds,
            heartbeat_interval_seconds=runtime_settings.worker_heartbeat_interval_seconds,
            settings=runtime_settings,
        )
        try:
            task = asyncio.create_task(coro)
        except Exception:
            coro.close()
            raise
    except Exception:
        # 投递失败时立即回收内存句柄并标记 DB 为 failed，防残留僵尸 pending 饿死定时调度
        _active_runs.pop(test_run_id, None)
        _mark_run_failed(session_factory, test_run_id, worker_id="embedded")
        raise
    handle.bind_task(task)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def _schedule_embedded_run_task(
    db: Session,
    *,
    test_run_id: int,
    runs_dir: Path,
    input_payload: dict[str, Any],
    planned_items: list[dict[str, Any]],
    secret_keys_tuple: tuple[str, ...],
    timeout_seconds: float,
    callback_url: str | None,
    callback_meta: dict[str, Any] | None,
    max_concurrent_runs: int,
    allow_private_network_urls: bool,
    runtime_settings: Settings,
) -> None:
    _schedule_embedded_run_task_with_factory(
        session_factory_from_db(db),
        test_run_id=test_run_id,
        runs_dir=runs_dir,
        input_payload=input_payload,
        planned_items=planned_items,
        secret_keys_tuple=secret_keys_tuple,
        timeout_seconds=timeout_seconds,
        callback_url=callback_url,
        callback_meta=callback_meta,
        max_concurrent_runs=max_concurrent_runs,
        allow_private_network_urls=allow_private_network_urls,
        runtime_settings=runtime_settings,
    )


def prepare_suite_run_for_dispatch(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    runs_dir: Path,
    cases_dir: Path | None = None,
    callback_url: str | None = None,
    callback_meta: dict[str, Any] | None = None,
    max_concurrent_runs: int = 4,
    mask_request_headers: bool = True,
    allow_private_network_urls: bool = True,
    trigger_source: str = "manual",
    schedule_id: int | None = None,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
    parent_run_id: int | None = None,
    timeout_seconds: int | None = None,
    settings: Settings | None = None,
) -> tuple[TestRun, Callable[[], None] | None]:
    """完成 DB 入队与脱敏 input.json 落盘，embedded 模式返回待主事件循环调用的调度回调。"""
    runtime_settings = settings or get_settings()
    (
        test_run,
        input_payload,
        sanitized_payload,
        planned_items,
        secret_keys_tuple,
        effective_timeout,
    ) = _prepare_pending_suite_run(
        db,
        suite,
        env,
        cases_dir=cases_dir,
        callback_url=callback_url,
        callback_meta=callback_meta,
        mask_request_headers=mask_request_headers,
        allow_private_network_urls=allow_private_network_urls,
        trigger_source=trigger_source,
        schedule_id=schedule_id,
        allow_draft=allow_draft,
        case_id_filter=case_id_filter,
        timeout_seconds=timeout_seconds,
        parent_run_id=parent_run_id,
        runtime_settings=runtime_settings,
    )

    if runtime_settings.run_dispatch_mode == "worker":
        return test_run, None

    session_factory = session_factory_from_db(db)
    input_path = runs_dir / str(test_run.id) / "input.json"
    try:
        _write_sanitized_input_sync(input_path, sanitized_payload)
    except Exception:
        _mark_run_failed(session_factory, test_run.id, worker_id="embedded")
        raise

    run_id = test_run.id

    def _schedule() -> None:
        _schedule_embedded_run_task_with_factory(
            session_factory,
            test_run_id=run_id,
            runs_dir=runs_dir,
            input_payload=input_payload,
            planned_items=planned_items,
            secret_keys_tuple=secret_keys_tuple,
            timeout_seconds=effective_timeout,
            callback_url=callback_url,
            callback_meta=callback_meta,
            max_concurrent_runs=max_concurrent_runs,
            allow_private_network_urls=allow_private_network_urls,
            runtime_settings=runtime_settings,
        )

    return test_run, _schedule


def create_and_schedule_suite_run(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    runs_dir: Path,
    cases_dir: Path | None = None,
    callback_url: str | None = None,
    callback_meta: dict[str, Any] | None = None,
    max_concurrent_runs: int = 4,
    mask_request_headers: bool = True,
    allow_private_network_urls: bool = True,
    trigger_source: str = "manual",
    schedule_id: int | None = None,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
    parent_run_id: int | None = None,
    timeout_seconds: int | None = None,
    settings: Settings | None = None,
) -> TestRun:
    """创建 pending 执行批次：worker 模式纯事务入队，embedded 模式附带内存级异步执行。"""
    test_run, schedule_fn = prepare_suite_run_for_dispatch(
        db,
        suite,
        env,
        runs_dir=runs_dir,
        cases_dir=cases_dir,
        callback_url=callback_url,
        callback_meta=callback_meta,
        max_concurrent_runs=max_concurrent_runs,
        mask_request_headers=mask_request_headers,
        allow_private_network_urls=allow_private_network_urls,
        trigger_source=trigger_source,
        schedule_id=schedule_id,
        allow_draft=allow_draft,
        case_id_filter=case_id_filter,
        parent_run_id=parent_run_id,
        timeout_seconds=timeout_seconds,
        settings=settings,
    )
    if schedule_fn is not None:
        schedule_fn()
    return test_run


async def create_and_schedule_suite_run_async(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    runs_dir: Path,
    cases_dir: Path | None = None,
    callback_url: str | None = None,
    callback_meta: dict[str, Any] | None = None,
    max_concurrent_runs: int = 4,
    mask_request_headers: bool = True,
    allow_private_network_urls: bool = True,
    trigger_source: str = "manual",
    schedule_id: int | None = None,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
    parent_run_id: int | None = None,
    timeout_seconds: int | None = None,
    settings: Settings | None = None,
) -> TestRun:
    """异步路由专用的批次创建与调度入口：将 input.json 落盘卸载至工作线程。"""
    runtime_settings = settings or get_settings()
    (
        test_run,
        input_payload,
        sanitized_payload,
        planned_items,
        secret_keys_tuple,
        effective_timeout,
    ) = _prepare_pending_suite_run(
        db,
        suite,
        env,
        cases_dir=cases_dir,
        callback_url=callback_url,
        callback_meta=callback_meta,
        mask_request_headers=mask_request_headers,
        allow_private_network_urls=allow_private_network_urls,
        trigger_source=trigger_source,
        schedule_id=schedule_id,
        allow_draft=allow_draft,
        case_id_filter=case_id_filter,
        timeout_seconds=timeout_seconds,
        parent_run_id=parent_run_id,
        runtime_settings=runtime_settings,
    )

    if runtime_settings.run_dispatch_mode == "worker":
        return test_run

    run_id = int(test_run.id)
    input_path = runs_dir / str(run_id) / "input.json"
    session_factory = session_factory_from_db(db)
    # 仅释放无脏改动的只读事务（不调用 rollback 以免过期 ORM 实例引发事件循环二次 SELECT）
    if db.in_transaction() and not db.new and not db.dirty and not db.deleted:
        db.commit()
    try:
        await asyncio.to_thread(_write_sanitized_input_sync, input_path, sanitized_payload)
    except Exception:
        await asyncio.to_thread(
            _mark_run_failed, session_factory, run_id, worker_id="embedded"
        )
        raise
    _schedule_embedded_run_task(
        db,
        test_run_id=run_id,
        runs_dir=runs_dir,
        input_payload=input_payload,
        planned_items=planned_items,
        secret_keys_tuple=secret_keys_tuple,
        timeout_seconds=effective_timeout,
        callback_url=callback_url,
        callback_meta=callback_meta,
        max_concurrent_runs=max_concurrent_runs,
        allow_private_network_urls=allow_private_network_urls,
        runtime_settings=runtime_settings,
    )
    return test_run


def recover_interrupted_runs(
    session_factory: sessionmaker[Session] | None = None,
    *,
    runs_dir: Path | None = None,
    settings: Settings | None = None,
) -> int:
    """Mark leftover pending/running TestRun records as failed on embedded single-node startup."""
    from api_pilot.core.db import SessionLocal

    active_settings = settings or get_settings()
    active_runs_dir = (runs_dir or Path(active_settings.runs_dir)).resolve()
    sanitized_count = sanitize_stale_run_inputs(active_runs_dir)
    if sanitized_count > 0:
        logger.warning(
            "Sanitized plaintext secrets from %d leftover run input file(s)",
            sanitized_count,
        )

    if active_settings.run_dispatch_mode != "embedded":
        return 0

    active_factory = session_factory or SessionLocal
    active_cases_dir = resolve_cases_dir(active_settings)
    now = utc_now()
    with active_factory() as session:
        interrupted = list(
            session.scalars(
                select(TestRun).where(TestRun.status.in_(["pending", "running"]))
            ).all()
        )
        if not interrupted:
            return 0
        db_now = _db_time(session, now)
        for run in interrupted:
            planned_items: list[dict[str, Any]] | None = None
            try:
                suite = session.get(TestSuite, run.suite_id)
                if suite is not None:
                    planned_items = build_run_planned_items(
                        session,
                        suite,
                        cases_dir=active_cases_dir,
                        allow_draft=bool(run.allow_draft),
                        case_id_filter=run.case_id_filter,
                    )
            except Exception as exc:
                logger.warning(
                    "Recovery skipped planned item build for run %s: %s",
                    run.id,
                    exc,
                )
                planned_items = None
            if run.started_at is None:
                run.started_at = db_now
            run.status = "failed"
            run.lease_expires_at = None
            run.finished_at = db_now
            _backfill_missing_skipped_and_recompute(
                session,
                run,
                planned_items,
                skip_reason_msg="Skipped: execution interrupted (startup recovery)",
            )
        session.commit()
        logger.warning(
            "Recovered %d interrupted test run(s) left in pending/running state",
            len(interrupted),
        )
        return len(interrupted)


def get_active_run_count() -> int:
    """Return the number of currently active/queued suite runs in this process."""
    return len(_active_runs)


async def shutdown_active_runs(*, timeout_seconds: float = 10.0) -> int:
    """Gracefully wait for in-flight and queued Pytest runs, killing leftovers after timeout."""
    pending_tasks: set[asyncio.Task[None]] = {
        task for task in _background_tasks if not task.done()
    }
    for handle in _active_runs.values():
        handle_task = handle.task
        if handle_task is not None and not handle_task.done():
            pending_tasks.add(handle_task)
    active_handles = list(_active_runs.values())
    if not pending_tasks and not active_handles:
        return 0
    still_pending: set[asyncio.Task[None]] = set()
    if pending_tasks:
        _done, still_pending = await asyncio.wait(
            pending_tasks, timeout=max(0.1, float(timeout_seconds))
        )
    terminated = 0
    for handle in list(_active_runs.values()):
        handle.request_shutdown()
        terminated += 1
        handle_task = handle.task
        if handle_task is not None and not handle_task.done():
            still_pending.add(handle_task)
    if still_pending:
        for task in still_pending:
            if not task.done():
                task.cancel()
        await asyncio.gather(*still_pending, return_exceptions=True)
    return terminated
