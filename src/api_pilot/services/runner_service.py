"""异步测试集执行调度服务：隔离 Pytest 子进程、NDJSON 流式入库、stdin 凭据注入与并发控制。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import subprocess
import sys
import time
import weakref
from contextlib import AbstractAsyncContextManager, nullcontext, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import session_factory_from_db
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    mask_webhook_url,
    parse_csv_list,
    post_json_with_safe_redirects,
)
from api_pilot.models import (
    ApiEndpoint,
    AuditLog,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.services.case_storage import CaseYamlError, load_case_execution_payload
from api_pilot.services.notification_service import (
    build_notification_payload,
    evaluate_provider_response,
    parse_and_validate_webhook_url,
    should_skip_notification,
)

EXECUTOR_PATH = Path(__file__).resolve().parent.parent / "engine" / "test_executor.py"
SRC_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = SRC_ROOT.parent

_SUBPROCESS_TIMEOUT_SECONDS = 120.0
_TERMINAL_RUN_STATUSES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "interrupted"}
)
_background_tasks: set[asyncio.Task[None]] = set()
logger = logging.getLogger(__name__)


class SuiteRunValidationError(ValueError):
    """Raised when a test suite cannot be scheduled due to invalid state."""


class TestRunNotFoundError(LookupError):
    """Raised when the target TestRun ID does not exist."""


class InvalidRunCancelStateError(ValueError):
    """Raised when cancellation is requested for a run already in terminal state."""


def _subprocess_group_kwargs() -> dict[str, Any]:
    """Return platform-specific Popen/create_subprocess_exec kwargs for isolated process groups."""
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return {"creationflags": creationflags} if creationflags else {}
    return {"start_new_session": True}


def _terminate_subprocess_tree(
    proc: asyncio.subprocess.Process | subprocess.Popen[str] | None,
) -> None:
    """Terminate a subprocess and its process group cleanly across POSIX and Windows."""
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    is_running = (
        getattr(proc, "returncode", None) is None
        if isinstance(proc, asyncio.subprocess.Process)
        else proc.poll() is None
    )
    if not is_running:
        return
    killpg_fn = getattr(os, "killpg", None)
    sigkill_val = getattr(signal, "SIGKILL", None)
    if (
        os.name != "nt"
        and callable(killpg_fn)
        and isinstance(sigkill_val, int)
        and isinstance(pid, int)
        and pid > 0
    ):
        with suppress(ProcessLookupError, PermissionError, OSError):
            killpg_fn(pid, sigkill_val)
            return
    with suppress(ProcessLookupError, OSError):
        proc.kill()


@dataclass(slots=True)
class _ActiveRunHandle:
    """In-memory handle used to terminate an active suite subprocess on cancellation."""

    run_id: int
    cancel_requested: bool = False
    shutdown_requested: bool = False
    async_proc: asyncio.subprocess.Process | None = None
    sync_proc: subprocess.Popen[str] | None = None
    task: asyncio.Task[None] | None = None

    def request_cancel(self) -> None:
        self.cancel_requested = True
        _terminate_subprocess_tree(self.async_proc)
        _terminate_subprocess_tree(self.sync_proc)
        if (
            self.task is not None
            and not self.task.done()
            and self.async_proc is None
            and self.sync_proc is None
        ):
            self.task.cancel()

    def request_shutdown(self) -> None:
        self.shutdown_requested = True
        _terminate_subprocess_tree(self.async_proc)
        _terminate_subprocess_tree(self.sync_proc)
        if (
            self.task is not None
            and not self.task.done()
            and self.async_proc is None
            and self.sync_proc is None
        ):
            self.task.cancel()


_active_runs: dict[int, _ActiveRunHandle] = {}
_loop_semaphores: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    tuple[int, asyncio.Semaphore],
] = weakref.WeakKeyDictionary()


def _get_run_semaphore(max_concurrent_runs: int) -> asyncio.Semaphore:
    """Return an event-loop-scoped semaphore matching the configured concurrency limit."""
    limit = max(1, int(max_concurrent_runs))
    loop = asyncio.get_running_loop()
    cached = _loop_semaphores.get(loop)
    if cached is not None and cached[0] == limit:
        return cached[1]
    sem = asyncio.Semaphore(limit)
    _loop_semaphores[loop] = (limit, sem)
    return sem


def _db_time(session: Session, dt: Any) -> Any:
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "sqlite" and getattr(dt, "tzinfo", None):
        return dt.replace(tzinfo=None)
    return dt


def _mark_run_running(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int = 45,
) -> bool:
    """Transition a TestRun record to running unless already cancelled or terminal."""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return False
        run.status = "running"
        if run.started_at is None:
            run.started_at = _db_time(session, now)
        if run.claimed_at is None:
            run.claimed_at = _db_time(session, now)
        run.heartbeat_at = _db_time(session, now)
        run.lease_expires_at = _db_time(session, lease_exp)
        if worker_id and not run.worker_id:
            run.worker_id = worker_id
        session.commit()
        return True


def _renew_run_lease(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int = 45,
) -> bool:
    """续约运行租约并校验归属权与取消状态（返回 False 表示已失效或被收割）。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return False
        if worker_id and run.worker_id and run.worker_id != worker_id:
            return False
        run.heartbeat_at = _db_time(session, now)
        run.lease_expires_at = _db_time(session, lease_exp)
        session.commit()
        return True


def _mark_run_failed(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
) -> None:
    """Transition a TestRun record to failed when subprocess orchestration breaks."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return
        if worker_id and run.worker_id and run.worker_id != worker_id:
            logger.warning(
                "Skipping failed mark for run %s: owned by %s instead of %s",
                run_id,
                run.worker_id,
                worker_id,
            )
            return
        now = _db_time(session, utc_now())
        if run.started_at is None:
            run.started_at = now
        run.status = "failed"
        run.lease_expires_at = None
        run.finished_at = now
        session.commit()


def _mark_run_cancelled(session_factory: sessionmaker[Session], run_id: int) -> None:
    """Ensure a cancelled TestRun stays in cancelled state with finished_at set."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        now = _db_time(session, utc_now())
        if run.started_at is None:
            run.started_at = now
        run.status = "cancelled"
        run.lease_expires_at = None
        if run.finished_at is None:
            run.finished_at = now
        session.commit()


def _build_case_result_model(
    run_id: int,
    item: dict[str, Any],
    valid_case_ids: set[int],
) -> CaseResult:
    raw_case_id = item.get("case_id")
    case_id = (
        raw_case_id
        if isinstance(raw_case_id, int) and raw_case_id in valid_case_ids
        else None
    )
    status_val = str(item.get("status", "error"))
    if status_val not in {"passed", "failed", "error", "skipped"}:
        status_val = "error"

    return CaseResult(
        run_id=run_id,
        case_id=case_id,
        case_name=str(item.get("case_name", "")),
        status=status_val,
        duration_ms=int(item.get("duration_ms", 0)),
        actual_request=dict(item.get("actual_request") or {}),
        actual_response=dict(item.get("actual_response") or {}),
        assertion_results=list(item.get("assertion_results") or []),
        coverage_points=list(item.get("coverage_points") or []),
        attempts=int(item.get("attempts", 1)),
        dataset_row_index=item.get("dataset_row_index"),
        error_msg=item.get("error_msg"),
    )


def _ingest_stream_items(
    session_factory: sessionmaker[Session],
    run_id: int,
    items: list[dict[str, Any]],
) -> int:
    """将子进程流式刷盘的 CaseExecutionResult 增量写入数据库并刷新批次实时计数。"""
    if not items:
        return 0
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return 0
        candidate_ids = {
            item.get("case_id")
            for item in items
            if isinstance(item, dict) and isinstance(item.get("case_id"), int)
        }
        valid_case_ids: set[int] = set()
        if candidate_ids:
            valid_case_ids = set(
                session.scalars(
                    select(TestCase.id).where(TestCase.id.in_(candidate_ids))
                ).all()
            )
        inserted = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            cr = _build_case_result_model(run_id, item, valid_case_ids)
            session.add(cr)
            if cr.status == "passed":
                run.passed = int(run.passed or 0) + 1
            elif cr.status == "skipped":
                run.skipped = int(run.skipped or 0) + 1
            else:
                run.failed = int(run.failed or 0) + 1
            run.duration_ms = int(run.duration_ms or 0) + int(cr.duration_ms or 0)
            inserted += 1
        session.commit()
        return inserted


def _recompute_run_counts(session: Session, run: TestRun) -> None:
    session.flush()
    rows = list(
        session.scalars(select(CaseResult).where(CaseResult.run_id == run.id)).all()
    )
    passed = sum(1 for r in rows if r.status == "passed")
    skipped = sum(1 for r in rows if r.status == "skipped")
    failed = sum(1 for r in rows if r.status in {"failed", "error"})
    run.passed = passed
    run.skipped = skipped
    run.failed = failed
    run.total = passed + skipped + failed


def finalize_incomplete_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    terminal_status: str,
    skip_reason_msg: str,
    planned_items: list[dict[str, Any]] | None = None,
    expected_status: str | None = None,
    expected_worker_id: str | None = None,
    require_expired_before: datetime | None = None,
) -> bool:
    """在超时、崩溃或租约过期后原子抢占终态转换，保留已落库用例结果并补齐 skipped。"""
    now_utc = utc_now()
    with session_factory() as session:
        now = _db_time(session, now_utc)
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(list(_TERMINAL_RUN_STATUSES)),
        ]
        if expected_status is not None:
            conds.append(TestRun.status == expected_status)
        if expected_worker_id is not None:
            conds.append(TestRun.worker_id == expected_worker_id)
        if require_expired_before is not None:
            db_before = _db_time(session, require_expired_before)
            conds.append(TestRun.lease_expires_at.is_not(None))
            conds.append(TestRun.lease_expires_at < db_before)

        upd = session.execute(
            update(TestRun)
            .where(*conds)
            .values(
                status=terminal_status,
                lease_expires_at=None,
                finished_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        if int(getattr(upd, "rowcount", 0) or 0) != 1:
            session.rollback()
            return False

        run = session.get(TestRun, run_id)
        if run is None:
            session.rollback()
            return False
        existing = list(
            session.scalars(
                select(CaseResult)
                .where(CaseResult.run_id == run_id)
                .order_by(CaseResult.id.asc())
            ).all()
        )
        if planned_items:
            recorded_keys: set[tuple[int | None, int | None, str]] = {
                (r.case_id, r.dataset_row_index, r.case_name) for r in existing
            }
            candidate_ids = {
                p.get("case_id")
                for p in planned_items
                if isinstance(p.get("case_id"), int)
            }
            valid_case_ids: set[int] = set()
            if candidate_ids:
                valid_case_ids = set(
                    session.scalars(
                        select(TestCase.id).where(TestCase.id.in_(candidate_ids))
                    ).all()
                )
            for p in planned_items:
                key = (p.get("case_id"), p.get("dataset_row_index"), str(p.get("case_name", "")))
                if key in recorded_keys:
                    continue
                raw_cid = p.get("case_id")
                cid = raw_cid if isinstance(raw_cid, int) and raw_cid in valid_case_ids else None
                session.add(
                    CaseResult(
                        run_id=run_id,
                        case_id=cid,
                        case_name=str(p.get("case_name", "")),
                        status="skipped",
                        duration_ms=0,
                        actual_request={},
                        actual_response={},
                        assertion_results=[],
                        coverage_points=list(p.get("coverage_points") or []),
                        attempts=1,
                        dataset_row_index=p.get("dataset_row_index"),
                        error_msg=skip_reason_msg,
                    )
                )
                recorded_keys.add(key)

        _recompute_run_counts(session, run)
        if run.started_at is None:
            run.started_at = now
        session.commit()
        return True


def _auto_approve_trial_cases_in_session(session: Session, run: TestRun) -> int:
    """在批次完成同一事务内将试跑全通过的草稿用例晋升为 approved，避免完成态可见性竞态。"""
    if not run.allow_draft or run.status != "completed":
        return 0
    suite = session.get(TestSuite, run.suite_id)
    if suite is None:
        return 0
    project = session.get(Project, suite.project_id)
    if project is None or not project.auto_approve_on_trial_pass:
        return 0

    results = list(
        session.scalars(select(CaseResult).where(CaseResult.run_id == run.id)).all()
    )
    statuses_by_case: dict[int, list[str]] = {}
    for cr in results:
        if cr.case_id is not None:
            statuses_by_case.setdefault(cr.case_id, []).append(cr.status)

    now = _db_time(session, utc_now())
    promoted = 0
    for cid, statuses in statuses_by_case.items():
        if not statuses or not all(st == "passed" for st in statuses):
            continue
        tc = session.get(TestCase, cid)
        if tc is not None and tc.review_status == "draft":
            tc.review_status = "approved"
            tc.reviewed_at = now
            session.add(
                AuditLog(
                    project_id=project.id,
                    actor_user_id=None,
                    actor_username="system",
                    action="case.auto_approve_trial",
                    resource_type="test_case",
                    resource_id=str(tc.id),
                    detail={"run_id": run.id, "case_code": tc.case_code},
                )
            )
            promoted += 1
    return promoted


def _maybe_auto_approve_trial_cases(
    session_factory: sessionmaker[Session],
    run_id: int,
) -> None:
    """当试运行允许草稿且项目开启 auto_approve_on_trial_pass 时，将全通过草稿晋升为 approved。"""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        if _auto_approve_trial_cases_in_session(session, run) > 0:
            session.commit()


def _load_owned_active_run(
    session: Session,
    run_id: int,
    *,
    worker_id: str | None,
) -> TestRun | None:
    bind = session.get_bind()
    is_pg = bind is not None and bind.dialect.name == "postgresql"
    stmt = select(TestRun).where(TestRun.id == run_id)
    if is_pg:
        stmt = stmt.with_for_update()
    run = session.scalars(stmt).first()
    if run is None:
        return None
    if run.status in _TERMINAL_RUN_STATUSES:
        logger.warning(
            "Skipping terminal update for run %s: already in state '%s'",
            run_id,
            run.status,
        )
        return None
    if worker_id and run.worker_id and run.worker_id != worker_id:
        logger.warning(
            "Skipping terminal update for run %s: owned by %s instead of %s",
            run_id,
            run.worker_id,
            worker_id,
        )
        return None
    return run


def _finalize_streamed_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    result_payload: dict[str, Any] | None,
    worker_id: str | None = None,
) -> None:
    with session_factory() as session:
        run = _load_owned_active_run(session, run_id, worker_id=worker_id)
        if run is None:
            return
        _recompute_run_counts(session, run)
        if isinstance(result_payload, dict) and isinstance(result_payload.get("duration_ms"), int):
            run.duration_ms = int(result_payload["duration_ms"])
        run.status = "completed"
        run.lease_expires_at = None
        if run.started_at is None:
            run.started_at = _db_time(session, utc_now())
        run.finished_at = _db_time(session, utc_now())
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()


def _persist_run_result(
    session_factory: sessionmaker[Session],
    run_id: int,
    result_payload: dict[str, Any] | None,
    *,
    worker_id: str | None = None,
) -> None:
    """Persist subprocess execution metrics and CaseResult rows in an isolated session."""
    with session_factory() as session:
        run = _load_owned_active_run(session, run_id, worker_id=worker_id)
        if run is None:
            return
        if run.started_at is None:
            run.started_at = _db_time(session, utc_now())

        if (
            not isinstance(result_payload, dict)
            or not isinstance(result_payload.get("case_results"), list)
        ):
            run.status = "failed"
            run.lease_expires_at = None
            run.finished_at = _db_time(session, utc_now())
            session.commit()
            return

        case_items = result_payload["case_results"]
        candidate_case_ids = {
            item.get("case_id")
            for item in case_items
            if isinstance(item, dict) and isinstance(item.get("case_id"), int)
        }
        valid_case_ids: set[int] = set()
        if candidate_case_ids:
            valid_case_ids = set(
                session.scalars(
                    select(TestCase.id).where(TestCase.id.in_(candidate_case_ids))
                ).all()
            )

        for item in case_items:
            if not isinstance(item, dict):
                continue
            session.add(_build_case_result_model(run_id, item, valid_case_ids))

        run.status = "completed"
        run.total = int(result_payload.get("total", len(case_items)))
        run.passed = int(result_payload.get("passed", 0))
        run.failed = int(result_payload.get("failed", 0))
        run.skipped = int(result_payload.get("skipped", 0))
        run.duration_ms = int(result_payload.get("duration_ms", 0))
        run.lease_expires_at = None
        run.finished_at = _db_time(session, utc_now())
        session.flush()
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()


_SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PYTHONDONTWRITEBYTECODE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "VIRTUAL_ENV",
        "UV_CACHE_DIR",
    }
)


def _build_subprocess_env(
    input_path: Path | None,
    output_path: Path,
    *,
    use_stdin: bool = False,
    stream_path: Path | None = None,
) -> dict[str, str]:
    """仅透传白名单必需系统环境变量，杜绝主进程密钥泄露给 Pytest 子进程。"""
    proc_env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key.upper() in _SUBPROCESS_ENV_ALLOWLIST:
            proc_env[key] = value
    if use_stdin:
        proc_env["APIPILOT_RUN_INPUT"] = "-"
    elif input_path is not None:
        proc_env["APIPILOT_RUN_INPUT"] = str(input_path.resolve())
    proc_env["APIPILOT_RUN_OUTPUT"] = str(output_path.resolve())
    proc_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    if stream_path is not None:
        proc_env["APIPILOT_RUN_STREAM"] = str(stream_path.resolve())

    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    src_str = str(SRC_ROOT)
    if existing_pythonpath:
        parts = existing_pythonpath.split(os.pathsep)
        if src_str not in parts:
            proc_env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing_pythonpath}"
        else:
            proc_env["PYTHONPATH"] = existing_pythonpath
    else:
        proc_env["PYTHONPATH"] = src_str

    return proc_env


def _close_async_subprocess_transport(
    proc: asyncio.subprocess.Process | None,
) -> None:
    """显式关闭异步子进程底层管道传输句柄，防止 Windows ProactorEventLoop 泄漏告警。"""
    if proc is None:
        return
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass


def _run_pytest_subprocess_sync(
    cmd: list[str],
    proc_env: dict[str, str],
    handle: _ActiveRunHandle,
    timeout_seconds: float,
    *,
    stdin_text: str | None = None,
) -> tuple[int, str, str]:
    """Run Pytest in an interruptible Popen subprocess (SelectorEventLoop fallback)."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=proc_env,
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        **_subprocess_group_kwargs(),
    )
    handle.sync_proc = proc
    if handle.cancel_requested:
        handle.request_cancel()
    elif handle.shutdown_requested:
        handle.request_shutdown()

    try:
        stdout_text, stderr_text = proc.communicate(input=stdin_text, timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _terminate_subprocess_tree(proc)
        proc.communicate()
        raise
    return proc.returncode, stdout_text, stderr_text


def _read_new_stream_lines(
    stream_path: Path | None,
    consumed_lines: int,
) -> tuple[list[dict[str, Any]], int]:
    if stream_path is None or not stream_path.is_file():
        return [], consumed_lines
    try:
        raw_lines = stream_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], consumed_lines
    if len(raw_lines) <= consumed_lines:
        return [], consumed_lines
    parsed: list[dict[str, Any]] = []
    idx = consumed_lines
    while idx < len(raw_lines):
        line = raw_lines[idx].strip()
        if not line:
            idx += 1
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            # 若最后一行仍在刷写，暂不推进偏移，等待下次读取完整行
            break
        if isinstance(obj, dict):
            parsed.append(obj)
        idx += 1
    return parsed, idx


async def _dispatch_run_callback(
    session_factory: sessionmaker[Session],
    run_id: int,
    callback_url: str,
    callback_meta: dict[str, Any] | None = None,
    *,
    allow_private_networks: bool = True,
    settings: Settings | None = None,
) -> None:
    """Send best-effort webhook/IM notification after a test run reaches terminal status."""
    active_settings = settings or get_settings()
    try:
        target = parse_and_validate_webhook_url(
            callback_url.strip(),
            allow_private_networks=allow_private_networks,
            allowed_hosts=parse_csv_list(active_settings.allowed_target_hosts),
        )
    except ValueError as exc:
        logger.warning(
            "Webhook callback skipped for run %s (%s): %s",
            run_id,
            mask_webhook_url(callback_url) or "***",
            exc,
        )
        return

    def _load_summary() -> tuple[dict[str, Any], dict[str, Any]] | None:
        with session_factory() as session:
            run = session.get(TestRun, run_id)
            if run is None:
                return None
            suite = session.get(TestSuite, run.suite_id)
            env = session.get(Environment, run.env_id) if run.env_id else None
            pass_rate = round((run.passed / run.total) * 100.0, 2) if run.total > 0 else 0.0
            base_payload: dict[str, Any] = {
                "run_id": run.id,
                "suite_id": run.suite_id,
                "env_id": run.env_id,
                "status": run.status,
                "total": run.total,
                "passed": run.passed,
                "failed": run.failed,
                "skipped": run.skipped,
                "pass_rate": pass_rate,
                "duration_ms": run.duration_ms,
                "junit_report_url": f"/api/v1/runs/{run.id}/report/junit",
                "html_report_url": f"/api/v1/runs/{run.id}/report/html",
            }
            if callback_meta:
                base_payload.update(callback_meta)

            top_failed = list(
                session.scalars(
                    select(CaseResult.case_name)
                    .where(
                        CaseResult.run_id == run.id,
                        CaseResult.status.in_(("failed", "error")),
                    )
                    .order_by(CaseResult.id.asc())
                    .limit(3)
                ).all()
            )
            rich_summary: dict[str, Any] = {
                **base_payload,
                "project_id": suite.project_id if suite is not None else None,
                "suite_name": suite.name if suite is not None else None,
                "env_name": env.name if env is not None else None,
                "top_failed_cases": top_failed,
            }
            return base_payload, rich_summary

    loaded = await asyncio.to_thread(_load_summary)
    if loaded is None:
        return
    base_payload, rich_summary = loaded
    if should_skip_notification(target.trigger, rich_summary):
        logger.info(
            "Skipping notification for run %s due to trigger=fail and all passed",
            run_id,
        )
        return

    body_payload = (
        base_payload
        if target.channel == "generic"
        else build_notification_payload(
            target.channel,
            rich_summary,
            public_base_url=active_settings.public_base_url,
        )
    )
    try:
        resp = await post_json_with_safe_redirects(
            target.send_url,
            payload=body_payload,
            timeout_seconds=10.0,
            allow_private_networks=allow_private_networks,
            allowed_hosts=parse_csv_list(active_settings.allowed_target_hosts),
            max_redirects=0,
            max_response_bytes=64 * 1024,
        )
        ok, provider_code, err_summary = evaluate_provider_response(
            target.channel,
            resp.status_code,
            resp.content,
        )
        if not ok:
            logger.warning(
                "Webhook callback for run %s (%s, channel=%s) failed: code=%s msg=%s",
                run_id,
                target.masked_url,
                target.channel,
                provider_code,
                err_summary,
            )
    except (SSRFBlockedError, httpx.HTTPError) as exc:
        logger.warning(
            "Webhook callback failed for run %s (%s): %s",
            run_id,
            target.masked_url,
            type(exc).__name__,
        )


def _sanitize_run_input_file(input_path: Path | None, secret_keys: tuple[str, ...]) -> None:
    """Erase decrypted environment secrets from runs/{rid}/input.json after run finishes."""
    if input_path is None or not input_path.is_file():
        return
    try:
        loaded = json.loads(input_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return
        modified = False
        if "sensitive_values" in loaded and loaded["sensitive_values"]:
            loaded["sensitive_values"] = []
            modified = True
        gvars = loaded.get("global_vars")
        if isinstance(gvars, dict) and secret_keys:
            for key in secret_keys:
                if key in gvars and gvars[key] != "***":
                    gvars[key] = "***"
                    modified = True
        if modified:
            tmp_path = input_path.with_suffix(".json.tmp")
            tmp_path.write_text(
                json.dumps(loaded, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            tmp_path.replace(input_path)
    except OSError:
        logger.debug("Skipping input.json sanitization for %s", input_path)


async def _execute_run_in_background(
    run_id: int,
    input_path: Path | None,
    output_path: Path,
    session_factory: sessionmaker[Session],
    *,
    handle: _ActiveRunHandle | None = None,
    timeout_seconds: float = _SUBPROCESS_TIMEOUT_SECONDS,
    callback_url: str | None = None,
    callback_meta: dict[str, Any] | None = None,
    max_concurrent_runs: int = 4,
    allow_private_network_urls: bool = True,
    secret_keys: tuple[str, ...] = (),
    stdin_payload_json: str | None = None,
    stream_path: Path | None = None,
    planned_items: list[dict[str, Any]] | None = None,
    worker_id: str | None = None,
    lease_seconds: int = 45,
    heartbeat_interval_seconds: float = 10.0,
    use_local_semaphore: bool = True,
    settings: Settings | None = None,
) -> None:
    """Run Pytest subprocess with NDJSON streaming, lease heartbeat, and cancel watch."""
    active_handle = handle or _ActiveRunHandle(run_id=run_id)
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    sem: AbstractAsyncContextManager[Any] = (
        _get_run_semaphore(max_concurrent_runs) if use_local_semaphore else nullcontext()
    )
    consumed_lines = 0
    stop_monitor = asyncio.Event()
    drain_lock = asyncio.Lock()

    async def _drain_stream() -> int:
        nonlocal consumed_lines
        async with drain_lock:
            items, new_idx = await asyncio.to_thread(
                _read_new_stream_lines,
                stream_path,
                consumed_lines,
            )
            if items:
                ingest_fut = asyncio.ensure_future(
                    asyncio.to_thread(_ingest_stream_items, session_factory, run_id, items)
                )
                try:
                    await asyncio.shield(ingest_fut)
                except asyncio.CancelledError:
                    await ingest_fut
                    consumed_lines = new_idx
                    raise
                consumed_lines = new_idx
            return len(items)

    def _check_remote_cancel() -> bool:
        return bool(coord.is_cancel_signaled(run_id))

    async def _monitor_loop() -> None:
        last_hb = time.monotonic()
        last_cancel_check = 0.0
        hb_interval = max(1.0, float(heartbeat_interval_seconds))
        while not stop_monitor.is_set():
            try:
                await asyncio.wait_for(stop_monitor.wait(), timeout=0.15)
                break
            except TimeoutError:
                pass
            await _drain_stream()
            now_mono = time.monotonic()
            if active_handle.cancel_requested:
                return
            if now_mono - last_cancel_check >= 0.6:
                last_cancel_check = now_mono
                if await asyncio.to_thread(_check_remote_cancel):
                    active_handle.request_cancel()
                    return
            if now_mono - last_hb >= hb_interval:
                still_ok = await asyncio.to_thread(
                    _renew_run_lease,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
                if not still_ok:
                    active_handle.request_cancel()
                    return
                last_hb = now_mono

    try:
        async with sem:
            if active_handle.cancel_requested or await asyncio.to_thread(_check_remote_cancel):
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return

            should_continue = await asyncio.to_thread(
                _mark_run_running,
                session_factory,
                run_id,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
            )
            if not should_continue or active_handle.cancel_requested:
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return

            use_stdin = stdin_payload_json is not None
            proc_env = _build_subprocess_env(
                input_path,
                output_path,
                use_stdin=use_stdin,
                stream_path=stream_path,
            )
            cmd = [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                str(EXECUTOR_PATH),
                "-p",
                "no:cacheprovider",
                *(["-s"] if use_stdin else []),
                "-q",
                "--tb=short",
            ]

            monitor_task: asyncio.Task[None] | None = asyncio.create_task(_monitor_loop())
            returncode = -1
            stdout_text = ""
            stderr_text = ""
            timed_out = False

            try:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        cwd=str(PROJECT_ROOT),
                        env=proc_env,
                        stdin=asyncio.subprocess.PIPE if use_stdin else None,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        **_subprocess_group_kwargs(),
                    )
                    active_handle.async_proc = proc
                    if active_handle.cancel_requested:
                        active_handle.request_cancel()
                    elif active_handle.shutdown_requested:
                        active_handle.request_shutdown()
                except NotImplementedError:
                    try:
                        returncode, stdout_text, stderr_text = await asyncio.to_thread(
                            _run_pytest_subprocess_sync,
                            cmd,
                            proc_env,
                            active_handle,
                            timeout_seconds,
                            stdin_text=stdin_payload_json,
                        )
                    except subprocess.TimeoutExpired:
                        timed_out = True
                else:
                    try:
                        stdin_bytes = (
                            stdin_payload_json.encode("utf-8")
                            if stdin_payload_json is not None
                            else None
                        )
                        stdout_bytes, stderr_bytes = await asyncio.wait_for(
                            proc.communicate(input=stdin_bytes),
                            timeout=timeout_seconds,
                        )
                        returncode = proc.returncode if proc.returncode is not None else -1
                        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
                        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
                    except TimeoutError:
                        timed_out = True
                        _terminate_subprocess_tree(proc)
                        with suppress(Exception):
                            await proc.communicate()
                    except asyncio.CancelledError:
                        _terminate_subprocess_tree(proc)
                        with suppress(Exception):
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        raise
                    finally:
                        _close_async_subprocess_transport(proc)
                        active_handle.async_proc = None
                        await asyncio.sleep(0)
            finally:
                if monitor_task is not None:
                    stop_monitor.set()
                    with suppress(asyncio.CancelledError):
                        await monitor_task

            await _drain_stream()

            if active_handle.shutdown_requested and not active_handle.cancel_requested:
                await asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="interrupted",
                    skip_reason_msg="Skipped: worker shutting down",
                    planned_items=planned_items,
                    expected_status="running",
                    expected_worker_id=worker_id,
                )
                return

            if active_handle.cancel_requested:
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return
            if await asyncio.to_thread(_check_remote_cancel):
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return

            if timed_out:
                logger.warning(
                    "Suite run %s timed out after %ss (preserved %d streamed case results)",
                    run_id,
                    timeout_seconds,
                    consumed_lines,
                )
                await asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="timed_out",
                    skip_reason_msg=f"Skipped: run timed out after {int(timeout_seconds)}s",
                    planned_items=planned_items,
                    expected_status="running",
                    expected_worker_id=worker_id,
                )
                return

            result_payload: dict[str, Any] | None = None
            if output_path.exists():
                try:
                    loaded = json.loads(output_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        result_payload = loaded
                except (OSError, json.JSONDecodeError) as exc:
                    logger.warning("Suite run %s failed to parse result.json: %s", run_id, exc)
                    result_payload = None
            elif consumed_lines == 0:
                logger.warning(
                    "Suite run %s subprocess exited (%s) without result.json; stderr=%s stdout=%s",
                    run_id,
                    returncode,
                    stderr_text[-500:],
                    stdout_text[-500:],
                )

            if consumed_lines > 0:
                if result_payload is None and planned_items and consumed_lines < len(planned_items):
                    await asyncio.to_thread(
                        finalize_incomplete_run,
                        session_factory,
                        run_id,
                        terminal_status="interrupted",
                        skip_reason_msg=(
                            f"Skipped: execution interrupted (executor exited {returncode})"
                        ),
                        planned_items=planned_items,
                        expected_status="running",
                        expected_worker_id=worker_id,
                    )
                else:
                    await asyncio.to_thread(
                        _finalize_streamed_run,
                        session_factory,
                        run_id,
                        result_payload=result_payload,
                        worker_id=worker_id,
                    )
            else:
                await asyncio.to_thread(
                    _persist_run_result,
                    session_factory,
                    run_id,
                    result_payload,
                    worker_id=worker_id,
                )
    except asyncio.CancelledError:
        if active_handle.shutdown_requested and not active_handle.cancel_requested:
            await asyncio.shield(
                asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="interrupted",
                    skip_reason_msg="Skipped: worker shutting down",
                    planned_items=planned_items,
                    expected_status="running",
                    expected_worker_id=worker_id,
                )
            )
        else:
            await asyncio.shield(
                asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
            )
    except Exception:
        if active_handle.cancel_requested or await asyncio.to_thread(_check_remote_cancel):
            await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
            return
        logger.exception("Background suite run %s failed unexpectedly", run_id)
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id, worker_id=worker_id)
    finally:
        _close_async_subprocess_transport(active_handle.async_proc)
        active_handle.async_proc = None
        _active_runs.pop(run_id, None)
        await asyncio.to_thread(coord.clear_cancel_signal, run_id)
        await asyncio.sleep(0)
        await asyncio.to_thread(_sanitize_run_input_file, input_path, secret_keys)
        if callback_url:
            await _dispatch_run_callback(
                session_factory,
                run_id,
                callback_url,
                callback_meta=callback_meta,
                allow_private_networks=allow_private_network_urls,
                settings=active_settings,
            )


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


def _compute_subprocess_timeout(
    execution_cases: list[dict[str, Any]],
    *,
    max_timeout_seconds: int = 7200,
) -> float:
    """Compute a generous subprocess timeout considering repeat, load_profile, and DDT rows."""
    total_case_timeout_s = 0.0
    for item in execution_cases:
        req = item.get("request")
        timeout_ms = req.get("timeout_ms") if isinstance(req, dict) else None
        repeat = (
            max(1, int(req.get("repeat", 1)))
            if isinstance(req, dict) and isinstance(req.get("repeat"), int)
            else 1
        )
        per_exec_s = (
            float(timeout_ms) / 1000.0
            if isinstance(timeout_ms, (int, float)) and timeout_ms > 0
            else 30.0
        ) * repeat
        retry_cfg = req.get("retry") if isinstance(req, dict) else None
        if isinstance(retry_cfg, dict) and int(retry_cfg.get("max_retries") or 0) > 0:
            retries = min(5, int(retry_cfg.get("max_retries", 0)))
            backoff_s = float(retry_cfg.get("backoff_ms", 200)) / 1000.0
            per_exec_s = per_exec_s * (retries + 1) + backoff_s * (2**retries)
        poll_cfg = req.get("poll_until") if isinstance(req, dict) else None
        if isinstance(poll_cfg, dict) and poll_cfg.get("timeout_ms"):
            per_exec_s = max(per_exec_s, float(poll_cfg["timeout_ms"]) / 1000.0 + 10.0)
        load_profile = item.get("load_profile")
        if isinstance(load_profile, dict) and load_profile:
            per_exec_s = max(per_exec_s, float(load_profile.get("timeout_seconds", 30.0)) + 15.0)
        for_each_cfg = item.get("for_each")
        for_each_factor = 1
        if isinstance(for_each_cfg, dict) and for_each_cfg.get("items_var"):
            for_each_factor = max(1, min(50, int(for_each_cfg.get("max_iterations") or 20)))
        row_count = max(1, len(item.get("dataset_rows") or []))
        total_case_timeout_s += per_exec_s * row_count * for_each_factor
    cap = max(120.0, float(max_timeout_seconds))
    return max(_SUBPROCESS_TIMEOUT_SECONDS, min(total_case_timeout_s + 30.0, cap))


def build_planned_items(execution_cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """展开测试集执行计划项（与 test_executor 逐条产出行一一对应），用于中断补全。"""
    planned: list[dict[str, Any]] = []
    for case_payload in execution_cases:
        base_name = str(case_payload.get("name", ""))
        case_id = case_payload.get("case_id")
        raw_rows = case_payload.get("dataset_rows")
        dataset_rows = (
            [row for row in raw_rows if isinstance(row, dict)]
            if isinstance(raw_rows, list)
            else []
        )
        if not dataset_rows:
            planned.append(
                {
                    "case_id": case_id,
                    "case_name": base_name,
                    "coverage_points": list(case_payload.get("coverage_points") or []),
                    "dataset_row_index": None,
                }
            )
            continue
        for idx, row in enumerate(dataset_rows):
            row_label = str(
                row.get("row_name")
                or row.get("case_title")
                or row.get("name")
                or f"row#{idx + 1}"
            )
            pts = (
                [str(row["probe_point"])]
                if isinstance(row.get("probe_point"), str)
                else list(case_payload.get("coverage_points") or [])
            )
            planned.append(
                {
                    "case_id": case_id,
                    "case_name": f"{base_name} [{row_label}]",
                    "coverage_points": pts,
                    "dataset_row_index": idx,
                }
            )
    return planned


def expand_suite_execution_cases(
    db: Session,
    suite: TestSuite,
    *,
    max_depth: int = 3,
) -> tuple[list[TestCase], dict[int, str]]:
    """递归展开 setup_suite_id 公共前置链，按 case_id 去重并返回有序用例及 phase 覆盖映射。"""
    chain_suites: list[TestSuite] = []
    visited: set[int] = set()
    curr: TestSuite | None = suite
    while curr is not None:
        if curr.id in visited:
            raise SuiteRunValidationError("Circular setup_suite_id reference detected")
        visited.add(curr.id)
        if len(chain_suites) > max_depth:
            raise SuiteRunValidationError(
                f"setup_suite_id nesting exceeds maximum depth of {max_depth}"
            )
        chain_suites.append(curr)
        setup_sid = getattr(curr, "setup_suite_id", None)
        if setup_sid is None:
            curr = None
        else:
            parent = db.get(TestSuite, setup_sid)
            if parent is None or parent.project_id != suite.project_id:
                raise SuiteRunValidationError(
                    f"Setup suite {setup_sid} not found in project {suite.project_id}"
                )
            curr = parent

    # 顶层公共前置在前，当前 suite 在最后
    ordered_suites = list(reversed(chain_suites))
    all_candidate_ids: set[int] = set()
    for s in ordered_suites:
        all_candidate_ids.update(s.case_ids or [])

    if not all_candidate_ids:
        return [], {}

    rows = list(
        db.scalars(
            select(TestCase).where(
                TestCase.project_id == suite.project_id,
                TestCase.id.in_(all_candidate_ids),
            )
        ).all()
    )
    cases_by_id = {tc.id: tc for tc in rows}
    for s in ordered_suites:
        missing = [cid for cid in (s.case_ids or []) if cid not in cases_by_id]
        if missing:
            raise SuiteRunValidationError(
                f"Test suite '{s.name}' references missing or cross-project test cases: {missing}"
            )

    pre_setup_cases: list[TestCase] = []
    pre_teardown_cases: list[TestCase] = []
    main_suite_cases: list[TestCase] = []
    phase_overrides: dict[int, str] = {}
    seen_case_ids: set[int] = set()

    for s in ordered_suites[:-1]:
        for cid in s.case_ids or []:
            if cid in seen_case_ids:
                continue
            seen_case_ids.add(cid)
            tc = cases_by_id[cid]
            if (tc.phase or "main") == "teardown":
                phase_overrides[cid] = "teardown"
                pre_teardown_cases.append(tc)
            else:
                phase_overrides[cid] = "setup"
                pre_setup_cases.append(tc)

    for cid in suite.case_ids or []:
        if cid in seen_case_ids:
            continue
        seen_case_ids.add(cid)
        main_suite_cases.append(cases_by_id[cid])

    return [*pre_setup_cases, *main_suite_cases, *pre_teardown_cases], phase_overrides


def build_run_execution_context(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    run_id: int,
    cases_dir: Path | None = None,
    mask_request_headers: bool = True,
    allow_private_network_urls: bool = True,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
    settings: Settings | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], tuple[str, ...]]:
    """从数据库唯一事实源构建执行载荷（内存明文载荷 + 磁盘脱敏快照 + 计划项清单）。"""
    ordered_cases, phase_overrides = expand_suite_execution_cases(db, suite)
    if not ordered_cases:
        raise SuiteRunValidationError("Test suite contains no test cases to run")

    if case_id_filter:
        filter_set = set(case_id_filter)
        filtered_cases = [
            tc
            for tc in ordered_cases
            if tc.id in filter_set
            or phase_overrides.get(tc.id) == "setup"
            or (tc.phase or "main") == "setup"
            or phase_overrides.get(tc.id) == "teardown"
        ]
        if not any(tc.id in filter_set for tc in filtered_cases):
            raise SuiteRunValidationError("Selected case filter matches no cases in suite")
        ordered_cases = filtered_cases

    endpoint_ids = {tc.endpoint_id for tc in ordered_cases if tc.endpoint_id is not None}
    response_schemas_by_endpoint: dict[int, dict[str, Any]] = {}
    if endpoint_ids:
        endpoints = list(
            db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(endpoint_ids))).all()
        )
        response_schemas_by_endpoint = {
            ep.id: dict(ep.response_schema or {}) for ep in endpoints if ep.response_schema
        }

    try:
        execution_cases: list[dict[str, Any]] = []
        for tc in ordered_cases:
            item = load_case_execution_payload(
                tc,
                db=db,
                cases_dir=cases_dir,
                endpoint_response_schema=(
                    response_schemas_by_endpoint.get(tc.endpoint_id)
                    if tc.endpoint_id is not None
                    else None
                ),
            )
            if tc.id in phase_overrides:
                item["phase"] = phase_overrides[tc.id]
            r_status = getattr(tc, "review_status", "approved") or "approved"
            if r_status == "rejected":
                item["pre_skip_reason"] = "Skipped: case review_status is 'rejected'"
            elif not allow_draft and r_status != "approved":
                item["pre_skip_reason"] = (
                    f"Skipped: case review_status is '{r_status}' (requires approval)"
                )
            execution_cases.append(item)
    except CaseYamlError as exc:
        raise SuiteRunValidationError(str(exc)) from exc

    runtime_settings = settings or get_settings()
    decrypted_secrets = env.decrypted_secret_vars
    secret_keys_tuple = tuple(sorted(decrypted_secrets.keys()))
    effective_global = env.effective_global_vars
    persist_cookies = bool(getattr(suite, "persist_cookies", False))
    parallelism = (
        1
        if persist_cookies
        else max(1, min(20, int(getattr(suite, "parallelism", 1) or 1)))
    )
    default_headers = dict(getattr(env, "default_headers", None) or {})
    verify_tls = bool(getattr(env, "verify_tls", True))
    service_urls = dict(getattr(env, "service_urls", None) or {})
    auth_config = getattr(env, "auth_config", None)

    input_payload: dict[str, Any] = {
        "run_id": run_id,
        "suite_id": suite.id,
        "env_id": env.id,
        "base_url": env.base_url,
        "global_vars": effective_global,
        "secret_keys": list(secret_keys_tuple),
        "sensitive_values": [v for v in decrypted_secrets.values() if v],
        "mask_request_headers": mask_request_headers,
        "allow_private_network_urls": allow_private_network_urls,
        "allowed_target_hosts": list(parse_csv_list(runtime_settings.allowed_target_hosts)),
        "max_response_bytes": runtime_settings.max_executor_response_bytes,
        "max_load_concurrency_limit": runtime_settings.max_load_concurrency_limit,
        "max_load_requests_limit": runtime_settings.max_load_requests_limit,
        "parallelism": parallelism,
        "persist_cookies": persist_cookies,
        "verify_tls": verify_tls,
        "default_headers": default_headers,
        "service_urls": service_urls,
        "auth_config": dict(auth_config) if isinstance(auth_config, dict) else None,
        "cases": execution_cases,
    }

    sanitized_gvars = dict(effective_global)
    for sk in secret_keys_tuple:
        if sk in sanitized_gvars:
            sanitized_gvars[sk] = "***"
    sanitized_payload = {
        **input_payload,
        "global_vars": sanitized_gvars,
        "sensitive_values": [],
    }
    planned_items = build_planned_items(execution_cases)
    return input_payload, sanitized_payload, planned_items, secret_keys_tuple


def cancel_suite_run(
    db: Session,
    run_id: int,
    *,
    settings: Settings | None = None,
) -> TestRun:
    """Cancel an in-flight (pending or running) test run and broadcast cross-node signal."""
    run = db.get(TestRun, run_id)
    if run is None:
        raise TestRunNotFoundError(f"Test run {run_id} not found")
    if run.status in _TERMINAL_RUN_STATUSES:
        raise InvalidRunCancelStateError(
            f"Test run {run_id} is already in terminal state '{run.status}'"
        )

    get_coordinator(settings).publish_run_cancel(run_id)
    handle = _active_runs.get(run_id)
    if handle is not None:
        handle.request_cancel()

    now = _db_time(db, utc_now())
    if run.started_at is None:
        run.started_at = now
    run.status = "cancelled"
    run.lease_expires_at = None
    run.finished_at = now
    db.commit()
    db.refresh(run)
    return run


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
        case_id_filter=list(case_id_filter) if case_id_filter else None,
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
    run_dir = runs_dir / str(test_run_id)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"
    stream_path = run_dir / "stream.ndjson"
    session_factory = session_factory_from_db(db)
    handle = _ActiveRunHandle(run_id=test_run_id)
    _active_runs[test_run_id] = handle
    stdin_json = json.dumps(input_payload, ensure_ascii=False)
    task = asyncio.create_task(
        _execute_run_in_background(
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
    )
    handle.task = task
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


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

    input_path = runs_dir / str(test_run.id) / "input.json"
    _write_sanitized_input_sync(input_path, sanitized_payload)
    _schedule_embedded_run_task(
        db,
        test_run_id=test_run.id,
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

    input_path = runs_dir / str(test_run.id) / "input.json"
    await asyncio.to_thread(_write_sanitized_input_sync, input_path, sanitized_payload)
    _schedule_embedded_run_task(
        db,
        test_run_id=test_run.id,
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


def sanitize_stale_run_inputs(runs_dir: Path) -> int:
    """扫描运行目录并擦除服务异常崩溃遗留的 input.json 明文敏感凭据。"""
    if not runs_dir.exists() or not runs_dir.is_dir():
        return 0
    cleaned = 0
    for child in runs_dir.iterdir():
        if not child.is_dir():
            continue
        input_path = child / "input.json"
        if not input_path.is_file():
            continue
        try:
            loaded = json.loads(input_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(loaded, dict):
            continue
        raw_keys = loaded.get("secret_keys")
        secret_keys = (
            tuple(str(k) for k in raw_keys if isinstance(k, str) and k)
            if isinstance(raw_keys, list)
            else ()
        )
        has_secrets = bool(loaded.get("sensitive_values"))
        gvars = loaded.get("global_vars")
        if not has_secrets and isinstance(gvars, dict) and secret_keys:
            has_secrets = any(
                k in gvars and gvars[k] not in {"", "***"}
                for k in secret_keys
            )
        if has_secrets:
            _sanitize_run_input_file(input_path, secret_keys)
            cleaned += 1
    return cleaned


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
            if run.started_at is None:
                run.started_at = db_now
            run.status = "failed"
            run.lease_expires_at = None
            run.finished_at = db_now
        session.commit()
        logger.warning(
            "Recovered %d interrupted test run(s) left in pending/running state",
            len(interrupted),
        )
        return len(interrupted)


def get_active_run_count() -> int:
    """Return the number of currently active/queued suite runs in this process."""
    return len(_active_runs)


async def shutdown_active_runs(
    *,
    timeout_seconds: float = 10.0,
) -> int:
    """Gracefully wait for in-flight Pytest runs on shutdown, killing leftovers after timeout."""
    pending_tasks = [task for task in list(_background_tasks) if not task.done()]
    active_handles = list(_active_runs.values())
    if not pending_tasks and not active_handles:
        return 0

    wait_budget = max(0.1, float(timeout_seconds))
    if pending_tasks:
        _done, still_pending = await asyncio.wait(pending_tasks, timeout=wait_budget)
    else:
        still_pending = set()

    terminated = 0
    for handle in list(_active_runs.values()):
        handle.request_cancel()
        terminated += 1

    if still_pending:
        for task in still_pending:
            if not task.done():
                task.cancel()
        await asyncio.gather(*still_pending, return_exceptions=True)

    return terminated
