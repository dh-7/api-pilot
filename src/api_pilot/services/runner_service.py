"""Asynchronous suite runner service delegating execution to isolated Pytest subprocesses."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.security import (
    SSRFBlockedError,
    parse_csv_list,
    post_json_with_safe_redirects,
)
from api_pilot.models import ApiEndpoint, CaseResult, Environment, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.case_storage import CaseYamlError, load_case_execution_payload

EXECUTOR_PATH = Path(__file__).resolve().parent.parent / "engine" / "test_executor.py"
SRC_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = SRC_ROOT.parent

_SUBPROCESS_TIMEOUT_SECONDS = 120.0
_TERMINAL_RUN_STATUSES = frozenset({"completed", "failed", "cancelled"})
_background_tasks: set[asyncio.Task[None]] = set()
logger = logging.getLogger(__name__)


class SuiteRunValidationError(ValueError):
    """Raised when a test suite cannot be scheduled due to invalid state."""


class TestRunNotFoundError(LookupError):
    """Raised when the target TestRun ID does not exist."""


class InvalidRunCancelStateError(ValueError):
    """Raised when cancellation is requested for a run already in terminal state."""


@dataclass(slots=True)
class _ActiveRunHandle:
    """In-memory handle used to terminate an active suite subprocess on cancellation."""

    run_id: int
    cancel_requested: bool = False
    async_proc: asyncio.subprocess.Process | None = None
    sync_proc: subprocess.Popen[str] | None = None
    task: asyncio.Task[None] | None = None

    def request_cancel(self) -> None:
        self.cancel_requested = True
        if self.async_proc is not None and self.async_proc.returncode is None:
            try:
                self.async_proc.kill()
            except ProcessLookupError:
                pass
        if self.sync_proc is not None and self.sync_proc.poll() is None:
            try:
                self.sync_proc.kill()
            except OSError:
                pass
        # If the task is still waiting on the concurrency semaphore before spawning a process,
        # cancel the coroutine immediately so queued runs terminate promptly.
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


def _mark_run_running(session_factory: sessionmaker[Session], run_id: int) -> bool:
    """Transition a TestRun record to running unless already cancelled."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status == "cancelled":
            return False
        run.status = "running"
        run.started_at = utc_now()
        session.commit()
        return True


def _mark_run_failed(session_factory: sessionmaker[Session], run_id: int) -> None:
    """Transition a TestRun record to failed when subprocess orchestration breaks."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status == "cancelled":
            return
        if run.started_at is None:
            run.started_at = utc_now()
        run.status = "failed"
        run.finished_at = utc_now()
        session.commit()


def _mark_run_cancelled(session_factory: sessionmaker[Session], run_id: int) -> None:
    """Ensure a cancelled TestRun stays in cancelled state with finished_at set."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        now = utc_now()
        if run.started_at is None:
            run.started_at = now
        run.status = "cancelled"
        if run.finished_at is None:
            run.finished_at = now
        session.commit()


def _persist_run_result(
    session_factory: sessionmaker[Session],
    run_id: int,
    result_payload: dict[str, Any] | None,
) -> None:
    """Persist subprocess execution metrics and CaseResult rows in an isolated session."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status == "cancelled":
            return
        if run.started_at is None:
            run.started_at = utc_now()

        if (
            not isinstance(result_payload, dict)
            or not isinstance(result_payload.get("case_results"), list)
        ):
            run.status = "failed"
            run.finished_at = utc_now()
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
            raw_case_id = item.get("case_id")
            case_id = (
                raw_case_id
                if isinstance(raw_case_id, int) and raw_case_id in valid_case_ids
                else None
            )
            status_val = str(item.get("status", "error"))
            if status_val not in {"passed", "failed", "error", "skipped"}:
                status_val = "error"

            case_result = CaseResult(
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
            session.add(case_result)

        run.status = "completed"
        run.total = int(result_payload.get("total", len(case_items)))
        run.passed = int(result_payload.get("passed", 0))
        run.failed = int(result_payload.get("failed", 0))
        run.skipped = int(result_payload.get("skipped", 0))
        run.duration_ms = int(result_payload.get("duration_ms", 0))
        run.finished_at = utc_now()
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


def _build_subprocess_env(input_path: Path, output_path: Path) -> dict[str, str]:
    """仅透传白名单必需系统环境变量，杜绝主进程密钥泄露给 Pytest 子进程。"""
    proc_env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key.upper() in _SUBPROCESS_ENV_ALLOWLIST:
            proc_env[key] = value
    proc_env["APIPILOT_RUN_INPUT"] = str(input_path.resolve())
    proc_env["APIPILOT_RUN_OUTPUT"] = str(output_path.resolve())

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
) -> tuple[int, str, str]:
    """Run Pytest in an interruptible Popen subprocess (SelectorEventLoop fallback)."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=proc_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    handle.sync_proc = proc
    if handle.cancel_requested:
        handle.request_cancel()

    try:
        stdout_text, stderr_text = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    return proc.returncode, stdout_text, stderr_text


async def _dispatch_run_callback(
    session_factory: sessionmaker[Session],
    run_id: int,
    callback_url: str,
    callback_meta: dict[str, Any] | None = None,
    *,
    allow_private_networks: bool = True,
) -> None:
    """Send best-effort webhook callback POST after a test run reaches terminal status."""

    def _load_summary() -> dict[str, Any] | None:
        with session_factory() as session:
            run = session.get(TestRun, run_id)
            if run is None:
                return None
            pass_rate = round((run.passed / run.total) * 100.0, 2) if run.total > 0 else 0.0
            payload: dict[str, Any] = {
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
                payload.update(callback_meta)
            return payload

    payload = await asyncio.to_thread(_load_summary)
    if payload is None:
        return
    try:
        resp = await post_json_with_safe_redirects(
            callback_url.strip(),
            payload=payload,
            timeout_seconds=10.0,
            allow_private_networks=allow_private_networks,
        )
        if resp.status_code >= 400:
            logger.warning(
                "Webhook callback for run %s returned HTTP %s",
                run_id,
                resp.status_code,
            )
    except (SSRFBlockedError, httpx.HTTPError) as exc:
        logger.warning("Webhook callback failed for run %s: %s", run_id, exc)


def _sanitize_run_input_file(input_path: Path, secret_keys: tuple[str, ...]) -> None:
    """Erase decrypted environment secrets from runs/{rid}/input.json after run finishes."""
    if not input_path.is_file():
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
    input_path: Path,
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
) -> None:
    """Run Pytest in an isolated subprocess bounded by loop-scoped concurrency semaphore."""
    active_handle = handle or _ActiveRunHandle(run_id=run_id)
    sem = _get_run_semaphore(max_concurrent_runs)
    try:
        async with sem:
            if active_handle.cancel_requested:
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return

            should_continue = await asyncio.to_thread(_mark_run_running, session_factory, run_id)
            if not should_continue or active_handle.cancel_requested:
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                return

            proc_env = _build_subprocess_env(input_path, output_path)
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                str(EXECUTOR_PATH),
                "-q",
                "--tb=short",
            ]

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(PROJECT_ROOT),
                    env=proc_env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                active_handle.async_proc = proc
                if active_handle.cancel_requested:
                    active_handle.request_cancel()
            except NotImplementedError:
                # Windows SelectorEventLoop (e.g. uvicorn --reload) raises NotImplementedError
                # for create_subprocess_exec; delegate interruptible Popen to a thread.
                try:
                    returncode, stdout_text, stderr_text = await asyncio.to_thread(
                        _run_pytest_subprocess_sync,
                        cmd,
                        proc_env,
                        active_handle,
                        timeout_seconds,
                    )
                except subprocess.TimeoutExpired:
                    if active_handle.cancel_requested:
                        await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                    else:
                        logger.warning(
                            "Suite run %s timed out after %ss",
                            run_id,
                            timeout_seconds,
                        )
                        await asyncio.to_thread(_mark_run_failed, session_factory, run_id)
                    return
            else:
                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        proc.communicate(),
                        timeout=timeout_seconds,
                    )
                except TimeoutError:
                    proc.kill()
                    await proc.communicate()
                    if active_handle.cancel_requested:
                        await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
                    else:
                        logger.warning(
                            "Suite run %s timed out after %ss",
                            run_id,
                            timeout_seconds,
                        )
                        await asyncio.to_thread(_mark_run_failed, session_factory, run_id)
                    return
                finally:
                    _close_async_subprocess_transport(proc)
                    active_handle.async_proc = None
                    await asyncio.sleep(0)
                returncode = proc.returncode if proc.returncode is not None else -1
                stdout_text = stdout_bytes.decode("utf-8", errors="replace")
                stderr_text = stderr_bytes.decode("utf-8", errors="replace")

            if active_handle.cancel_requested:
                await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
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
            else:
                logger.warning(
                    "Suite run %s subprocess exited (%s) without result.json; stderr=%s stdout=%s",
                    run_id,
                    returncode,
                    stderr_text[-500:],
                    stdout_text[-500:],
                )

            await asyncio.to_thread(_persist_run_result, session_factory, run_id, result_payload)
    except asyncio.CancelledError:
        await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
    except Exception:
        if active_handle.cancel_requested:
            await asyncio.to_thread(_mark_run_cancelled, session_factory, run_id)
            return
        logger.exception("Background suite run %s failed unexpectedly", run_id)
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id)
    finally:
        _close_async_subprocess_transport(active_handle.async_proc)
        active_handle.async_proc = None
        _active_runs.pop(run_id, None)
        await asyncio.sleep(0)
        await asyncio.to_thread(_sanitize_run_input_file, input_path, secret_keys)
        if callback_url:
            await _dispatch_run_callback(
                session_factory,
                run_id,
                callback_url,
                callback_meta=callback_meta,
                allow_private_networks=allow_private_network_urls,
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


def _compute_subprocess_timeout(execution_cases: list[dict[str, Any]]) -> float:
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
        row_count = max(1, len(item.get("dataset_rows") or []))
        total_case_timeout_s += per_exec_s * row_count
    return max(_SUBPROCESS_TIMEOUT_SECONDS, min(total_case_timeout_s + 30.0, 1800.0))


def cancel_suite_run(db: Session, run_id: int) -> TestRun:
    """Cancel an in-flight (pending or running) test run and kill its subprocess."""
    run = db.get(TestRun, run_id)
    if run is None:
        raise TestRunNotFoundError(f"Test run {run_id} not found")
    if run.status in _TERMINAL_RUN_STATUSES:
        raise InvalidRunCancelStateError(
            f"Test run {run_id} is already in terminal state '{run.status}'"
        )

    handle = _active_runs.get(run_id)
    if handle is not None:
        handle.request_cancel()

    now = utc_now()
    if run.started_at is None:
        run.started_at = now
    run.status = "cancelled"
    run.finished_at = now
    db.commit()
    db.refresh(run)
    return run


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
) -> TestRun:
    """Create a pending TestRun, write input.json, and schedule async Pytest subprocess."""
    if not suite.case_ids:
        raise SuiteRunValidationError("Test suite contains no test cases to run")

    rows = list(
        db.scalars(
            select(TestCase).where(
                TestCase.project_id == suite.project_id,
                TestCase.id.in_(set(suite.case_ids)),
            )
        ).all()
    )
    cases_by_id = {case.id: case for case in rows}
    missing_ids = [cid for cid in suite.case_ids if cid not in cases_by_id]
    if missing_ids:
        raise SuiteRunValidationError(
            f"Test suite references missing or cross-project test cases: {missing_ids}"
        )

    ordered_cases = [cases_by_id[cid] for cid in suite.case_ids]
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
        execution_cases = [
            load_case_execution_payload(
                tc,
                cases_dir=cases_dir,
                endpoint_response_schema=(
                    response_schemas_by_endpoint.get(tc.endpoint_id)
                    if tc.endpoint_id is not None
                    else None
                ),
            )
            for tc in ordered_cases
        ]
    except CaseYamlError as exc:
        raise SuiteRunValidationError(str(exc)) from exc

    expanded_total = sum(
        max(1, len(item.get("dataset_rows") or [])) for item in execution_cases
    )

    test_run = TestRun(
        suite_id=suite.id,
        env_id=env.id,
        status="pending",
        total=expanded_total,
        passed=0,
        failed=0,
        skipped=0,
        duration_ms=0,
        trigger_source=trigger_source,
        schedule_id=schedule_id,
    )
    db.add(test_run)
    db.commit()
    db.refresh(test_run)

    run_dir = runs_dir / str(test_run.id)
    run_dir.mkdir(parents=True, exist_ok=True)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"

    from api_pilot.core.config import get_settings as _get_runtime_settings

    runtime_settings = _get_runtime_settings()
    decrypted_secrets = env.decrypted_secret_vars
    secret_keys_tuple = tuple(sorted(decrypted_secrets.keys()))
    input_payload = {
        "run_id": test_run.id,
        "suite_id": suite.id,
        "env_id": env.id,
        "base_url": env.base_url,
        "global_vars": env.effective_global_vars,
        "secret_keys": list(secret_keys_tuple),
        "sensitive_values": [v for v in decrypted_secrets.values() if v],
        "mask_request_headers": mask_request_headers,
        "allow_private_network_urls": allow_private_network_urls,
        "allowed_target_hosts": list(parse_csv_list(runtime_settings.allowed_target_hosts)),
        "max_response_bytes": runtime_settings.max_executor_response_bytes,
        "max_load_concurrency_limit": runtime_settings.max_load_concurrency_limit,
        "max_load_requests_limit": runtime_settings.max_load_requests_limit,
        "cases": execution_cases,
    }
    input_path.write_text(
        json.dumps(input_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    session_factory = sessionmaker(
        bind=db.get_bind(),
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    handle = _ActiveRunHandle(run_id=test_run.id)
    _active_runs[test_run.id] = handle
    timeout_seconds = _compute_subprocess_timeout(execution_cases)
    task = asyncio.create_task(
        _execute_run_in_background(
            run_id=test_run.id,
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
        )
    )
    handle.task = task
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)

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
) -> int:
    """Mark leftover pending/running TestRun records as failed on application startup."""
    from api_pilot.core.config import get_settings as _get_runtime_settings
    from api_pilot.core.db import SessionLocal

    active_runs_dir = (runs_dir or Path(_get_runtime_settings().runs_dir)).resolve()
    sanitized_count = sanitize_stale_run_inputs(active_runs_dir)
    if sanitized_count > 0:
        logger.warning(
            "Sanitized plaintext secrets from %d leftover run input file(s)",
            sanitized_count,
        )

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
        for run in interrupted:
            if run.started_at is None:
                run.started_at = now
            run.status = "failed"
            run.finished_at = now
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
