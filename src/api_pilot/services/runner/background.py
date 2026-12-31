"""后台执行循环与 Webhook 回调分发子模块。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from contextlib import AbstractAsyncContextManager, nullcontext, suppress
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.async_utils import LoopSemaphoreCache
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    mask_webhook_url,
    parse_csv_list,
    post_json_with_safe_redirects,
)
from api_pilot.models import CaseResult, Environment, TestRun, TestSuite
from api_pilot.services.notification_service import (
    build_notification_payload,
    evaluate_provider_response,
    parse_and_validate_webhook_url_async,
    should_skip_notification,
)
from api_pilot.services.runner.finalize import (
    _finalize_streamed_run,
    _ingest_stream_items,
    _mark_run_cancelled,
    _mark_run_failed,
    _mark_run_running,
    _persist_run_result,
    _renew_run_lease,
    backfill_cancelled_run_skipped,
    finalize_incomplete_run,
)
from api_pilot.services.runner.stream_reader import (
    _read_new_stream_lines,
    _sanitize_run_input_file,
)
from api_pilot.services.runner.subprocess_exec import (
    _ActiveRunHandle,
    _build_subprocess_env,
    _close_async_subprocess_transport,
    _run_pytest_subprocess_sync,
    _subprocess_group_kwargs,
    _terminate_subprocess_tree,
    resolve_subprocess_cwd,
    resolve_subprocess_rlimit_kwargs,
)

EXECUTOR_PATH = Path(__file__).resolve().parent.parent.parent / "engine" / "test_executor.py"
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_SUBPROCESS_TIMEOUT_SECONDS = 120.0
_run_semaphores = LoopSemaphoreCache()
logger = logging.getLogger(__name__)


def _get_run_semaphore(max_concurrent_runs: int) -> asyncio.Semaphore:
    """Return an event-loop-scoped semaphore matching the configured concurrency limit."""
    return _run_semaphores.get(max_concurrent_runs)


_active_runs: dict[int, _ActiveRunHandle] = {}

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
        target = await parse_and_validate_webhook_url_async(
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
    active_settings = settings
    coord: Any = None
    sem: AbstractAsyncContextManager[Any] = nullcontext()
    stream_byte_offset = 0
    ingested_count = 0
    stop_monitor = asyncio.Event()
    drain_lock = asyncio.Lock()

    async def _drain_stream() -> int:
        nonlocal stream_byte_offset, ingested_count
        async with drain_lock:
            items, new_offset = await asyncio.to_thread(
                _read_new_stream_lines,
                stream_path,
                stream_byte_offset,
            )
            if items:
                ingest_fut = asyncio.ensure_future(
                    asyncio.to_thread(
                        _ingest_stream_items,
                        session_factory,
                        run_id,
                        items,
                        worker_id=worker_id,
                    )
                )
                try:
                    inserted = await asyncio.shield(ingest_fut)
                except asyncio.CancelledError:
                    inserted = await ingest_fut
                    if inserted < 0:
                        active_handle.request_cancel()
                        raise
                    stream_byte_offset = max(stream_byte_offset, new_offset)
                    ingested_count += inserted
                    raise
                if inserted < 0:
                    # 租约归属权已失配或批次已非 running，立即中止孤儿进程并停止推进计数
                    active_handle.request_cancel()
                    return 0
                stream_byte_offset = max(stream_byte_offset, new_offset)
                ingested_count += inserted
                return inserted
            elif new_offset > stream_byte_offset:
                # 跳过空行或损坏行后同样推进偏移，防止每 0.15s 死循环重读告警
                stream_byte_offset = new_offset
            return len(items)

    def _check_remote_cancel() -> bool:
        return coord is not None and bool(coord.is_cancel_signaled(run_id))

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
            try:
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
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # 瞬时 DB/Redis 抖动仅记录告警并重试，防止崩溃退出误标成功批次为 failed
                logger.warning(
                    "Transient monitor loop error for run %s (will retry): %s",
                    run_id,
                    exc,
                )

    won_terminal_transition = False
    try:
        active_settings = active_settings or get_settings()
        active_handle.loop = asyncio.get_running_loop()
        if active_handle.task is None:
            current_task = asyncio.current_task()
            if current_task is not None:
                active_handle.task = current_task
        coord = get_coordinator(active_settings)
        sem = (
            _get_run_semaphore(max_concurrent_runs) if use_local_semaphore else nullcontext()
        )
        async with sem:
            if active_handle.cancel_requested or await asyncio.to_thread(_check_remote_cancel):
                won_terminal_transition = await asyncio.to_thread(
                    _mark_run_cancelled,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    planned_items=planned_items,
                )
                return

            should_continue = await asyncio.to_thread(
                _mark_run_running,
                session_factory,
                run_id,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
            )
            if not should_continue:
                # 批次已达终态或已由其他 Worker 持有，严禁覆写状态或触发重复回调
                await asyncio.to_thread(
                    backfill_cancelled_run_skipped,
                    session_factory,
                    run_id,
                    planned_items=planned_items,
                )
                return
            if active_handle.cancel_requested:
                won_terminal_transition = await asyncio.to_thread(
                    _mark_run_cancelled,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    planned_items=planned_items,
                )
                return

            use_stdin = stdin_payload_json is not None
            rlimit_kw = resolve_subprocess_rlimit_kwargs(
                active_settings,
                timeout_seconds=timeout_seconds,
            )
            proc_env = _build_subprocess_env(
                input_path,
                output_path,
                use_stdin=use_stdin,
                stream_path=stream_path,
                **rlimit_kw,
            )
            cmd = [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                str(EXECUTOR_PATH),
                "-c",
                os.devnull,
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:anyio",
                "-p",
                "no:faker",
                "-p",
                "no:asyncio",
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
                        cwd=resolve_subprocess_cwd(
                            input_path.parent if input_path is not None else output_path.parent
                        ),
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
                            await asyncio.wait_for(proc.communicate(), timeout=2.0)
                        with suppress(Exception):
                            await asyncio.wait_for(proc.wait(), timeout=1.0)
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
                    with suppress(asyncio.CancelledError, Exception):
                        await monitor_task

            await _drain_stream()

            if await asyncio.to_thread(
                backfill_cancelled_run_skipped,
                session_factory,
                run_id,
                planned_items=planned_items,
            ):
                return

            if active_handle.shutdown_requested and not active_handle.cancel_requested:
                won_terminal_transition = await asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="interrupted",
                    skip_reason_msg="Skipped: worker shutting down",
                    planned_items=planned_items,
                    expected_status=("pending", "running"),
                    expected_worker_id=worker_id,
                )
                return

            if active_handle.cancel_requested:
                won_terminal_transition = await asyncio.to_thread(
                    _mark_run_cancelled,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    planned_items=planned_items,
                )
                return
            if await asyncio.to_thread(_check_remote_cancel):
                won_terminal_transition = await asyncio.to_thread(
                    _mark_run_cancelled,
                    session_factory,
                    run_id,
                    worker_id=worker_id,
                    planned_items=planned_items,
                )
                return

            if timed_out:
                logger.warning(
                    "Suite run %s timed out after %ss (preserved %d streamed case results)",
                    run_id,
                    timeout_seconds,
                    ingested_count,
                )
                won_terminal_transition = await asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="timed_out",
                    skip_reason_msg=f"Skipped: run timed out after {int(timeout_seconds)}s",
                    planned_items=planned_items,
                    expected_status=("pending", "running"),
                    expected_worker_id=worker_id,
                )
                return

            def _load_result_json() -> dict[str, Any] | None:
                if not output_path.exists():
                    return None
                loaded = json.loads(output_path.read_text(encoding="utf-8"))
                return loaded if isinstance(loaded, dict) else None

            result_payload: dict[str, Any] | None = None
            output_exists = await asyncio.to_thread(output_path.exists)
            if output_exists:
                try:
                    result_payload = await asyncio.to_thread(_load_result_json)
                except (OSError, json.JSONDecodeError) as exc:
                    logger.warning("Suite run %s failed to parse result.json: %s", run_id, exc)
                    result_payload = None
            elif ingested_count == 0:
                logger.warning(
                    "Suite run %s subprocess exited (%s) without result.json; stderr=%s stdout=%s",
                    run_id,
                    returncode,
                    stderr_text[-500:],
                    stdout_text[-500:],
                )

            if ingested_count > 0:
                if result_payload is None and planned_items and ingested_count < len(planned_items):
                    won_terminal_transition = await asyncio.to_thread(
                        finalize_incomplete_run,
                        session_factory,
                        run_id,
                        terminal_status="interrupted",
                        skip_reason_msg=(
                            f"Skipped: execution interrupted (executor exited {returncode})"
                        ),
                        planned_items=planned_items,
                        expected_status=("pending", "running"),
                        expected_worker_id=worker_id,
                    )
                else:
                    won_terminal_transition = await asyncio.to_thread(
                        _finalize_streamed_run,
                        session_factory,
                        run_id,
                        result_payload=result_payload,
                        worker_id=worker_id,
                    )
            else:
                won_terminal_transition = await asyncio.to_thread(
                    _persist_run_result,
                    session_factory,
                    run_id,
                    result_payload,
                    worker_id=worker_id,
                    planned_items=planned_items,
                )
    except asyncio.CancelledError:
        if active_handle.shutdown_requested and not active_handle.cancel_requested:
            won_terminal_transition = await asyncio.shield(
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
        else:
            won_terminal_transition = await asyncio.shield(
                asyncio.to_thread(
                    finalize_incomplete_run,
                    session_factory,
                    run_id,
                    terminal_status="cancelled",
                    skip_reason_msg="Skipped: run cancelled",
                    planned_items=planned_items,
                    expected_status=("pending", "running"),
                    expected_worker_id=worker_id,
                )
            )
    except Exception as exc:
        cancelled = active_handle.cancel_requested
        if not cancelled and coord is not None:
            with suppress(Exception):
                cancelled = await asyncio.to_thread(_check_remote_cancel)
        if cancelled:
            won_terminal_transition = await asyncio.to_thread(
                _mark_run_cancelled,
                session_factory,
                run_id,
                worker_id=worker_id,
                planned_items=planned_items,
            )
            return
        logger.error(
            "Background suite run %s failed unexpectedly: %s",
            run_id,
            exc,
            exc_info=exc,
        )
        won_terminal_transition = await asyncio.to_thread(
            _mark_run_failed,
            session_factory,
            run_id,
            worker_id=worker_id,
            planned_items=planned_items,
        )
    finally:
        _close_async_subprocess_transport(active_handle.async_proc)
        active_handle.async_proc = None
        _active_runs.pop(run_id, None)
        if coord is not None:
            with suppress(Exception):
                await asyncio.to_thread(coord.clear_cancel_signal, run_id)
        await asyncio.sleep(0)
        with suppress(Exception):
            await asyncio.to_thread(_sanitize_run_input_file, input_path, secret_keys)
        # 仅赢得终态 CAS 的节点派发 Webhook，杜绝 Reaper 与孤儿 Worker 重复发通知
        if callback_url and won_terminal_transition:
            await _dispatch_run_callback(
                session_factory,
                run_id,
                callback_url,
                callback_meta=callback_meta,
                allow_private_networks=allow_private_network_urls,
                settings=active_settings,
            )
