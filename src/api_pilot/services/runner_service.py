"""Asynchronous suite runner service delegating execution to isolated Pytest subprocesses."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.models import CaseResult, Environment, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.case_storage import CaseYamlError, load_case_execution_payload

EXECUTOR_PATH = Path(__file__).resolve().parent.parent / "engine" / "test_executor.py"
SRC_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = SRC_ROOT.parent

_SUBPROCESS_TIMEOUT_SECONDS = 120.0
_background_tasks: set[asyncio.Task[None]] = set()
logger = logging.getLogger(__name__)


class SuiteRunValidationError(ValueError):
    """Raised when a test suite cannot be scheduled due to invalid state."""


def _mark_run_running(session_factory: sessionmaker[Session], run_id: int) -> None:
    """Transition a TestRun record to running and record started_at."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        run.status = "running"
        run.started_at = utc_now()
        session.commit()


def _mark_run_failed(session_factory: sessionmaker[Session], run_id: int) -> None:
    """Transition a TestRun record to failed when subprocess orchestration breaks."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        if run.started_at is None:
            run.started_at = utc_now()
        run.status = "failed"
        run.finished_at = utc_now()
        session.commit()


def _persist_run_result(
    session_factory: sessionmaker[Session],
    run_id: int,
    result_payload: dict[str, Any] | None,
) -> None:
    """Persist subprocess execution metrics and CaseResult rows in an isolated session."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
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
            if status_val not in {"passed", "failed", "error"}:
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
                error_msg=item.get("error_msg"),
            )
            session.add(case_result)

        run.status = "completed"
        run.total = int(result_payload.get("total", len(case_items)))
        run.passed = int(result_payload.get("passed", 0))
        run.failed = int(result_payload.get("failed", 0))
        run.duration_ms = int(result_payload.get("duration_ms", 0))
        run.finished_at = utc_now()
        session.commit()


def _build_subprocess_env(input_path: Path, output_path: Path) -> dict[str, str]:
    """Build environment variables for the isolated Pytest subprocess."""
    proc_env = os.environ.copy()
    proc_env["APIPILOT_RUN_INPUT"] = str(input_path.resolve())
    proc_env["APIPILOT_RUN_OUTPUT"] = str(output_path.resolve())

    existing_pythonpath = proc_env.get("PYTHONPATH", "")
    src_str = str(SRC_ROOT)
    if existing_pythonpath:
        parts = existing_pythonpath.split(os.pathsep)
        if src_str not in parts:
            proc_env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing_pythonpath}"
    else:
        proc_env["PYTHONPATH"] = src_str

    return proc_env


def _run_pytest_subprocess_sync(
    cmd: list[str],
    proc_env: dict[str, str],
) -> tuple[int, str, str]:
    """Run Pytest synchronously in an isolated OS subprocess (SelectorEventLoop fallback)."""
    completed = subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=proc_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        check=False,
    )
    return completed.returncode, completed.stdout, completed.stderr


async def _execute_run_in_background(
    run_id: int,
    input_path: Path,
    output_path: Path,
    session_factory: sessionmaker[Session],
) -> None:
    """Run Pytest in an isolated subprocess and persist results back to DB."""
    try:
        await asyncio.to_thread(_mark_run_running, session_factory, run_id)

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
        except NotImplementedError:
            # Windows SelectorEventLoop (e.g. uvicorn --reload) raises NotImplementedError
            # for create_subprocess_exec; delegate isolated subprocess.run to a thread.
            try:
                returncode, stdout_text, stderr_text = await asyncio.to_thread(
                    _run_pytest_subprocess_sync,
                    cmd,
                    proc_env,
                )
            except subprocess.TimeoutExpired:
                logger.warning(
                    "Suite run %s timed out after %ss",
                    run_id,
                    _SUBPROCESS_TIMEOUT_SECONDS,
                )
                await asyncio.to_thread(_mark_run_failed, session_factory, run_id)
                return
        else:
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=_SUBPROCESS_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                logger.warning(
                    "Suite run %s timed out after %ss",
                    run_id,
                    _SUBPROCESS_TIMEOUT_SECONDS,
                )
                await asyncio.to_thread(_mark_run_failed, session_factory, run_id)
                return
            returncode = proc.returncode if proc.returncode is not None else -1
            stdout_text = stdout_bytes.decode("utf-8", errors="replace")
            stderr_text = stderr_bytes.decode("utf-8", errors="replace")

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
    except Exception:
        logger.exception("Background suite run %s failed unexpectedly", run_id)
        await asyncio.to_thread(_mark_run_failed, session_factory, run_id)


def create_and_schedule_suite_run(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    runs_dir: Path,
    cases_dir: Path | None = None,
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
    try:
        execution_cases = [
            load_case_execution_payload(tc, cases_dir=cases_dir) for tc in ordered_cases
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
        duration_ms=0,
    )
    db.add(test_run)
    db.commit()
    db.refresh(test_run)

    run_dir = runs_dir / str(test_run.id)
    run_dir.mkdir(parents=True, exist_ok=True)
    input_path = run_dir / "input.json"
    output_path = run_dir / "result.json"

    input_payload = {
        "run_id": test_run.id,
        "suite_id": suite.id,
        "env_id": env.id,
        "base_url": env.base_url,
        "global_vars": env.global_vars,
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
    task = asyncio.create_task(
        _execute_run_in_background(
            run_id=test_run.id,
            input_path=input_path,
            output_path=output_path,
            session_factory=session_factory,
        )
    )
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)

    return test_run


def recover_interrupted_runs(session_factory: sessionmaker[Session] | None = None) -> int:
    """Mark leftover pending/running TestRun records as failed on application startup."""
    from api_pilot.core.db import SessionLocal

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
