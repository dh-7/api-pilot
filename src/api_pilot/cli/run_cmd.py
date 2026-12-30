"""本地数据库测试集执行（run）与远程服务 Webhook 触发（trigger）子命令。"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli.common import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
    RunTimeoutError,
    _execute_run_with_timeout,
    _parse_cli_vars,
    _write_optional_outputs,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.models import CaseResult, Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import diagnose_run_failed_cases
from api_pilot.services.case_storage import CaseYamlError
from api_pilot.services.report_exporter import build_report_payload_from_run
from api_pilot.services.runner.context_builder import build_run_execution_context
from api_pilot.services.runner_service import SuiteRunValidationError


def _resolve_suite_and_env_db(
    db: Session,
    args: argparse.Namespace,
) -> tuple[TestSuite, Environment]:
    suite: TestSuite | None = None
    if args.suite_id is not None:
        suite = db.get(TestSuite, args.suite_id)
    elif args.project_id is not None and args.suite_name:
        suite = db.scalars(
            select(TestSuite).where(
                TestSuite.project_id == args.project_id,
                TestSuite.name == args.suite_name,
            )
        ).first()
    else:
        raise ValueError("Specify --suite-id or (--project-id and --suite-name)")

    if suite is None:
        raise LookupError("Target test suite not found")

    env: Environment | None = None
    if args.env_id is not None:
        env = db.get(Environment, args.env_id)
    elif args.env_name:
        env = db.scalars(
            select(Environment).where(
                Environment.project_id == suite.project_id,
                Environment.name == args.env_name,
            )
        ).first()
    else:
        raise ValueError("Specify --env-id or --env-name")

    if env is None or env.project_id != suite.project_id:
        raise LookupError(f"Target environment not found in project {suite.project_id}")

    return suite, env


def _finalize_run_status(
    db: Session,
    run_id: int,
    status: str,
    *,
    rollback: bool = False,
) -> None:
    """将已启动的 TestRun 落盘为终态并记录完成时间，杜绝遗留 running 孤儿。"""
    if rollback:
        db.rollback()
    run_row = db.get(TestRun, run_id)
    if run_row is None:
        return
    run_row.status = status
    run_row.finished_at = utc_now()
    db.commit()


def _cmd_run_db(
    args: argparse.Namespace,
    *,
    execute_run_fn: Callable[..., dict[str, Any]] | None = None,
) -> int:
    active_exec = execute_run_fn or _execute_run_with_timeout
    get_settings.cache_clear()
    settings: Settings = get_settings()
    db_url = args.database_url or os.environ.get("DATABASE_URL") or settings.database_url
    cases_dir = Path(args.cases_dir or os.environ.get("CASES_DIR") or settings.cases_dir)

    try:
        cli_vars = _parse_cli_vars(getattr(args, "var", None))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    engine = create_db_engine(db_url)
    init_db(engine)
    session_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    try:
        with session_factory() as db:
            suite, env = _resolve_suite_and_env_db(db, args)
            input_payload, _, _, _ = build_run_execution_context(
                db,
                suite,
                env,
                run_id=0,
                cases_dir=cases_dir,
                mask_request_headers=settings.mask_request_headers,
                allow_private_network_urls=settings.allow_private_network_urls,
                allow_draft=bool(getattr(args, "include_draft", False)),
                settings=settings,
                base_url_override=args.base_url,
                extra_global_vars=cli_vars,
            )
            execution_cases = input_payload["cases"]
            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="running",
                total=sum(max(1, len(item.get("dataset_rows") or [])) for item in execution_cases),
                passed=0,
                failed=0,
                skipped=0,
                duration_ms=0,
                started_at=utc_now(),
            )
            db.add(run)
            db.commit()
            db.refresh(run)
            run_id = run.id
            input_payload["run_id"] = run_id
            try:
                result_payload = active_exec(
                    input_payload,
                    timeout_seconds=getattr(args, "timeout", None),
                )
                for item in result_payload["case_results"]:
                    db.add(
                        CaseResult(
                            run_id=run_id,
                            case_id=item.get("case_id"),
                            case_name=str(item.get("case_name", "")),
                            status=str(item.get("status", "error")),
                            duration_ms=int(item.get("duration_ms", 0)),
                            actual_request=dict(item.get("actual_request") or {}),
                            actual_response=dict(item.get("actual_response") or {}),
                            assertion_results=list(item.get("assertion_results") or []),
                            coverage_points=list(item.get("coverage_points") or []),
                            attempts=int(item.get("attempts", 1)),
                            dataset_row_index=item.get("dataset_row_index"),
                            error_msg=item.get("error_msg"),
                        )
                    )

                run.status = "completed"
                run.total = int(result_payload["total"])
                run.passed = int(result_payload["passed"])
                run.failed = int(result_payload["failed"])
                run.skipped = int(result_payload.get("skipped", 0))
                run.duration_ms = int(result_payload["duration_ms"])
                run.finished_at = utc_now()
                db.commit()
                db.refresh(run)
            except RunTimeoutError as exc:
                _finalize_run_status(db, run_id, "timed_out")
                print(f"Error: {exc}", file=sys.stderr)
                return EXIT_TIMEOUT_OR_CANCELLED
            except KeyboardInterrupt:
                _finalize_run_status(db, run_id, "interrupted", rollback=True)
                print("Error: Run interrupted by user", file=sys.stderr)
                return EXIT_TIMEOUT_OR_CANCELLED
            except Exception:
                _finalize_run_status(db, run_id, "failed", rollback=True)
                raise

            if args.diagnose_failed and run.failed > 0:
                asyncio.run(
                    diagnose_run_failed_cases(
                        db,
                        run.id,
                        llm_config_id=args.llm_config_id,
                    )
                )
                db.refresh(run)

            summary, report_cases = build_report_payload_from_run(
                run,
                suite_name=suite.name,
                env_name=env.name,
            )
            try:
                _write_optional_outputs(
                    summary=summary,
                    case_results=report_cases,
                    junit_out=args.junit_out,
                    html_out=args.html_out,
                    json_out=args.json_out,
                )
            except OSError as exc:
                print(f"Error: failed to write report output: {exc}", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            print(
                f"Run #{run.id} ({suite.name}): total={run.total}, "
                f"passed={run.passed}, failed={run.failed}, skipped={run.skipped}, "
                f"duration_ms={run.duration_ms}"
            )
            return EXIT_SUCCESS if run.failed == 0 else EXIT_TEST_FAILED
    except (ValueError, LookupError, CaseYamlError, SuiteRunValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TEST_FAILED
    finally:
        engine.dispose()


def _cmd_trigger_remote(args: argparse.Namespace) -> int:
    server = args.server.rstrip("/")
    headers: dict[str, str] = {}
    api_token = getattr(args, "api_token", None) or os.environ.get("APIPILOT_API_TOKEN")
    if api_token:
        headers["Authorization"] = f"Bearer {api_token.strip()}"
    if args.token:
        if args.token.strip().startswith("ap_live_") and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {args.token.strip()}"
        else:
            headers["X-Webhook-Token"] = args.token

    payload: dict[str, Any] = {
        "wait": False,
        "trigger_source": args.trigger_source,
    }
    if args.suite_id is not None:
        payload["suite_id"] = args.suite_id
    if args.env_id is not None:
        payload["env_id"] = args.env_id
    if args.project_id is not None:
        payload["project_id"] = args.project_id
    if args.suite_name:
        payload["suite_name"] = args.suite_name
    if args.env_name:
        payload["env_name"] = args.env_name

    try:
        with httpx.Client(timeout=30.0) as client:
            trig = client.post(f"{server}/api/v1/webhooks/trigger", json=payload, headers=headers)
            if trig.status_code >= 400:
                print(f"Trigger failed ({trig.status_code}): {trig.text}", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            run_id = int(trig.json()["run_id"])

            deadline = time.monotonic() + float(args.timeout)
            detail: dict[str, Any] = {}
            while time.monotonic() < deadline:
                resp = client.get(f"{server}/api/v1/runs/{run_id}", headers=headers)
                if resp.status_code >= 400:
                    print(f"Poll failed ({resp.status_code}): {resp.text}", file=sys.stderr)
                    return EXIT_CONFIG_ERROR
                detail = resp.json()
                if detail["status"] in {
                    "completed",
                    "failed",
                    "cancelled",
                    "timed_out",
                    "interrupted",
                }:
                    break
                time.sleep(0.5)
            else:
                print(f"Error: Run #{run_id} timed out after {args.timeout}s", file=sys.stderr)
                return EXIT_TIMEOUT_OR_CANCELLED

            if args.junit_out:
                j_resp = client.get(f"{server}/api/v1/runs/{run_id}/report/junit", headers=headers)
                j_resp.raise_for_status()
                Path(args.junit_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.junit_out).write_text(j_resp.text, encoding="utf-8")
            if args.html_out:
                h_resp = client.get(f"{server}/api/v1/runs/{run_id}/report/html", headers=headers)
                h_resp.raise_for_status()
                Path(args.html_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.html_out).write_text(h_resp.text, encoding="utf-8")
            if args.json_out:
                Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.json_out).write_text(
                    json.dumps(detail, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

            print(
                f"Remote Run #{run_id}: status={detail['status']}, "
                f"passed={detail['passed']}/{detail['total']}, failed={detail['failed']}"
            )
            if detail["status"] in {"cancelled", "timed_out", "interrupted"}:
                return EXIT_TIMEOUT_OR_CANCELLED
            return (
                EXIT_SUCCESS
                if detail["status"] == "completed" and detail["failed"] == 0
                else EXIT_TEST_FAILED
            )
    except httpx.HTTPError as exc:
        print(f"HTTP error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
