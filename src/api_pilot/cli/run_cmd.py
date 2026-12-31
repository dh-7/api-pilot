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
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli.common import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
    RunTimeoutError,
    _execute_run_with_timeout,
    _format_cli_error,
    _parse_cli_vars,
    _write_optional_outputs,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.mcp_server.config import validate_apipilot_server_url
from api_pilot.models import CaseResult, Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import diagnose_run_failed_cases
from api_pilot.services.case_storage import CaseYamlError
from api_pilot.services.report_exporter import build_report_payload_from_run
from api_pilot.services.runner.context_builder import build_run_execution_context
from api_pilot.services.runner_service import SuiteRunValidationError

MAX_TRIGGER_RESPONSE_BYTES = 2 * 1024 * 1024
_DROP_TRIGGER_RESPONSE_HEADERS = frozenset(
    {"content-encoding", "content-length", "transfer-encoding"}
)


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
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    engine: Engine | None = None
    try:
        engine = create_db_engine(db_url)
        init_db(engine)
        session_factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )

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
                print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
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
                print(
                    f"Error: failed to write report output: {_format_cli_error(exc)}",
                    file=sys.stderr,
                )
                return EXIT_CONFIG_ERROR
            print(
                f"Run #{run.id} ({suite.name}): total={run.total}, "
                f"passed={run.passed}, failed={run.failed}, skipped={run.skipped}, "
                f"duration_ms={run.duration_ms}"
            )
            return EXIT_SUCCESS if run.failed == 0 else EXIT_TEST_FAILED
    except (
        ValueError,
        LookupError,
        CaseYamlError,
        SuiteRunValidationError,
        OSError,
        SQLAlchemyError,
    ) as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeError as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_TEST_FAILED
    finally:
        if engine is not None:
            engine.dispose()


def _response_exceeds_limit_error(max_bytes: int) -> ValueError:
    return ValueError(f"Remote response exceeds maximum allowed size of {max_bytes} bytes")


def _assert_response_within_limit(response: Any, max_bytes: int) -> None:
    """兜底校验测试替身响应体大小，防止异常大响应进入错误输出或内存。"""
    headers = getattr(response, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        declared = headers.get("content-length")
        if declared is None and isinstance(headers, dict):
            declared = headers.get("Content-Length")
        if isinstance(declared, str) and declared.strip().isdigit():
            if int(declared.strip()) > max_bytes:
                raise _response_exceeds_limit_error(max_bytes)
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        if len(content) > max_bytes:
            raise _response_exceeds_limit_error(max_bytes)
        return
    text = getattr(response, "text", None)
    if isinstance(text, str) and len(text.encode("utf-8", errors="replace")) > max_bytes:
        raise _response_exceeds_limit_error(max_bytes)


def _send_bounded_request(
    client: Any,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_payload: dict[str, Any] | None = None,
    max_bytes: int = MAX_TRIGGER_RESPONSE_BYTES,
) -> Any:
    """发送远程请求并限制响应体字节数，兼容真实 httpx.Client 与测试替身。"""
    request_headers = dict(headers or {})
    stream_fn = getattr(client, "stream", None)
    is_mock_client = type(client).__module__.startswith("unittest.mock")
    if callable(stream_fn) and not is_mock_client:
        request_kwargs: dict[str, Any] = {"headers": request_headers}
        if json_payload is not None:
            request_kwargs["json"] = json_payload
        with stream_fn(method, url, **request_kwargs) as response:
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise _response_exceeds_limit_error(max_bytes)
                chunks.append(chunk)
            raw_headers = getattr(response, "headers", None)
            if raw_headers is not None and hasattr(raw_headers, "multi_items"):
                header_items = [
                    (k, v)
                    for k, v in raw_headers.multi_items()
                    if k.lower() not in _DROP_TRIGGER_RESPONSE_HEADERS
                ]
            elif raw_headers is not None and hasattr(raw_headers, "items"):
                header_items = [
                    (str(k), str(v))
                    for k, v in raw_headers.items()
                    if str(k).lower() not in _DROP_TRIGGER_RESPONSE_HEADERS
                ]
            else:
                header_items = []
            return httpx.Response(
                status_code=response.status_code,
                headers=header_items,
                content=b"".join(chunks),
                request=getattr(response, "request", None),
            )
    if method.upper() == "POST":
        response = client.post(url, headers=request_headers, json=json_payload)
    else:
        response = client.get(url, headers=request_headers)
    _assert_response_within_limit(response, max_bytes)
    return response


def _cmd_trigger_remote(args: argparse.Namespace) -> int:
    try:
        server = validate_apipilot_server_url(args.server)
    except ValueError as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    headers: dict[str, str] = {}
    api_token = getattr(args, "api_token", None) or os.environ.get("APIPILOT_API_TOKEN")
    if api_token:
        headers["Authorization"] = f"Bearer {api_token.strip()}"
    if args.token:
        if args.token.strip().startswith("ap_live_") and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {args.token.strip()}"
        else:
            headers["X-Webhook-Token"] = args.token
    token_secrets = tuple(
        value.strip()
        for value in (api_token, args.token)
        if isinstance(value, str) and value.strip()
    )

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
        with httpx.Client(
            timeout=30.0,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            trig = _send_bounded_request(
                client,
                "POST",
                f"{server}/api/v1/webhooks/trigger",
                headers=headers,
                json_payload=payload,
            )
            if trig.status_code >= 400:
                print(
                    f"Trigger failed ({trig.status_code}): "
                    f"{_format_cli_error(trig.text, secrets=token_secrets)}",
                    file=sys.stderr,
                )
                return EXIT_CONFIG_ERROR
            run_id = int(trig.json()["run_id"])

            deadline = time.monotonic() + float(args.timeout)
            detail: dict[str, Any] = {}
            while time.monotonic() < deadline:
                resp = _send_bounded_request(
                    client,
                    "GET",
                    f"{server}/api/v1/runs/{run_id}",
                    headers=headers,
                )
                if resp.status_code >= 400:
                    print(
                        f"Poll failed ({resp.status_code}): "
                        f"{_format_cli_error(resp.text, secrets=token_secrets)}",
                        file=sys.stderr,
                    )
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
                j_resp = _send_bounded_request(
                    client,
                    "GET",
                    f"{server}/api/v1/runs/{run_id}/report/junit",
                    headers=headers,
                )
                if j_resp.status_code >= 400:
                    print(
                        f"JUnit report failed ({j_resp.status_code}): "
                        f"{_format_cli_error(j_resp.text, secrets=token_secrets)}",
                        file=sys.stderr,
                    )
                    return EXIT_CONFIG_ERROR
                Path(args.junit_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.junit_out).write_text(j_resp.text, encoding="utf-8")
            if args.html_out:
                h_resp = _send_bounded_request(
                    client,
                    "GET",
                    f"{server}/api/v1/runs/{run_id}/report/html",
                    headers=headers,
                )
                if h_resp.status_code >= 400:
                    print(
                        f"HTML report failed ({h_resp.status_code}): "
                        f"{_format_cli_error(h_resp.text, secrets=token_secrets)}",
                        file=sys.stderr,
                    )
                    return EXIT_CONFIG_ERROR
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
    except (httpx.HTTPError, ValueError, KeyError, TypeError, OSError) as exc:
        print(
            f"Error: {_format_cli_error(exc, secrets=token_secrets)}",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR
