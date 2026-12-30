"""R1-WP13a 回归：override_vars 脱敏、CLI 异常终态、子进程超时预算与趋势 SQL 下推。"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
    build_parser,
)
from api_pilot.cli.run_cmd import _cmd_run_db
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.models import Environment, Project, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import CaseDebugRequest
from api_pilot.services.analytics_service import get_project_trends
from api_pilot.services.debug_service import DebugValidationError, debug_single_case
from api_pilot.services.isolated_executor import build_raw_env_execution_payload
from api_pilot.services.runner.subprocess_exec import _compute_subprocess_timeout


@pytest.mark.asyncio
async def test_p1_18_override_vars_sensitive_values_and_debug_redaction(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    payload, secret_keys = build_raw_env_execution_payload(
        env_id=1,
        base_url="http://127.0.0.1:9",
        global_vars={"tenant": "acme"},
        decrypted_secrets={"existing_secret_key": "old_secret_val_777"},
        cases=[],
        override_vars={
            "token": "override_secret_tok_999",
            "existing_secret_key": "new_override_val_888",
            "tenant": "acme",
        },
    )
    assert "override_secret_tok_999" in payload["sensitive_values"]
    assert "new_override_val_888" in payload["sensitive_values"]
    assert "old_secret_val_777" in payload["sensitive_values"]
    assert "acme" not in payload["sensitive_values"]
    assert "token" in payload["secret_keys"]
    assert "existing_secret_key" in payload["secret_keys"]
    assert "tenant" not in payload["secret_keys"]
    assert "token" in secret_keys
    assert "existing_secret_key" in secret_keys

    project = Project(name="R1WP13Debug")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="local",
        base_url="http://127.0.0.1:9",
        secret_vars={"existing_secret_key": "old_secret_val_777"},
    )
    db_session.add(env)
    db_session.commit()
    project_id = int(project.id)
    env_id = int(env.id)

    debug_payload = CaseDebugRequest.model_validate(
        {
            "env_id": env_id,
            "override_vars": {
                "token": "override_secret_tok_999",
                "existing_secret_key": "new_override_val_888",
                "tenant": "acme",
            },
            "draft_case": {
                "name": "R1WP13 debug",
                "request": {
                    "method": "GET",
                    "path": "/echo",
                    "query": {"tenant": "{{tenant}}", "access": "{{token}}"},
                },
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        }
    )

    captured: dict[str, Any] = {}

    async def _fake_exec(
        payload_arg: dict[str, Any],
        **_kwargs: Any,
    ) -> dict[str, Any]:
        captured["payload"] = payload_arg
        return {
            "duration_ms": 18,
            "case_results": [
                {
                    "case_id": -1,
                    "case_name": "R1WP13 debug",
                    "status": "failed",
                    "duration_ms": 18,
                    "attempts": 1,
                    "actual_request": {
                        "method": "POST",
                        "url": (
                            "http://127.0.0.1:9/echo?"
                            "tenant=acme&token=override_secret_tok_999"
                        ),
                        "headers": {
                            "Authorization": "Bearer override_secret_tok_999",
                            "X-Legacy": "new_override_val_888",
                        },
                        "json_body": {
                            "tenant": "acme",
                            "existing_secret_key": "new_override_val_888",
                        },
                    },
                    "actual_response": {
                        "status_code": 500,
                        "json": {
                            "detail": (
                                "echo override_secret_tok_999 new_override_val_888"
                            )
                        },
                    },
                    "assertion_results": [
                        {
                            "type": "status_code",
                            "passed": False,
                            "message": "got 500 override_secret_tok_999",
                        }
                    ],
                    "error_msg": "boom new_override_val_888",
                    "extracted_vars": {},
                }
            ],
        }

    monkeypatch.setattr(
        "api_pilot.services.debug_service.run_isolated_executor",
        _fake_exec,
    )
    response = await debug_single_case(db_session, project_id, debug_payload)
    exec_payload = captured["payload"]
    assert "override_secret_tok_999" in exec_payload["sensitive_values"]
    assert "new_override_val_888" in exec_payload["sensitive_values"]
    assert "token" in exec_payload["secret_keys"]
    assert "existing_secret_key" in exec_payload["secret_keys"]

    response_dump = json.dumps(response.model_dump(), ensure_ascii=False)
    assert "override_secret_tok_999" not in response_dump
    assert "new_override_val_888" not in response_dump
    assert "acme" in response_dump
    assert "tenant=acme" in response.curl_command
    assert response.actual_request.get("json_body", {}).get("tenant") == "acme"

    async def _boom_exec(
        _payload_arg: dict[str, Any],
        **_kwargs: Any,
    ) -> dict[str, Any]:
        raise RuntimeError("stderr: override_secret_tok_999 new_override_val_888")

    monkeypatch.setattr(
        "api_pilot.services.debug_service.run_isolated_executor",
        _boom_exec,
    )
    caplog.set_level(logging.WARNING, logger="api_pilot.services.debug_service")
    with pytest.raises(DebugValidationError):
        await debug_single_case(db_session, project_id, debug_payload)
    assert "override_secret_tok_999" not in caplog.text
    assert "new_override_val_888" not in caplog.text
    assert "***" in caplog.text


def _seed_cli_db(tmp_path: Path) -> tuple[str, int, int]:
    db_url = f"sqlite:///{(tmp_path / 'r1_wp13_cli.db').as_posix()}"
    engine = create_db_engine(db_url)
    init_db(engine)
    factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    try:
        with factory() as db:
            project = Project(name="R1WP13CLI")
            db.add(project)
            db.flush()
            env = Environment(
                project_id=project.id,
                name="local",
                base_url="http://127.0.0.1:9",
            )
            case = TestCase(
                project_id=project.id,
                case_code="TC_R1_WP13",
                name="cli terminal state",
                case_type="positive",
                request_data={"method": "GET", "path": "/ok"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add_all([env, case])
            db.flush()
            suite = TestSuite(
                project_id=project.id,
                name="R1WP13Suite",
                case_ids=[case.id],
            )
            db.add(suite)
            db.commit()
            return db_url, int(suite.id), int(env.id)
    finally:
        engine.dispose()


def _cli_run_args(
    db_url: str,
    suite_id: int,
    env_id: int,
    cases_dir: Path,
) -> argparse.Namespace:
    parser = build_parser()
    return parser.parse_args(
        [
            "run",
            "--suite-id",
            str(suite_id),
            "--env-id",
            str(env_id),
            "--database-url",
            db_url,
            "--cases-dir",
            str(cases_dir),
        ]
    )


def test_p1_45_cli_run_finalizes_terminal_status_and_handles_output_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_url, suite_id, env_id = _seed_cli_db(tmp_path)
    cases_dir = tmp_path / "cases"

    def _latest_run_state() -> tuple[str, Any]:
        engine = create_db_engine(db_url)
        try:
            with Session(engine) as db:
                run = db.scalars(select(TestRun).order_by(TestRun.id.desc())).first()
                assert run is not None
                return str(run.status), run.finished_at
        finally:
            engine.dispose()

    def _raise_runtime(_payload: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("executor failed")

    rc = _cmd_run_db(
        _cli_run_args(db_url, suite_id, env_id, cases_dir),
        execute_run_fn=_raise_runtime,
    )
    assert rc == EXIT_TEST_FAILED
    status, finished_at = _latest_run_state()
    assert status == "failed"
    assert finished_at is not None

    def _missing_fields(_payload: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        return {"total": 1}

    rc = _cmd_run_db(
        _cli_run_args(db_url, suite_id, env_id, cases_dir),
        execute_run_fn=_missing_fields,
    )
    assert rc == EXIT_CONFIG_ERROR
    status, finished_at = _latest_run_state()
    assert status == "failed"
    assert finished_at is not None

    def _interrupt(_payload: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        raise KeyboardInterrupt

    rc = _cmd_run_db(
        _cli_run_args(db_url, suite_id, env_id, cases_dir),
        execute_run_fn=_interrupt,
    )
    assert rc == EXIT_TIMEOUT_OR_CANCELLED
    status, finished_at = _latest_run_state()
    assert status == "interrupted"
    assert finished_at is not None

    def _ok_result(_payload: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        return {
            "total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "duration_ms": 12,
            "case_results": [
                {
                    "case_id": 1,
                    "case_name": "cli terminal state",
                    "status": "passed",
                    "duration_ms": 12,
                    "actual_request": {},
                    "actual_response": {},
                    "assertion_results": [],
                }
            ],
        }

    def _broken_writer(**_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(
        "api_pilot.cli.run_cmd._write_optional_outputs",
        _broken_writer,
    )
    rc = _cmd_run_db(
        _cli_run_args(db_url, suite_id, env_id, cases_dir),
        execute_run_fn=_ok_result,
    )
    assert rc == EXIT_CONFIG_ERROR
    status, finished_at = _latest_run_state()
    assert status == "completed"
    assert finished_at is not None


def test_p1_55_subprocess_timeout_accounts_for_stream_ws_and_delay() -> None:
    sse_timeout = _compute_subprocess_timeout(
        [
            {
                "request": {
                    "method": "POST",
                    "path": "/events",
                    "stream_mode": "sse",
                    "stream_timeout_ms": 240_000,
                },
                "dataset_rows": [],
            }
        ]
    )
    assert sse_timeout > 240.0
    assert sse_timeout <= 7200.0

    ws_steps: list[dict[str, Any]] = []
    for _ in range(20):
        ws_steps.append({"action": "send_text", "data": "ping", "timeout_ms": 10_000})
        ws_steps.append({"action": "wait_ms", "data": 5_000})
        ws_steps.append({"action": "recv", "timeout_ms": 10_000})
    ws_timeout = _compute_subprocess_timeout(
        [
            {
                "request": {
                    "method": "GET",
                    "path": "/ws",
                    "websocket": {
                        "connect_timeout_ms": 5_000,
                        "steps": ws_steps,
                    },
                },
                "dataset_rows": [],
            }
        ]
    )
    ws_worst_s = 5.0 + 20 * 10.0 + 10 * 5.0
    assert ws_timeout > ws_worst_s

    delay_timeout = _compute_subprocess_timeout(
        [
            {
                "request": {
                    "method": "GET",
                    "path": "/slow",
                    "delay_before_ms": 60_000,
                },
                "dataset_rows": [{"id": idx} for idx in range(5)],
            }
        ]
    )
    assert delay_timeout > 300.0
    assert delay_timeout > 120.0


def test_p1_57_trends_pushes_window_and_all_terminal_statuses_to_sql(
    db_session: Session,
) -> None:
    project = Project(name="R1WP13Trends")
    db_session.add(project)
    db_session.flush()
    suite = TestSuite(project_id=project.id, name="trend-suite", case_ids=[])
    db_session.add(suite)
    db_session.flush()

    now = utc_now()
    statuses = ("completed", "failed", "timed_out", "interrupted", "cancelled")
    for idx in range(12):
        started = now - timedelta(hours=12 - idx)
        db_session.add(
            TestRun(
                suite_id=suite.id,
                env_id=None,
                status=statuses[idx % len(statuses)],
                total=2,
                passed=1 if idx % 2 else 2,
                failed=0 if idx % 2 else 0,
                skipped=0,
                duration_ms=100 + idx,
                trigger_source="manual",
                started_at=started,
                finished_at=started + timedelta(seconds=1),
            )
        )
    old_started = now - timedelta(days=30)
    old_run = TestRun(
        suite_id=suite.id,
        env_id=None,
        status="completed",
        total=5,
        passed=5,
        failed=0,
        skipped=0,
        duration_ms=999,
        trigger_source="schedule",
        started_at=old_started,
        finished_at=old_started + timedelta(seconds=1),
    )
    db_session.add(old_run)
    db_session.commit()

    report = get_project_trends(db_session, project.id, days=7, limit=2)
    assert report.total_runs == 12
    assert len(report.recent_runs) == 2
    assert sum(bucket.run_count for bucket in report.daily) == 12
    recent_ids = {point.run_id for point in report.recent_runs}
    assert old_run.id not in recent_ids
    assert report.avg_duration_ms != 999
