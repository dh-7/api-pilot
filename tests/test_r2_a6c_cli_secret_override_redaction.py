"""R2-A6c 回归：CLI `--var` 覆盖环境 Secret 变量后的全路径脱敏同步（FINAL-P2-039）。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi import FastAPI, Request
from helpers import start_uvicorn_server
from sqlalchemy.orm import Session

from api_pilot.cli.yaml_cmd import _run_project_yaml_dir
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import Environment, Project, TestCase, TestSuite
from api_pilot.services.runner.context_builder import build_run_execution_context


def _build_echo_app() -> FastAPI:
    app = FastAPI(title="R2-A6c Secret Override Target")

    @app.get("/echo")
    def echo(request: Request) -> dict[str, Any]:
        return {
            "echo": request.headers.get("x-trace"),
            "query_echo": request.query_params.get("echo"),
            "region": request.headers.get("x-region"),
        }

    return app


@pytest.fixture
def secret_echo_server() -> Iterator[str]:
    with start_uvicorn_server(_build_echo_app()) as base_url:
        yield base_url


def test_yaml_cli_secret_override_redacts_new_secret_and_keeps_non_sensitive(
    secret_echo_server: str,
    tmp_path: Path,
) -> None:
    project_dir = tmp_path / "yaml_project"
    project_dir.mkdir()
    (project_dir / "environments.yaml").write_text(
        yaml.safe_dump(
            {
                "environments": [
                    {
                        "name": "ci",
                        "base_url": secret_echo_server,
                        "secret_vars": {"api_token": "old_secret_1234"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (project_dir / "case_echo.yaml").write_text(
        yaml.safe_dump(
            {
                "case_code": "TC_SECRET_OVERRIDE",
                "module": "security",
                "name": "secret override redaction",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/echo",
                    "headers": {
                        "X-Trace": "{{api_token}}",
                        "X-Region": "{{region}}",
                    },
                    "query": {"echo": "{{api_token}}", "region": "{{region}}"},
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                ],
            }
        ),
        encoding="utf-8",
    )
    captured: dict[str, Any] = {}
    result_file = tmp_path / "yaml_result.json"

    def _capture_and_execute(
        payload: dict[str, Any],
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        captured.update(payload)
        return execute_run(payload)

    rc = _run_project_yaml_dir(
        project_dir,
        suite_name=None,
        env_name="ci",
        base_url_override=None,
        cli_vars={
            "api_token": "new_override_secret_9999",
            "region": "us-east",
        },
        timeout_seconds=None,
        junit_out=None,
        html_out=None,
        json_out=str(result_file),
        execute_run_fn=_capture_and_execute,
    )
    assert rc == 0
    sensitive = captured["sensitive_values"]
    assert "new_override_secret_9999" in sensitive
    assert "old_secret_1234" in sensitive
    assert "us-east" not in sensitive
    assert "api_token" in captured["secret_keys"]
    assert "region" not in captured["secret_keys"]
    assert captured["global_vars"]["api_token"] == "new_override_secret_9999"
    assert captured["global_vars"]["region"] == "us-east"

    result = json.loads(result_file.read_text(encoding="utf-8"))
    assert result["passed"] == 1
    case_result = result["case_results"][0]
    request_dump = json.dumps(case_result["actual_request"], ensure_ascii=False)
    response_dump = json.dumps(case_result["actual_response"], ensure_ascii=False)
    assert "new_override_secret_9999" not in request_dump
    assert "new_override_secret_9999" not in response_dump
    assert "us-east" in request_dump
    assert "us-east" in response_dump
    assert case_result["actual_response"]["json"]["region"] == "us-east"


def test_db_context_builder_registers_extra_global_secret_override(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R2-A6c DB Project")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:9",
        global_vars={"region": "default-region"},
        secret_vars={"api_token": "old_db_secret_1234"},
    )
    db_session.add(env)
    db_session.flush()
    case = TestCase(
        project_id=project.id,
        case_code="TC_DB_SECRET_OVERRIDE",
        name="db secret override",
        request_data={
            "method": "GET",
            "path": "/echo",
            "headers": {"X-Trace": "{{api_token}}", "X-Region": "{{region}}"},
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(case)
    db_session.flush()
    suite = TestSuite(project_id=project.id, name="db-suite", case_ids=[case.id])
    db_session.add(suite)
    db_session.commit()

    input_payload, sanitized_payload, _planned, secret_keys = build_run_execution_context(
        db_session,
        suite=suite,
        env=env,
        run_id=1,
        cases_dir=tmp_path / "cases",
        extra_global_vars={
            "api_token": "db_override_secret_8888",
            "region": "eu-west",
        },
    )
    sensitive = input_payload["sensitive_values"]
    assert "db_override_secret_8888" in sensitive
    assert "old_db_secret_1234" in sensitive
    assert "eu-west" not in sensitive
    assert "api_token" in secret_keys
    assert "region" not in secret_keys
    assert input_payload["global_vars"]["api_token"] == "db_override_secret_8888"
    assert input_payload["global_vars"]["region"] == "eu-west"
    assert sanitized_payload["global_vars"]["api_token"] == "***"
    assert sanitized_payload["global_vars"]["region"] == "eu-west"
    assert "db_override_secret_8888" not in json.dumps(sanitized_payload, ensure_ascii=False)
