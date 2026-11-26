"""Unit and integration tests for Stage 3: JUnit/HTML reports, webhooks, and headless CLI."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app
from api_pilot.services import export_run_html_report, export_run_junit_xml


def _build_ci_target_and_callback_app() -> tuple[FastAPI, list[dict[str, Any]]]:
    callbacks: list[dict[str, Any]] = []
    host = FastAPI(title="Stage3CITarget")

    @host.get("/ok")
    def ok_endpoint() -> dict[str, Any]:
        return {"code": 0, "data": {"status": "ok", "msg": "<script>alert(1)</script>"}}

    @host.get("/fail")
    def fail_endpoint() -> dict[str, Any]:
        return {"code": 500, "data": {"reason": "boom"}}

    @host.post("/callback")
    def receive_callback(payload: dict[str, Any]) -> dict[str, bool]:
        callbacks.append(payload)
        return {"ok": True}

    return host, callbacks


@pytest.fixture(scope="module")
def ci_host() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Run local HTTP host for target endpoints and webhook callback receiver."""
    host_app, callbacks = _build_ci_target_and_callback_app()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(host_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/ok", timeout=1.0)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Stage3 CI host failed to start")

    yield base_url, callbacks
    server.should_exit = True
    thread.join(timeout=5.0)


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    db_file = tmp_path / "test_stage3.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("WEBHOOK_SECRET", "ci-secret-token")
    get_settings.cache_clear()

    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
            webhook_secret="ci-secret-token",
        )

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_junit_xml_and_html_report_exporters_unit() -> None:
    """Verify JUnit XML schema and XSS escaping in standalone HTML report."""
    summary = {
        "run_id": 42,
        "suite_name": "Regression <Suite>",
        "env_name": "staging",
        "status": "completed",
        "total": 3,
        "passed": 1,
        "failed": 2,
        "duration_ms": 250,
        "started_at": "2026-11-26T12:00:00+00:00",
        "finished_at": "2026-11-26T12:00:01+00:00",
    }
    cases = [
        {
            "case_name": "健康检查 <passed>",
            "status": "passed",
            "duration_ms": 50,
            "actual_request": {"method": "GET", "path": "/ok"},
            "actual_response": {"status_code": 200, "json": {"msg": "<script>alert(1)</script>"}},
            "assertion_results": [
                {
                    "type": "status_code",
                    "target": "",
                    "expected": 200,
                    "actual": 200,
                    "passed": True,
                }
            ],
            "error_msg": None,
            "ai_diagnosis": None,
        },
        {
            "case_name": "断言失败用例",
            "status": "failed",
            "duration_ms": 100,
            "actual_request": {"method": "GET", "path": "/fail"},
            "actual_response": {"status_code": 200, "json": {"code": 500}},
            "assertion_results": [
                {
                    "type": "jsonpath_eq",
                    "target": "$.code",
                    "expected": 0,
                    "actual": 500,
                    "passed": False,
                    "error": "Expected 0, got 500",
                }
            ],
            "error_msg": "Expected 0, got 500",
            "ai_diagnosis": '{"root_cause": "business error"}',
        },
        {
            "case_name": "请求异常用例",
            "status": "error",
            "duration_ms": 100,
            "actual_request": {"method": "GET", "path": "/timeout"},
            "actual_response": {},
            "assertion_results": [],
            "error_msg": "HTTP request failed: timed out",
            "ai_diagnosis": None,
        },
    ]

    xml_str = export_run_junit_xml(summary, cases)
    root = ET.fromstring(xml_str)
    suite_el = root.find("testsuite")
    assert suite_el is not None
    assert suite_el.attrib["tests"] == "3"
    assert suite_el.attrib["failures"] == "1"
    assert suite_el.attrib["errors"] == "1"
    tcs = suite_el.findall("testcase")
    assert len(tcs) == 3
    assert tcs[1].find("failure") is not None
    assert "AI Diagnosis" in (tcs[1].find("failure").text or "")
    assert tcs[2].find("error") is not None

    html_str = export_run_html_report(summary, cases)
    assert "<!DOCTYPE html>" in html_str
    assert "<script>alert(1)</script>" not in html_str
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_str
    assert "AI Root-Cause Diagnosis" in html_str


@pytest.mark.asyncio
async def test_webhook_trigger_auth_wait_callback_and_report_endpoints(
    client: httpx.AsyncClient,
    ci_host: tuple[str, list[dict[str, Any]]],
) -> None:
    """Verify webhook secret validation, wait=True, callback_url, and JUnit/HTML routes."""
    base_url, callbacks = ci_host
    callbacks.clear()

    proj = await client.post("/api/v1/projects", json={"name": "CI Webhook Proj"})
    pid = proj.json()["id"]
    env = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "ci-env", "base_url": base_url, "global_vars": {}},
    )
    eid = env.json()["id"]
    c1 = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "name": "OK 接口测试",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
                {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
            ],
        },
    )
    suite = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "CI Smoke", "case_ids": [c1.json()["id"]]},
    )
    sid = suite.json()["id"]

    # Unauthorized when secret is missing or wrong
    unauth = await client.post(
        "/api/v1/webhooks/trigger",
        json={"suite_id": sid, "env_id": eid},
    )
    assert unauth.status_code == 401

    wrong_auth = await client.post(
        "/api/v1/webhooks/trigger",
        json={"suite_id": sid, "env_id": eid},
        headers={"X-Webhook-Token": "wrong"},
    )
    assert wrong_auth.status_code == 401

    # Sync wait=True using project_id + suite_name + env_name and Bearer auth
    wait_resp = await client.post(
        "/api/v1/webhooks/trigger",
        json={
            "project_id": pid,
            "suite_name": "CI Smoke",
            "env_name": "ci-env",
            "wait": True,
            "trigger_source": "github_actions",
            "ref": "refs/heads/main",
        },
        headers={"Authorization": "Bearer ci-secret-token"},
    )
    assert wait_resp.status_code == 200
    wait_body = wait_resp.json()
    assert wait_body["status"] == "completed"
    assert wait_body["passed"] == 1
    assert wait_body["failed"] == 0
    assert wait_body["pass_rate"] == 100.0
    rid = wait_body["run_id"]

    # Fetch JUnit XML & HTML reports via REST endpoints
    junit_resp = await client.get(f"/api/v1/runs/{rid}/report/junit")
    assert junit_resp.status_code == 200
    assert "application/xml" in junit_resp.headers["content-type"]
    junit_root = ET.fromstring(junit_resp.text)
    assert junit_root.find("testsuite").attrib["tests"] == "1"  # type: ignore[union-attr]

    html_resp = await client.get(f"/api/v1/runs/{rid}/report/html", params={"download": True})
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert "attachment;" in html_resp.headers.get("content-disposition", "")
    assert "OK 接口测试" in html_resp.text

    # Async wait=False with callback_url
    async_resp = await client.post(
        "/api/v1/webhooks/trigger",
        json={
            "suite_id": sid,
            "env_id": eid,
            "wait": False,
            "callback_url": f"{base_url}/callback",
            "trigger_source": "gitlab_ci",
            "ref": "main",
        },
        headers={"X-Webhook-Token": "ci-secret-token"},
    )
    assert async_resp.status_code == 202
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline and not callbacks:
        await asyncio.sleep(0.15)
    assert len(callbacks) == 1
    assert callbacks[0]["status"] == "completed"
    assert callbacks[0]["trigger_source"] == "gitlab_ci"
    assert callbacks[0]["passed"] == 1


@pytest.mark.asyncio
async def test_headless_cli_run_db_and_run_yaml_modes(
    client: httpx.AsyncClient,
    db_engine: Engine,
    ci_host: tuple[str, list[dict[str, Any]]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify headless CLI `run` (DB mode) and `run-yaml` (zero-DB GitOps mode)."""
    base_url, _ = ci_host
    db_url = str(db_engine.url)
    cases_dir = tmp_path / "cases"

    proj = await client.post("/api/v1/projects", json={"name": "CLI Project"})
    pid = proj.json()["id"]
    env = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "local", "base_url": base_url, "global_vars": {"expected_code": 0}},
    )
    eid = env.json()["id"]

    c_pass = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "case_code": "TC_CLI_001",
            "name": "CLI 正向通过",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
                {"type": "jsonpath_eq", "target": "$.code", "expected": "{{expected_code}}"},
            ],
        },
    )
    c_fail = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "case_code": "TC_CLI_002",
            "name": "CLI 预期失败",
            "case_type": "negative",
            "request": {"method": "GET", "path": "/fail"},
            "assertions": [
                {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
            ],
        },
    )
    suite_pass = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "PassOnly", "case_ids": [c_pass.json()["id"]]},
    )
    await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "MixedSuite", "case_ids": [c_pass.json()["id"], c_fail.json()["id"]]},
    )

    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    # 1) CLI DB mode - passing suite -> exit code 0 + reports generated
    db_junit = tmp_path / "out" / "db_junit.xml"
    db_html = tmp_path / "out" / "db_report.html"
    db_json = tmp_path / "out" / "db_result.json"
    exit_ok = await asyncio.to_thread(
        cli_main,
        [
            "run",
            "--suite-id",
            str(suite_pass.json()["id"]),
            "--env-id",
            str(eid),
            "--database-url",
            db_url,
            "--cases-dir",
            str(cases_dir),
            "--junit-out",
            str(db_junit),
            "--html-out",
            str(db_html),
            "--json-out",
            str(db_json),
        ],
    )
    assert exit_ok == 0
    assert db_junit.is_file()
    assert db_html.is_file()
    assert json.loads(db_json.read_text(encoding="utf-8"))["passed"] == 1

    # 2) CLI DB mode - mixed suite with --diagnose-failed -> exit code 1
    mixed_junit = tmp_path / "out" / "mixed_junit.xml"
    exit_fail = await asyncio.to_thread(
        cli_main,
        [
            "run",
            "--project-id",
            str(pid),
            "--suite-name",
            "MixedSuite",
            "--env-name",
            "local",
            "--database-url",
            db_url,
            "--cases-dir",
            str(cases_dir),
            "--junit-out",
            str(mixed_junit),
            "--diagnose-failed",
        ],
    )
    assert exit_fail == 1
    mixed_root = ET.fromstring(mixed_junit.read_text(encoding="utf-8"))
    assert mixed_root.find("testsuite").attrib["failures"] == "1"  # type: ignore[union-attr]

    # 3) CLI zero-DB run-yaml mode via real subprocess against exported project YAML directory
    project_yaml_dir = cases_dir / f"project_{pid}"
    yaml_junit = tmp_path / "out" / "yaml_junit.xml"
    yaml_html = tmp_path / "out" / "yaml_report.html"
    proc = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-m",
            "api_pilot.cli",
            "run-yaml",
            "--project-dir",
            str(project_yaml_dir),
            "--suite",
            "PassOnly",
            "--env",
            "local",
            "--junit-out",
            str(yaml_junit),
            "--html-out",
            str(yaml_html),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert yaml_junit.is_file()
    assert yaml_html.is_file()
    assert "CLI 正向通过" in yaml_html.read_text(encoding="utf-8")
