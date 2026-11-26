"""Unit and integration tests for Stage 1: engine, assertions, run cancel, batch diagnose."""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Annotated, Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, File, Form, Request, Response, UploadFile
from fastapi.responses import JSONResponse
from httpx import ASGITransport
from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.engine import evaluate_assertions, execute_run
from api_pilot.main import app
from api_pilot.schemas import RequestSpec, TestCaseSpec


def _build_echo_test_app() -> FastAPI:
    """Create a minimal FastAPI app for form, multipart, header, schema, and timeout tests."""
    echo = FastAPI(title="Stage1EchoApp")

    @echo.post("/form")
    def submit_form(
        username: Annotated[str, Form(...)],
        role: Annotated[str, Form()] = "user",
    ) -> dict[str, Any]:
        return {"code": 0, "data": {"username": username, "role": role}}

    @echo.post("/upload")
    async def upload_file(
        artifact: Annotated[UploadFile, File(...)],
        note: Annotated[str, Form()] = "",
    ) -> dict[str, Any]:
        content = (await artifact.read()).decode("utf-8", errors="replace")
        return {
            "code": 0,
            "data": {
                "note": note,
                "filename": artifact.filename,
                "content_type": artifact.content_type,
                "content": content,
            },
        }

    @echo.get("/metrics")
    def get_metrics(response: Response, score: int = 95) -> dict[str, Any]:
        response.headers["X-Trace-Id"] = "trace-abc-123"
        return {
            "code": 0,
            "data": {
                "score": score,
                "items_count": 3,
                "remark": None,
            },
        }

    @echo.get("/slow")
    def slow_endpoint(delay_s: float = 0.8) -> dict[str, Any]:
        time.sleep(delay_s)
        return {"code": 0, "data": {"ok": True}}

    @echo.post("/cookie-login")
    def cookie_login(response: Response) -> dict[str, Any]:
        response.set_cookie(key="session_token", value="secret-cookie", httponly=True)
        return {"access_token": "bearer-secret"}

    @echo.post("/cookie-protected")
    def cookie_protected(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "")
        session_cookie = request.cookies.get("session_token", "")
        manual_cookie = request.cookies.get("manual", "")
        if auth == "Bearer bearer-secret" or session_cookie == "secret-cookie":
            return JSONResponse(
                status_code=201,
                content={"ok": True, "auth_via_cookie": bool(session_cookie)},
            )
        if manual_cookie == "yes":
            return JSONResponse(
                status_code=201,
                content={"ok": True, "manual_cookie": manual_cookie},
            )
        return JSONResponse(status_code=401, content={"detail": "Unauthorized"})

    @echo.get("/cookie-load-probe")
    def cookie_load_probe(request: Request, response: Response) -> JSONResponse:
        if request.headers.get("cookie"):
            return JSONResponse(status_code=409, content={"detail": "Unexpected leaked cookie"})
        response.set_cookie(key="load_cookie", value="should-not-persist")
        return JSONResponse(status_code=200, content={"ok": True})

    return echo


@pytest.fixture(scope="module")
def echo_server_url() -> Iterator[str]:
    """Run the Stage 1 echo FastAPI app on a free localhost port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(
        _build_echo_test_app(),
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/metrics", timeout=1.0)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Echo server failed to start")

    yield base_url
    server.should_exit = True
    thread.join(timeout=5.0)


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated SQLite engine in tmp_path."""
    db_file = tmp_path / "test_stage1.db"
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
    """Provide an AsyncClient wired to isolated DB, isolated cwd, and tmp_path dirs."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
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
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir), llm_mode="mock")

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_request_spec_rejects_multiple_body_modes() -> None:
    """RequestSpec must reject setting more than one of json_body/form_body/multipart_body."""
    with pytest.raises(ValidationError, match="Only one request body mode"):
        RequestSpec(
            method="POST",
            path="/items",
            json_body={"a": 1},
            form_body={"b": "2"},
        )

    valid_form = RequestSpec(
        method="POST",
        path="/form",
        form_body={"username": "alice"},
        timeout_ms=1500,
    )
    assert valid_form.timeout_ms == 1500
    assert valid_form.form_body == {"username": "alice"}

    spec = TestCaseSpec(
        name="校验扩展断言摘要生成",
        case_type="positive",
        request=valid_form,
        assertions=[
            {"type": "json_schema", "target": "", "expected": None},
            {"type": "header_eq", "target": "X-Trace-Id", "expected": "abc"},
            {"type": "jsonpath_gte", "target": "$.data.score", "expected": 80},
        ],
    )
    assert "JSON Schema" in spec.expected_result
    assert "X-Trace-Id" in spec.expected_result
    assert "大于等于" in spec.expected_result


def test_evaluate_new_assertions_unit() -> None:
    """Verify json_schema (including OpenAPI nullable), header_eq, and numeric comparisons."""
    endpoint_response_schema = {
        "status_code": "200",
        "content_type": "application/json",
        "schema": {
            "type": "object",
            "required": ["code", "data"],
            "properties": {
                "code": {"type": "integer"},
                "data": {
                    "type": "object",
                    "required": ["score", "remark"],
                    "properties": {
                        "score": {"type": "number"},
                        "remark": {"type": "string", "nullable": True},
                    },
                },
            },
        },
        "responses": {},
    }
    response_json = {"code": 0, "data": {"score": 92.5, "remark": None}}
    headers = {"content-type": "application/json", "X-Trace-Id": "trace-001"}

    passed_results = evaluate_assertions(
        [
            {"type": "json_schema", "target": "", "expected": None},
            {"type": "header_eq", "target": "x-trace-id", "expected": "trace-001"},
            {"type": "jsonpath_gt", "target": "$.data.score", "expected": 90},
            {"type": "jsonpath_gte", "target": "$.data.score", "expected": 92.5},
            {"type": "jsonpath_lt", "target": "$.data.score", "expected": 100},
            {"type": "jsonpath_lte", "target": "$.data.score", "expected": 92.5},
        ],
        status_code=200,
        response_json=response_json,
        duration_ms=12,
        response_headers=headers,
        endpoint_response_schema=endpoint_response_schema,
    )
    assert all(item["passed"] for item in passed_results), passed_results

    failed_results = evaluate_assertions(
        [
            {
                "type": "json_schema",
                "target": "$.data",
                "expected": {
                    "type": "object",
                    "required": ["score"],
                    "properties": {"score": {"type": "integer"}},
                },
            },
            {"type": "header_eq", "target": "X-Missing", "expected": "1"},
            {"type": "jsonpath_gt", "target": "$.data.score", "expected": 95},
            {"type": "jsonpath_lt", "target": "$.data.remark", "expected": 10},
        ],
        status_code=200,
        response_json=response_json,
        duration_ms=12,
        response_headers=headers,
    )
    assert not any(item["passed"] for item in failed_results)
    assert "JSON Schema mismatch" in str(failed_results[0]["error"])
    assert "not found" in str(failed_results[1]["error"])
    assert "greater than" in str(failed_results[2]["error"])
    assert "not a finite number" in str(failed_results[3]["error"])


def test_execute_run_form_multipart_and_timeout(echo_server_url: str) -> None:
    """execute_run supports form_body, multipart_body (with base64/text file), and timeout_ms."""
    b64_bytes = base64.b64encode(b"binary-hello").decode("ascii")
    payload = {
        "run_id": 901,
        "base_url": echo_server_url,
        "global_vars": {"user_name": "alice"},
        "cases": [
            {
                "case_id": 1,
                "name": "表单提交-正常",
                "request": {
                    "method": "POST",
                    "path": "/form",
                    "headers": {},
                    "query": {},
                    "form_body": {"username": "{{user_name}}", "role": "admin"},
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.username", "expected": "alice"},
                ],
            },
            {
                "case_id": 2,
                "name": "Multipart 上传-正常",
                "request": {
                    "method": "POST",
                    "path": "/upload",
                    "headers": {},
                    "query": {},
                    "multipart_body": {
                        "note": "upload by {{user_name}}",
                        "artifact": {
                            "filename": "hello.txt",
                            "content_base64": b64_bytes,
                            "content_type": "text/plain",
                        },
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.filename", "expected": "hello.txt"},
                    {"type": "jsonpath_eq", "target": "$.data.content", "expected": "binary-hello"},
                ],
            },
            {
                "case_id": 3,
                "name": "单用例超时控制",
                "request": {
                    "method": "GET",
                    "path": "/slow",
                    "headers": {},
                    "query": {"delay_s": 0.8},
                    "timeout_ms": 150,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        ],
    }

    result = execute_run(payload)
    assert result["total"] == 3
    assert result["passed"] == 2
    assert result["failed"] == 1
    assert result["case_results"][0]["status"] == "passed"
    assert result["case_results"][1]["status"] == "passed"
    mp_artifact = result["case_results"][1]["actual_request"]["multipart_body"]["artifact"]
    assert mp_artifact["size_bytes"] == 12
    assert result["case_results"][2]["status"] == "error"
    assert "HTTP request failed" in str(result["case_results"][2]["error_msg"])


async def _poll_run_until_terminal(
    client: httpx.AsyncClient,
    run_id: int,
    *,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = await client.get(f"/api/v1/runs/{run_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in {"completed", "failed", "cancelled"}:
            return dict(body)
        await asyncio.sleep(0.15)
    raise AssertionError(f"Run {run_id} did not finish within {timeout_s}s")


@pytest.mark.asyncio
async def test_suite_run_reuses_endpoint_schema_and_batch_diagnose(
    client: httpx.AsyncClient,
    echo_server_url: str,
) -> None:
    """End-to-end test: json_schema reusing api_endpoints.response_schema + diagnose-failed."""
    proj_resp = await client.post("/api/v1/projects", json={"name": "Stage1 Proj"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "echo", "base_url": echo_server_url, "global_vars": {}},
    )
    assert env_resp.status_code == 201
    eid = env_resp.json()["id"]

    openapi_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Echo", "version": "1.0.0"},
        "paths": {
            "/metrics": {
                "get": {
                    "summary": "Metrics",
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["code", "data"],
                                        "properties": {
                                            "code": {"type": "integer"},
                                            "data": {
                                                "type": "object",
                                                "required": ["score", "remark"],
                                                "properties": {
                                                    "score": {"type": "integer"},
                                                    "remark": {"type": "string", "nullable": True},
                                                },
                                            },
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    raw_openapi = json.dumps(openapi_doc).encode("utf-8")
    imp_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", raw_openapi, "application/json")},
    )
    assert imp_resp.status_code == 200
    endpoint_id = imp_resp.json()["endpoints"][0]["id"]

    # Case 1: passes (reuses endpoint response_schema + header_eq + numeric assertion)
    c1 = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "endpoint_id": endpoint_id,
            "name": "契约与数值校验通过",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/metrics"},
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
                {"type": "json_schema", "target": "", "expected": None},
                {"type": "header_eq", "target": "X-Trace-Id", "expected": "trace-abc-123"},
                {"type": "jsonpath_gte", "target": "$.data.score", "expected": 90},
            ],
        },
    )
    assert c1.status_code == 201

    # Case 2: fails numeric threshold
    c2 = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "endpoint_id": endpoint_id,
            "name": "数值断言失败",
            "case_type": "negative",
            "request": {"method": "GET", "path": "/metrics", "query": {"score": 50}},
            "assertions": [
                {"type": "jsonpath_gt", "target": "$.data.score", "expected": 80},
            ],
        },
    )
    assert c2.status_code == 201

    # Case 3: fails header_eq
    c3 = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "endpoint_id": endpoint_id,
            "name": "Header 断言失败",
            "case_type": "negative",
            "request": {"method": "GET", "path": "/metrics"},
            "assertions": [
                {"type": "header_eq", "target": "X-Trace-Id", "expected": "wrong-trace"},
            ],
        },
    )
    assert c3.status_code == 201

    suite_resp = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={
            "name": "Stage1 Suite",
            "case_ids": [c1.json()["id"], c2.json()["id"], c3.json()["id"]],
        },
    )
    assert suite_resp.status_code == 201
    sid = suite_resp.json()["id"]

    run_resp = await client.post(f"/api/v1/suites/{sid}/run", json={"env_id": eid})
    assert run_resp.status_code == 202
    rid = run_resp.json()["run_id"]

    detail = await _poll_run_until_terminal(client, rid)
    assert detail["status"] == "completed"
    assert detail["total"] == 3
    assert detail["passed"] == 1
    assert detail["failed"] == 2

    # Batch diagnose all failed cases
    diag_resp = await client.post(f"/api/v1/runs/{rid}/diagnose-failed", json={})
    assert diag_resp.status_code == 200
    diag_body = diag_resp.json()
    assert diag_body["total_failed"] == 2
    assert diag_body["diagnosed"] == 2
    assert diag_body["skipped"] == 0
    assert all(item["ai_diagnosis"] for item in diag_body["case_results"])

    # Second call with force=False skips already-diagnosed cases
    diag_skip_resp = await client.post(f"/api/v1/runs/{rid}/diagnose-failed", json={"force": False})
    assert diag_skip_resp.status_code == 200
    assert diag_skip_resp.json()["diagnosed"] == 0
    assert diag_skip_resp.json()["skipped"] == 2

    # Call with force=True re-diagnoses both
    diag_force_resp = await client.post(f"/api/v1/runs/{rid}/diagnose-failed", json={"force": True})
    assert diag_force_resp.status_code == 200
    assert diag_force_resp.json()["diagnosed"] == 2


@pytest.mark.asyncio
async def test_cancel_in_flight_suite_run(
    client: httpx.AsyncClient,
    echo_server_url: str,
) -> None:
    """POST /api/v1/runs/{rid}/cancel cancels an active run and preserves cancelled state."""
    proj_resp = await client.post("/api/v1/projects", json={"name": "Cancel Proj"})
    pid = proj_resp.json()["id"]
    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "slow", "base_url": echo_server_url, "global_vars": {}},
    )
    eid = env_resp.json()["id"]

    case_resp = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "name": "慢请求用于中止测试",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/slow", "query": {"delay_s": 4.0}},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )
    cid = case_resp.json()["id"]
    suite_resp = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "Slow Suite", "case_ids": [cid]},
    )
    sid = suite_resp.json()["id"]

    run_resp = await client.post(f"/api/v1/suites/{sid}/run", json={"env_id": eid})
    assert run_resp.status_code == 202
    rid = run_resp.json()["run_id"]

    # Give the background task a moment to spawn pytest, then cancel
    await asyncio.sleep(0.3)
    cancel_resp = await client.post(f"/api/v1/runs/{rid}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "cancelled"

    # Wait briefly to verify background runner does not overwrite cancelled status
    await asyncio.sleep(0.6)
    detail_resp = await client.get(f"/api/v1/runs/{rid}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["status"] == "cancelled"

    # Cancelling again returns 400
    repeat_cancel = await client.post(f"/api/v1/runs/{rid}/cancel")
    assert repeat_cancel.status_code == 400

    # Missing run returns 404
    missing_cancel = await client.post("/api/v1/runs/999999/cancel")
    assert missing_cancel.status_code == 404


def test_cookie_isolation_across_suite_cases_and_concurrent_load(echo_server_url: str) -> None:
    """Set-Cookie from login must not leak into unauthenticated cases or load requests."""
    result = execute_run(
        {
            "run_id": 8801,
            "base_url": echo_server_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "登录下发 Set-Cookie 并提取 Token",
                    "request": {"method": "POST", "path": "/cookie-login"},
                    "extract": [{"var_name": "tok", "jsonpath": "$.access_token"}],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "name": "无认证头访问受保护接口不被 Cookie 串味",
                    "request": {"method": "POST", "path": "/cookie-protected"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 401}],
                },
                {
                    "case_id": 3,
                    "name": "显式传递 Cookie 请求头仍可正常生效",
                    "request": {
                        "method": "POST",
                        "path": "/cookie-protected",
                        "headers": {"Cookie": "manual=yes"},
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 201},
                        {"type": "jsonpath_eq", "target": "$.manual_cookie", "expected": "yes"},
                    ],
                },
                {
                    "case_id": 4,
                    "name": "并发压测期间不跨请求透传 Set-Cookie",
                    "load_profile": {
                        "concurrency": 3,
                        "total_requests": 9,
                        "timeout_seconds": 10.0,
                    },
                    "request": {"method": "GET", "path": "/cookie-load-probe"},
                    "assertions": [{"type": "error_rate_lt", "target": "", "expected": 0.01}],
                },
            ],
        }
    )
    assert result["total"] == 4
    assert result["passed"] == 4
    assert result["failed"] == 0


def test_status_code_assertion_list_and_template_normalization() -> None:
    """status_code assertions should support int lists, stringified int lists, and templates."""
    results = evaluate_assertions(
        [
            {"type": "status_code", "target": "", "expected": [403, 404]},
            {"type": "status_code", "target": "", "expected": ["403", "404"]},
            {"type": "status_code", "target": "", "expected": "{{allowed_codes}}"},
            {"type": "status_code", "target": "", "expected": [True, False]},
        ],
        status_code=404,
        response_json=None,
        duration_ms=12,
        context_vars={"allowed_codes": "[403, 404]"},
    )
    assert [item["passed"] for item in results] == [True, True, True, False]

    fail_res = evaluate_assertions(
        [{"type": "status_code", "target": "", "expected": [403, 404]}],
        status_code=200,
        response_json=None,
        duration_ms=10,
    )
    assert fail_res[0]["passed"] is False
    assert "Expected status_code [403, 404], got 200" in str(fail_res[0]["error"])
