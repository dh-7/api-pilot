"""Unit and integration tests for T04: template engine, Pytest executor, and suite runner."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.engine import (
    evaluate_assertions,
    execute_single_case,
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)
from api_pilot.main import app
from api_pilot.models import ApiEndpoint
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_t04_api_pilot.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
def db_session(db_engine: Engine) -> Iterator[Session]:
    """Provide a SQLAlchemy session bound to the isolated test engine."""
    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    session = testing_session_local()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to isolated DB, isolated cwd, and tmp_path RUNS_DIR."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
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
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir))

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture
def live_target_base_url() -> Iterator[str]:
    """Start target_app on a free local port in a background thread for subprocess calls."""
    reset_target_state()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "target_app uvicorn server failed to start in time"

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        reset_target_state()


def test_render_template_priority_types_path_params_and_faker() -> None:
    """Verify context > global priority, type preservation, {param}, and {{$random_*}}."""
    global_vars = {"token": "global-tok", "product_id": 1, "env_only": "dev"}
    context_vars = {"token": "ctx-tok", "order_id": 99}

    rendered_request = render_request_spec(
        {
            "method": "post",
            "path": "/api/orders/{order_id}/items/{product_id}/{unknown_param}/{{missing_var}}",
            "headers": {
                "Authorization": "Bearer {{token}}",
                "X-Env": "{{env_only}}",
            },
            "query": {
                "pid": "{{product_id}}",
                "filter": "id={{order_id}}",
            },
            "json_body": {
                "product_id": "{{product_id}}",
                "nested": [{"order_id": "{{order_id}}", "phone": "{{$random_phone}}"}],
                "email": "{{$random_email}}",
                "code": "{{$random_str}}",
            },
        },
        context_vars=context_vars,
        global_vars=global_vars,
    )

    assert rendered_request["method"] == "POST"
    assert rendered_request["path"] == "/api/orders/99/items/1/{unknown_param}/{{missing_var}}"
    assert rendered_request["headers"]["Authorization"] == "Bearer ctx-tok"
    assert rendered_request["headers"]["X-Env"] == "dev"
    assert rendered_request["query"]["pid"] == 1
    assert rendered_request["query"]["filter"] == "id=99"
    assert rendered_request["json_body"]["product_id"] == 1
    assert rendered_request["json_body"]["nested"][0]["order_id"] == 99

    phone = rendered_request["json_body"]["nested"][0]["phone"]
    email = rendered_request["json_body"]["email"]
    rand_str = rendered_request["json_body"]["code"]
    assert isinstance(phone, str) and len(phone) > 0
    assert isinstance(email, str) and "@" in email
    assert isinstance(rand_str, str) and 8 <= len(rand_str) <= 12

    # Separate random invocations produce distinct values across repeated calls.
    pair = render_template(["{{$random_str}}", "{{$random_str}}"])
    assert re.match(r"^[A-Za-z]{8,12}$", pair[0])
    assert pair[0] != pair[1]


def test_extract_variables_jsonpath() -> None:
    """Verify JSONPath extraction populates context_vars and skips missing paths."""
    payload = {
        "code": 0,
        "data": {
            "access_token": "jwt-123",
            "user": {"id": 7, "roles": ["buyer", "vip"]},
        },
    }
    ctx: dict[str, Any] = {"existing": "keep"}
    extracted = extract_variables(
        payload,
        [
            {"var_name": "auth_token", "jsonpath": "$.data.access_token"},
            {"var_name": "user_id", "jsonpath": "$.data.user.id"},
            {"var_name": "first_role", "jsonpath": "$.data.user.roles[0]"},
            {"var_name": "missing", "jsonpath": "$.data.nonexistent"},
            {"var_name": "bad_expr", "jsonpath": "$..["},
        ],
        ctx,
    )

    assert extracted == {"auth_token": "jwt-123", "user_id": 7, "first_role": "buyer"}
    assert ctx["auth_token"] == "jwt-123"
    assert ctx["user_id"] == 7
    assert ctx["existing"] == "keep"
    assert "missing" not in ctx

    assert extract_variables(None, [{"var_name": "x", "jsonpath": "$.a"}], ctx) == {}


def test_evaluate_all_five_assertion_types_pass_and_fail() -> None:
    """Verify pass and fail outcomes for all 5 assertion types."""
    body = {
        "code": 0,
        "message": "order_created",
        "data": {
            "id": 101,
            "tags": ["fast", "verified"],
            "meta": {"source": "api", "retry": False},
        },
    }

    passing = evaluate_assertions(
        [
            {"type": "status_code", "target": "", "expected": 201},
            {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
            {"type": "jsonpath_contains", "target": "$.message", "expected": "created"},
            {"type": "jsonpath_contains", "target": "$.data.tags", "expected": "verified"},
            {"type": "jsonpath_contains", "target": "$.data.meta", "expected": {"source": "api"}},
            {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
            {"type": "jsonpath_exists", "target": "$.data.deleted_at", "expected": False},
            {"type": "response_time_lt", "target": "", "expected": 500},
        ],
        status_code=201,
        response_json=body,
        duration_ms=42,
    )
    assert all(item["passed"] is True and item["error"] is None for item in passing)

    failing = evaluate_assertions(
        [
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "jsonpath_eq", "target": "$.code", "expected": False},  # bool != int
            {"type": "jsonpath_eq", "target": "$.data.missing", "expected": 1},
            {"type": "jsonpath_contains", "target": "$.message", "expected": "failed"},
            {"type": "jsonpath_contains", "target": "$.data.tags", "expected": "vip"},
            {"type": "jsonpath_exists", "target": "$.data.missing", "expected": True},
            {"type": "jsonpath_exists", "target": "$.data.id", "expected": False},
            {"type": "response_time_lt", "target": "", "expected": 30},
        ],
        status_code=201,
        response_json=body,
        duration_ms=42,
    )
    assert len(failing) == 8
    assert all(item["passed"] is False and isinstance(item["error"], str) for item in failing)


async def test_suite_async_runner_and_crud_integration(
    client: httpx.AsyncClient,
    db_session: Session,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Verify case/suite CRUD, cross-project checks, chained async Pytest run, and results."""
    repo_root = Path(__file__).resolve().parent.parent
    repo_runs_dir = repo_root / "runs"
    repo_runs_before = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None

    # Create two projects to verify cross-project isolation.
    proj_a_resp = await client.post(
        "/api/v1/projects",
        json={"name": "E-Commerce A", "description": "Primary"},
    )
    assert proj_a_resp.status_code == 201
    pid_a = proj_a_resp.json()["id"]

    proj_b_resp = await client.post(
        "/api/v1/projects",
        json={"name": "E-Commerce B", "description": "Other"},
    )
    assert proj_b_resp.status_code == 201
    pid_b = proj_b_resp.json()["id"]

    # Seed endpoints directly to test endpoint_id filtering and cross-project validation.
    ep_orders = ApiEndpoint(
        project_id=pid_a,
        method="POST",
        path="/orders",
        summary="Create order",
        tags=["orders"],
    )
    ep_other = ApiEndpoint(
        project_id=pid_b,
        method="GET",
        path="/products",
        summary="Other project endpoint",
        tags=["products"],
    )
    db_session.add_all([ep_orders, ep_other])
    db_session.commit()
    db_session.refresh(ep_orders)
    db_session.refresh(ep_other)

    # Create environments in Project A and Project B.
    env_a_resp = await client.post(
        f"/api/v1/projects/{pid_a}/environments",
        json={
            "name": "local-target",
            "base_url": live_target_base_url,
            "global_vars": {"product_id": 1, "password": "secret-password-123"},
        },
    )
    assert env_a_resp.status_code == 201
    env_a_id = env_a_resp.json()["id"]

    env_b_resp = await client.post(
        f"/api/v1/projects/{pid_b}/environments",
        json={
            "name": "other-env",
            "base_url": live_target_base_url,
            "global_vars": {},
        },
    )
    assert env_b_resp.status_code == 201
    env_b_id = env_b_resp.json()["id"]

    # Cross-project endpoint_id when creating case -> 404
    bad_case_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "endpoint_id": ep_other.id,
            "name": "Cross project endpoint",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/products"},
        },
    )
    assert bad_case_resp.status_code == 404

    # 1) Register user with Faker placeholders & extract registered_username
    case1_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "name": "1-注册用户",
            "case_type": "positive",
            "request": {
                "method": "POST",
                "path": "/auth/register",
                "headers": {},
                "query": {},
                "json_body": {
                    "username": "user_{{$random_str}}",
                    "password": "{{password}}",
                    "email": "{{$random_email}}",
                },
            },
            "extract": [
                {"var_name": "registered_username", "jsonpath": "$.data.username"},
            ],
            "assertions": [
                {"type": "status_code", "target": "", "expected": 201},
                {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
                {"type": "response_time_lt", "target": "", "expected": 5000},
            ],
        },
    )
    assert case1_resp.status_code == 201
    case1 = case1_resp.json()

    # 2) Login using extracted username & extract auth_token
    case2_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "name": "2-登录提取Token",
            "case_type": "positive",
            "request": {
                "method": "POST",
                "path": "/auth/login",
                "headers": {},
                "query": {},
                "json_body": {
                    "username": "{{registered_username}}",
                    "password": "{{password}}",
                },
            },
            "extract": [
                {"var_name": "auth_token", "jsonpath": "$.data.access_token"},
            ],
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
                {"type": "jsonpath_contains", "target": "$.message", "expected": "logged"},
                {"type": "jsonpath_exists", "target": "$.data.access_token", "expected": True},
            ],
        },
    )
    assert case2_resp.status_code == 201
    case2 = case2_resp.json()

    # 3) Fetch product using OpenAPI {product_id} path param from global_vars
    case3_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "name": "3-路径参数查询商品",
            "case_type": "positive",
            "request": {
                "method": "GET",
                "path": "/products/{product_id}",
                "headers": {},
                "query": {},
                "json_body": None,
            },
            "extract": [],
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
                {"type": "jsonpath_eq", "target": "$.data.id", "expected": 1},
            ],
        },
    )
    assert case3_resp.status_code == 201
    case3 = case3_resp.json()

    # 4) Create order using extracted auth_token and global product_id; extract order_id
    case4_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "endpoint_id": ep_orders.id,
            "name": "4-携带Token创建订单",
            "case_type": "positive",
            "request": {
                "method": "POST",
                "path": "/orders",
                "headers": {"Authorization": "Bearer {{auth_token}}"},
                "query": {},
                "json_body": {"product_id": "{{product_id}}", "quantity": 2},
            },
            "extract": [
                {"var_name": "order_id", "jsonpath": "$.data.id"},
            ],
            "assertions": [
                {"type": "status_code", "target": "", "expected": 201},
                {"type": "jsonpath_eq", "target": "$.data.quantity", "expected": 2},
                {"type": "jsonpath_eq", "target": "$.data.remaining_stock", "expected": 8},
                {"type": "response_time_lt", "target": "", "expected": 5000},
            ],
        },
    )
    assert case4_resp.status_code == 201
    case4 = case4_resp.json()

    # 5) Intentional failing negative case (unauthenticated order detail expects 200, gets 401)
    case5_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "name": "5-未鉴权查询订单-预期失败对照",
            "case_type": "negative",
            "request": {
                "method": "GET",
                "path": "/orders/{order_id}",
                "headers": {},
                "query": {},
                "json_body": None,
            },
            "extract": [],
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200},
            ],
        },
    )
    assert case5_resp.status_code == 201
    case5 = case5_resp.json()

    # Temporary case for PUT / DELETE & endpoint_id filtering verification
    temp_case_resp = await client.post(
        f"/api/v1/projects/{pid_a}/cases",
        json={
            "endpoint_id": ep_orders.id,
            "name": "临时用例",
            "case_type": "boundary",
            "request": {"method": "GET", "path": "/health"},
        },
    )
    assert temp_case_resp.status_code == 201
    temp_case_id = temp_case_resp.json()["id"]

    put_case_resp = await client.put(
        f"/api/v1/cases/{temp_case_id}",
        json={"name": "临时用例-已更新"},
    )
    assert put_case_resp.status_code == 200
    assert put_case_resp.json()["name"] == "临时用例-已更新"

    filtered_cases_resp = await client.get(
        f"/api/v1/projects/{pid_a}/cases",
        params={"endpoint_id": ep_orders.id},
    )
    assert filtered_cases_resp.status_code == 200
    assert {c["id"] for c in filtered_cases_resp.json()} == {case4["id"], temp_case_id}

    del_case_resp = await client.delete(f"/api/v1/cases/{temp_case_id}")
    assert del_case_resp.status_code == 200
    assert del_case_resp.json() == {"deleted": True, "id": temp_case_id}

    # Case belonging to Project B for cross-project suite validation
    case_b_resp = await client.post(
        f"/api/v1/projects/{pid_b}/cases",
        json={
            "name": "Other project case",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/health"},
        },
    )
    assert case_b_resp.status_code == 201
    case_b_id = case_b_resp.json()["id"]

    # Creating suite with cross-project or non-existent case_id -> 404
    bad_suite_cross = await client.post(
        f"/api/v1/projects/{pid_a}/suites",
        json={"name": "Bad cross suite", "case_ids": [case1["id"], case_b_id]},
    )
    assert bad_suite_cross.status_code == 404

    bad_suite_missing = await client.post(
        f"/api/v1/projects/{pid_a}/suites",
        json={"name": "Bad missing suite", "case_ids": [999999]},
    )
    assert bad_suite_missing.status_code == 404

    # Create empty suite -> verify 400 on run, then delete
    empty_suite_resp = await client.post(
        f"/api/v1/projects/{pid_a}/suites",
        json={"name": "Empty suite", "case_ids": []},
    )
    assert empty_suite_resp.status_code == 201
    empty_suite_id = empty_suite_resp.json()["id"]

    empty_run_resp = await client.post(
        f"/api/v1/suites/{empty_suite_id}/run",
        json={"env_id": env_a_id},
    )
    assert empty_run_resp.status_code == 400

    assert (await client.delete(f"/api/v1/suites/{empty_suite_id}")).status_code == 200

    # Create the actual chained suite, then update its case_ids to include all 5 cases
    suite_resp = await client.post(
        f"/api/v1/projects/{pid_a}/suites",
        json={"name": "电商全链路回归", "case_ids": [case1["id"], case2["id"]]},
    )
    assert suite_resp.status_code == 201
    suite_id = suite_resp.json()["id"]

    # Cross-project case_ids on PUT suite -> 404
    assert (
        await client.put(
            f"/api/v1/suites/{suite_id}",
            json={"case_ids": [case1["id"], case_b_id]},
        )
    ).status_code == 404

    suite_update_resp = await client.put(
        f"/api/v1/suites/{suite_id}",
        json={
            "name": "电商全链路回归-完整版",
            "case_ids": [case1["id"], case2["id"], case3["id"], case4["id"], case5["id"]],
        },
    )
    assert suite_update_resp.status_code == 200
    assert suite_update_resp.json()["case_ids"] == [
        case1["id"],
        case2["id"],
        case3["id"],
        case4["id"],
        case5["id"],
    ]

    suites_list_resp = await client.get(f"/api/v1/projects/{pid_a}/suites")
    assert suites_list_resp.status_code == 200
    assert len(suites_list_resp.json()) == 1

    # Cross-project env_id when running suite -> 404
    bad_env_run = await client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_b_id},
    )
    assert bad_env_run.status_code == 404

    # Trigger Run #1 asynchronously
    run_resp_1 = await client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_a_id},
    )
    assert run_resp_1.status_code == 202
    run_data_1 = run_resp_1.json()
    run_id_1 = run_data_1["run_id"]
    assert run_data_1["status"] == "pending"

    # Poll GET /api/v1/runs/{rid} until completed
    detail_1: dict[str, Any] = {}
    for _ in range(150):
        poll_resp = await client.get(f"/api/v1/runs/{run_id_1}")
        assert poll_resp.status_code == 200
        detail_1 = poll_resp.json()
        if detail_1["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    assert detail_1["status"] == "completed"
    assert detail_1["total"] == 5
    assert detail_1["passed"] == 4
    assert detail_1["failed"] == 1
    assert detail_1["duration_ms"] >= 0
    assert detail_1["started_at"] is not None
    assert detail_1["finished_at"] is not None

    results = detail_1["case_results"]
    assert len(results) == 5
    assert [r["case_id"] for r in results] == [
        case1["id"],
        case2["id"],
        case3["id"],
        case4["id"],
        case5["id"],
    ]
    assert [r["status"] for r in results] == ["passed", "passed", "passed", "passed", "failed"]

    # Verify template substitution & extraction details persisted in case_results
    assert results[0]["actual_request"]["json_body"]["username"].startswith("user_")
    assert "@" in results[0]["actual_request"]["json_body"]["email"]
    assert results[2]["actual_request"]["path"] == "/products/1"
    assert results[3]["actual_request"]["headers"]["Authorization"].startswith("Bearer eyJ")
    assert results[3]["actual_request"]["json_body"]["product_id"] == 1
    assert results[3]["actual_response"]["status_code"] == 201

    # Verify failing case_result details
    assert results[4]["actual_request"]["path"].startswith("/orders/")
    assert results[4]["actual_response"]["status_code"] == 401
    assert results[4]["assertion_results"][0]["passed"] is False
    assert results[4]["error_msg"] is not None

    # Verify input.json & result.json were written into tmp_path RUNS_DIR
    run_artifact_dir = tmp_path / "runs" / str(run_id_1)
    assert (run_artifact_dir / "input.json").is_file()
    result_file = run_artifact_dir / "result.json"
    assert result_file.is_file()
    assert json.loads(result_file.read_text(encoding="utf-8"))["total"] == 5

    # Trigger Run #2 to verify GET /projects/{pid}/runs descending id ordering
    run_resp_2 = await client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_a_id},
    )
    assert run_resp_2.status_code == 202
    run_id_2 = run_resp_2.json()["run_id"]
    for _ in range(150):
        poll_resp_2 = await client.get(f"/api/v1/runs/{run_id_2}")
        if poll_resp_2.json()["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    runs_list_resp = await client.get(f"/api/v1/projects/{pid_a}/runs")
    assert runs_list_resp.status_code == 200
    run_ids = [item["id"] for item in runs_list_resp.json()]
    assert run_ids == [run_id_2, run_id_1]

    # Missing run -> 404
    assert (await client.get("/api/v1/runs/999999")).status_code == 404

    # Ensure no ./runs directory leaked into isolated cwd or repo root
    assert not (Path.cwd() / "runs").exists()
    assert not (Path.cwd() / "api_pilot.db").exists()
    repo_runs_after = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None
    assert repo_runs_after == repo_runs_before


async def test_runner_selector_event_loop_fallback_on_not_implemented(
    db_engine: Engine,
    live_target_base_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify runner_service falls back to threaded subprocess.run when create_subprocess_exec
    raises NotImplementedError (as occurs under WindowsSelectorEventLoop with uvicorn --reload).
    """
    import sys

    from api_pilot.models import Environment, Project, TestCase, TestRun, TestSuite
    from api_pilot.services.runner_service import _execute_run_in_background

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with session_factory() as db:
        project = Project(name="SelectorLoop Fallback Project")
        db.add(project)
        db.commit()
        db.refresh(project)

        env = Environment(
            project_id=project.id,
            name="local",
            base_url=live_target_base_url,
            global_vars={},
        )
        tc = TestCase(
            project_id=project.id,
            name="GET /health",
            case_type="positive",
            request_data={"method": "GET", "path": "/health", "headers": {}, "query": {}},
            extract_rules=[],
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add_all([env, tc])
        db.commit()
        db.refresh(env)
        db.refresh(tc)

        suite = TestSuite(project_id=project.id, name="Fallback Suite", case_ids=[tc.id])
        db.add(suite)
        db.commit()
        db.refresh(suite)

        run_1 = TestRun(suite_id=suite.id, env_id=env.id, status="pending", total=1)
        run_2 = TestRun(suite_id=suite.id, env_id=env.id, status="pending", total=1)
        db.add_all([run_1, run_2])
        db.commit()
        db.refresh(run_1)
        db.refresh(run_2)

        case_payload = {
            "case_id": tc.id,
            "name": tc.name,
            "case_type": tc.case_type,
            "request": tc.request_data,
            "extract": tc.extract_rules,
            "assertions": tc.assertions,
        }

    # 1) Cross-platform simulation: create_subprocess_exec raises NotImplementedError
    def _raise_not_implemented(*_args: Any, **_kwargs: Any) -> Any:
        raise NotImplementedError("SelectorEventLoop does not support subprocesses")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _raise_not_implemented)

    run_dir_1 = tmp_path / "fallback_runs" / str(run_1.id)
    run_dir_1.mkdir(parents=True, exist_ok=True)
    input_1 = run_dir_1 / "input.json"
    output_1 = run_dir_1 / "result.json"
    input_1.write_text(
        json.dumps(
            {
                "run_id": run_1.id,
                "base_url": live_target_base_url,
                "global_vars": {},
                "cases": [case_payload],
            }
        ),
        encoding="utf-8",
    )

    await _execute_run_in_background(run_1.id, input_1, output_1, session_factory)
    assert output_1.is_file()
    with session_factory() as db:
        refreshed_1 = db.get(TestRun, run_1.id)
        assert refreshed_1 is not None
        assert refreshed_1.status == "completed"
        assert refreshed_1.passed == 1
        assert refreshed_1.failed == 0

    # 2) On Windows, verify inside an actual SelectorEventLoop (matching uvicorn --reload)
    if sys.platform == "win32":
        monkeypatch.undo()
        run_dir_2 = tmp_path / "fallback_runs" / str(run_2.id)
        run_dir_2.mkdir(parents=True, exist_ok=True)
        input_2 = run_dir_2 / "input.json"
        output_2 = run_dir_2 / "result.json"
        input_2.write_text(
            json.dumps(
                {
                    "run_id": run_2.id,
                    "base_url": live_target_base_url,
                    "global_vars": {},
                    "cases": [case_payload],
                }
            ),
            encoding="utf-8",
        )

        def _run_in_selector_loop() -> None:
            loop = asyncio.SelectorEventLoop()
            try:
                loop.run_until_complete(
                    _execute_run_in_background(run_2.id, input_2, output_2, session_factory)
                )
            finally:
                loop.close()

        await asyncio.to_thread(_run_in_selector_loop)
        assert output_2.is_file()
        with session_factory() as db:
            refreshed_2 = db.get(TestRun, run_2.id)
            assert refreshed_2 is not None
            assert refreshed_2.status == "completed"
            assert refreshed_2.passed == 1
            assert refreshed_2.failed == 0


def test_recover_interrupted_runs_marks_pending_and_running_as_failed(
    db_engine: Engine,
) -> None:
    """Verify startup recovery marks leftover pending/running TestRuns as failed."""
    from api_pilot.models import Environment, Project, TestCase, TestRun, TestSuite
    from api_pilot.services import recover_interrupted_runs

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with session_factory() as db:
        project = Project(name="Recovery Project")
        db.add(project)
        db.commit()
        db.refresh(project)

        env = Environment(project_id=project.id, name="local", base_url="http://127.0.0.1:8001")
        tc = TestCase(
            project_id=project.id,
            name="health",
            case_type="positive",
            request_data={"method": "GET", "path": "/health"},
        )
        db.add_all([env, tc])
        db.commit()
        db.refresh(env)
        db.refresh(tc)

        suite = TestSuite(project_id=project.id, name="Recovery Suite", case_ids=[tc.id])
        db.add(suite)
        db.commit()
        db.refresh(suite)

        run_pending = TestRun(suite_id=suite.id, env_id=env.id, status="pending", total=1)
        run_running = TestRun(suite_id=suite.id, env_id=env.id, status="running", total=1)
        run_done = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="completed",
            total=1,
            passed=1,
        )
        db.add_all([run_pending, run_running, run_done])
        db.commit()
        pending_id, running_id, done_id = run_pending.id, run_running.id, run_done.id

    recovered = recover_interrupted_runs(session_factory)
    assert recovered == 2

    with session_factory() as db:
        r_pending = db.get(TestRun, pending_id)
        r_running = db.get(TestRun, running_id)
        r_done = db.get(TestRun, done_id)
        assert r_pending is not None and r_pending.status == "failed"
        assert r_pending.finished_at is not None
        assert r_running is not None and r_running.status == "failed"
        assert r_running.finished_at is not None
        assert r_done is not None and r_done.status == "completed"
        assert r_done.finished_at is None


def test_find_unresolved_placeholders_and_executor_surfacing() -> None:
    """Verify unresolved {{var}} placeholders are detected and surfaced on failure."""
    found = find_unresolved_placeholders(
        {
            "path": "/pet/{{pet_id}}/owner/{{pet_id}}",
            "headers": {"Authorization": "Bearer {{invalid_token}}"},
            "json_body": {"nested": [{"id": "{{pet_id}}"}]},
        }
    )
    assert found == ["pet_id", "invalid_token"]

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            status_code=400,
            json={"code": 400, "message": f"Invalid id in {request.url.path}"},
        )
    )
    with httpx.Client(transport=transport) as http_client:
        result = execute_single_case(
            client=http_client,
            base_url="http://mock.local/api/v3",
            case_payload={
                "case_id": 10,
                "name": "downstream step",
                "request": {
                    "method": "GET",
                    "path": "/pet/{{pet_id}}",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            global_vars={},
            context_vars={},
        )

    assert result["status"] == "failed"
    assert result["actual_request"]["unresolved_vars"] == ["pet_id"]
    assert "Unresolved template variable(s): pet_id" in (result["error_msg"] or "")


def test_unresolved_placeholders_prevent_false_pass_on_matching_status_code() -> None:
    """验证存在未解析变量时，即使状态码碰巧命中预期（如 404），也必须判定为失败。"""
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            status_code=404,
            json={"status": "fail", "message": "Book not found!"},
        )
    )
    with httpx.Client(transport=transport) as http_client:
        result = execute_single_case(
            client=http_client,
            base_url="http://mock.local",
            case_payload={
                "case_id": 113,
                "name": "越权读取-用户B读取用户A的图书",
                "request": {
                    "method": "GET",
                    "path": "/books/v1/{{user_a_book_title}}",
                    "headers": {"Authorization": "Bearer valid-token-b"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [403, 404]}],
            },
            global_vars={},
            context_vars={},
        )

    assert result["assertion_results"][0]["passed"] is True
    assert result["status"] == "failed"
    assert result["actual_request"]["unresolved_vars"] == ["user_a_book_title"]
    assert "Unresolved template variable(s): user_a_book_title" in (result["error_msg"] or "")


def test_unresolved_placeholders_fail_in_load_profile_mode(
    live_target_base_url: str,
) -> None:
    """验证并发压测模式下存在未解析变量时，即使压测断言达标也必须判定为失败。"""
    with httpx.Client() as http_client:
        result = execute_single_case(
            client=http_client,
            base_url=live_target_base_url,
            case_payload={
                "case_id": 114,
                "name": "并发压测-含未解析变量",
                "load_profile": {
                    "concurrency": 2,
                    "total_requests": 2,
                    "timeout_seconds": 5.0,
                },
                "request": {
                    "method": "GET",
                    "path": "/health",
                    "headers": {"X-Trace-Id": "{{missing_trace_id}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            global_vars={},
            context_vars={},
        )

    assert result["assertion_results"][0]["passed"] is True
    assert result["status"] == "failed"
    assert result["actual_request"]["unresolved_vars"] == ["missing_trace_id"]
    assert "Unresolved template variable(s): missing_trace_id" in (result["error_msg"] or "")
