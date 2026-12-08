"""Tests for full-dimension test case generation, new assertions, raw_body, and anti-inflation."""

from __future__ import annotations

import asyncio
import json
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
from api_pilot.engine.extractor import evaluate_assertions
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, Project, TestCase
from api_pilot.services.coverage_planner import (
    evaluate_endpoint_coverage,
    evaluate_project_coverage,
    plan_endpoint_coverage,
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.specs import parse_openapi_dict
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_full_dim.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
def db_session(db_engine: Engine) -> Iterator[Session]:
    """Provide a SQLAlchemy session for unit-level coverage planner checks."""
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    session = factory()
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
    """Provide an AsyncClient wired to isolated DB, RUNS_DIR, CASES_DIR, and mock LLM."""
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
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
        )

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
    """Start target_app on a free local port in a background thread."""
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
    assert server.started

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        reset_target_state()


def test_new_assertions_and_raw_body_execution(live_target_base_url: str) -> None:
    """Verify the 5 new assertions and raw_body execution against live target_app."""
    # 1) Direct evaluate_assertions checks (pass & fail)
    res_pass = evaluate_assertions(
        [
            {"type": "body_not_contains", "target": "", "expected": ["Traceback", "password_hash"]},
            {"type": "header_exists", "target": "Content-Type", "expected": True},
            {"type": "header_exists", "target": "X-Powered-By", "expected": False},
            {"type": "header_contains", "target": "Content-Type", "expected": "application/json"},
            {"type": "repeat_statuses_eq", "target": "", "expected": [201, [201, 400, 409]]},
            {"type": "repeat_consistent_jsonpath", "target": "$.data.id", "expected": None},
        ],
        status_code=400,
        response_json={"detail": "Username already exists"},
        duration_ms=12,
        response_headers={"content-type": "application/json; charset=utf-8"},
        response_text='{"detail": "Username already exists"}',
        repeat_statuses=[201, 400],
        repeat_responses_json=[{"code": 0, "data": {"id": 10}}, {"detail": "dup"}],
    )
    assert all(r["passed"] for r in res_pass), res_pass

    res_fail = evaluate_assertions(
        [
            {"type": "body_not_contains", "target": "", "expected": ["Traceback"]},
            {"type": "header_exists", "target": "X-Missing", "expected": True},
            {"type": "header_contains", "target": "Content-Type", "expected": "text/xml"},
            {"type": "repeat_statuses_eq", "target": "", "expected": [200, 200]},
            {"type": "repeat_consistent_jsonpath", "target": "$.data.id", "expected": "strict"},
        ],
        status_code=500,
        response_json=None,
        duration_ms=10,
        response_headers={"content-type": "application/json"},
        response_text="Traceback (most recent call last): Boom",
        repeat_statuses=[201, 400],
        repeat_responses_json=[{"data": {"id": 1}}, {"detail": "dup"}],
    )
    assert all(not r["passed"] for r in res_fail), res_fail

    # 2) Subprocess-level execute_run with raw_body + repeat_consistent_jsonpath on live target_app
    run_out = execute_run(
        {
            "run_id": 501,
            "base_url": live_target_base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "Malformed JSON raw_body probe",
                    "case_type": "negative",
                    "request": {
                        "method": "POST",
                        "path": "/auth/register",
                        "headers": {"Content-Type": "application/json"},
                        "query": {},
                        "raw_body": "{malformed_json",
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": [400, 422]},
                        {"type": "body_not_contains", "target": "", "expected": ["Traceback"]},
                    ],
                },
                {
                    "case_id": 2,
                    "name": "GET /products idempotency replay",
                    "case_type": "idempotency",
                    "request": {
                        "method": "GET",
                        "path": "/products",
                        "headers": {},
                        "query": {},
                        "repeat": 2,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "repeat_statuses_eq", "target": "", "expected": [200, 200]},
                        {
                            "type": "repeat_consistent_jsonpath",
                            "target": "$.data.total",
                            "expected": "strict",
                        },
                    ],
                },
            ],
        }
    )
    assert run_out["total"] == 2
    assert run_out["passed"] == 2


def test_deep_planner_matrices_and_protocol_synthesis() -> None:
    """Verify On-Point, const, min/maxProperties, multi-location, oneOf, and inline security DDT."""
    doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Full Dim Spec", "version": "1.0.0"},
        "components": {
            "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}
        },
        "paths": {
            "/items/{item_id}": {
                "post": {
                    "security": [{"BearerAuth": []}],
                    "parameters": [
                        {
                            "name": "item_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 99},
                        },
                        {
                            "name": "X-Env",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string", "enum": ["dev", "prod"]},
                        },
                        {
                            "name": "session_tok",
                            "in": "cookie",
                            "required": True,
                            "schema": {"type": "string", "format": "uuid"},
                        },
                        {
                            "name": "step",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "multipleOf": 5},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "minProperties": 2,
                                    "maxProperties": 5,
                                    "required": ["code", "qty"],
                                    "properties": {
                                        "code": {"type": "string", "const": "FIXED_V1"},
                                        "qty": {"type": "integer", "minimum": 1, "maximum": 10},
                                        "note": {"type": "string"},
                                        "mode": {
                                            "oneOf": [
                                                {
                                                    "type": "object",
                                                    "properties": {"fast": {"type": "boolean"}},
                                                },
                                                {
                                                    "type": "object",
                                                    "properties": {"delay": {"type": "integer"}},
                                                },
                                            ]
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"id": {"type": "integer"}},
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    parsed = parse_openapi_dict(doc)[0]
    ep = ApiEndpoint(
        id=99,
        project_id=1,
        method=parsed.method,
        path=parsed.path,
        request_schema=parsed.request_schema,
        response_schema=parsed.response_schema,
    )

    points = plan_endpoint_coverage(
        ep,
        sibling_methods=["POST", "GET"],
        business_rules=["库存不足禁止创建"],
        role_matrix=["admin vs viewer"],
    )
    keys = {p.key for p in points}
    assert "param:const:body.code" in keys
    assert "param:null:body.qty" in keys
    assert "param:min_props:body" in keys
    assert "param:max_props:body" in keys
    assert "boundary:on_point:body.qty" in keys
    assert "negative:malformed_body" in keys
    assert "negative:unsupported_content_type" in keys
    assert "negative:method_not_allowed" in keys
    assert "security:mass_assignment" in keys
    assert "security:info_leak" in keys
    assert "security:vertical_rbac" in keys
    assert "performance:load" in keys
    assert "idempotency:replay" in keys
    assert "idempotency:concurrent_race" in keys
    assert "business:rule_1" in keys

    matrices = synthesize_ddt_matrices(ep, strategies=["positive", "boundary", "negative"])
    assert len(matrices) == 3
    neg_mat = next(m for m in matrices if m.case_spec.case_type == "negative")
    bnd_mat = next(m for m in matrices if m.case_spec.case_type == "boundary")
    pos_mat = next(m for m in matrices if m.case_spec.case_type == "positive")

    assert any(r["probe_point"] == "param:enum:header.X-Env" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:format:cookie.session_tok" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:multiple_of:query.step" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:const:body.code" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:null:body.qty" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:min_props:body" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:max_props:body" for r in neg_mat.rows)
    assert any(a.type == "body_not_contains" for a in neg_mat.case_spec.assertions)

    assert any(r["probe_point"] == "boundary:on_point:body.qty" for r in bnd_mat.rows)
    assert any(
        r["probe_point"].startswith("param:combinator:body.mode:oneOf[") for r in pos_mat.rows
    )
    assert any(a.type == "json_schema" for a in pos_mat.case_spec.assertions)

    extras = synthesize_protocol_and_non_functional_cases(
        ep,
        strategies=["negative", "security", "performance", "idempotency"],
        sibling_methods=["POST", "GET"],
    )
    extra_types = {c.case_type for c in extras}
    assert {"negative", "security", "performance", "idempotency"} <= extra_types
    sec_case = next(c for c in extras if c.case_type == "security")
    assert sec_case.data_file is None
    assert len(sec_case.parameters) >= 6
    assert any(r["probe_point"] == "security:injection_probe" for r in sec_case.parameters)
    assert any(r["probe_point"] == "security:mass_assignment" for r in sec_case.parameters)
    # 405 probe avoids registered GET/POST and picks PUT
    m405 = next(c for c in extras if "negative:method_not_allowed" in c.coverage_points)
    assert m405.request.method not in {"GET", "POST"}


def test_coverage_anti_inflation_for_performance_and_domains(db_session: Session) -> None:
    """Verify response_time_lt no longer inflates performance:load and flow is domain-scoped."""
    proj = Project(name="Anti Inflation Proj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    ep_auth_1 = ApiEndpoint(project_id=proj.id, method="POST", path="/auth/register")
    ep_auth_2 = ApiEndpoint(project_id=proj.id, method="POST", path="/auth/login")
    ep_ord_1 = ApiEndpoint(project_id=proj.id, method="POST", path="/orders")
    ep_ord_2 = ApiEndpoint(project_id=proj.id, method="GET", path="/orders")
    db_session.add_all([ep_auth_1, ep_auth_2, ep_ord_1, ep_ord_2])
    db_session.commit()
    for ep in (ep_auth_1, ep_auth_2, ep_ord_1, ep_ord_2):
        db_session.refresh(ep)

    # Single positive case with only response_time_lt and {{var}} in auth domain
    tc = TestCase(
        project_id=proj.id,
        endpoint_id=ep_auth_2.id,
        case_code="TC_AUTH_POS",
        module="auth",
        name="Login latency check",
        case_type="positive",
        priority="P0",
        request_data={"method": "POST", "path": "/auth/login", "json_body": {"u": "{{u}}"}},
        assertions=[
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "response_time_lt", "target": "", "expected": 1000},
        ],
    )
    db_session.add(tc)
    db_session.commit()

    ep_cov = evaluate_endpoint_coverage(db_session, ep_auth_2)
    pts = {p.key: p for p in ep_cov.points}
    assert pts["performance:latency"].covered is True
    assert pts["performance:load"].covered is False
    assert pts["idempotency:replay"].covered is False

    # Two multi-endpoint domains (auth, orders): only auth has flow links -> 1/2 = 50%
    proj_cov = evaluate_project_coverage(db_session, proj.id)
    flow_cat = next(c for c in proj_cov.categories if c.category == "flow")
    assert flow_cat.total == 2
    assert flow_cat.covered == 1
    assert flow_cat.rate == 50.0


async def test_api_exhaustive_six_strategies_custom_load_rules_and_resilience_flow(
    client: httpx.AsyncClient,
    live_target_base_url: str,
) -> None:
    """E2E check for exhaustive 6 strategies, standard 4 strategies, load_profile & resilience."""
    proj = (await client.post("/api/v1/projects", json={"name": "Full Dim E2E"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()

    spec_bytes = json.dumps(target_app.openapi()).encode("utf-8")
    imp = (
        await client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("openapi.json", spec_bytes, "application/json")},
        )
    ).json()
    eps = {(ep["method"], ep["path"]): ep for ep in imp["endpoints"]}
    products_ep = eps[("GET", "/products")]

    # Standard mode defaults to 4 strategies (no performance/idempotency)
    std_res = (
        await client.post(
            f"/api/v1/endpoints/{products_ep['id']}/generate-cases",
            json={"coverage_level": "standard", "save": False},
        )
    ).json()
    assert not any(c["case_type"] in {"performance", "idempotency"} for c in std_res["cases"])

    # Exhaustive mode auto-enables 6 strategies + custom load_profile + business_rules/role_matrix
    exh_res = (
        await client.post(
            f"/api/v1/endpoints/{products_ep['id']}/generate-cases",
            json={
                "coverage_level": "exhaustive",
                "use_ddt_matrix": True,
                "load_profile": {"concurrency": 4, "total_requests": 8, "timeout_seconds": 10.0},
                "business_rules": ["仅展示上架商品"],
                "role_matrix": ["guest vs admin"],
                "save": True,
            },
        )
    ).json()
    case_types = {c["case_type"] for c in exh_res["cases"]}
    assert {
        "positive",
        "boundary",
        "negative",
        "security",
        "performance",
        "idempotency",
    } <= case_types
    perf_case = next(c for c in exh_res["cases"] if c["case_type"] == "performance")
    assert perf_case["load_profile"]["concurrency"] == 4
    assert perf_case["load_profile"]["total_requests"] == 8

    # Resilience flow generates repeat:2 idempotency case and executes cleanly
    flow_res = (
        await client.post(
            f"/api/v1/projects/{pid}/generate-flow",
            json={
                "endpoint_ids": [
                    eps[("POST", "/auth/register")]["id"],
                    eps[("POST", "/auth/login")]["id"],
                    eps[("GET", "/products")]["id"],
                ],
                "flow_mode": "resilience",
                "auto_order": True,
                "business_rules": ["重复注册应拦截"],
                "save": True,
                "create_suite": True,
            },
        )
    ).json()
    assert flow_res["suite_id"] is not None
    assert any(
        c["case_type"] == "idempotency" and c["request"].get("repeat", 1) >= 2
        for c in flow_res["cases"]
    )

    run_resp = (
        await client.post(
            f"/api/v1/suites/{flow_res['suite_id']}/run",
            json={"env_id": env["id"]},
        )
    ).json()
    deadline = time.monotonic() + 20.0
    detail: dict[str, Any] = {}
    while time.monotonic() < deadline:
        detail = (await client.get(f"/api/v1/runs/{run_resp['run_id']}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.15)
    assert detail["status"] == "completed"
    assert detail["failed"] == 0
