"""Unit and integration tests for T06: AI failure root-cause diagnosis."""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api.deps import get_llm_client
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMConfigNotFoundError,
    LLMInvocationError,
    ResolvedLLMConfig,
)
from api_pilot.main import app
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    LLMConfig,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas import CaseResultRead
from api_pilot.services import (
    CaseResultNotFoundError,
    InvalidCaseDiagnosisStateError,
    build_diagnosis_context,
    build_diagnosis_messages,
    diagnose_case_result,
)


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_t06_api_pilot.db"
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
    """Provide an AsyncClient wired to isolated DB and mock LLM mode."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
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
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def _seed_run_with_cases(db_session: Session) -> dict[str, Any]:
    """Seed Project, Environment, Endpoints, TestCases, TestSuite, TestRun, and CaseResults."""
    project = Project(name="T06 Diagnosis Project", description="Root-cause diagnosis tests")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)

    env = Environment(
        project_id=project.id,
        name="local-target",
        base_url="http://127.0.0.1:8001",
        global_vars={},
    )
    db_session.add(env)

    order_ep = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/orders",
        summary="Create a new order",
        tags=["orders"],
        request_schema={
            "path_params": {},
            "query_params": {},
            "header_params": {},
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["product_id", "quantity"],
                    "properties": {
                        "product_id": {"type": "integer"},
                        "quantity": {"type": "integer"},
                    },
                },
            },
        },
        response_schema={
            "status_code": "201",
            "content_type": "application/json",
            "schema": {"type": "object", "properties": {"code": {"type": "integer"}}},
        },
    )
    list_orders_ep = ApiEndpoint(
        project_id=project.id,
        method="GET",
        path="/orders",
        summary="List orders",
        tags=["orders"],
        request_schema={
            "path_params": {},
            "query_params": {"user_id": {"required": False, "schema": {"type": "integer"}}},
            "header_params": {},
            "body": None,
        },
        response_schema={"status_code": "200", "content_type": "application/json", "schema": {}},
    )
    db_session.add_all([order_ep, list_orders_ep])
    db_session.commit()
    db_session.refresh(order_ep)
    db_session.refresh(list_orders_ep)

    passed_case = TestCase(
        project_id=project.id,
        endpoint_id=order_ep.id,
        name="POST /orders - positive - 正常下单",
        case_type="positive",
        request_data={
            "method": "POST",
            "path": "/orders",
            "json_body": {"product_id": 1, "quantity": 1},
        },
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": 201}],
        is_ai_generated=True,
    )
    failed_qty_case = TestCase(
        project_id=project.id,
        endpoint_id=order_ep.id,
        name="POST /orders - boundary - 购买数量为0应被校验拒绝",
        case_type="boundary",
        request_data={
            "method": "POST",
            "path": "/orders",
            "json_body": {"product_id": 1, "quantity": 0},
        },
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": [400, 422]}],
        is_ai_generated=True,
    )
    failed_idor_case = TestCase(
        project_id=project.id,
        endpoint_id=list_orders_ep.id,
        name="GET /orders - security - 越权传入他人user_id查询应被拒绝",
        case_type="security",
        request_data={"method": "GET", "path": "/orders", "query": {"user_id": 999}},
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": [403, 404]}],
        is_ai_generated=True,
    )
    detached_ep_case = TestCase(
        project_id=project.id,
        endpoint_id=None,
        name="自定义无关联接口用例",
        case_type="negative",
        request_data={"method": "DELETE", "path": "/custom/resource/1"},
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": 204}],
        is_ai_generated=False,
    )
    db_session.add_all([passed_case, failed_qty_case, failed_idor_case, detached_ep_case])
    db_session.commit()
    for tc in (passed_case, failed_qty_case, failed_idor_case, detached_ep_case):
        db_session.refresh(tc)

    suite = TestSuite(
        project_id=project.id,
        name="Diagnosis Suite",
        case_ids=[passed_case.id, failed_qty_case.id, failed_idor_case.id, detached_ep_case.id],
    )
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)

    run = TestRun(
        suite_id=suite.id,
        env_id=env.id,
        status="completed",
        total=5,
        passed=1,
        failed=4,
        duration_ms=120,
    )
    db_session.add(run)
    db_session.commit()
    db_session.refresh(run)

    cr_passed = CaseResult(
        run_id=run.id,
        case_id=passed_case.id,
        case_name=passed_case.name,
        status="passed",
        duration_ms=20,
        actual_request={
            "method": "POST",
            "path": "/orders",
            "json_body": {"product_id": 1, "quantity": 1},
        },
        actual_response={"status_code": 201, "json": {"code": 0}},
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 201,
                "actual": 201,
                "passed": True,
                "error": None,
            }
        ],
        error_msg=None,
    )
    cr_failed_qty = CaseResult(
        run_id=run.id,
        case_id=failed_qty_case.id,
        case_name=failed_qty_case.name,
        status="failed",
        duration_ms=25,
        actual_request={
            "method": "POST",
            "url": "http://127.0.0.1:8001/orders",
            "path": "/orders",
            "headers": {"Authorization": "Bearer jwt-token"},
            "query": {},
            "json_body": {"product_id": 1, "quantity": 0},
        },
        actual_response={
            "status_code": 201,
            "json": {
                "code": 0,
                "message": "order_created",
                "data": {"id": 1, "quantity": 0, "remaining_stock": 10},
            },
            "duration_ms": 25,
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": [400, 422],
                "actual": 201,
                "passed": False,
                "error": "Expected status_code [400, 422], got 201",
            }
        ],
        error_msg="Expected status_code [400, 422], got 201",
    )
    cr_failed_idor = CaseResult(
        run_id=run.id,
        case_id=failed_idor_case.id,
        case_name=failed_idor_case.name,
        status="failed",
        duration_ms=18,
        actual_request={
            "method": "GET",
            "url": "http://127.0.0.1:8001/orders",
            "path": "/orders",
            "headers": {"Authorization": "Bearer jwt-token"},
            "query": {"user_id": 999},
            "json_body": None,
        },
        actual_response={
            "status_code": 200,
            "json": {"code": 0, "message": "ok", "data": {"items": [], "total": 0}},
            "duration_ms": 18,
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": [403, 404],
                "actual": 200,
                "passed": False,
                "error": "Expected status_code [403, 404], got 200",
            }
        ],
        error_msg="Expected status_code [403, 404], got 200",
    )
    cr_no_endpoint = CaseResult(
        run_id=run.id,
        case_id=detached_ep_case.id,
        case_name=detached_ep_case.name,
        status="failed",
        duration_ms=15,
        actual_request={
            "method": "DELETE",
            "path": "/custom/resource/1",
            "query": {},
            "json_body": None,
        },
        actual_response={"status_code": 500, "json": {"detail": "Internal error"}},
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 204,
                "actual": 500,
                "passed": False,
                "error": "Expected status_code 204, got 500",
            }
        ],
        error_msg="Expected status_code 204, got 500",
    )
    cr_no_case = CaseResult(
        run_id=run.id,
        case_id=None,
        case_name="快照孤立用例-网络超时",
        status="error",
        duration_ms=3000,
        actual_request={"method": "GET", "url": "http://127.0.0.1:9999/orders", "path": "/orders"},
        actual_response={},
        assertion_results=[],
        error_msg="HTTP request failed: ConnectError: All connection attempts failed",
    )
    db_session.add_all([cr_passed, cr_failed_qty, cr_failed_idor, cr_no_endpoint, cr_no_case])
    db_session.commit()
    for cr in (cr_passed, cr_failed_qty, cr_failed_idor, cr_no_endpoint, cr_no_case):
        db_session.refresh(cr)

    return {
        "project": project,
        "env": env,
        "order_ep": order_ep,
        "list_orders_ep": list_orders_ep,
        "suite": suite,
        "run": run,
        "cr_passed": cr_passed,
        "cr_failed_qty": cr_failed_qty,
        "cr_failed_idor": cr_failed_idor,
        "cr_no_endpoint": cr_no_endpoint,
        "cr_no_case": cr_no_case,
    }


def test_build_diagnosis_context_and_snapshot_fallbacks(db_session: Session) -> None:
    """Verify context aggregation with endpoint doc and fallback when case/endpoint is None."""
    seeded = _seed_run_with_cases(db_session)

    # 1) Full context with TestCase + ApiEndpoint
    ctx_full = build_diagnosis_context(db_session, seeded["cr_failed_qty"])
    assert ctx_full.endpoint_known is True
    assert ctx_full.endpoint_id == seeded["order_ep"].id
    assert ctx_full.endpoint_method == "POST"
    assert ctx_full.endpoint_path == "/orders"
    assert ctx_full.endpoint_summary == "Create a new order"
    assert ctx_full.request_schema["body"]["schema"]["required"] == ["product_id", "quantity"]
    assert ctx_full.response_schema["status_code"] == "201"
    assert ctx_full.case_type == "boundary"
    assert ctx_full.expected_assertions == [
        {"type": "status_code", "target": "", "expected": [400, 422]}
    ]
    assert ctx_full.actual_request["json_body"] == {"product_id": 1, "quantity": 0}
    assert ctx_full.actual_response["status_code"] == 201
    assert ctx_full.error_msg == "Expected status_code [400, 422], got 201"

    messages = build_diagnosis_messages(ctx_full)
    assert len(messages) == 2
    assert messages[0]["role"] == "system"
    assert "简体中文" in messages[0]["content"]
    user_prompt = messages[1]["content"]
    assert "简体中文" in user_prompt
    assert "Create a new order" in user_prompt
    assert '"quantity": 0' in user_prompt
    assert "Expected status_code [400, 422], got 201" in user_prompt
    assert '"status_code": 201' in user_prompt

    # 2) TestCase exists, endpoint_id is None -> snapshot fallback for endpoint
    ctx_no_ep = build_diagnosis_context(db_session, seeded["cr_no_endpoint"])
    assert ctx_no_ep.endpoint_known is False
    assert ctx_no_ep.endpoint_id is None
    assert ctx_no_ep.endpoint_method == "DELETE"
    assert ctx_no_ep.endpoint_path == "/custom/resource/1"
    assert "未知" in ctx_no_ep.endpoint_summary
    assert ctx_no_ep.case_type == "negative"
    assert ctx_no_ep.expected_assertions == [{"type": "status_code", "target": "", "expected": 204}]

    # 3) case_id is None -> snapshot fallback for both TestCase and ApiEndpoint
    ctx_no_case = build_diagnosis_context(db_session, seeded["cr_no_case"])
    assert ctx_no_case.case_id is None
    assert ctx_no_case.endpoint_id is None
    assert ctx_no_case.endpoint_known is False
    assert ctx_no_case.case_type == "unknown"
    assert ctx_no_case.endpoint_method == "GET"
    assert ctx_no_case.endpoint_path == "/orders"
    assert "ConnectError" in (ctx_no_case.error_msg or "")


async def test_diagnose_case_result_with_fake_transport_and_validation(db_session: Session) -> None:
    """Verify Fake transport persists diagnosis, explicit config wins, and state/404 guards work."""
    seeded = _seed_run_with_cases(db_session)

    cfg = LLMConfig(
        name="Custom DeepSeek",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key="sk-diagnose-123456",
        model="deepseek-chat",
        is_default=False,
    )
    db_session.add(cfg)
    db_session.commit()
    db_session.refresh(cfg)

    captured: list[tuple[list[dict[str, str]], ResolvedLLMConfig]] = []

    def _fake_transport(
        messages: list[dict[str, str]],
        resolved: ResolvedLLMConfig,
    ) -> str:
        captured.append((messages, resolved))
        return json.dumps(
            {
                "root_cause": "CreateOrderRequest omits quantity > 0 validation.",
                "evidence": "POST /orders with quantity=0 returned 201",
                "suggestion": "Add Field(gt=0) to CreateOrderRequest.quantity.",
            }
        )

    fake_client = LLMClient(transport=_fake_transport)
    updated = await diagnose_case_result(
        db_session,
        seeded["cr_failed_qty"].id,
        llm_config_id=cfg.id,
        llm_client=fake_client,
    )
    assert len(captured) == 1
    sent_messages, resolved_cfg = captured[0]
    assert resolved_cfg.source == "explicit"
    assert resolved_cfg.config_id == cfg.id
    assert resolved_cfg.model == "deepseek-chat"
    assert "Create a new order" in sent_messages[1]["content"]
    assert "Expected status_code [400, 422], got 201" in sent_messages[1]["content"]

    assert updated.ai_diagnosis is not None
    diag_payload = json.loads(updated.ai_diagnosis)
    assert "quantity > 0" in diag_payload["root_cause"]

    # Verify persisted in DB
    db_session.expire_all()
    reloaded = db_session.get(CaseResult, seeded["cr_failed_qty"].id)
    assert reloaded is not None
    assert reloaded.ai_diagnosis == updated.ai_diagnosis

    # Snapshot fallback with case_id=None & status='error' also succeeds and persists
    errored = await diagnose_case_result(
        db_session,
        seeded["cr_no_case"].id,
        llm_client=LLMClient(settings=Settings(llm_mode="mock")),
    )
    assert errored.ai_diagnosis is not None
    err_diag = json.loads(errored.ai_diagnosis)
    assert "ConnectError" in err_diag["root_cause"]

    # Fenced JSON response is unwrapped cleanly before persistence
    fenced_payload = json.dumps(
        {"root_cause": "fenced ok", "evidence": "e", "suggestion": "s"}
    )
    fenced_client = LLMClient(
        transport=lambda _m, _c: f"```json\n{fenced_payload}\n```"
    )
    fenced_res = await diagnose_case_result(
        db_session,
        seeded["cr_no_endpoint"].id,
        llm_client=fenced_client,
    )
    assert fenced_res.ai_diagnosis is not None
    assert not fenced_res.ai_diagnosis.startswith("```")
    assert json.loads(fenced_res.ai_diagnosis)["root_cause"] == "fenced ok"

    # Non-existent CaseResult -> CaseResultNotFoundError
    with pytest.raises(CaseResultNotFoundError):
        await diagnose_case_result(db_session, 999999, llm_client=fake_client)

    # Passed CaseResult -> InvalidCaseDiagnosisStateError
    with pytest.raises(InvalidCaseDiagnosisStateError):
        await diagnose_case_result(db_session, seeded["cr_passed"].id, llm_client=fake_client)

    # Non-existent explicit llm_config_id -> LLMConfigNotFoundError
    with pytest.raises(LLMConfigNotFoundError):
        await diagnose_case_result(
            db_session,
            seeded["cr_failed_qty"].id,
            llm_config_id=999999,
            llm_client=fake_client,
        )


async def test_mock_diagnosis_covers_target_app_defects(db_session: Session) -> None:
    """Verify mock mode diagnosis produces domain-specific root causes for target_app defects."""
    seeded = _seed_run_with_cases(db_session)
    mock_client = LLMClient(settings=Settings(llm_mode="mock"))

    # Defect #1a: quantity <= 0
    qty_res = await diagnose_case_result(
        db_session,
        seeded["cr_failed_qty"].id,
        llm_client=mock_client,
    )
    assert qty_res.ai_diagnosis is not None
    qty_diag = json.loads(qty_res.ai_diagnosis)
    assert "quantity" in qty_diag["root_cause"].lower()
    assert "201" in qty_diag["root_cause"]
    assert re.search(r"[\u4e00-\u9fff]", qty_diag["root_cause"])
    assert re.search(r"[\u4e00-\u9fff]", qty_diag["suggestion"])

    # Defect #1b: insufficient stock / overselling
    oversell_cr = CaseResult(
        run_id=seeded["run"].id,
        case_id=seeded["cr_failed_qty"].case_id,
        case_name="POST /orders - boundary - 库存不足超卖检测",
        status="failed",
        duration_ms=22,
        actual_request={
            "method": "POST",
            "path": "/orders",
            "json_body": {"product_id": 1, "quantity": 999},
        },
        actual_response={
            "status_code": 201,
            "json": {"code": 0, "data": {"id": 2, "quantity": 999, "remaining_stock": -989}},
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": [400, 422],
                "actual": 201,
                "passed": False,
                "error": "Expected status_code [400, 422], got 201",
            }
        ],
        error_msg="Expected status_code [400, 422], got 201",
    )
    db_session.add(oversell_cr)
    db_session.commit()
    db_session.refresh(oversell_cr)

    oversell_res = await diagnose_case_result(db_session, oversell_cr.id, llm_client=mock_client)
    assert oversell_res.ai_diagnosis is not None
    oversell_diag = json.loads(oversell_res.ai_diagnosis)
    assert "stock" in oversell_diag["root_cause"].lower()
    assert "overselling" in oversell_diag["root_cause"].lower()
    assert re.search(r"[\u4e00-\u9fff]", oversell_diag["root_cause"])
    assert re.search(r"[\u4e00-\u9fff]", oversell_diag["suggestion"])

    # Defect #2: IDOR / horizontal authorization bypass
    idor_res = await diagnose_case_result(
        db_session,
        seeded["cr_failed_idor"].id,
        llm_client=mock_client,
    )
    assert idor_res.ai_diagnosis is not None
    idor_diag = json.loads(idor_res.ai_diagnosis)
    lowered_idor = idor_diag["root_cause"].lower()
    assert "idor" in lowered_idor or "authorization" in lowered_idor
    assert "200" in idor_diag["root_cause"]
    assert re.search(r"[\u4e00-\u9fff]", idor_diag["root_cause"])
    assert re.search(r"[\u4e00-\u9fff]", idor_diag["suggestion"])


async def test_diagnose_api_integration_and_error_status_codes(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Test POST /api/v1/case-results/{crid}/diagnose end-to-end with mock mode and error codes."""
    seeded = _seed_run_with_cases(db_session)

    # Create an explicit LLMConfig row for testing {"llm_config_id": cid}
    cfg_resp = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "Explicit Mock Config",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-explicit-987654",
            "model": "deepseek-chat",
            "is_default": False,
        },
    )
    assert cfg_resp.status_code == 201
    cfg_id = cfg_resp.json()["id"]

    # 1) Omitted request body -> 200 & persists ai_diagnosis
    cr_qty_id = seeded["cr_failed_qty"].id
    resp_empty_body = await client.post(f"/api/v1/case-results/{cr_qty_id}/diagnose")
    assert resp_empty_body.status_code == 200
    body_1 = CaseResultRead.model_validate(resp_empty_body.json())
    assert body_1.id == cr_qty_id
    assert body_1.ai_diagnosis is not None and len(body_1.ai_diagnosis) > 0
    diag_1 = json.loads(body_1.ai_diagnosis)
    assert "quantity" in diag_1["root_cause"].lower()

    # 2) Explicit llm_config_id -> 200 & persists ai_diagnosis (also test snapshot-only cr_no_case)
    cr_idor_id = seeded["cr_failed_idor"].id
    resp_explicit_cfg = await client.post(
        f"/api/v1/case-results/{cr_idor_id}/diagnose",
        json={"llm_config_id": cfg_id},
    )
    assert resp_explicit_cfg.status_code == 200
    body_2 = CaseResultRead.model_validate(resp_explicit_cfg.json())
    assert body_2.ai_diagnosis is not None and len(body_2.ai_diagnosis) > 0
    diag_2 = json.loads(body_2.ai_diagnosis)
    assert "authorization" in diag_2["root_cause"].lower()

    # Empty JSON object {} is also accepted
    cr_no_ep_id = seeded["cr_no_endpoint"].id
    resp_braces = await client.post(f"/api/v1/case-results/{cr_no_ep_id}/diagnose", json={})
    assert resp_braces.status_code == 200
    assert resp_braces.json()["ai_diagnosis"]

    # 3) Verify GET /api/v1/runs/{rid} returns the exact persisted ai_diagnosis values
    run_detail_resp = await client.get(f"/api/v1/runs/{seeded['run'].id}")
    assert run_detail_resp.status_code == 200
    results_by_id = {item["id"]: item for item in run_detail_resp.json()["case_results"]}
    assert results_by_id[cr_qty_id]["ai_diagnosis"] == body_1.ai_diagnosis
    assert results_by_id[cr_idor_id]["ai_diagnosis"] == body_2.ai_diagnosis
    assert results_by_id[cr_no_ep_id]["ai_diagnosis"] == resp_braces.json()["ai_diagnosis"]

    # 4) 404 when CaseResult ID does not exist
    resp_missing_cr = await client.post("/api/v1/case-results/999999/diagnose", json={})
    assert resp_missing_cr.status_code == 404

    # 5) 404 when explicit llm_config_id does not exist
    resp_missing_cfg = await client.post(
        f"/api/v1/case-results/{cr_qty_id}/diagnose",
        json={"llm_config_id": 999999},
    )
    assert resp_missing_cfg.status_code == 404

    # 6) 400 when diagnosing a 'passed' CaseResult
    resp_passed = await client.post(
        f"/api/v1/case-results/{seeded['cr_passed'].id}/diagnose",
        json={},
    )
    assert resp_passed.status_code == 400

    # 7) 422 when request body schema is invalid
    resp_422 = await client.post(
        f"/api/v1/case-results/{cr_qty_id}/diagnose",
        json={"llm_config_id": "invalid-int"},
    )
    assert resp_422.status_code == 422

    # 8) 502 when LLMClient raises LLMInvocationError
    def _failing_transport(_msgs: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        raise LLMInvocationError("Upstream LLM gateway timeout")

    app.dependency_overrides[get_llm_client] = lambda: LLMClient(transport=_failing_transport)
    try:
        resp_502 = await client.post(f"/api/v1/case-results/{cr_qty_id}/diagnose")
        assert resp_502.status_code == 502
        assert "timeout" in resp_502.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_llm_client, None)


def test_build_diagnosis_messages_surfaces_unresolved_template_vars(db_session: Session) -> None:
    """Verify build_diagnosis_messages warns when actual_request still contains {{var}}."""
    seeded = _seed_run_with_cases(db_session)
    unresolved_cr = CaseResult(
        run_id=seeded["run"].id,
        case_id=seeded["cr_failed_qty"].case_id,
        case_name="GET /pet/{{pet_id}}",
        status="failed",
        duration_ms=15,
        actual_request={
            "method": "GET",
            "url": "https://example.com/pet/{{pet_id}}",
            "path": "/pet/{{pet_id}}",
            "headers": {"Authorization": "Bearer {{invalid_token}}"},
        },
        actual_response={"status_code": 400, "json": {"message": "bad id"}},
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 200,
                "actual": 400,
                "passed": False,
                "error": "Expected status_code 200, got 400",
            }
        ],
        error_msg=(
            "Expected status_code 200, got 400; "
            "Unresolved template variable(s): pet_id, invalid_token"
        ),
    )
    db_session.add(unresolved_cr)
    db_session.commit()
    db_session.refresh(unresolved_cr)

    ctx = build_diagnosis_context(db_session, unresolved_cr)
    messages = build_diagnosis_messages(ctx)
    assert "Unresolved Template Variables Detected: pet_id, invalid_token" in messages[1]["content"]
