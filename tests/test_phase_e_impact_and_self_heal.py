"""Phase E tests (T21 ~ T23): Contract impact analysis, 7-category AI diagnosis & self-healing."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException
from helpers import start_uvicorn_server
from pydantic import BaseModel
from sqlalchemy import Engine, select
from sqlalchemy.orm import sessionmaker

from api_pilot.models import (
    CaseRepairProposal,
    CaseResult,
    CaseRevision,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_diagnoser import _normalize_diagnosis_output
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    validate_no_assertion_weakening,
)


class _OrderV2Payload(BaseModel):
    item_id: int
    quantity: int
    tenant_id: str  # Newly added required field in v2 contract!


def _create_phase_e_target() -> FastAPI:
    app = FastAPI(title="Phase E Self-Heal Target", version="2.0.0")

    @app.post("/auth/token")
    def issue_token() -> dict[str, Any]:
        return {"token": "valid-session-token-xyz"}

    @app.post("/v2/orders", status_code=201)
    def create_order_v2(
        payload: _OrderV2Payload,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if authorization != "Bearer valid-session-token-xyz":
            raise HTTPException(status_code=401, detail="Unauthorized")
        return {
            "order_id": 1001,
            "item_id": payload.item_id,
            "tenant_id": payload.tenant_id,
            "status": "CONFIRMED",
        }

    return app


@pytest.fixture
def phase_e_server() -> Iterator[str]:
    with start_uvicorn_server(_create_phase_e_target()) as base_url:
        yield base_url

async def _poll_run(client: httpx.AsyncClient, run_id: int) -> dict[str, Any]:
    detail: dict[str, Any] = {}
    for _ in range(150):
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            return detail
        await asyncio.sleep(0.1)
    return detail


def _spec_v1() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {
            "/v2/orders": {
                "post": {
                    "summary": "Create order",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["item_id", "quantity"],
                                    "properties": {
                                        "item_id": {"type": "integer"},
                                        "quantity": {"type": "integer"},
                                        "legacy_note": {"type": "string"},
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
                                        "properties": {
                                            "order_id": {"type": "integer"},
                                            "old_status": {"type": "string"},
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


def _spec_v2() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "2.0.0"},
        "paths": {
            "/v2/orders": {
                "post": {
                    "summary": "Create order",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["item_id", "quantity", "tenant_id"],
                                    "properties": {
                                        "item_id": {"type": "integer"},
                                        "quantity": {"type": "integer"},
                                        "tenant_id": {"type": "string", "example": "tenant-alpha"},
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
                                        "properties": {
                                            "order_id": {"type": "integer"},
                                            "status": {"type": "string"},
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


def test_diagnosis_guardrails_and_anti_weakening_validator() -> None:
    """T22/T23 unit: legacy diagnosis downgrade, real_bug lock, and anti-weakening checks."""
    # 1. Legacy payload without category degrades gracefully to indeterminate
    legacy_raw = json.dumps({"root_cause": "legacy", "evidence": "e", "suggestion": "s"})
    norm_legacy, cat_legacy = _normalize_diagnosis_output(legacy_raw)
    assert cat_legacy == "indeterminate"
    assert json.loads(norm_legacy)["root_cause"] == "legacy"

    # 2. real_bug forces is_repairable_by_case_update=False even if LLM claims True
    bug_raw = json.dumps(
        {
            "category": "real_bug",
            "confidence": 0.9,
            "is_repairable_by_case_update": True,
            "root_cause": "IDOR vulnerability",
            "evidence": "HTTP 200",
            "suggestion": "Fix backend",
        }
    )
    norm_bug, cat_bug = _normalize_diagnosis_output(bug_raw)
    assert cat_bug == "real_bug"
    assert json.loads(norm_bug)["is_repairable_by_case_update"] is False

    # 3. Anti-weakening validator blocks deleting all assertions
    orig_neg = TestCaseSpec(
        name="Negative test",
        case_type="negative",
        request=RequestSpec(method="POST", path="/orders", json_body={"quantity": -1}),
        assertions=[AssertionRule(type="status_code", target="", expected=[400, 422])],
    )
    empty_assertions = orig_neg.model_copy(update={"assertions": []})
    with pytest.raises(RepairNotAllowedError, match="remove all assertions"):
        validate_no_assertion_weakening(orig_neg, empty_assertions)

    # 4. Anti-weakening validator blocks widening 4xx to include 200
    widened = orig_neg.model_copy(
        update={"assertions": [AssertionRule(type="status_code", target="", expected=[200, 400])]}
    )
    with pytest.raises(RepairNotAllowedError, match="widen 4xx/negative"):
        validate_no_assertion_weakening(orig_neg, widened)


async def test_contract_impact_and_full_self_healing_with_prereq_replay_and_rollback(
    client: httpx.AsyncClient,
    phase_e_server: str,
    db_engine: Engine,
) -> None:
    """T21~T23 E2E: Field diff impact -> diagnose -> isolated prereq verify -> apply -> rollback."""
    proj = (await client.post("/api/v1/projects", json={"name": "SelfHealProj"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": phase_e_server, "global_vars": {}},
        )
    ).json()

    # Import v1 OpenAPI spec
    imp1 = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={
            "file": ("v1.json", json.dumps(_spec_v1()).encode("utf-8"), "application/json")
        },
    )
    assert imp1.status_code == 200
    order_ep_id = imp1.json()["endpoints"][0]["id"]

    # Create prerequisite setup login case + v1 order case (depends on {{auth_token}})
    login_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_AUTH_TOKEN",
                "module": "auth",
                "name": "Fetch auth token",
                "case_type": "positive",
                "phase": "setup",
                "request": {"method": "POST", "path": "/auth/token"},
                "extract": [{"var_name": "auth_token", "jsonpath": "$.token"}],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
    ).json()

    order_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "endpoint_id": order_ep_id,
                "case_code": "TC_ORDER_V1",
                "module": "orders",
                "name": "Create order with v1 payload",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/v2/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "json_body": {"item_id": 1, "quantity": 2, "legacy_note": "hi"},
                },
                "extract": [{"var_name": "old_s", "jsonpath": "$.old_status"}],
                "assertions": [{"type": "status_code", "target": "", "expected": 201}],
            },
        )
    ).json()

    # T21: Preview diff against v2 spec -> field-level breaking changes & impacted case
    diff_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/diff",
        files={
            "file": ("v2.json", json.dumps(_spec_v2()).encode("utf-8"), "application/json")
        },
    )
    assert diff_resp.status_code == 200
    diff_data = diff_resp.json()
    impact = diff_data["impact_analysis"]
    assert impact is not None
    assert impact["breaking_changes"] >= 2
    assert impact["impacted_case_count"] == 1
    ep_impact = impact["endpoints"][0]
    change_paths = {c["field_path"] for c in ep_impact["changes"]}
    assert "tenant_id" in change_paths
    assert "legacy_note" in change_paths
    assert ep_impact["impacted_cases"][0]["case_id"] == order_case["id"]
    assert len(ep_impact["impacted_cases"][0]["impact_reasons"]) >= 2

    # Import v2 spec so DB endpoint now has tenant_id required
    imp2 = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={
            "file": ("v2.json", json.dumps(_spec_v2()).encode("utf-8"), "application/json")
        },
    )
    assert imp2.status_code == 200

    # Run suite -> login passes, order_case fails with 422 (missing tenant_id)
    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "Order Flow", "case_ids": [login_case["id"], order_case["id"]]},
        )
    ).json()
    run_id = (
        await client.post(f"/api/v1/suites/{suite['id']}/run", json={"env_id": env["id"]})
    ).json()["run_id"]
    run_detail = await _poll_run(client, run_id)
    assert run_detail["failed"] == 1
    failed_cr = next(
        r for r in run_detail["case_results"] if r["case_id"] == order_case["id"]
    )

    # T22: AI Diagnose classifies failure as contract_change
    diag_resp = await client.post(f"/api/v1/case-results/{failed_cr['id']}/diagnose")
    assert diag_resp.status_code == 200
    assert diag_resp.json()["diagnosis_category"] == "contract_change"

    # T23: Generate repair proposal -> Unified Diff adds tenant_id
    prop_resp = await client.post(
        f"/api/v1/case-results/{failed_cr['id']}/repair-proposals"
    )
    assert prop_resp.status_code == 201
    proposal = prop_resp.json()
    prop_id = proposal["id"]
    assert proposal["status"] == "draft"
    assert "tenant_id" in proposal["unified_diff"]

    # Apply before verify must be rejected (400)
    early_apply = await client.post(f"/api/v1/repair-proposals/{prop_id}/apply")
    assert early_apply.status_code == 400

    # Isolated verify WITH prerequisite replay -> replays TC_AUTH_TOKEN so {{auth_token}} resolves!
    verify_resp = await client.post(
        f"/api/v1/repair-proposals/{prop_id}/verify",
        json={"env_id": env["id"], "replay_prerequisites": True},
    )
    assert verify_resp.status_code == 200
    verified = verify_resp.json()
    assert verified["status"] == "verified", json.dumps(
        verified["verification_result"], ensure_ascii=False
    )
    assert verified["verification_result"]["target_passed"] is True
    assert verified["verification_result"]["prerequisites_replayed"] == 1

    # Verify did NOT mutate original case in DB
    orig_before_apply = (await client.get(f"/api/v1/cases/{order_case['id']}")).json()
    assert "tenant_id" not in orig_before_apply["request"]["json_body"]

    # Apply verified proposal -> updates case, creates v1 baseline & v2 repaired revisions
    apply_resp = await client.post(
        f"/api/v1/repair-proposals/{prop_id}/apply",
        json={"operator": "qa-lead", "note": "Verified against v2"},
    )
    assert apply_resp.status_code == 200
    assert apply_resp.json()["status"] == "applied"

    updated_case = (await client.get(f"/api/v1/cases/{order_case['id']}")).json()
    assert "tenant_id" in updated_case["request"]["json_body"]

    revisions = (await client.get(f"/api/v1/cases/{order_case['id']}/revisions")).json()
    assert len(revisions) == 2
    assert {r["version"] for r in revisions} == {1, 2}

    # One-click rollback to v1 restores original payload without tenant_id
    rb_resp = await client.post(f"/api/v1/cases/{order_case['id']}/rollback/1")
    assert rb_resp.status_code == 200
    assert rb_resp.json()["new_version"] == 3
    restored_case = (await client.get(f"/api/v1/cases/{order_case['id']}")).json()
    assert "tenant_id" not in restored_case["request"]["json_body"]

    # Real bug guardrail: manually set diagnosis_category='real_bug' -> repair proposal rejected 400
    session_factory = sessionmaker(bind=db_engine)
    with session_factory() as db:
        from api_pilot.models import CaseResult

        cr_row = db.get(CaseResult, failed_cr["id"])
        assert cr_row is not None
        cr_row.diagnosis_category = "real_bug"
        db.commit()

    blocked_resp = await client.post(
        f"/api/v1/case-results/{failed_cr['id']}/repair-proposals"
    )
    assert blocked_resp.status_code == 400
    assert "real_bug" in blocked_resp.json()["detail"]

    # FK cascade integrity test: deleting project cleanly cascades revisions & proposals
    del_proj = await client.delete(f"/api/v1/projects/{pid}")
    assert del_proj.status_code == 200
    with session_factory() as db:
        assert list(db.scalars(select(CaseRevision)).all()) == []
        assert list(db.scalars(select(CaseRepairProposal)).all()) == []


@pytest.mark.asyncio
async def test_repair_route_preserves_llm_dynamic_status_codes(
    client: httpx.AsyncClient,
    db_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归验证：map_domain_errors 按 MRO 最具体子类匹配，避免 LLM 故障被吞为 500。"""
    from api_pilot.api import deps, repairs
    from api_pilot.core.llm_client import (
        LLMClientError,
        LLMInvocationError,
        LLMServiceUnavailableError,
    )

    # 1. 直接校验 map_domain_errors 在存在宽泛基类时仍优先命中更具体子类与动态状态码
    with pytest.raises(HTTPException) as exc_502:
        with deps.map_domain_errors(
            {RuntimeError: 500},
            dynamic_status_types=(LLMClientError,),
        ):
            raise LLMInvocationError("upstream gateway timeout")
    assert exc_502.value.status_code == 502

    with pytest.raises(HTTPException) as exc_503:
        with deps.map_domain_errors(
            {RuntimeError: 500},
            dynamic_status_types=(LLMClientError,),
        ):
            raise LLMServiceUnavailableError("circuit breaker open")
    assert exc_503.value.status_code == 503

    # 2. 端到端校验：不存在 ID 先返回 404，真实记录遇 LLM 异常返回 502/503
    session_factory = sessionmaker(bind=db_engine, autocommit=False, autoflush=False)
    with session_factory() as db:
        proj = Project(name="RepairStatusProj")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="local", base_url="http://127.0.0.1:8000")
        tc = TestCase(
            project_id=proj.id,
            name="OrderCase",
            request_data={"method": "GET", "path": "/health"},
        )
        db.add_all([env, tc])
        db.flush()
        suite = TestSuite(project_id=proj.id, name="S1", case_ids=[tc.id])
        db.add(suite)
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=env.id, status="failed", total=1)
        db.add(run)
        db.flush()
        cr = CaseResult(run_id=run.id, case_id=tc.id, case_name=tc.name, status="failed")
        db.add(cr)
        db.commit()
        cr_id = cr.id

    async def _raise_502(*_args: Any, **_kwargs: Any) -> Any:
        raise LLMInvocationError("upstream bad gateway")

    monkeypatch.setattr(repairs, "generate_repair_proposal", _raise_502)
    resp_missing = await client.post("/api/v1/case-results/999999/repair-proposals")
    assert resp_missing.status_code == 404
    resp_502 = await client.post(f"/api/v1/case-results/{cr_id}/repair-proposals")
    assert resp_502.status_code == 502

    async def _raise_503(*_args: Any, **_kwargs: Any) -> Any:
        raise LLMServiceUnavailableError("llm temporarily unavailable")

    monkeypatch.setattr(repairs, "generate_repair_proposal", _raise_503)
    resp_503 = await client.post(f"/api/v1/case-results/{cr_id}/repair-proposals")
    assert resp_503.status_code == 503

    # 3. 确认共享 _REPAIR_ERRORS 不再吞并意外 RuntimeError
    assert RuntimeError not in repairs._REPAIR_ERRORS
    assert repairs._VERIFY_REPAIR_ERRORS[RuntimeError] == 500
