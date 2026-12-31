"""R2-C1e 回归测试：反放宽护栏、修复路由映射、草稿分流载荷与容错、Eval 统计与清理。"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.orm import sessionmaker

from api_pilot.api import repairs
from api_pilot.core.config import Settings
from api_pilot.models import (
    CaseRepairProposal,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services import draft_triage_service, llm_eval_service
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    validate_no_assertion_weakening,
)
from api_pilot.services.case_storage import CaseYamlError
from api_pilot.services.draft_triage_service import _sanitize_triage_execution_case
from api_pilot.services.eval_scenarios import ticketing as ticketing_eval
from api_pilot.services.llm_eval_service import run_llm_golden_evaluation


def _schema_spec() -> TestCaseSpec:
    return TestCaseSpec(
        name="SchemaCase",
        case_type="positive",
        request=RequestSpec(method="GET", path="/items"),
        assertions=[
            AssertionRule(
                type="json_schema",
                target="$",
                expected={
                    "type": "object",
                    "required": ["id", "name"],
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                    },
                },
            ),
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_eq", target="$.id", expected=1),
            AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
        ],
    )


def test_p2_051_anti_weakening_blocks_schema_shrink_and_strength_downgrade() -> None:
    """验证 json_schema 缩水为空壳与逐目标断言强度降级均被拒绝，合法自修仍通过。"""
    orig = _schema_spec()

    # 1) 内联 json_schema 被缩水为空壳 {"type": "object"} -> 拒绝
    shrunk = orig.model_copy(
        update={
            "assertions": [
                AssertionRule(
                    type="json_schema",
                    target="$",
                    expected={"type": "object"},
                ),
                AssertionRule(type="status_code", target="", expected=200),
                AssertionRule(type="jsonpath_eq", target="$.id", expected=1),
                AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError, match="json_schema"):
        validate_no_assertion_weakening(orig, shrunk)

    # 2) 缩减 original required 字段 -> 拒绝
    required_shrunk = orig.model_copy(
        update={
            "assertions": [
                AssertionRule(
                    type="json_schema",
                    target="$",
                    expected={
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {"type": "string"},
                        },
                    },
                ),
                *orig.assertions[1:],
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError, match="required"):
        validate_no_assertion_weakening(orig, required_shrunk)

    # 3) 把 $.id 的 jsonpath_eq(3) 降级为 jsonpath_exists(1) 且强断言总数下降 -> 拒绝
    downgraded = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                AssertionRule(type="status_code", target="", expected=200),
                AssertionRule(type="jsonpath_exists", target="$.id", expected=True),
                AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError, match="downgrade"):
        validate_no_assertion_weakening(orig, downgraded)

    # 4) 合法更新期待值 -> 通过
    updated_expected = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                orig.assertions[1],
                orig.assertions[2],
                AssertionRule(type="jsonpath_eq", target="$.name", expected="beta"),
            ]
        }
    )
    validate_no_assertion_weakening(orig, updated_expected)

    # 5) 合法重命名字段路径 -> 通过
    renamed_target = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                orig.assertions[1],
                AssertionRule(type="jsonpath_eq", target="$.item_id", expected=1),
                AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
            ]
        }
    )
    validate_no_assertion_weakening(orig, renamed_target)


async def test_p2_053_triage_passes_env_presets_hooks_and_survives_malformed_case(
    client: httpx.AsyncClient,
    db_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证草稿分流透传 pre_var_presets/helper_hooks 并隔离畸形字段草稿不整批 500。"""
    captured: dict[str, Any] = {}

    async def _fake_executor(
        payload: dict[str, Any],
        *,
        timeout_seconds: float = 60.0,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        captured["payload"] = payload
        results = [
            {
                "case_id": case.get("case_id"),
                "case_name": case.get("name", ""),
                "status": "passed",
                "duration_ms": 1,
                "actual_request": {"method": "GET", "path": "/api/items"},
                "actual_response": {"status_code": 200, "json": {"code": 0}},
                "assertion_results": [{"type": "status_code", "passed": True}],
            }
            for case in payload.get("cases") or []
        ]
        return {
            "total": len(results),
            "passed": len(results),
            "failed": 0,
            "case_results": results,
        }

    monkeypatch.setattr(
        draft_triage_service,
        "run_isolated_executor",
        _fake_executor,
    )

    proj = (await client.post("/api/v1/projects", json={"name": "TriageR2Proj"})).json()
    pid = proj["id"]
    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "local",
            "base_url": "http://127.0.0.1:8000",
            "pre_var_presets": {
                "ts_preset": {
                    "auto_apply": True,
                    "steps": [{"name": "req_ts", "expr": "{{$timestamp()}}"}],
                }
            },
            "helper_hooks": {
                "signer": {
                    "url": "http://127.0.0.1:8000/helper/sign",
                    "method": "POST",
                    "headers": {"X-Caller": "triage"},
                    "secret_headers": {"X-Helper-Secret": "helper-secret-xyz"},
                    "timeout_seconds": 5.0,
                }
            },
        },
    )
    assert env_resp.status_code == 201, env_resp.text
    eid = env_resp.json()["id"]

    safe_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_PRESET_SAFE",
                "module": "items",
                "name": "依赖环境预设的安全草稿",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "request": {"method": "GET", "path": "/api/items"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                ],
            },
        )
    ).json()
    safe_id = safe_case["id"]

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with session_factory() as db:
        malformed = TestCase(
            project_id=pid,
            case_code="TC_TRIAGE_MALFORMED",
            module="items",
            name="畸形 repeat 草稿",
            case_type="positive",
            review_status="draft",
            request_data={"method": "GET", "path": "/api/items", "repeat": "abc"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add(malformed)
        db.commit()
        db.refresh(malformed)
        malformed_id = malformed.id

    resp = await client.post(
        f"/api/v1/projects/{pid}/cases/triage-trial",
        json={"env_id": eid, "case_ids": [safe_id, malformed_id]},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert malformed_id in data["needs_review_ids"]
    assert data["total_evaluated"] == 2

    payload = captured["payload"]
    assert payload["pre_var_presets"]["ts_preset"]["auto_apply"] is True
    assert (
        payload["helper_hooks"]["signer"]["secret_headers"]["X-Helper-Secret"]
        == "helper-secret-xyz"
    )
    assert "helper-secret-xyz" in payload["sensitive_values"]
    malformed_payload = next(
        case for case in payload["cases"] if case.get("case_id") == malformed_id
    )
    assert malformed_payload["request"]["repeat"] == 1

    malformed_item = next(
        item for item in data["items"] if item["case_id"] == malformed_id
    )
    warning_rules = {w["rule"] for w in malformed_item["quality_warnings"]}
    assert "schema_invalid" in warning_rules


def test_p2_053_sanitize_triage_handles_all_malformed_ints() -> None:
    """验证草稿调度载荷清洗对全部裸 int 字段安全回退，不抛 ValueError/TypeError。"""
    sanitized = _sanitize_triage_execution_case(
        {
            "request": {
                "repeat": "abc",
                "delay_before_ms": "bad",
                "timeout_ms": object(),
                "retry": {"max_retries": "oops"},
                "poll_until": {"timeout_ms": "oops"},
            },
            "for_each": {"max_iterations": "oops"},
        },
        max_ddt_rows=3,
    )
    assert sanitized["request"]["repeat"] == 1
    assert sanitized["request"]["delay_before_ms"] == 0
    assert sanitized["request"]["timeout_ms"] == 100
    assert sanitized["request"]["retry"]["max_retries"] == 0
    assert sanitized["request"]["poll_until"]["timeout_ms"] == 15_000
    assert sanitized["for_each"]["max_iterations"] == 10


async def test_p2_058_repair_routes_map_malformed_case_and_missing_data_file(
    client: httpx.AsyncClient,
    db_engine: Engine,
) -> None:
    """验证畸形用例与缺失 data_file 在生成/验证修复路由映射为 422/400 而非 500。"""
    assert repairs._REPAIR_ERRORS[ValidationError] == 422
    assert repairs._REPAIR_ERRORS[CaseYamlError] == 422
    assert repairs._VERIFY_REPAIR_ROUTE_ERRORS[ValidationError] == 422
    assert repairs._VERIFY_REPAIR_ROUTE_ERRORS[CaseYamlError] == 422

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with session_factory() as db:
        proj = Project(name="DirtyRepairProj")
        db.add(proj)
        db.flush()
        env = Environment(
            project_id=proj.id,
            name="local",
            base_url="http://127.0.0.1:8000",
        )
        suite = TestSuite(project_id=proj.id, name="DirtySuite", case_ids=[])
        db.add_all([env, suite])
        db.flush()
        bad_case = TestCase(
            project_id=proj.id,
            case_code="TC_BAD_SPEC",
            name="Malformed case",
            case_type="positive",
            request_data={"method": "GET", "path": "/items"},
            assertions=[{"type": "not_a_real_assertion", "target": "", "expected": 1}],
            review_status="approved",
        )
        missing_data_case = TestCase(
            project_id=proj.id,
            case_code="TC_MISSING_DATA",
            name="Missing data file case",
            case_type="positive",
            request_data={"method": "POST", "path": "/items", "json_body": {"a": 1}},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
            data_file="missing_rows.yaml",
            review_status="approved",
        )
        db.add_all([bad_case, missing_data_case])
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=env.id, status="failed", total=2)
        db.add(run)
        db.flush()
        bad_cr = CaseResult(
            run_id=run.id,
            case_id=bad_case.id,
            case_name=bad_case.name,
            status="failed",
            diagnosis_category="outdated_case",
        )
        missing_cr = CaseResult(
            run_id=run.id,
            case_id=missing_data_case.id,
            case_name=missing_data_case.name,
            status="failed",
            diagnosis_category="invalid_test_data",
            dataset_row_index=0,
        )
        db.add_all([bad_cr, missing_cr])
        db.flush()
        bad_proposal = CaseRepairProposal(
            case_result_id=bad_cr.id,
            case_id=bad_case.id,
            diagnosis_category="outdated_case",
            status="draft",
            target_scope="case_spec",
            summary="bad patch",
            patch_json={"patched_case": {"name": "broken"}},
        )
        db.add(bad_proposal)
        db.commit()
        env_id = env.id
        bad_cr_id = bad_cr.id
        missing_cr_id = missing_cr.id
        bad_proposal_id = bad_proposal.id

    resp_bad = await client.post(f"/api/v1/case-results/{bad_cr_id}/repair-proposals")
    assert resp_bad.status_code in {400, 422}, resp_bad.text

    resp_missing = await client.post(
        f"/api/v1/case-results/{missing_cr_id}/repair-proposals"
    )
    assert resp_missing.status_code in {400, 422}, resp_missing.text

    resp_verify = await client.post(
        f"/api/v1/repair-proposals/{bad_proposal_id}/verify",
        json={"env_id": env_id, "replay_prerequisites": False},
    )
    assert resp_verify.status_code in {400, 422}, resp_verify.text


@pytest.mark.asyncio
async def test_p2_056_eval_report_unselected_and_ddt_positive_dedup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证评测报告关闭未选入账本，且 DDT 多行正向用例按 case_id 去重计数。"""
    positive_flow_ids: set[int] = set()
    original_flow_gen = llm_eval_service.generate_flow_for_endpoints

    async def _spy_flow_gen(*args: Any, **kwargs: Any) -> Any:
        res = await original_flow_gen(*args, **kwargs)
        for tc in res.saved_cases:
            if tc.case_type == "positive":
                positive_flow_ids.add(int(tc.id))
        return res

    original_exec = llm_eval_service._run_eval_executor

    async def _duplicate_exec(
        payload: dict[str, Any],
        settings: Any = None,
    ) -> dict[str, Any]:
        result = await original_exec(payload, settings)
        rows = list(result.get("case_results") or [])
        result["case_results"] = [*rows, *[dict(row) for row in rows]]
        return result

    monkeypatch.setattr(
        llm_eval_service,
        "generate_flow_for_endpoints",
        _spy_flow_gen,
    )
    monkeypatch.setattr(llm_eval_service, "_run_eval_executor", _duplicate_exec)

    report = await run_llm_golden_evaluation(llm_mode="mock")
    assert report["unselected_cases_total"] >= 0
    assert report["generated_cases_total"] == (
        report["evaluated_cases_total"] + report["unselected_cases_total"]
    )
    assert positive_flow_ids
    assert report["positive_cases_total"] == len(positive_flow_ids)
    assert report["positive_cases_passed"] == len(positive_flow_ids)
    assert report["positive_pass_rate"] == 1.0


@pytest.mark.asyncio
async def test_p2_057_eval_cleanup_when_init_db_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 init_db 抛异常时仍清理引擎、停止 uvicorn 线程、join 并复位靶场状态。"""
    events: dict[str, Any] = {"disposed": 0, "joined": 0, "reset_calls": []}

    class _FakeServer:
        should_exit = False

    class _FakeThread:
        def join(self, timeout: float | None = None) -> None:
            events["joined"] += 1
            events["join_timeout"] = timeout

    class _FakeEngine:
        def dispose(self) -> None:
            events["disposed"] += 1

    server = _FakeServer()
    thread = _FakeThread()
    engine = _FakeEngine()

    def _fake_start(*_args: Any, **_kwargs: Any) -> tuple[str, Any, Any]:
        return "http://127.0.0.1:9", server, thread

    def _fake_create_engine(_url: str) -> Any:
        return engine

    def _boom_init_db(_engine: Any) -> None:
        events["reset_before_boom"] = len(events["reset_calls"])
        raise RuntimeError("init_db boom")

    def _fake_reset(*, defects_enabled: bool = False) -> None:
        events["reset_calls"].append(defects_enabled)

    monkeypatch.setattr(llm_eval_service, "_start_uvicorn_target", _fake_start)
    monkeypatch.setattr(llm_eval_service, "create_db_engine", _fake_create_engine)
    monkeypatch.setattr(llm_eval_service, "init_db", _boom_init_db)
    monkeypatch.setattr(ticketing_eval, "reset_ticketing_state", _fake_reset)

    with pytest.raises(RuntimeError, match="init_db boom"):
        await llm_eval_service._run_single_scenario_eval(
            llm_mode="mock",
            scenario="ticketing",
            settings=Settings(llm_mode="mock"),
        )

    assert events["disposed"] == 1
    assert server.should_exit is True
    assert events["joined"] == 1
    assert events["join_timeout"] == 5.0
    assert len(events["reset_calls"]) == events["reset_before_boom"] + 1
    assert events["reset_calls"][-1] is True
