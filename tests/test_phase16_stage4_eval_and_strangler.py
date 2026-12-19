"""阶段四（P16-5）专项回归测试：多场景 eval-llm、HAR 元数据保护、repair 控量与首批绞杀者拆包。"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import LLMClient
from api_pilot.engine import env_auth, http_transport, load_runner, test_executor
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services import coverage_planner
from api_pilot.services.ai_repairer import generate_repair_proposal
from api_pilot.services.coverage import point_planner
from api_pilot.services.eval_scenarios.ticketing import (
    TICKETING_ENV_AUTH_CONFIG,
    TICKETING_ENV_GLOBAL_VARS,
)
from api_pilot.services.import_service import import_har_to_project
from api_pilot.services.llm_eval_service import (
    render_eval_markdown_report,
    run_llm_golden_evaluation,
)
from api_pilot.services.openapi_service import import_openapi_for_project
from api_pilot.services.runner_service import _SUBPROCESS_ENV_ALLOWLIST, _build_subprocess_env


@pytest.mark.asyncio
async def test_eval_llm_ticketing_and_all_scenarios_offline() -> None:
    """离线 mock 下验证 ticketing 与 all 多场景评测指标、缺陷召回与 Markdown 报告渲染。"""
    settings = Settings(llm_mode="mock", allow_private_network_urls=True)
    tk_report = await run_llm_golden_evaluation(
        llm_mode="mock",
        scenario="ticketing",
        settings=settings,
    )
    assert tk_report["scenario"] == "ticketing"
    assert tk_report["executable_rate"] == 1.0
    assert tk_report["false_positive_rate"] == 0.0
    assert tk_report["defect_recall"] == 1.0
    assert set(tk_report["detected_defects"]) == {
        "T1_ticket_estimated_hours",
        "T2_ticket_closed_transition",
    }
    assert tk_report["diagnosis_real_bug_precision"] == 1.0
    assert tk_report["overall_score"] >= 0.9

    tk_md = render_eval_markdown_report(tk_report)
    assert "T1_ticket_estimated_hours" in tk_md
    assert "T2_ticket_closed_transition" in tk_md

    all_report = await run_llm_golden_evaluation(
        llm_mode="mock",
        scenario="all",
        settings=settings,
    )
    assert all_report["scenario"] == "all"
    assert set(all_report["scenarios"].keys()) == {"ecommerce", "ticketing", "rbac"}
    assert all_report["overall_score"] >= 0.85
    all_md = render_eval_markdown_report(all_report)
    assert "分场景评测对比" in all_md
    assert "`ecommerce`" in all_md
    assert "`ticketing`" in all_md
    assert "`rbac`" in all_md


def test_har_import_preserves_existing_openapi_metadata(tmp_path: Path) -> None:
    """HAR 流量录制导入命中既有 OpenAPI 端点时，不得覆写已有 summary/description/tags/schema。"""
    db_file = tmp_path / "har_preserve.db"
    cases_dir = tmp_path / "cases"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    openapi_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/api/orders": {
                "post": {
                    "summary": "权威创建订单接口",
                    "description": "OpenAPI 权威业务说明",
                    "tags": ["orders"],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["sku"],
                                    "properties": {"sku": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "created",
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
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "browser", "version": "1.0"},
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/api/orders",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "queryString": [],
                        "postData": {"mimeType": "application/json", "text": '{"sku":"A1"}'},
                    },
                    "response": {
                        "status": 201,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"mimeType": "application/json", "text": '{"id":42}'},
                    },
                }
            ],
        }
    }

    try:
        with factory() as db:
            proj = Project(name="HarPreserve")
            db.add(proj)
            db.commit()
            db.refresh(proj)

            summary = import_openapi_for_project(
                db,
                proj.id,
                json.dumps(openapi_doc, ensure_ascii=False).encode("utf-8"),
                cases_dir=cases_dir,
            )
            orig_ep = summary.endpoints[0]
            orig_hash = orig_ep.contract_hash

            import_har_to_project(
                db,
                proj.id,
                json.dumps(har_doc, ensure_ascii=False).encode("utf-8"),
                create_endpoints=True,
                create_suite=False,
                cases_dir=cases_dir,
            )
            db.refresh(orig_ep)
            assert orig_ep.summary == "权威创建订单接口"
            assert orig_ep.description == "OpenAPI 权威业务说明"
            assert orig_ep.tags == ["orders"]
            assert orig_ep.contract_hash == orig_hash
            body_schema = (orig_ep.request_schema or {}).get("body", {}).get("schema", {})
            assert body_schema.get("required") == ["sku"]
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_repair_proposal_bounds_max_tokens(tmp_path: Path) -> None:
    """generate_repair_proposal 显式传入 max_tokens <= 4096 防止超长推理拖慢交互。"""
    db_file = tmp_path / "repair_budget.db"
    cases_dir = tmp_path / "cases"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    captured_max_tokens: list[int | None] = []

    class _RecordingClient(LLMClient):
        async def chat_completion(self, db: Any, messages: Any, **kwargs: Any) -> Any:
            captured_max_tokens.append(kwargs.get("max_tokens"))
            return await super().chat_completion(db, messages, **kwargs)

    try:
        with factory() as db:
            proj = Project(name="RepairBudget")
            db.add(proj)
            db.commit()
            db.refresh(proj)
            env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:9999")
            ep = ApiEndpoint(
                project_id=proj.id,
                method="GET",
                path="/api/stats",
                summary="统计",
                request_schema={},
                response_schema={"properties": {"open_count": {"type": "integer"}}},
            )
            db.add_all([env, ep])
            db.commit()
            db.refresh(env)
            db.refresh(ep)
            tc = TestCase(
                project_id=proj.id,
                endpoint_id=ep.id,
                case_code="TC_STAT_01",
                module="stats",
                name="统计字段检查",
                case_type="positive",
                request_data={"method": "GET", "path": "/api/stats"},
                assertions=[{"type": "jsonpath_eq", "target": "$.open_tickets", "expected": 1}],
            )
            suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
            db.add_all([tc, suite])
            db.commit()
            db.refresh(tc)
            db.refresh(suite)
            run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, failed=1)
            db.add(run)
            db.commit()
            db.refresh(run)
            cr = CaseResult(
                run_id=run.id,
                case_id=tc.id,
                case_name=tc.name,
                status="failed",
                diagnosis_category="contract_change",
                actual_request={"method": "GET", "path": "/api/stats"},
                actual_response={"status_code": 200, "json": {"open_count": 1}},
                assertion_results=[{"passed": False, "error": "missing open_tickets"}],
                error_msg="missing open_tickets",
            )
            db.add(cr)
            db.commit()
            db.refresh(cr)

            client = _RecordingClient(settings=Settings(llm_mode="mock"))
            await generate_repair_proposal(
                db,
                cr.id,
                llm_client=client,
                cases_dir=cases_dir,
            )
            assert len(captured_max_tokens) == 1
            assert captured_max_tokens[0] is not None
            assert captured_max_tokens[0] <= 4096
    finally:
        engine.dispose()


def test_strangler_facades_subprocess_bytecode_and_dual_entry(tmp_path: Path) -> None:
    """验证首批绞杀者拆包 Facade 重导出、只读字节码白名单及双入口子进程执行。"""
    assert "PYTHONDONTWRITEBYTECODE" in _SUBPROCESS_ENV_ALLOWLIST
    env_map = _build_subprocess_env(None, tmp_path / "out.json", use_stdin=True)
    assert env_map.get("PYTHONDONTWRITEBYTECODE") == "1"

    assert load_runner.percentile([10.0, 20.0, 30.0], 50.0) == 20.0
    assert test_executor._percentile([10.0, 20.0, 30.0], 50.0) == 20.0
    assert test_executor._EnvAuthManager is env_auth._EnvAuthManager
    assert test_executor._prepare_request_kwargs is http_transport._prepare_request_kwargs
    assert test_executor._send_with_safe_retry is http_transport._send_with_safe_retry
    assert coverage_planner._build_baseline_request is point_planner.build_baseline_request
    assert coverage_planner.plan_endpoint_coverage is point_planner.plan_endpoint_coverage
    assert hasattr(coverage_planner, "evaluate_endpoint_coverage")
    assert hasattr(coverage_planner, "evaluate_project_coverage")
    assert hasattr(coverage_planner, "recommend_flow_order")
    assert hasattr(coverage_planner, "PlannedCoveragePoint")
    assert hasattr(coverage_planner, "SynthesizedDdtMatrix")
    assert TICKETING_ENV_AUTH_CONFIG["type"] == "http_login"
    assert TICKETING_ENV_AUTH_CONFIG["export_var"] == "ticket_token"
    assert "ticket_username" in TICKETING_ENV_GLOBAL_VARS

    # 双入口子进程兼容：python -B -m api_pilot.engine.test_executor
    out_path = tmp_path / "dual_out.json"
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "api_pilot.engine.test_executor", "-", str(out_path)],
        input=json.dumps({"run_id": 1, "base_url": "http://127.0.0.1:9999", "cases": []}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_path.is_file()
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["total"] == 0
