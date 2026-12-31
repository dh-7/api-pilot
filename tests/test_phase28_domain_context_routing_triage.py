"""Phase 28（V015 / ADR-042）专项测试：持久化领域上下文、模型分层路由、异步自愈与草稿试跑分流。"""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import threading
import time
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic.config import Config as AlembicConfig
from sqlalchemy import Engine, inspect, select
from sqlalchemy.orm import Session

from alembic import command as alembic_command
from api_pilot.core.config import get_settings
from api_pilot.core.llm_client import LLMClient, ResolvedLLMConfig, resolve_llm_config
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    CaseRepairProposal,
    CaseResult,
    LLMTaskRoute,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.domain_context import DomainContextSpec
from api_pilot.services.ai_diagnoser import diagnose_case_result
from api_pilot.services.ai_generator import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.ai_repairer import generate_repair_proposal
from api_pilot.services.domain_context import merge_and_render_domain_context
from api_pilot.services.llm_eval_service import (
    render_eval_markdown_report,
    run_llm_golden_evaluation,
)
from api_pilot.services.openapi_service import import_openapi_for_project
from api_pilot.services.portable_yaml import (
    export_project_bundle_yaml,
    import_project_bundle_yaml,
)


def _start_local_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _sample_openapi_bytes() -> bytes:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "TicketDemo", "version": "1.0.0"},
        "paths": {
            "/tickets/{ticket_id}/transition": {
                "post": {
                    "summary": "流转工单状态",
                    "description": "Update ticket status.",
                    "parameters": [
                        {
                            "name": "ticket_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer", "example": 1},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["target_status"],
                                    "properties": {
                                        "target_status": {
                                            "type": "string",
                                            "enum": ["open", "in_progress", "closed"],
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "code": {"type": "integer"},
                                            "data": {
                                                "type": "object",
                                                "properties": {
                                                    "id": {"type": "integer"},
                                                    "status": {"type": "string"},
                                                },
                                            },
                                        },
                                    }
                                }
                            },
                        },
                        "409": {"description": "Conflict"},
                    },
                }
            },
            "/tickets": {
                "get": {
                    "summary": "获取工单列表",
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "code": {"type": "integer"},
                                            "items": {"type": "array", "items": {"type": "object"}},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
    }
    return json.dumps(spec, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. V015 Alembic 纯单轨双库离线 SQL 与前向迁移校验
# ---------------------------------------------------------------------------


def test_v015_alembic_offline_sql_sqlite_and_pg_clean(
    db_engine: Engine,
    tmp_path: Path,
) -> None:
    """验证 SQLite 与 PostgreSQL 离线 alembic upgrade head --sql 均零报错且无 VALUES (NULL。"""
    assert HEAD_MIGRATION_VERSION >= "V015"
    inspector = inspect(db_engine)
    assert "llm_task_routes" in inspector.get_table_names()
    assert "domain_context" in {c["name"] for c in inspector.get_columns("projects")}
    assert "domain_context" in {c["name"] for c in inspector.get_columns("api_endpoints")}

    project_root = Path(__file__).resolve().parents[1]
    alembic_ini = project_root / "alembic.ini"
    alembic_dir = project_root / "alembic"

    sqlite_sql_out = ""
    for dialect_url in (
        "sqlite:///./_offline_v015_check.db",
        "postgresql+psycopg://user:pass@127.0.0.1:5432/apipilot",
    ):
        buf = io.StringIO()
        cfg = AlembicConfig(str(alembic_ini))
        cfg.set_main_option("script_location", str(alembic_dir))
        cfg.set_main_option("sqlalchemy.url", dialect_url)
        cfg.attributes["skip_logging_config"] = True
        with redirect_stdout(buf):
            alembic_command.upgrade(cfg, "head", sql=True)
        sql_out = buf.getvalue()
        assert "V015" in sql_out
        assert "domain_context" in sql_out
        assert "llm_task_routes" in sql_out
        assert "VALUES (NULL" not in sql_out
        if dialect_url.startswith("sqlite"):
            sqlite_sql_out = sql_out

    # 真实将离线导出的 SQLite 全链 SQL 顺序执行到空库，证明零重复建表/加列
    fresh_db = tmp_path / "offline_exec_v015.db"
    conn = sqlite3.connect(str(fresh_db))
    try:
        conn.executescript(sqlite_sql_out)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "llm_task_routes" in tables
        proj_cols = {row[1] for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
        ep_cols = {row[1] for row in conn.execute("PRAGMA table_info(api_endpoints)").fetchall()}
        assert "domain_context" in proj_cols
        assert "domain_context" in ep_cols
    finally:
        conn.close()

    # 前向迁移禁止假回滚
    import importlib.util

    mig_path = alembic_dir / "versions" / "0009_v015_domain_context_and_llm_task_routes.py"
    spec = importlib.util.spec_from_file_location("v015_migration_check", mig_path)
    assert spec is not None and spec.loader is not None
    mig_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig_mod)
    with pytest.raises(NotImplementedError):
        mig_mod.downgrade()


# ---------------------------------------------------------------------------
# 2. 持久化领域业务上下文 CRUD、合并裁剪、脱敏、Bundle 往返与三环节注入
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_domain_context_crud_budget_preserve_and_bundle_roundtrip(
    client: httpx.AsyncClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证项目/端点领域上下文 API、预算超限 422、重导 OpenAPI 保留及 Bundle v2.0 往返。"""
    proj_resp = await client.post("/api/v1/projects", json={"name": "DomainCtxProj"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    # 更新项目级领域上下文
    proj_domain_payload = {
        "business_rules": ["所有金额必须大于 0"],
        "state_machines": [
            {
                "entity": "ticket",
                "states": ["open", "in_progress", "closed"],
                "transitions": ["open -> in_progress", "in_progress -> closed"],
                "forbidden_transitions": ["closed -> in_progress (HTTP 409)"],
                "notes": "终态不可回退",
            }
        ],
        "error_codes": [
            {
                "code": "ERR_CLOSED",
                "http_status": 409,
                "meaning": "终态工单禁止修改",
                "when": "对 closed 工单发起流转",
            }
        ],
        "role_matrix": ["admin: 全局操作权限", "member: 仅本人资源"],
        "code_summary": "主控制器校验 Bearer sk-secretvalue1234567890 后检查状态机",
    }
    put_proj = await client.put(
        f"/api/v1/projects/{pid}/domain-context",
        json=proj_domain_payload,
    )
    assert put_proj.status_code == 200
    body = put_proj.json()
    assert body["stats"]["state_machines_count"] == 1
    assert body["stats"]["error_codes_count"] == 1

    # 超长预算拦截 422
    oversized = {
        "business_rules": [f"规则_{i}_" + ("x" * 380) for i in range(40)],
        "code_summary": "y" * 3500,
    }
    bad_resp = await client.put(f"/api/v1/projects/{pid}/domain-context", json=oversized)
    assert bad_resp.status_code == 422

    # 导入 OpenAPI 并配置端点级领域规则，校验 contract_hash 不变且重导不覆盖
    imp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", _sample_openapi_bytes(), "application/json")},
    )
    assert imp.status_code == 200
    trans_ep = next(
        ep for ep in imp.json()["endpoints"] if ep["path"] == "/tickets/{ticket_id}/transition"
    )
    eid = trans_ep["id"]
    orig_hash = trans_ep["contract_hash"]

    put_ep = await client.put(
        f"/api/v1/endpoints/{eid}/domain-context",
        json={
            "business_rules": ["单端点规则：target_status 不可回退"],
            "code_summary": "endpoint summary detail",
        },
    )
    assert put_ep.status_code == 200
    assert put_ep.json()["budget_preview"]["generate_chars"] > 0

    # 校验 contract_hash 未变更
    eps_after = await client.get(f"/api/v1/projects/{pid}/endpoints")
    ep_now = next(ep for ep in eps_after.json() if ep["id"] == eid)
    assert ep_now["contract_hash"] == orig_hash
    assert ep_now["domain_context"]["business_rules"] == ["单端点规则：target_status 不可回退"]

    # 重复导入 OpenAPI 不得覆写已有 domain_context
    imp2 = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", _sample_openapi_bytes(), "application/json")},
    )
    assert imp2.status_code == 200
    ep_after_reimport = next(ep for ep in imp2.json()["endpoints"] if ep["id"] == eid)
    assert ep_after_reimport["domain_context"]["business_rules"] == [
        "单端点规则：target_status 不可回退"
    ]

    # 校验合并优先级、脱敏与预算裁剪
    merged = merge_and_render_domain_context(
        project_context=proj_domain_payload,
        endpoint_contexts=[ep_after_reimport["domain_context"]],
        request_business_rules=["临时请求级最高优先规则"],
        purpose="repair",
        budget_chars=520,
    )
    assert merged.effective_business_rules[0] == "临时请求级最高优先规则"
    assert "单端点规则：target_status 不可回退" in merged.effective_business_rules
    assert merged.prompt_text is not None
    assert "sk-secretvalue1234567890" not in merged.prompt_text
    assert merged.truncated is True

    # 验证 Bundle v2.0 导出导入无损保留 domain_context
    proj_orm = db_session.get(Project, pid)
    assert proj_orm is not None
    yaml_text = export_project_bundle_yaml(db_session, proj_orm, cases_dir=tmp_path / "cases")
    imported_summary = import_project_bundle_yaml(
        db_session,
        yaml_text.encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    new_pid = imported_summary["project_id"]
    new_proj = db_session.get(Project, new_pid)
    assert new_proj is not None
    assert new_proj.domain_context["business_rules"] == ["所有金额必须大于 0"]
    new_ep = db_session.scalars(
        select(ApiEndpoint).where(
            ApiEndpoint.project_id == new_pid,
            ApiEndpoint.path == "/tickets/{ticket_id}/transition",
        )
    ).first()
    assert new_ep is not None
    assert new_ep.domain_context["business_rules"] == ["单端点规则：target_status 不可回退"]


@pytest.mark.asyncio
async def test_domain_context_injected_into_generate_diagnose_and_repair_f3_guard(
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证领域规则自动注入生成/串联流/诊断/自愈三环节，并攻克 F3 状态机终态回退误判。"""
    proj = Project(
        name="StateMachineProj",
        domain_context=DomainContextSpec(
            business_rules=["工单终态 closed 不可回退"],
            state_machines=[
                {
                    "entity": "ticket",
                    "states": ["open", "in_progress", "closed"],
                    "transitions": ["open -> in_progress", "in_progress -> closed"],
                    "forbidden_transitions": ["closed -> in_progress (HTTP 409)"],
                }
            ],
            error_codes=[{"code": "ERR_CLOSED", "http_status": 409, "meaning": "终态禁流转"}],
            role_matrix=["admin: 审批", "member: 仅本人"],
        ).model_dump(mode="json"),
    )
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    imp = import_openapi_for_project(
        db_session, proj.id, _sample_openapi_bytes(), cases_dir=tmp_path / "cases"
    )
    trans_ep = next(ep for ep in imp.endpoints if ep.path == "/tickets/{ticket_id}/transition")
    list_ep = next(ep for ep in imp.endpoints if ep.path == "/tickets")

    captured_prompts: dict[str, str] = {}

    def _capture_gen_transport(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        captured_prompts["generate"] = messages[-1]["content"]
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_SM_001",
                        "module": "工单管理",
                        "name": "流转工单-closed终态禁止回退in_progress",
                        "case_type": "negative",
                        "priority": "P0",
                        "preconditions": ["工单 #1 处于 closed 终态"],
                        "steps": ["发送流转请求将工单 #1 改为 in_progress"],
                        "expected_result": "返回 HTTP 409 拒绝终态回退",
                        "request": {
                            "method": "POST",
                            "path": "/tickets/1/transition",
                            "headers": {},
                            "query": {},
                            "json_body": {"target_status": "in_progress"},
                        },
                        "extract": [],
                        "assertions": [{"type": "status_code", "target": "", "expected": 409}],
                    }
                ]
            },
            ensure_ascii=False,
        )

    gen_res = await generate_test_cases_for_endpoint(
        db_session,
        trans_ep,
        strategies=["negative"],
        llm_client=LLMClient(transport=_capture_gen_transport),
        save=True,
        cases_dir=tmp_path / "cases",
    )
    assert "Domain Knowledge Context" in captured_prompts["generate"]
    assert "closed -> in_progress" in captured_prompts["generate"]
    assert len(gen_res.saved_cases) == 1
    saved_tc = gen_res.saved_cases[0]

    # 串联流生成注入
    def _capture_flow_transport(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        captured_prompts["flow"] = messages[-1]["content"]
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_FLOW_001",
                        "module": "工单管理",
                        "name": "查询工单列表",
                        "case_type": "positive",
                        "priority": "P0",
                        "preconditions": ["服务正常"],
                        "steps": ["GET /tickets"],
                        "expected_result": "返回 200",
                        "request": {
                            "method": "GET",
                            "path": "/tickets",
                            "headers": {},
                            "query": {},
                            "json_body": None,
                        },
                        "extract": [],
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    }
                ]
            },
            ensure_ascii=False,
        )

    await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [list_ep, trans_ep],
        llm_client=LLMClient(transport=_capture_flow_transport),
        save=False,
    )
    assert "closed -> in_progress" in captured_prompts["flow"]

    # 诊断环节：即使上游 LLM 误判 F3 为 invalid_test_data，持久化领域状态机护栏强制改判 real_bug
    suite = TestSuite(project_id=proj.id, name="SMSuite", case_ids=[saved_tc.id])
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)
    run_row = TestRun(suite_id=suite.id, status="completed", total=1, passed=0, failed=1, skipped=0)
    db_session.add(run_row)
    db_session.commit()
    db_session.refresh(run_row)
    cr_f3 = CaseResult(
        run_id=run_row.id,
        case_id=saved_tc.id,
        case_name=saved_tc.name,
        status="failed",
        duration_ms=18,
        actual_request={
            "method": "POST",
            "path": "/tickets/1/transition",
            "json_body": {"target_status": "in_progress"},
        },
        actual_response={"status_code": 200, "json": {"code": 0, "data": {"id": 1}}},
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 409,
                "actual": 200,
                "passed": False,
                "error": "Expected 409, got 200",
            }
        ],
        error_msg="Expected 409, got 200",
    )
    db_session.add(cr_f3)
    db_session.commit()
    db_session.refresh(cr_f3)

    def _wrong_f3_diag_transport(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        captured_prompts["diagnose"] = messages[-1]["content"]
        return json.dumps(
            {
                "category": "invalid_test_data",
                "confidence": 0.72,
                "is_repairable_by_case_update": True,
                "root_cause": "疑似测试数据状态不对",
                "evidence": "HTTP 200",
                "suggestion": "修改用例",
            },
            ensure_ascii=False,
        )

    diagnosed = await diagnose_case_result(
        db_session,
        cr_f3.id,
        llm_client=LLMClient(transport=_wrong_f3_diag_transport),
    )
    assert "领域业务上下文" in captured_prompts["diagnose"]
    assert "closed -> in_progress" in captured_prompts["diagnose"]
    assert diagnosed.diagnosis_category == "real_bug"
    diag_json = json.loads(diagnosed.ai_diagnosis or "{}")
    assert diag_json["is_repairable_by_case_update"] is False
    assert "领域规则护栏改判" in diag_json["root_cause"]

    # 自愈环节：构造可自修 outdated_case 结果，验证领域上下文注入自愈 Prompt
    cr_outdated = CaseResult(
        run_id=run_row.id,
        case_id=saved_tc.id,
        case_name=saved_tc.name,
        status="failed",
        duration_ms=15,
        actual_request={"method": "POST", "path": "/tickets/1/transition", "json_body": {}},
        actual_response={"status_code": 409, "json": {"code": "ERR_CLOSED"}},
        assertion_results=[],
        error_msg="JSONPath mismatch",
        diagnosis_category="outdated_case",
        ai_diagnosis=json.dumps({"category": "outdated_case", "root_cause": "字段过时"}),
    )
    db_session.add(cr_outdated)
    db_session.commit()
    db_session.refresh(cr_outdated)

    def _capture_repair_transport(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        captured_prompts["repair"] = messages[-1]["content"]
        return json.dumps(
            {
                "summary": "保持 409 终态校验并同步请求体",
                "patched_case": {
                    "case_code": saved_tc.case_code,
                    "module": saved_tc.module,
                    "name": saved_tc.name,
                    "case_type": "negative",
                    "priority": "P0",
                    "preconditions": saved_tc.preconditions,
                    "steps": saved_tc.steps,
                    "expected_result": saved_tc.expected_result,
                    "request": {
                        "method": "POST",
                        "path": "/tickets/1/transition",
                        "headers": {},
                        "query": {},
                        "json_body": {"target_status": "open"},
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 409},
                        {
                            "type": "body_not_contains",
                            "target": "",
                            "expected": "Traceback (most recent call last)",
                        },
                    ],
                },
            },
            ensure_ascii=False,
        )

    proposal = await generate_repair_proposal(
        db_session,
        cr_outdated.id,
        llm_client=LLMClient(transport=_capture_repair_transport),
        cases_dir=tmp_path / "cases",
    )
    assert proposal.id is not None
    assert "Domain Knowledge Context" in captured_prompts["repair"]
    assert "closed -> in_progress" in captured_prompts["repair"]


# ---------------------------------------------------------------------------
# 3. 任务级 LLM 分层路由与解析优先级
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_llm_task_routes_api_priority_and_deletion_fallback(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """验证任务路由 API、4 级解析优先级（显式 > 任务路由 > 全局默认 > .env）与删除回退。"""
    default_resp = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "主力推理模型",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-default-main-123456",
            "model": "deepseek-reasoner",
            "is_default": True,
            "max_tokens": 8192,
        },
    )
    assert default_resp.status_code == 201
    default_id = default_resp.json()["id"]

    fast_resp = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "高速低延迟模型",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-fast-flash-654321",
            "model": "deepseek-flash",
            "is_default": False,
            "max_tokens": 4096,
        },
    )
    assert fast_resp.status_code == 201
    fast_id = fast_resp.json()["id"]

    # 初始未绑定时全部回退至全局默认
    routes_init = await client.get("/api/v1/llm-configs/task-routes")
    assert routes_init.status_code == 200
    assert len(routes_init.json()) == 5
    for item in routes_init.json():
        assert item["effective_model"] == "deepseek-reasoner"
        assert item["effective_source"] == "db_default"

    # 为 generate_fast 与 repair 绑定高速模型并精细控量；diagnose 仅配控量沿用默认模型
    upd_resp = await client.put(
        "/api/v1/llm-configs/task-routes",
        json={
            "routes": [
                {
                    "task_type": "generate_fast",
                    "llm_config_id": fast_id,
                    "reasoning_effort": "none",
                    "max_tokens": 3072,
                    "temperature": 0.1,
                },
                {
                    "task_type": "repair",
                    "llm_config_id": fast_id,
                    "reasoning_effort": "low",
                    "max_tokens": 2048,
                    "timeout_seconds": 45,
                },
                {
                    "task_type": "diagnose",
                    "llm_config_id": None,
                    "max_tokens": 3500,
                },
            ]
        },
    )
    assert upd_resp.status_code == 200
    by_type = {r["task_type"]: r for r in upd_resp.json()}
    assert by_type["generate_fast"]["effective_model"] == "deepseek-flash"
    assert by_type["generate_fast"]["effective_source"] == "task_route"
    assert by_type["generate_fast"]["effective_max_tokens"] == 3072
    assert by_type["repair"]["effective_model"] == "deepseek-flash"
    assert by_type["repair"]["effective_max_tokens"] == 2048
    assert by_type["repair"]["effective_timeout_seconds"] == 45
    assert by_type["diagnose"]["effective_model"] == "deepseek-reasoner"
    assert by_type["diagnose"]["effective_max_tokens"] == 3500
    assert by_type["generate_standard"]["effective_source"] == "db_default"

    # 运行期解析优先级验证：显式 ID > 任务路由 > 全局默认
    resolved_explicit = resolve_llm_config(
        db_session, llm_config_id=default_id, task_type="repair"
    )
    assert resolved_explicit.source == "explicit"
    assert resolved_explicit.model == "deepseek-reasoner"

    resolved_repair = resolve_llm_config(db_session, task_type="repair")
    assert resolved_repair.source == "task_route"
    assert resolved_repair.model == "deepseek-flash"
    assert resolved_repair.max_tokens == 2048
    assert resolved_repair.reasoning_effort == "low"

    # 传不存在的 llm_config_id 返回 404
    bad_cfg = await client.put(
        "/api/v1/llm-configs/task-routes",
        json={"routes": [{"task_type": "repair", "llm_config_id": 999999}]},
    )
    assert bad_cfg.status_code == 404

    # 删除 fast 模型后 ON DELETE SET NULL 自动平滑回退全局默认，不报 404
    del_resp = await client.delete(f"/api/v1/llm-configs/{fast_id}")
    assert del_resp.status_code == 200
    db_session.expire_all()
    route_row = db_session.scalars(
        select(LLMTaskRoute).where(LLMTaskRoute.task_type == "repair")
    ).first()
    assert route_row is not None
    assert route_row.llm_config_id is None
    resolved_after_del = resolve_llm_config(db_session, task_type="repair")
    assert resolved_after_del.model == "deepseek-reasoner"
    assert resolved_after_del.max_tokens == 2048


# ---------------------------------------------------------------------------
# 4. 自愈提案异步化（202 + 409 去重 + 前置 real_bug 拦截 + 同步兼容）
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_repair_proposal_lifecycle_dedup_and_sync_compat(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """验证异步自愈提案返回 202、同 crid 去重返 409、real_bug 前置 400 及原同步接口兼容。"""
    proj = Project(name="AsyncRepairProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    tc = TestCase(
        project_id=proj.id,
        case_code="TC_REP_001",
        module="orders",
        name="订单查询过时断言",
        case_type="positive",
        priority="P1",
        request_data={"method": "GET", "path": "/orders", "headers": {}, "query": {}},
        assertions=[
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "jsonpath_eq", "target": "$.status", "expected": "old_val"},
        ],
    )
    db_session.add(tc)
    db_session.commit()
    db_session.refresh(tc)

    suite = TestSuite(project_id=proj.id, name="RepSuite", case_ids=[tc.id])
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)
    run_row = TestRun(suite_id=suite.id, status="completed", total=2, passed=0, failed=2, skipped=0)
    db_session.add(run_row)
    db_session.commit()
    db_session.refresh(run_row)

    cr_real_bug = CaseResult(
        run_id=run_row.id,
        case_id=tc.id,
        case_name="真实缺陷不可自修",
        status="failed",
        duration_ms=10,
        actual_request={"method": "GET", "path": "/orders"},
        actual_response={"status_code": 500, "json": {}},
        assertion_results=[],
        error_msg="HTTP 500",
        diagnosis_category="real_bug",
        ai_diagnosis=json.dumps({"category": "real_bug", "is_repairable_by_case_update": False}),
    )
    cr_repairable = CaseResult(
        run_id=run_row.id,
        case_id=tc.id,
        case_name=tc.name,
        status="failed",
        duration_ms=12,
        actual_request={"method": "GET", "path": "/orders"},
        actual_response={"status_code": 200, "json": {"status": "new_val"}},
        assertion_results=[
            {
                "type": "jsonpath_eq",
                "target": "$.status",
                "expected": "old_val",
                "actual": "new_val",
                "passed": False,
            }
        ],
        error_msg="Expected old_val got new_val",
        diagnosis_category="outdated_case",
        ai_diagnosis=json.dumps({"category": "outdated_case", "root_cause": "状态枚举更新"}),
    )
    db_session.add_all([cr_real_bug, cr_repairable])
    db_session.commit()
    db_session.refresh(cr_real_bug)
    db_session.refresh(cr_repairable)

    # real_bug 前置同步拦截返回 400（不创建无效后台任务）
    blocked = await client.post(f"/api/v1/case-results/{cr_real_bug.id}/repair-proposals/async")
    assert blocked.status_code == 400

    # 预先写入一条 running 中的同 crid 任务验证去重防并发 409
    active_job = AiGenerationJob(
        project_id=proj.id,
        job_type="repair_proposal",
        title="占用测试",
        status="running",
        current_stage="repairing",
        stage_message="运行中",
        request_payload={"case_result_id": cr_repairable.id},
    )
    db_session.add(active_job)
    db_session.commit()
    db_session.refresh(active_job)

    dup = await client.post(f"/api/v1/case-results/{cr_repairable.id}/repair-proposals/async")
    assert dup.status_code == 409

    # 标记前任务结束后正式异步提交返回 202 并轮询完成
    active_job.status = "completed"
    db_session.commit()

    sub = await client.post(f"/api/v1/case-results/{cr_repairable.id}/repair-proposals/async")
    assert sub.status_code == 202
    job_id = sub.json()["id"]
    assert sub.json()["job_type"] == "repair_proposal"

    final_job: dict[str, Any] = {}
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        detail = await client.get(f"/api/v1/ai-jobs/{job_id}")
        assert detail.status_code == 200
        final_job = detail.json()
        if final_job["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.05)
    assert final_job["status"] == "completed", (
        f"异步自愈任务未在 15s 内完成，final_job status={final_job['status']}, "
        f"payload={final_job}"
    )
    proposal_id = final_job["result_summary"]["proposal_id"]
    assert isinstance(proposal_id, int) and proposal_id > 0

    prop_orm = db_session.get(CaseRepairProposal, proposal_id)
    assert prop_orm is not None
    assert prop_orm.case_result_id == cr_repairable.id

    # 原同步接口 100% 向下兼容
    sync_resp = await client.post(f"/api/v1/case-results/{cr_repairable.id}/repair-proposals")
    assert sync_resp.status_code == 201
    assert sync_resp.json()["case_result_id"] == cr_repairable.id


# ---------------------------------------------------------------------------
# 5. 安全草稿批量试跑分流（严格跳过 R1~R3 零发包 + 三桶分流 + 409 防线联动）
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_safe_draft_triage_skips_high_risk_and_buckets_accurately(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """验证安全草稿试跑分流：R1~R3 高危草稿绝不发包、三桶精准归类且高危审批仍受 409 阻断。"""
    received_hits: list[tuple[str, str]] = []
    hits_lock = threading.Lock()

    class _TriageHandler(BaseHTTPRequestHandler):
        def _record_and_reply(self, method: str) -> None:
            with hits_lock:
                received_hits.append((method, self.path))
            if method == "GET" and self.path == "/api/items":
                body = json.dumps({"code": 0, "items": [{"id": 1}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if method == "GET" and self.path == "/api/broken":
                body = json.dumps({"detail": "boom"}).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def do_GET(self) -> None:
            self._record_and_reply("GET")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            self._record_and_reply("POST")

        def do_DELETE(self) -> None:
            self._record_and_reply("DELETE")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

    server, base_url = _start_local_http_server(_TriageHandler)
    try:
        proj_resp = await client.post("/api/v1/projects", json={"name": "TriageProj"})
        pid = proj_resp.json()["id"]
        env_resp = await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": base_url},
        )
        eid = env_resp.json()["id"]

        # 1) 低风险 + 试跑全过 + 无严重 H 告警 -> ready_to_approve
        c_safe = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_SAFE",
                "module": "items",
                "name": "安全读取商品列表",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "request": {"method": "GET", "path": "/api/items"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                ],
            },
        )
        assert c_safe.status_code == 201
        safe_id = c_safe.json()["id"]

        # 2) 低风险但试跑失败 -> needs_review
        c_fail = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_FAIL",
                "module": "items",
                "name": "异常报错用例",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "request": {"method": "GET", "path": "/api/broken"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert c_fail.status_code == 201
        fail_id = c_fail.json()["id"]

        # 3) 低风险试跑通过但含严重 H 告警（声明不存在的 auth_profile -> H19） -> needs_review
        c_warn = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_WARN",
                "module": "items",
                "name": "槽位告警用例",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "auth_profile": "nonexistent_role",
                "request": {"method": "GET", "path": "/api/items"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert c_warn.status_code == 201
        warn_id = c_warn.json()["id"]

        # 4) R1 改密 + R3 删种子高危草稿 -> high_risk_manual，且严禁发包
        c_r1 = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_R1",
                "module": "users",
                "name": "修改管理员密码",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "request": {
                    "method": "POST",
                    "path": "/api/users/change-password",
                    "json_body": {"new_password": "Hacked123!"},
                },
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert c_r1.status_code == 201
        r1_id = c_r1.json()["id"]

        c_r3 = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_TRIAGE_R3",
                "module": "items",
                "name": "直接删除种子数据 #1",
                "case_type": "positive",
                "review_status": "draft",
                "is_ai_generated": True,
                "request": {"method": "DELETE", "path": "/api/items/1"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert c_r3.status_code == 201
        r3_id = c_r3.json()["id"]

        triage_resp = await client.post(
            f"/api/v1/projects/{pid}/cases/triage-trial",
            json={
                "env_id": eid,
                "case_ids": [safe_id, fail_id, warn_id, r1_id, r3_id],
            },
        )
        assert triage_resp.status_code == 200, triage_resp.text
        data = triage_resp.json()
        assert data["total_evaluated"] == 5
        assert data["skipped_high_risk_count"] == 2
        assert data["ready_to_approve_ids"] == [safe_id]
        assert set(data["needs_review_ids"]) == {fail_id, warn_id}
        assert set(data["high_risk_manual_ids"]) == {r1_id, r3_id}

        # 绝对红线断言：高危 R1/R3 路径在真实靶机上收到 0 次请求
        with hits_lock:
            hit_paths = [p for _m, p in received_hits]
        assert "/api/users/change-password" not in hit_paths
        assert "/api/items/1" not in hit_paths

        # 一键批量批准安全通过桶成功
        approve_safe = await client.post(
            f"/api/v1/projects/{pid}/cases/batch-review",
            json={
                "case_ids": data["ready_to_approve_ids"],
                "review_status": "approved",
                "acknowledge_high_risk": False,
            },
        )
        assert approve_safe.status_code == 200
        assert approve_safe.json()["updated"] == 1

        # 高危桶审批继续强制 409 HIGH_RISK_CASES_REQUIRE_ACK
        approve_hr = await client.post(
            f"/api/v1/projects/{pid}/cases/batch-review",
            json={
                "case_ids": data["high_risk_manual_ids"],
                "review_status": "approved",
                "acknowledge_high_risk": False,
            },
        )
        assert approve_hr.status_code == 409
        assert approve_hr.json()["detail"]["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 6. eval-llm ticketing 状态机持久化领域上下文消融验证（离线 mock 全绿）
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_eval_llm_ticketing_domain_context_compare_offline_mock() -> None:
    """验证 eval-llm --scenario ticketing --domain-context-mode compare 离线提升指标与报告渲染。"""
    report = await run_llm_golden_evaluation(
        llm_mode="mock",
        scenario="ticketing",
        domain_context_mode="compare",
        settings=get_settings(),
    )
    assert report["domain_context_mode"] == "compare"
    cmp = report["domain_context_comparison"]
    base = cmp["baseline_without_domain_context"]
    enriched = cmp["with_persisted_domain_context"]
    delta = cmp["delta"]
    f3 = cmp["f3_state_machine_diagnosis_ablation"]

    assert base["defect_recall"] < enriched["defect_recall"]
    assert enriched["defect_recall"] == 1.0
    assert delta["defect_recall_delta"] > 0
    assert f3["baseline_category"] != "real_bug"
    assert f3["with_domain_context_category"] == "real_bug"
    assert f3["improved_to_real_bug"] is True
    assert float(report["overall_score"]) >= 0.9

    md_text = render_eval_markdown_report(report)
    assert "持久化领域业务上下文消融对比" in md_text
    assert "F3 状态机终态回退诊断消融" in md_text
