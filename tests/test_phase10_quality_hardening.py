"""Phase 10 (Q0~Q5) 质量收敛、实测探测、用例卫生、诊断护栏与双版本差分评测专项测试。"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session, sessionmaker

from api_pilot import cli
from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import LLMClient, ResolvedLLMConfig
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    ExtractRule,
    RequestSpec,
    TestCaseCreate,
    TestCaseSpec,
)
from api_pilot.services.ai_diagnoser import (
    build_diagnosis_context,
    build_diagnosis_messages,
    diagnose_case_result,
)
from api_pilot.services.ai_generator import (
    AIGenerationError,
    build_generation_messages,
    format_environment_context,
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
    sanitize_ungrounded_success_assertions,
)
from api_pilot.services.ai_repairer import generate_repair_proposal, verify_repair_proposal
from api_pilot.services.case_hygiene import apply_case_hygiene
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    export_project_cases_yaml,
    parse_cases_yaml_bytes,
    save_case_yaml,
)
from api_pilot.services.import_service import import_postman_to_project
from api_pilot.services.isolated_executor import build_env_execution_payload, run_isolated_executor
from api_pilot.services.llm_eval_service import (
    render_eval_markdown_report,
    run_llm_golden_evaluation,
)
from api_pilot.services.openapi_service import diff_openapi_for_project, import_openapi_for_project
from api_pilot.services.portable_yaml import export_project_bundle_yaml, import_project_bundle_yaml
from api_pilot.services.response_probe import (
    ProbeObservation,
    extract_json_skeleton,
    probe_endpoints,
    redact_probe_data,
)
from api_pilot.specs.openapi_parser import parse_swagger_or_openapi_bytes
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture()
def db_session(tmp_path: Path) -> Iterator[Session]:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'p10.db'}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    with factory() as session:
        yield session
    engine.dispose()


@pytest.fixture()
def live_target_url() -> Iterator[str]:
    reset_target_state(defects_enabled=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        reset_target_state(defects_enabled=True)


# ---------------------------------------------------------------------------
# Q0 & Q1: migrate CLI、V009 description 与防泄题双模式靶场
# ---------------------------------------------------------------------------


def test_q0_migrate_cli_upgrades_v006_legacy_db_to_v009(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """验证 V006 旧库经 api-pilot migrate --status / migrate 平滑升级到 V009。"""
    db_file = tmp_path / "legacy_v006.db"
    db_url = f"sqlite:///{db_file}"

    # 构造仅迁移到 V006 的模拟旧库（api_endpoints 无 description，test_cases 无 review_status）
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(200) NOT NULL,
            description TEXT,
            created_at DATETIME NOT NULL
        );
        CREATE TABLE api_endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            method VARCHAR(16) NOT NULL,
            path VARCHAR(500) NOT NULL,
            summary VARCHAR(500),
            tags JSON NOT NULL DEFAULT '[]',
            request_schema JSON NOT NULL DEFAULT '{}',
            response_schema JSON NOT NULL DEFAULT '{}',
            is_deprecated BOOLEAN NOT NULL DEFAULT 0,
            is_spec_deprecated BOOLEAN NOT NULL DEFAULT 0,
            contract_hash VARCHAR(64),
            contract_version VARCHAR(64),
            created_at DATETIME NOT NULL
        );
        CREATE TABLE schema_migrations (
            version VARCHAR(32) PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            checksum VARCHAR(64) NOT NULL,
            applied_at VARCHAR(64) NOT NULL
        );
        INSERT INTO schema_migrations VALUES
            ('V001', 'initial_core_tables', 'a', '2026-01-01T00:00:00+00:00'),
            ('V002', 'eight_element_cases_and_ddt', 'b', '2026-01-01T00:00:00+00:00'),
            ('V003', 'openapi_deprecation_and_load_profile', 'c', '2026-01-01T00:00:00+00:00'),
            ('V004', 'deep_contract_and_four_state_runs', 'd', '2026-01-01T00:00:00+00:00'),
            ('V005', 'self_healing_and_schedules', 'e', '2026-01-01T00:00:00+00:00'),
            ('V006', 'production_rbac_encryption_audit_usage', 'f', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    rc_status = cli.main(["migrate", "--status", "--database-url", db_url])
    assert rc_status == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["current_version"] == "V006"
    expected_pending = [
        spec.version
        for spec in __import__(
            "api_pilot.core.migrations", fromlist=["MIGRATIONS"]
        ).MIGRATIONS
        if spec.version > "V006"
    ]
    assert status_out["pending_versions"] == expected_pending

    rc_mig = cli.main(["migrate", "--no-backup", "--database-url", db_url])
    assert rc_mig == 0
    mig_out = json.loads(capsys.readouterr().out)
    assert mig_out["migrated"] is True
    assert mig_out["current_version"] == HEAD_MIGRATION_VERSION
    assert mig_out["newly_applied"] == expected_pending

    engine = create_db_engine(db_url)
    try:
        ep_cols = {c["name"] for c in inspect(engine).get_columns("api_endpoints")}
        assert "description" in ep_cols
        with engine.connect() as sa_conn:
            rev = sa_conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            assert rev == HEAD_MIGRATION_VERSION
        assert get_migration_status(engine)["up_to_date"] is True
    finally:
        engine.dispose()


def test_q1_endpoint_description_persistence_hash_invariance_and_bundle(
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证 OpenAPI/Swagger/Postman description 入库、不改 contract_hash 且随 Bundle 往返保留。"""
    proj = Project(name="DescProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    spec_v1 = {
        "openapi": "3.0.3",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/users/register": {
                "post": {
                    "summary": "注册用户",
                    "description": "用户名需全局唯一，密码长度 6-32 位，不得包含空格。",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["username", "password", "email"],
                                    "properties": {
                                        "username": {"type": "string", "minLength": 3},
                                        "password": {"type": "string", "minLength": 6},
                                        "email": {"type": "string", "format": "email"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    res1 = import_openapi_for_project(
        db_session,
        proj.id,
        json.dumps(spec_v1).encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    ep = res1.endpoints[0]
    assert ep.description == "用户名需全局唯一，密码长度 6-32 位，不得包含空格。"
    hash_v1 = ep.contract_hash

    # 仅修改 description：contract_hash 不变，diff 仅记 description 非破坏性变更
    spec_v2 = json.loads(json.dumps(spec_v1))
    spec_v2["paths"]["/users/register"]["post"]["description"] = "更新后的注册业务约束说明"
    diff_res = diff_openapi_for_project(db_session, proj.id, json.dumps(spec_v2).encode("utf-8"))
    assert diff_res.changed[0].changed_fields == ["description"]
    assert diff_res.impact_analysis is not None
    assert diff_res.impact_analysis.breaking_changes == 0

    parsed_v2 = parse_swagger_or_openapi_bytes(json.dumps(spec_v2).encode("utf-8"))
    assert parsed_v2[0].contract_hash == hash_v1

    # Bundle 导出与导入保留 description
    bundle_yaml = export_project_bundle_yaml(db_session, proj, cases_dir=tmp_path / "cases")
    assert "用户名需全局唯一" in bundle_yaml
    imp_res = import_project_bundle_yaml(
        db_session,
        bundle_yaml.encode("utf-8"),
        cases_dir=tmp_path / "cases_imported",
    )
    imp_ep = (
        db_session.query(ApiEndpoint).filter_by(project_id=imp_res["project_id"]).first()
    )
    assert imp_ep is not None
    assert imp_ep.description == "用户名需全局唯一，密码长度 6-32 位，不得包含空格。"

    # Postman 导入分离 summary 与 description
    pm_doc = {
        "info": {"name": "PM", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [
            {
                "name": "获取订单",
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/orders",
                    "description": "仅允许读取当前登录用户的订单列表",
                },
            }
        ],
    }
    pm_res = import_postman_to_project(
        db_session,
        proj.id,
        json.dumps(pm_doc).encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    assert pm_res.endpoints_created == 1
    pm_ep = db_session.query(ApiEndpoint).filter_by(project_id=proj.id, path="/orders").first()
    assert pm_ep is not None
    assert pm_ep.summary == "获取订单"
    assert pm_ep.description == "仅允许读取当前登录用户的订单列表"


def test_q1_target_app_no_defect_spoiler_and_fixed_mode(live_target_url: str) -> None:
    """验证 target_app OpenAPI 不包含 Defect 剧透词，且已修复模式下 4 种约束行为生效。"""
    openapi_text = json.dumps(target_app.openapi(), ensure_ascii=False).lower()
    assert "defect" not in openapi_text
    assert "deliberate" not in openapi_text

    # 切换至已修复模式
    with httpx.Client(base_url=live_target_url, timeout=10.0) as client:
        r_fix = client.post("/_internal/defects", json={"enabled": False})
        assert r_fix.status_code == 200
        assert r_fix.json()["defects_enabled"] is False

        # 注册用户 A、B 并登录
        client.post(
            "/auth/register",
            json={"username": "user_a", "password": "Password1!", "email": "a@example.com"},
        )
        tok_a = client.post(
            "/auth/login", json={"username": "user_a", "password": "Password1!"}
        ).json()["data"]["access_token"]
        client.post(
            "/auth/register",
            json={"username": "user_b", "password": "Password1!", "email": "b@example.com"},
        )
        tok_b = client.post(
            "/auth/login", json={"username": "user_b", "password": "Password1!"}
        ).json()["data"]["access_token"]

        hdr_a = {"Authorization": f"Bearer {tok_a}"}
        hdr_b = {"Authorization": f"Bearer {tok_b}"}

        # 1) quantity <= 0 -> 422
        r_zero = client.post("/orders", headers=hdr_a, json={"product_id": 1, "quantity": 0})
        assert r_zero.status_code == 422
        # 2) quantity > stock -> 409
        r_over = client.post("/orders", headers=hdr_a, json={"product_id": 1, "quantity": 999})
        assert r_over.status_code == 409
        # 正常下单
        ok_order = client.post("/orders", headers=hdr_a, json={"product_id": 1, "quantity": 1})
        assert ok_order.status_code == 201
        order_id = ok_order.json()["data"]["id"]
        # 3) 列表传入他人 user_id -> 403
        assert client.get("/orders", headers=hdr_b, params={"user_id": 1}).status_code == 403
        # 4) 详情读取他人订单 -> 404
        assert client.get(f"/orders/{order_id}", headers=hdr_b).status_code == 404


def test_q1_prompt_includes_description_baseline_and_masks_secret_env_vars(
    db_session: Session,
) -> None:
    """验证 Prompt 注入 description、基线请求与非密钥环境变量，绝不泄露加密密钥原值。"""
    proj = Project(name="PromptProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    env = Environment(
        project_id=proj.id,
        name="staging",
        base_url="https://api.example.com",
        global_vars={"seed_product_id": "42", "tenant": "acme"},
        secret_vars={"auth_token": "SUPER_SECRET_REAL_JWT_987654"},
    )
    db_session.add(env)

    ep = ApiEndpoint(
        project_id=proj.id,
        method="POST",
        path="/orders",
        summary="创建订单",
        description="单笔下单数量必须大于 0 且不可超过商品当前库存",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["product_id", "quantity"],
                    "properties": {
                        "product_id": {"type": "integer", "example": 1},
                        "quantity": {"type": "integer", "minimum": 1, "example": 2},
                    },
                },
            }
        },
        response_schema={},
    )
    db_session.add(ep)
    db_session.commit()

    env_text, env_vars = format_environment_context(env)
    assert env_text is not None
    assert "seed_product_id=42" in env_text
    assert "auth_token=<secret>" in env_text
    assert "SUPER_SECRET_REAL_JWT_987654" not in env_text
    assert "auth_token" in env_vars

    msgs = build_generation_messages(ep, ["positive", "negative"], env_context_text=env_text)
    user_prompt = msgs[1]["content"]
    assert "单笔下单数量必须大于 0" in user_prompt
    assert "Baseline Valid Request" in user_prompt
    assert '"product_id": 1' in user_prompt
    assert "auth_token=<secret>" in user_prompt
    assert "SUPER_SECRET_REAL_JWT_987654" not in user_prompt


# ---------------------------------------------------------------------------
# Q2: 逐条校验局部定向修复与 test_data 自动派生同步
# ---------------------------------------------------------------------------


async def test_q2_partial_validation_retains_valid_cases_and_flow_stays_atomic(
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证单接口逐条校验仅重修不合格用例、保留合格项并记录 dropped_cases；串联流仍全有或全无。"""
    proj = Project(name="PartialProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/items",
        summary="列表",
        request_schema={},
        response_schema={},
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)

    good_case = {
        "case_code": "TC_ITEMS_001",
        "module": "商品",
        "name": "获取商品列表-正常",
        "case_type": "positive",
        "priority": "P0",
        "preconditions": ["服务可用"],
        "steps": ["发送 GET /items"],
        "expected_result": "返回 HTTP 200",
        "request": {"method": "GET", "path": "/items"},
        "extract": [],
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    bad_case = {
        "case_code": "TC_ITEMS_002",
        "name": "非法用例",
        "case_type": "not_a_valid_type",
        "request": {"method": "GET", "path": "/items"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    fixed_case = {
        **good_case,
        "case_code": "TC_ITEMS_002",
        "name": "获取商品列表-边界",
        "case_type": "boundary",
    }

    # 场景 A：首轮 1 合格 + 1 不合格 -> 次轮只返回修复后的 TC_ITEMS_002 -> 合并为 2 条无重复
    histories: list[list[dict[str, str]]] = []
    replies_a = iter(
        [
            json.dumps({"cases": [good_case, bad_case]}),
            json.dumps({"cases": [fixed_case]}),
        ]
    )

    def _transport_a(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        histories.append(list(messages))
        return next(replies_a)

    res_a = await generate_test_cases_for_endpoint(
        db_session,
        ep,
        strategies=["positive", "boundary"],
        save=False,
        llm_client=LLMClient(transport=_transport_a),
        cases_dir=tmp_path / "c1",
    )
    assert res_a.retries == 1
    assert res_a.dropped_cases == []
    assert [s.case_code for s in res_a.specs] == ["TC_ITEMS_001", "TC_ITEMS_002"]
    assert "Fix ONLY these failed case(s)" in histories[1][-1]["content"]
    assert "TC_ITEMS_001" not in histories[1][-1]["content"]

    # 场景 B：重试耗尽但首轮已有 1 条合格 -> 返回合格用例并记录 dropped_cases
    replies_b = iter(
        [
            json.dumps({"cases": [good_case, bad_case]}),
            json.dumps({"cases": [bad_case]}),
            json.dumps({"cases": [bad_case]}),
        ]
    )
    res_b = await generate_test_cases_for_endpoint(
        db_session,
        ep,
        strategies=["positive"],
        save=False,
        llm_client=LLMClient(transport=lambda _m, _c: next(replies_b)),
        cases_dir=tmp_path / "c2",
    )
    assert len(res_b.specs) == 1
    assert res_b.specs[0].case_code == "TC_ITEMS_001"
    assert len(res_b.dropped_cases) == 1
    assert res_b.dropped_cases[0]["case_code"] == "TC_ITEMS_002"

    # 场景 C：串联流保持全有或全无（单条失败重试耗尽后抛出 AIGenerationError）
    with pytest.raises(AIGenerationError):
        await generate_flow_for_endpoints(
            db_session,
            proj.id,
            [ep],
            save=False,
            max_retries=1,
            llm_client=LLMClient(
                transport=lambda _m, _c: json.dumps({"cases": [good_case, bad_case]})
            ),
            cases_dir=tmp_path / "c3",
        )


def test_q2_auto_derived_test_data_sync_and_yaml_roundtrip(
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证默认 test_data 随 YAML 批量导出省略、导入自动补回，且自定义摘要不被覆盖。"""
    proj = Project(name="TdProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    spec_default = TestCaseSpec(
        case_code="TC_TD_001",
        module="orders",
        name="默认测试数据用例",
        case_type="positive",
        request=RequestSpec(
            method="POST",
            path="/orders",
            json_body={"product_id": 1, "quantity": 2},
        ),
        assertions=[AssertionRule(type="status_code", expected=201)],
    )
    spec_custom = TestCaseSpec(
        case_code="TC_TD_002",
        module="orders",
        name="自定义摘要用例",
        case_type="boundary",
        test_data={"data_file": "data/orders.yaml", "row_count": 5},
        request=RequestSpec(
            method="POST",
            path="/orders",
            json_body={"product_id": 1, "quantity": 1},
        ),
        assertions=[AssertionRule(type="status_code", expected=201)],
    )

    tc1 = TestCase(project_id=proj.id)
    apply_spec_to_case(tc1, spec_default)
    tc2 = TestCase(project_id=proj.id)
    apply_spec_to_case(tc2, spec_custom)
    db_session.add_all([tc1, tc2])
    save_case_yaml(db_session, tc1, cases_dir=tmp_path / "cases")
    save_case_yaml(db_session, tc2, cases_dir=tmp_path / "cases")

    exported_text = export_project_cases_yaml(proj.id, [tc1, tc2])
    exported_doc = yaml.safe_load(exported_text)
    assert "test_data" not in exported_doc["cases"][0]
    assert exported_doc["cases"][1]["test_data"] == {
        "data_file": "data/orders.yaml",
        "row_count": 5,
    }

    reimported = parse_cases_yaml_bytes(exported_text.encode("utf-8"))
    assert isinstance(reimported[0], TestCaseCreate)
    assert reimported[0].test_data["json_body"] == {"product_id": 1, "quantity": 2}
    assert reimported[1].test_data == {"data_file": "data/orders.yaml", "row_count": 5}


# ---------------------------------------------------------------------------
# Q3: 隔离实测响应探测、2xx 反幻觉过滤与自愈沙箱安全加固
# ---------------------------------------------------------------------------


async def test_q3_response_probe_skeleton_redaction_and_success_anti_hallucination(
    db_session: Session,
    live_target_url: str,
) -> None:
    """验证只读实测探测、写方法/缺失变量跳过、敏感脱敏及 2xx 臆测 JSONPath 过滤。"""
    proj = Project(name="ProbeProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    env = Environment(
        project_id=proj.id,
        name="target",
        base_url=live_target_url,
        global_vars={},
        secret_vars={"api_secret": "TOP_SECRET_VALUE_XYZ"},
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(env)

    imp = import_openapi_for_project(
        db_session,
        proj.id,
        json.dumps(target_app.openapi()).encode("utf-8"),
    )
    ep_map = {(ep.method.upper(), ep.path): ep for ep in imp.endpoints}
    ep_products = ep_map[("GET", "/products")]
    ep_create_order = ep_map[("POST", "/orders")]
    ep_list_orders = ep_map[("GET", "/orders")]

    obs_map = await probe_endpoints(
        [ep_products, ep_create_order, ep_list_orders],
        env,
        allow_unsafe=False,
        settings=Settings(allow_private_network_urls=True),
    )

    obs_prod = obs_map[ep_products.id]
    assert obs_prod.status == "ok"
    assert obs_prod.status_code == 200
    assert obs_prod.schema_conformance is True
    assert "$.data.items[*].id" in obs_prod.skeleton
    assert obs_prod.skeleton["$.code"] == "integer"

    # 写操作默认跳过
    assert obs_map[ep_create_order.id].status == "skipped"
    assert "非只读" in (obs_map[ep_create_order.id].reason or "")

    # 缺少 auth_token 跳过
    assert obs_map[ep_list_orders.id].status == "skipped"
    assert "auth_token" in (obs_map[ep_list_orders.id].reason or "")

    # 敏感信息脱敏验证
    redacted = redact_probe_data(
        {
            "access_token": "jwt-123",
            "nested": {"password": "abc", "note": "k=TOP_SECRET_VALUE_XYZ"},
        },
        sensitive_values=["TOP_SECRET_VALUE_XYZ"],
    )
    assert redacted["access_token"] == "***"
    assert redacted["nested"]["password"] == "***"
    assert "TOP_SECRET_VALUE_XYZ" not in redacted["nested"]["note"]

    # 2xx 反幻觉过滤：删除臆测路径，保留合法路径与空数组前缀下的路径，提取规则仅告警不删
    skeleton_empty, unknown_empty = extract_json_skeleton({"code": 0, "items": []})
    obs_with_empty = ProbeObservation(
        endpoint_id=ep_products.id,
        method="GET",
        path="/products",
        status="ok",
        status_code=200,
        skeleton={**obs_prod.skeleton, **skeleton_empty},
        unknown_prefixes=unknown_empty,
    )
    spec = TestCaseSpec(
        case_code="TC_PROD_HALLUC",
        module="products",
        name="验证 2xx 反幻觉",
        case_type="positive",
        request=RequestSpec(method="GET", path="/products"),
        extract=[ExtractRule(var_name="ghost", jsonpath="$.ghost_field")],
        assertions=[
            AssertionRule(type="status_code", expected=200),
            AssertionRule(type="jsonpath_exists", target="$.data.items[0].id", expected=True),
            AssertionRule(type="jsonpath_exists", target="$[0].book_title", expected=True),
            AssertionRule(type="jsonpath_exists", target="$.items[0].any_key", expected=True),
        ],
    )
    cleaned, warns = sanitize_ungrounded_success_assertions([spec], ep_products, obs_with_empty)
    kept_targets = [a.target for a in cleaned[0].assertions]
    assert "$.data.items[0].id" in kept_targets
    assert "$.items[0].any_key" in kept_targets
    assert "$[0].book_title" not in kept_targets
    # 提取规则只告警不删除
    assert len(cleaned[0].extract) == 1
    warn_rules = {w["rule"] for w in warns}
    assert {"ungrounded_jsonpath", "ungrounded_extract"}.issubset(warn_rules)


async def test_q3_isolated_executor_and_repair_verify_security_hardening(
    db_session: Session,
    live_target_url: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """验证自愈沙箱验证走白名单环境变量 + stdin，正确透传 SSRF 开关与加密 secret_vars。"""
    proj = Project(name="RepairSecProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    env = Environment(
        project_id=proj.id,
        name="local",
        base_url=live_target_url,
        global_vars={"public_v": "1"},
        secret_vars={"secret_hdr": "SECRET_REPAIR_TOKEN_123"},
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(env)

    # 1) 验证载荷注入了 SSRF 开关、允许主机白名单、解密 secret_vars 与 sensitive_values
    strict_settings = Settings(
        allow_private_network_urls=False,
        allowed_target_hosts="api.allowed.test",
    )
    payload, skeys = build_env_execution_payload(env, [], settings=strict_settings)
    assert payload["allow_private_network_urls"] is False
    assert payload["allowed_target_hosts"] == ["api.allowed.test"]
    assert payload["global_vars"]["secret_hdr"] == "SECRET_REPAIR_TOKEN_123"
    assert "SECRET_REPAIR_TOKEN_123" in payload["sensitive_values"]
    assert skeys == ("secret_hdr",)

    # 2) 验证子进程不继承主进程 LLM_API_KEY，且 strict SSRF 会拦截回环地址
    dummy_parent_key = "dummy-parent-env-credential-01"
    monkeypatch.setenv("LLM_API_KEY", dummy_parent_key)
    blocked_payload, _ = build_env_execution_payload(
        env,
        [
            {
                "case_id": 1,
                "case_code": "TC_SSRF",
                "name": "SSRF 拦截验证",
                "case_type": "positive",
                "phase": "main",
                "request": {"method": "GET", "path": "/health"},
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            }
        ],
        settings=Settings(allow_private_network_urls=False),
    )
    ssrf_res = await run_isolated_executor(blocked_payload, timeout_seconds=30.0)
    assert ssrf_res["case_results"][0]["status"] == "error"
    assert "blocked" in (ssrf_res["case_results"][0]["error_msg"] or "").lower()

    # 3) 验证 ai_repairer.verify_repair_proposal 在允许本地地址时走新底座成功通过验证
    tc = TestCase(
        project_id=proj.id,
        case_code="TC_HEALTH_FIX",
        module="system",
        name="健康检查",
        case_type="positive",
        priority="P0",
        request_data={"method": "GET", "path": "/health"},
        assertions=[{"type": "status_code", "target": "", "expected": 500}],
    )
    db_session.add(tc)
    save_case_yaml(db_session, tc, cases_dir=tmp_path / "cases")
    suite = TestSuite(project_id=proj.id, name="S", case_ids=[tc.id])
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)
    run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, failed=1)
    db_session.add(run)
    db_session.commit()
    db_session.refresh(run)
    cr = CaseResult(
        run_id=run.id,
        case_id=tc.id,
        case_name=tc.name,
        status="failed",
        actual_request={"method": "GET", "path": "/health"},
        actual_response={"status_code": 200, "json": {"code": 0}},
        error_msg="Expected status_code 500, got 200",
        diagnosis_category="outdated_case",
        ai_diagnosis=json.dumps({"category": "outdated_case", "root_cause": "旧断言错误"}),
    )
    db_session.add(cr)
    db_session.commit()
    db_session.refresh(cr)

    patch_json = json.dumps(
        {
            "summary": "修正状态码断言为 200",
            "patched_case": {
                "case_code": "TC_HEALTH_FIX",
                "module": "system",
                "name": "健康检查",
                "case_type": "positive",
                "priority": "P0",
                "preconditions": ["服务已启动"],
                "steps": ["发送 GET /health"],
                "expected_result": "返回 200",
                "request": {"method": "GET", "path": "/health"},
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        }
    )
    proposal = await generate_repair_proposal(
        db_session,
        cr.id,
        llm_client=LLMClient(transport=lambda _m, _c: patch_json),
        cases_dir=tmp_path / "cases",
    )
    verified = await verify_repair_proposal(
        db_session,
        proposal.id,
        env_id=env.id,
        cases_dir=tmp_path / "cases",
        settings=Settings(allow_private_network_urls=True),
    )
    assert verified.status == "verified"
    assert verified.verification_result is not None
    assert verified.verification_result["target_passed"] is True
    assert os.environ.get("LLM_API_KEY") == dummy_parent_key


# ---------------------------------------------------------------------------
# Q4: 用例卫生规则 H1~H4 与诊断契约未变更护栏
# ---------------------------------------------------------------------------


async def test_q4_case_hygiene_rules_and_diagnosis_contract_guard(
    db_session: Session,
) -> None:
    """验证 H1~H4 正反例行为，以及契约指纹一致时将 contract_change 改判为 outdated_case。"""
    proj = Project(name="HygieneProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    ep = ApiEndpoint(
        project_id=proj.id,
        method="POST",
        path="/users/register",
        summary="用户注册",
        description="用户名 3~20 位，密码 6~32 位，邮箱需合法",
        contract_hash="hash_same_123",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["username", "password", "email"],
                    "properties": {
                        "username": {"type": "string", "minLength": 3, "maxLength": 20},
                        "password": {"type": "string", "minLength": 6, "maxLength": 32},
                        "email": {"type": "string", "format": "email"},
                        "code": {"type": "string", "pattern": "^[A-Z]{4}$"},
                    },
                },
            }
        },
        response_schema={
            "status_code": "201",
            "schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
            "error_responses": {
                "422": {
                    "type": "object",
                    "properties": {"detail": {"type": "string"}},
                }
            },
        },
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)

    # 1) H1 + H3 正例：写死 username/email 随机化；schema_conformance=True 补 json_schema
    spec_pos = TestCaseSpec(
        case_code="TC_REG_POS",
        module="users",
        name="注册用户-正常",
        case_type="positive",
        request=RequestSpec(
            method="POST",
            path="/users/register",
            json_body={
                "username": "alice_fixed",
                "password": "StrongPassword123",
                "email": "alice@example.com",
            },
        ),
        assertions=[AssertionRule(type="status_code", expected=201)],
    )
    # 2) H1 反例：重复注册保留写死字面量
    spec_dup = TestCaseSpec(
        case_code="TC_REG_DUP",
        module="users",
        name="注册用户-重复用户名返回409",
        case_type="negative",
        request=RequestSpec(
            method="POST",
            path="/users/register",
            json_body={
                "username": "dup_user",
                "password": "StrongPassword123",
                "email": "dup@example.com",
            },
        ),
        assertions=[AssertionRule(type="status_code", expected=409)],
    )
    # 3) H2 正例 + H1 背景随机化 + H4 弱断言告警：测超长 username 但同时含弱密码与写死 email
    spec_multi_fixable = TestCaseSpec(
        case_code="TC_REG_LONG",
        module="users",
        name="注册用户-超长username边界",
        case_type="boundary",
        coverage_points=["boundary:string_len:body.username"],
        request=RequestSpec(
            method="POST",
            path="/users/register",
            json_body={
                "username": "a" * 50,
                "password": "123",  # 过短（<6），将被 H2 自动恢复为基线合法值
                "email": "toolong@tempmail.com",  # 合法背景唯一字段，将被 H1 随机化
            },
        ),
        assertions=[AssertionRule(type="status_code", expected=422)],
    )
    # 4) H2 反例：多字段不合法且无法唯一锁定目标字段 -> 只告警不篡改
    spec_multi_ambig = TestCaseSpec(
        case_code="TC_REG_AMBIG",
        module="users",
        name="注册用户-参数非法",
        case_type="negative",
        request=RequestSpec(
            method="POST",
            path="/users/register",
            json_body={"username": "a", "password": "1", "email": "ok@example.com"},
        ),
        assertions=[
            AssertionRule(type="status_code", expected=422),
            AssertionRule(type="body_not_contains", expected="Traceback"),
        ],
    )

    obs_conform = ProbeObservation(
        endpoint_id=ep.id,
        method="POST",
        path="/users/register",
        status="ok",
        status_code=201,
        schema_conformance=True,
    )
    cleaned, warns = apply_case_hygiene(
        [spec_pos, spec_dup, spec_multi_fixable, spec_multi_ambig],
        ep,
        observation=obs_conform,
        mode="single",
    )

    # H1 & H3 验证
    assert cleaned[0].request.json_body["username"].startswith("{{$random_str(")
    assert cleaned[0].request.json_body["email"] == "{{$random_email}}"
    assert any(a.type == "json_schema" for a in cleaned[0].assertions)

    # H1 重复用例反例验证
    assert cleaned[1].request.json_body["username"] == "dup_user"
    assert cleaned[1].request.json_body["email"] == "dup@example.com"

    # H2 自动修复 + H1 背景字段随机化 + H4 告警与堆栈防线验证
    assert cleaned[2].request.json_body["username"] == "a" * 50
    assert len(cleaned[2].request.json_body["password"]) >= 6
    assert cleaned[2].request.json_body["email"] == "{{$random_email}}"
    assert any(a.type == "body_not_contains" for a in cleaned[2].assertions)
    assert any(w.rule == "H2_multi_variable" and w.auto_fixed for w in warns)
    assert any(w.rule == "H4_weak_negative_assertion" and not w.auto_fixed for w in warns)

    # H2 无法锁定目标字段时保留原值并告警；H4 已有 Traceback 断言不重复追加
    assert cleaned[3].request.json_body["password"] == "1"
    assert sum(1 for a in cleaned[3].assertions if a.type == "body_not_contains") == 1
    assert any(
        w.rule == "H2_multi_variable" and not w.auto_fixed and w.case_code == "TC_REG_AMBIG"
        for w in warns
    )

    # H3 反例：无探测证据时绝不自动补 json_schema
    cleaned_no_obs, _ = apply_case_hygiene([spec_pos], ep, observation=None, mode="single")
    assert not any(a.type == "json_schema" for a in cleaned_no_obs[0].assertions)

    # 诊断契约护栏验证：指纹一致时 contract_change -> outdated_case
    tc_same = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_DIAG_SAME",
        name="指纹一致用例",
        case_type="negative",
        contract_fingerprint="hash_same_123",
        request_data={"method": "POST", "path": "/users/register"},
        assertions=[{"type": "status_code", "expected": 422}],
    )
    tc_nofp = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_DIAG_NOFP",
        name="无指纹用例",
        case_type="negative",
        contract_fingerprint=None,
        request_data={"method": "POST", "path": "/users/register"},
        assertions=[{"type": "status_code", "expected": 422}],
    )
    db_session.add_all([tc_same, tc_nofp])
    db_session.commit()
    db_session.refresh(tc_same)
    db_session.refresh(tc_nofp)

    suite = TestSuite(project_id=proj.id, name="DS", case_ids=[tc_same.id, tc_nofp.id])
    env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:8001")
    db_session.add_all([suite, env])
    db_session.commit()
    db_session.refresh(suite)
    db_session.refresh(env)
    run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=2, failed=2)
    db_session.add(run)
    db_session.commit()
    db_session.refresh(run)

    cr_same = CaseResult(
        run_id=run.id,
        case_id=tc_same.id,
        case_name=tc_same.name,
        status="failed",
        error_msg="JSONPath $.status failed",
    )
    cr_nofp = CaseResult(
        run_id=run.id,
        case_id=tc_nofp.id,
        case_name=tc_nofp.name,
        status="failed",
        error_msg="JSONPath $.status failed",
    )
    db_session.add_all([cr_same, cr_nofp])
    db_session.commit()
    db_session.refresh(cr_same)
    db_session.refresh(cr_nofp)

    # 诊断 Prompt 必须包含 endpoint.description
    ctx = build_diagnosis_context(db_session, cr_same)
    assert ctx.contract_verified_unchanged is True
    assert "用户名 3~20 位" in build_diagnosis_messages(ctx)[1]["content"]

    fake_contract_change = json.dumps(
        {
            "category": "contract_change",
            "confidence": 0.9,
            "is_repairable_by_case_update": True,
            "root_cause": "模型误以为契约发生变更",
            "evidence": "响应缺少 $.status",
            "suggestion": "更新用例",
        },
        ensure_ascii=False,
    )
    diag_same = await diagnose_case_result(
        db_session,
        cr_same.id,
        llm_client=LLMClient(transport=lambda _m, _c: fake_contract_change),
    )
    assert diag_same.diagnosis_category == "outdated_case"
    assert "系统护栏改判" in (diag_same.ai_diagnosis or "")

    # 指纹缺失时不强行改判
    diag_nofp = await diagnose_case_result(
        db_session,
        cr_nofp.id,
        llm_client=LLMClient(transport=lambda _m, _c: fake_contract_change),
    )
    assert diag_nofp.diagnosis_category == "contract_change"


# ---------------------------------------------------------------------------
# Q5: 双版本差分黄金评测与中文 Markdown 报告
# ---------------------------------------------------------------------------


async def test_q5_differential_eval_metrics_and_markdown_report(tmp_path: Path) -> None:
    """验证 mock 模式下双版本差分评测输出全部新指标字段、精确区分缺陷与误报并生成中文 MD 报告。"""
    report = await run_llm_golden_evaluation(llm_mode="mock")
    for required_key in (
        "executable_rate",
        "false_positive_rate",
        "defect_recall",
        "true_detection_cases",
        "diagnosis_real_bug_precision",
        "diagnosis_false_positive_rejection",
        "dropped_cases_total",
        "hygiene_warnings_total",
        "detected_defects",
        "case_diffs",
    ):
        assert required_key in report

    assert report["executable_rate"] == 1.0
    assert report["false_positive_rate"] == 0.0
    assert report["defect_recall"] == 1.0
    assert report["detected_defects"] == ["D1_order_quantity_stock", "D2_order_idor"]
    assert report["true_detection_cases"] >= 2
    assert report["diagnosis_real_bug_precision"] == 1.0
    assert report["diagnosis_false_positive_rejection"] == 1.0
    assert report["overall_score"] >= 0.95

    md_text = render_eval_markdown_report(report)
    assert "# ApiPilot 大模型双版本差分评测报告" in md_text
    assert "D1_order_quantity_stock" in md_text
    assert "D2_order_idor" in md_text
    assert "真实检出" in md_text


def test_q5_eval_llm_cli_report_md(tmp_path: Path) -> None:
    """验证 CLI `api-pilot eval-llm --report-md` 端到端导出中文 Markdown 报告。"""
    json_out = tmp_path / "eval.json"
    md_out = tmp_path / "eval.md"
    rc = cli.main(
        [
            "eval-llm",
            "--llm-mode",
            "mock",
            "--min-score",
            "0.8",
            "--report-out",
            str(json_out),
            "--report-md",
            str(md_out),
        ]
    )
    assert rc == 0
    assert json_out.is_file()
    assert md_out.is_file()
    assert "核心量化指标" in md_out.read_text(encoding="utf-8")


async def test_q2_q3_http_api_put_case_sync_and_generate_with_probe_and_cross_env_404(
    tmp_path: Path,
    live_target_url: str,
) -> None:
    """验证 PUT /cases 自动同步默认 test_data、自定义保留，以及生成接口的 env 校验与实测探测。"""
    from api_pilot.core.config import get_settings
    from api_pilot.core.db import get_db
    from api_pilot.main import app

    db_file = tmp_path / "api_p10.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    test_settings = Settings(
        database_url=f"sqlite:///{db_file}",
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
        llm_mode="mock",
        auth_enabled=False,
        allow_private_network_urls=True,
    )

    def _override_db() -> Iterator[Session]:
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            p1 = (await client.post("/api/v1/projects", json={"name": "P1"})).json()["id"]
            p2 = (await client.post("/api/v1/projects", json={"name": "P2"})).json()["id"]
            env1 = (
                await client.post(
                    f"/api/v1/projects/{p1}/environments",
                    json={"name": "target", "base_url": live_target_url, "global_vars": {}},
                )
            ).json()["id"]
            env2 = (
                await client.post(
                    f"/api/v1/projects/{p2}/environments",
                    json={"name": "other", "base_url": live_target_url, "global_vars": {}},
                )
            ).json()["id"]

            # 1) PUT /cases 自动同步默认 test_data，保留自定义 test_data
            c_def = (
                await client.post(
                    f"/api/v1/projects/{p1}/cases",
                    json={
                        "name": "默认TD用例",
                        "case_type": "positive",
                        "request": {
                            "method": "POST",
                            "path": "/orders",
                            "json_body": {"quantity": 1},
                        },
                        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
                    },
                )
            ).json()
            assert c_def["test_data"]["json_body"] == {"quantity": 1}

            upd_def = (
                await client.put(
                    f"/api/v1/cases/{c_def['id']}",
                    json={
                        "request": {
                            "method": "POST",
                            "path": "/orders",
                            "json_body": {"quantity": 9},
                        }
                    },
                )
            ).json()
            assert upd_def["test_data"]["json_body"] == {"quantity": 9}

            c_cust = (
                await client.post(
                    f"/api/v1/projects/{p1}/cases",
                    json={
                        "name": "自定义TD用例",
                        "case_type": "boundary",
                        "test_data": {"data_file": "data/custom.yaml", "row_count": 3},
                        "request": {
                            "method": "POST",
                            "path": "/orders",
                            "json_body": {"quantity": 1},
                        },
                        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
                    },
                )
            ).json()
            upd_cust = (
                await client.put(
                    f"/api/v1/cases/{c_cust['id']}",
                    json={
                        "request": {
                            "method": "POST",
                            "path": "/orders",
                            "json_body": {"quantity": 5},
                        }
                    },
                )
            ).json()
            assert upd_cust["test_data"] == {"data_file": "data/custom.yaml", "row_count": 3}

            # 2) 导入 target_app 并调用 generate-cases 带 env_id + probe=True 与跨项目 404
            imp = (
                await client.post(
                    f"/api/v1/projects/{p1}/openapi/import",
                    files={
                        "file": (
                            "openapi.json",
                            json.dumps(target_app.openapi()).encode("utf-8"),
                            "application/json",
                        )
                    },
                )
            ).json()
            prod_ep = next(
                ep for ep in imp["endpoints"] if ep["method"] == "GET" and ep["path"] == "/products"
            )
            assert prod_ep["description"]

            # 跨项目 env_id -> 404
            bad_env_resp = await client.post(
                f"/api/v1/endpoints/{prod_ep['id']}/generate-cases",
                json={"strategies": ["positive"], "env_id": env2, "probe": True, "save": False},
            )
            assert bad_env_resp.status_code == 404

            # 合法 env_id + probe=True -> 探测成功并返回 probe_observations 与 H3 补充 json_schema
            ok_gen = await client.post(
                f"/api/v1/endpoints/{prod_ep['id']}/generate-cases",
                json={"strategies": ["positive"], "env_id": env1, "probe": True, "save": False},
            )
            assert ok_gen.status_code == 200
            gen_body = ok_gen.json()
            assert len(gen_body["probe_observations"]) == 1
            assert gen_body["probe_observations"][0]["status"] == "ok"
            assert gen_body["probe_observations"][0]["schema_conformance"] is True
            assert any(
                a["type"] == "json_schema" for a in gen_body["cases"][0]["assertions"]
            )
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_settings, None)
        engine.dispose()


def test_real_llm_hardening_no_double_retries_and_eval_config_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 OpenAI SDK 禁用内置重试（防乘法雪崩）及 eval-llm 同步主库 LLMConfig 快照。"""
    import api_pilot.core.llm_client as llm_client_mod
    from api_pilot.models import LLMConfig
    from api_pilot.services.llm_eval_service import _snapshot_source_llm_config

    captured: list[dict[str, object]] = []

    class _FakeOpenAI:
        def __init__(self, **kwargs: object) -> None:
            captured.append(kwargs)

    dummy_key = "unit-test-gateway-credential"
    monkeypatch.setattr(llm_client_mod, "AsyncOpenAI", _FakeOpenAI)
    llm_client_mod.create_async_openai_client(
        api_key=dummy_key,
        base_url="https://opencode.ai/inference/go/openai/v1",
        timeout=180,
        provider="opencode",
    )
    assert len(captured) == 1
    assert captured[0]["max_retries"] == 0
    assert "x-opencode-session" in captured[0]["default_headers"]

    # 构造源 SQLite 数据库写入加密 LLMConfig，验证 _snapshot_source_llm_config 可正确读取并解密
    src_db_path = tmp_path / "source.db"
    src_url = f"sqlite:///{src_db_path}"
    src_engine = create_db_engine(src_url)
    init_db(src_engine)
    try:
        src_factory = sessionmaker(bind=src_engine, autocommit=False, autoflush=False)
        with src_factory() as sdb:
            sdb.add(
                LLMConfig(
                    name="opencode go",
                    provider="opencode",
                    base_url="https://opencode.ai/inference/go/openai/v1",
                    api_key=dummy_key,
                    model="deepseek-v4.1-flash",
                    is_default=True,
                )
            )
            sdb.commit()

        snap = _snapshot_source_llm_config(
            Settings(database_url=src_url),
            llm_config_id=None,
        )
        assert snap is not None
        assert snap["provider"] == "opencode"
        assert snap["model"] == "deepseek-v4.1-flash"
        assert snap["api_key"] == dummy_key
    finally:
        src_engine.dispose()


