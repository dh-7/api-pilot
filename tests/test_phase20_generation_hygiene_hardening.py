"""Phase 20 专项测试：覆盖 Mealie 实测暴露的 6 项 AI 生成短板与潜伏缺陷回归。"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.engine.extraction.assertions import evaluate_assertions
from api_pilot.models import ApiEndpoint, Project, TestCase
from api_pilot.schemas.test_case import (
    AssertionRule,
    ExtractRule,
    LoadProfile,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.auth_posture import (
    classify_auth_posture,
    project_declares_security,
)
from api_pilot.services.ai_gen.prompts import (
    build_generation_messages,
    format_baseline_request_for_prompt,
    measure_schema_weight,
)
from api_pilot.services.ai_gen.sanitizer import (
    enforce_single_endpoint_case_budget,
    sanitize_ungrounded_error_assertions,
)
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.case_storage import prepare_cases_yaml_batch
from api_pilot.services.pytest_exporter import _HELPERS_PY
from api_pilot.services.response_probe import ProbeObservation
from api_pilot.specs.schema_utils import prune_schema_for_prompt


def _mk_spec(
    case_code: str,
    name: str,
    *,
    case_type: str = "positive",
    priority: str = "P1",
    phase: str = "main",
    method: str = "GET",
    path: str = "/api/items",
    headers: dict[str, Any] | None = None,
    assertions: list[AssertionRule] | None = None,
    extract: list[ExtractRule] | None = None,
    depends_on: list[str] | None = None,
    coverage_points: list[str] | None = None,
    load_profile: LoadProfile | None = None,
    repeat: int = 1,
    parameters: list[dict[str, Any]] | None = None,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="测试模块",
        name=name,
        case_type=case_type,  # type: ignore[arg-type]
        priority=priority,  # type: ignore[arg-type]
        phase=phase,  # type: ignore[arg-type]
        request=RequestSpec(
            method=method,
            path=path,
            headers=headers or {},
            repeat=repeat,
        ),
        extract=extract or [],
        depends_on=depends_on or [],
        coverage_points=coverage_points or [],
        load_profile=load_profile,
        parameters=parameters or [],
        assertions=assertions or [AssertionRule(type="status_code", target="", expected=200)],
    )


def _seed_project(db: Session, name: str = "p20_proj") -> Project:
    proj = Project(name=name)
    db.add(proj)
    db.commit()
    db.refresh(proj)
    return proj


# ---------------------------------------------------------------------------
# 1. 三态鉴权姿态 & project_declares_security（SQLite JSON 下标防误判）
# ---------------------------------------------------------------------------


def test_project_declares_security_and_three_state_posture(db_session: Session) -> None:
    proj = _seed_project(db_session, "auth_posture_proj")

    # 请求体内名为 security 的字段绝不能被误判为接口鉴权声明
    ep_body_sec = ApiEndpoint(
        project_id=proj.id,
        method="POST",
        path="/api/public/settings",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {"type": "object", "properties": {"security": {"type": "string"}}},
            }
        },
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    # 废弃接口即使声明 security 也不应触发项目级安全声明
    ep_deprecated = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/old/secret",
        is_deprecated=True,
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    db_session.add_all([ep_body_sec, ep_deprecated])
    db_session.commit()

    assert project_declares_security(db_session, proj.id) is False
    assert classify_auth_posture(ep_body_sec, project_declares_security=False) == "unknown"

    # 新增一个活跃受保护接口后，项目级探测返回 True，无信号接口判为 public
    ep_protected = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/private/orders",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    ep_401 = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/private/401",
        request_schema={},
        response_schema={"status_code": "200", "error_codes": ["401"]},
    )
    ep_hdr = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/private/hdr",
        request_schema={"header_params": {"X-API-Key": {"required": True, "schema": {}}}},
        response_schema={"status_code": "200"},
    )
    db_session.add_all([ep_protected, ep_401, ep_hdr])
    db_session.commit()

    assert project_declares_security(db_session, proj.id) is True
    assert classify_auth_posture(ep_body_sec, project_declares_security=True) == "public"
    assert classify_auth_posture(ep_protected, project_declares_security=True) == "protected"
    assert classify_auth_posture(ep_401, project_declares_security=True) == "protected"
    assert classify_auth_posture(ep_hdr, project_declares_security=True) == "protected"


# ---------------------------------------------------------------------------
# 2. H9 公开接口鉴权改写
# ---------------------------------------------------------------------------


def test_h9_rewrites_public_endpoint_auth_assertions_only_when_public() -> None:
    ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/app/about/startup-info",
        request_schema={},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    missing_case = _mk_spec(
        "TC_PUB_001",
        "获取启动信息-未携带认证凭据",
        case_type="security",
        coverage_points=["security:missing_auth"],
        assertions=[
            AssertionRule(type="status_code", expected=[401, 403]),
            AssertionRule(type="jsonpath_eq", target="$.detail", expected="Unauthorized"),
            AssertionRule(type="body_not_contains", expected="Traceback"),
        ],
    )
    bad_token_case = _mk_spec(
        "TC_PUB_002",
        "获取启动信息-无效Token访问",
        case_type="security",
        coverage_points=["security:invalid_token"],
        headers={"Authorization": "Bearer bad.token"},
        assertions=[
            AssertionRule(type="status_code", expected=401),
            AssertionRule(type="jsonpath_ne", target="$.items", expected=[]),
            AssertionRule(type="body_not_contains", expected="Traceback"),
        ],
    )
    idor_case = _mk_spec(
        "TC_PUB_003",
        "获取启动信息-跨账号越权访问",
        case_type="security",
        assertions=[AssertionRule(type="status_code", expected=403)],
    )
    ddt_case = _mk_spec(
        "TC_PUB_DDT",
        "未携带认证凭据矩阵",
        case_type="security",
        parameters=[{"expected_status": [401, 403]}],
        assertions=[AssertionRule(type="status_code", expected=401)],
    )

    cleaned, warns = apply_pre_grounding_hygiene(
        [missing_case, bad_token_case, idor_case, ddt_case],
        ep,
        mode="single",
        auth_posture="public",
        inject_header="Authorization",
    )
    c_missing, c_bad, c_idor, c_ddt = cleaned
    assert [a.type for a in c_missing.assertions] == ["status_code", "body_not_contains"]
    assert c_missing.assertions[0].expected == 200
    assert c_missing.request.headers.get("Authorization") == ""
    assert "security:missing_auth" not in c_missing.coverage_points

    assert [a.type for a in c_bad.assertions] == ["status_code", "body_not_contains"]
    assert c_bad.assertions[0].expected == [200, 401, 403]
    assert "security:invalid_token" not in c_bad.coverage_points

    assert c_idor.assertions[0].expected == 403
    assert c_ddt.assertions[0].expected == 401
    assert sum(1 for w in warns if w.rule == "H9_public_endpoint_auth" and w.auto_fixed) == 2

    # protected 与 unknown 姿态绝不改写
    for posture in ("protected", "unknown"):
        unchanged, p_warns = apply_pre_grounding_hygiene(
            [missing_case],
            ep,
            mode="single",
            auth_posture=posture,  # type: ignore[arg-type]
        )
        assert unchanged[0].assertions[0].expected == [401, 403]
        assert p_warns == []


# ---------------------------------------------------------------------------
# 3. H7 单接口 setup 降级 + 局部 depends_on + 顺序调整
# ---------------------------------------------------------------------------


def test_h7_demotes_single_setup_and_wires_local_depends_on() -> None:
    consumer = _mk_spec(
        "TC_CONS_001",
        "查询通知器-使用提取ID",
        path="/api/notifiers/{{notif_id}}",
    )
    producer = _mk_spec(
        "TC_PROD_001",
        "前置准备-创建通知器",
        phase="setup",
        method="POST",
        path="/api/notifiers",
        extract=[ExtractRule(var_name="notif_id", jsonpath="$.id")],
    )
    anon_producer = _mk_spec(
        "",
        "匿名准备-创建记录",
        phase="setup",
        method="POST",
        path="/api/notifiers",
        extract=[ExtractRule(var_name="tmp_id", jsonpath="$.id")],
    )
    teardown = _mk_spec(
        "TC_CLEAN_001",
        "清理测试记录",
        phase="teardown",
        method="DELETE",
        path="/api/notifiers/1",
    )

    cleaned, warns = apply_pre_grounding_hygiene(
        [consumer, producer, anon_producer, teardown],
        None,
        mode="single",
    )
    assert all(s.phase != "setup" for s in cleaned)
    codes = [s.case_code for s in cleaned]
    assert codes.index("TC_PROD_001") < codes.index("TC_CONS_001")
    updated_consumer = next(s for s in cleaned if s.case_code == "TC_CONS_001")
    assert "TC_PROD_001" in updated_consumer.depends_on
    assert next(s for s in cleaned if s.case_code == "TC_CLEAN_001").phase == "teardown"
    assert any(
        w.rule == "H7_single_setup_demoted"
        and not w.auto_fixed
        and w.case_name == "匿名准备-创建记录"
        for w in warns
    )

    # flow 模式保持原样
    flow_out, flow_warns = apply_pre_grounding_hygiene([producer, consumer], None, mode="flow")
    assert flow_out[0].phase == "setup"
    assert flow_warns == []


# ---------------------------------------------------------------------------
# 4. 批内 depends_on 随撞码重命名同步
# ---------------------------------------------------------------------------


def test_prepare_cases_yaml_batch_remaps_internal_depends_on(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj = _seed_project(db_session, "remap_proj")
    existing = TestCase(
        project_id=proj.id,
        case_code="TC_X_001",
        name="旧用例",
        case_type="positive",
        request_data={"method": "GET", "path": "/old"},
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(existing)
    db_session.commit()

    new_prod = TestCase(
        project_id=proj.id,
        case_code="TC_X_001",
        name="新批次生产者",
        case_type="positive",
        request_data={"method": "POST", "path": "/new"},
        extract_rules=[{"var_name": "rid", "jsonpath": "$.id"}],
        assertions=[{"type": "status_code", "target": "", "expected": 201}],
    )
    new_cons = TestCase(
        project_id=proj.id,
        case_code="TC_X_002",
        name="新批次消费者",
        case_type="positive",
        depends_on=["TC_X_001", "TC_EXTERNAL"],
        request_data={"method": "GET", "path": "/new/{{rid}}"},
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    paths, pending = prepare_cases_yaml_batch(
        db_session,
        [new_prod, new_cons],
        cases_dir=tmp_path,
        write_yaml_mirror=True,
    )
    assert new_prod.case_code == "TC_X_001_2"
    assert new_cons.depends_on == ["TC_X_001_2", "TC_EXTERNAL"]
    assert len(paths) == 2
    cons_yaml = next(content for p, content, _old in pending if "TC_X_002" in p.name)
    parsed_yaml = yaml.safe_load(cons_yaml)
    assert parsed_yaml["depends_on"] == ["TC_X_001_2", "TC_EXTERNAL"]


# ---------------------------------------------------------------------------
# 5. H8 性能断言缺少 load_profile 补齐/剥离
# ---------------------------------------------------------------------------


def test_h8_attaches_or_strips_load_assertions() -> None:
    ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/items",
        response_schema={"status_code": "200"},
    )
    perf_read = _mk_spec(
        "TC_PERF_GET",
        "性能测试-读",
        case_type="performance",
        method="GET",
        assertions=[AssertionRule(type="p95_latency_lt", expected=500)],
    )
    perf_write = _mk_spec(
        "TC_PERF_POST",
        "性能测试-写",
        case_type="performance",
        method="POST",
        assertions=[AssertionRule(type="error_rate_lt", expected=0.05)],
    )
    pos_with_p95 = _mk_spec(
        "TC_POS_P95",
        "正向接口带压测断言",
        case_type="positive",
        assertions=[AssertionRule(type="p95_latency_lt", expected=500)],
    )
    perf_repeat = _mk_spec(
        "TC_PERF_REP",
        "重放冲突用例",
        case_type="performance",
        repeat=2,
        assertions=[
            AssertionRule(type="status_code", expected=200),
            AssertionRule(type="rps_gt", expected=1),
        ],
    )

    cleaned, warns = apply_pre_grounding_hygiene(
        [perf_read, perf_write, pos_with_p95, perf_repeat],
        ep,
        mode="single",
    )
    assert cleaned[0].load_profile is not None
    assert cleaned[0].load_profile.concurrency == 5
    assert cleaned[1].load_profile is not None
    assert cleaned[1].load_profile.concurrency == 3
    assert [a.type for a in cleaned[2].assertions] == ["status_code"]
    assert cleaned[2].assertions[0].expected == 200
    assert [a.type for a in cleaned[3].assertions] == ["status_code"]
    assert sum(1 for w in warns if w.rule == "H8_load_assertion_guard" and w.auto_fixed) == 4

    # 显式传入首选 load_profile 时优先使用
    custom_lp = LoadProfile(concurrency=8, total_requests=40, timeout_seconds=20.0)
    with_custom, _w = apply_pre_grounding_hygiene([perf_read], ep, load_profile=custom_lp)
    assert with_custom[0].load_profile == custom_lp


# ---------------------------------------------------------------------------
# 6. #4 错误体接地清洗增强 & 包裹结构潜伏缺陷回归 & H4
# ---------------------------------------------------------------------------


def test_error_assertion_sanitizer_and_h4_support_wrapped_schema() -> None:
    ep_wrapped = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/items",
        request_schema={},
        response_schema={
            "status_code": "200",
            "responses": {
                "200": {
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "properties": {
                            "items": {"type": "array"},
                            "detail": {"type": "string"},
                        },
                    },
                }
            },
            "error_responses": {
                "401": {
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "properties": {"detail": {"type": "string"}},
                    },
                },
                "422": {
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "properties": {"detail": {"type": "array"}},
                    },
                },
            },
        },
    )

    spec_401 = _mk_spec(
        "TC_E_401",
        "未授权响应校验",
        case_type="security",
        assertions=[
            AssertionRule(type="status_code", expected=401),
            AssertionRule(type="jsonpath_ne", target="$.items", expected=[]),
            AssertionRule(type="jsonpath_exists", target="$.items", expected=False),
            AssertionRule(type="jsonpath_exists", target="$.detail", expected=True),
        ],
    )
    spec_mixed = _mk_spec(
        "TC_E_MIX",
        "混合状态码校验",
        case_type="negative",
        assertions=[
            AssertionRule(type="status_code", expected=[200, 422]),
            AssertionRule(type="jsonpath_exists", target="$.items", expected=True),
            AssertionRule(type="jsonpath_exists", target="$.detail", expected=True),
        ],
    )
    warnings_out: list[dict[str, Any]] = []
    cleaned = sanitize_ungrounded_error_assertions(
        [spec_401, spec_mixed], ep_wrapped, warnings_out=warnings_out
    )
    assert [(a.type, a.target, a.expected) for a in cleaned[0].assertions] == [
        ("status_code", "", 401),
        ("jsonpath_exists", "$.items", False),
        ("jsonpath_exists", "$.detail", True),
    ]
    assert [(a.type, a.target) for a in cleaned[1].assertions] == [
        ("status_code", ""),
        ("jsonpath_exists", "$.detail"),
    ]
    assert len(warnings_out) == 2

    # H4 弱断言告警必须对包裹结构生效
    weak_422 = _mk_spec(
        "TC_WEAK_422",
        "仅校验422状态码",
        case_type="negative",
        assertions=[AssertionRule(type="status_code", expected=422)],
    )
    _h_out, h_warns = apply_case_hygiene([weak_422], ep_wrapped)
    assert any(w.rule == "H4_weak_negative_assertion" for w in h_warns)


# ---------------------------------------------------------------------------
# 7. jsonpath_in 断言语义、校验器与导出包语法门禁
# ---------------------------------------------------------------------------


def test_jsonpath_in_assertion_validation_evaluation_and_export() -> None:
    with pytest.raises(ValidationError):
        AssertionRule(type="jsonpath_in", target="$.active", expected=[])
    with pytest.raises(ValidationError):
        AssertionRule(type="jsonpath_in", target="$.active", expected="true")

    ok_res = evaluate_assertions(
        [{"type": "jsonpath_in", "target": "$.active", "expected": [True, False]}],
        status_code=200,
        response_json={"active": True},
        duration_ms=10,
    )
    assert ok_res[0]["passed"] is True

    # 严格区分 bool 与 int（1 不得命中 [True]）
    bool_int_res = evaluate_assertions(
        [{"type": "jsonpath_in", "target": "$.flag", "expected": [True]}],
        status_code=200,
        response_json={"flag": 1},
        duration_ms=10,
    )
    assert bool_int_res[0]["passed"] is False

    bad_exp_res = evaluate_assertions(
        [{"type": "jsonpath_in", "target": "$.active", "expected": "not-list"}],
        status_code=200,
        response_json={"active": True},
        duration_ms=10,
    )
    assert bad_exp_res[0]["passed"] is False
    assert "non-empty list" in str(bad_exp_res[0]["error"])

    assert 'a_type == "jsonpath_in"' in _HELPERS_PY
    ast.parse(_HELPERS_PY)


# ---------------------------------------------------------------------------
# 8. H10 jsonpath_eq 候选列表改写
# ---------------------------------------------------------------------------


def test_h10_converts_scalar_candidate_lists_to_jsonpath_in() -> None:
    ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/items",
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "enabled": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    )
    obs = ProbeObservation(
        endpoint_id=1,
        method="GET",
        path="/api/items",
        status="ok",
        status_code=200,
        skeleton={"$.state": "string"},
    )
    spec = _mk_spec(
        "TC_H10",
        "候选列表检查",
        assertions=[
            AssertionRule(type="status_code", expected=200),
            AssertionRule(type="jsonpath_eq", target="$.enabled", expected=[True, False, True]),
            AssertionRule(type="jsonpath_eq", target="$.state", expected=["open", "closed"]),
            AssertionRule(type="jsonpath_eq", target="$.unknown_bool", expected=[True, False]),
            AssertionRule(type="jsonpath_eq", target="$.tags", expected=["a", "b"]),
            AssertionRule(type="jsonpath_ne", target="$.state", expected=["err", "dead"]),
        ],
    )
    cleaned, warns = apply_pre_grounding_hygiene([spec], ep, observation=obs)
    assert [(a.type, a.target, a.expected) for a in cleaned[0].assertions] == [
        ("status_code", "", 200),
        ("jsonpath_in", "$.enabled", [True, False]),
        ("jsonpath_in", "$.state", ["open", "closed"]),
        ("jsonpath_in", "$.unknown_bool", [True, False]),
        ("jsonpath_eq", "$.tags", ["a", "b"]),
        ("jsonpath_ne", "$.state", ["err", "dead"]),
    ]
    assert sum(1 for w in warns if w.rule == "H10_eq_candidate_list" and w.auto_fixed) == 3
    assert sum(1 for w in warns if w.rule == "H10_eq_candidate_list" and not w.auto_fixed) == 2


# ---------------------------------------------------------------------------
# 9. #6 巨型 Schema 智能压缩与合法基线
# ---------------------------------------------------------------------------


def _build_giant_endpoint(project_id: int = 1) -> ApiEndpoint:
    repeated_sub = {
        "type": "object",
        "description": "重复的深层菜谱食材定义" * 10,
        "properties": {
            f"sub_{i}": {"type": "string", "description": "详细字段说明" * 8}
            for i in range(12)
        },
    }
    props: dict[str, Any] = {
        "id": {"type": "string", "readOnly": True},
        "name": {"type": "string", "description": "菜谱名称"},
    }
    for i in range(25):
        props[f"block_{i}"] = json.loads(json.dumps(repeated_sub))
    return ApiEndpoint(
        project_id=project_id,
        method="PUT",
        path="/api/recipes/{slug}",
        summary="更新菜谱",
        request_schema={
            "path_params": {"slug": {"required": True, "schema": {"type": "string"}}},
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["name"],
                    "properties": props,
                },
            },
        },
        response_schema={
            "status_code": "200",
            "schema": {"type": "object", "properties": props},
            "error_codes": ["422"],
            "error_responses": {
                "422": {
                    "content_type": "application/json",
                    "schema": {"type": "object", "properties": {"detail": {"type": "array"}}},
                }
            },
        },
    )


def test_giant_schema_compression_and_valid_baseline() -> None:
    giant_ep = _build_giant_endpoint()
    assert measure_schema_weight(giant_ep) > 24000

    msgs = build_generation_messages(
        giant_ep,
        ["positive", "negative"],
        coverage_level="exhaustive",
        max_cases=12,
        giant_schema_mode=True,
    )
    user_text = msgs[1]["content"]
    assert len(user_text) < 30000
    assert "$sameAs" in user_text
    assert 'indicates an identical sub-schema defined at <path>' in user_text
    assert '"name"' in user_text
    assert "within 12 cases" in user_text

    # 巨型基线必须永远为合法 JSON（不出现截断半截文本）
    huge_baseline = {
        "method": "PUT",
        "path": "/api/recipes/demo",
        "body_kind": "json",
        "body_payload": {f"k{i}": "v" * 200 for i in range(25)},
    }
    baseline_text = format_baseline_request_for_prompt(huge_baseline)
    assert baseline_text is not None
    assert "...(truncated)" not in baseline_text
    assert isinstance(json.loads(baseline_text), dict)

    # 默认参数 prune_schema_for_prompt 不开启折叠
    small_schema = {
        "type": "object",
        "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
    }
    assert prune_schema_for_prompt(small_schema) == small_schema
    small_baseline = {"method": "GET", "path": "/api/ping", "query": {"q": "ok"}}
    assert format_baseline_request_for_prompt(small_baseline) == json.dumps(
        small_baseline, ensure_ascii=False, indent=2
    )


# ---------------------------------------------------------------------------
# 10. 单接口预算裁剪生产者闭包
# ---------------------------------------------------------------------------


def test_single_endpoint_budget_preserves_producer_closure() -> None:
    prod = _mk_spec(
        "TC_P",
        "创建资源",
        case_type="negative",
        priority="P3",
        extract=[ExtractRule(var_name="item_id", jsonpath="$.id")],
    )
    cons = _mk_spec(
        "TC_C",
        "查询创建资源",
        case_type="positive",
        priority="P0",
        path="/api/items/{{item_id}}",
        depends_on=["TC_P"],
    )
    other = _mk_spec("TC_O", "其他高优用例", case_type="security", priority="P0")

    kept = enforce_single_endpoint_case_budget(
        [prod, cons, other],
        ["positive", "security"],
        budget=2,
    )
    kept_codes = [s.case_code for s in kept]
    assert len(kept_codes) == 2
    assert "TC_P" in kept_codes and "TC_C" in kept_codes

    # 无依赖场景维持原策略保底语义
    a = _mk_spec("A", "正例", case_type="positive", priority="P0")
    b = _mk_spec("B", "负例", case_type="negative", priority="P1")
    c = _mk_spec("C", "安全", case_type="security", priority="P0")
    no_dep = enforce_single_endpoint_case_budget([a, b, c], ["positive", "security"], budget=2)
    assert [s.case_code for s in no_dep] == ["A", "C"]


# ---------------------------------------------------------------------------
# 11. 端到端 Mock 生成验证（公开接口 + 巨型 Schema 隐式预算）
# ---------------------------------------------------------------------------


async def test_e2e_mock_generation_public_and_giant_schema(db_session: Session) -> None:
    proj = _seed_project(db_session, "e2e_p20")
    ep_sec = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/secret",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    ep_pub = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/app/about/startup-info",
        request_schema={},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    ep_giant = _build_giant_endpoint(project_id=proj.id)
    db_session.add_all([ep_sec, ep_pub, ep_giant])
    db_session.commit()
    db_session.refresh(ep_pub)
    db_session.refresh(ep_giant)

    settings = Settings(llm_mode="mock", ai_giant_schema_chars=24000, ai_giant_schema_max_cases=3)
    client = LLMClient(settings=settings)

    pub_res = await generate_test_cases_for_endpoint(
        db_session,
        ep_pub,
        strategies=["positive", "security"],
        coverage_level="standard",
        save=False,
        llm_client=client,
        settings=settings,
    )
    for spec in pub_res.specs:
        if spec.case_type == "security":
            st = [r.expected for r in spec.assertions if r.type == "status_code"]
            assert st not in ([401], [403], [[401, 403]])

    giant_res = await generate_test_cases_for_endpoint(
        db_session,
        ep_giant,
        strategies=["positive", "boundary", "negative", "security", "performance", "idempotency"],
        coverage_level="exhaustive",
        max_cases=None,
        use_ddt_matrix=False,
        save=False,
        llm_client=client,
        settings=settings,
    )
    assert any(w.get("rule") == "G1_giant_schema_compaction" for w in giant_res.quality_warnings)
    # 确定性补充用例（performance/idempotency）允许附加，LLM 产出受隐式上限 3 约束
    assert len(giant_res.specs) <= 6
