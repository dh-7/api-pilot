"""Phase 19 专项测试：Prompt Schema 裁剪器、巨石文件 Facade 拆包与死代码清零。"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import api_pilot.core.security as sec_mod
import api_pilot.engine.extractor as ext_mod
import api_pilot.services.ai_generator as ai_gen_mod
import api_pilot.services.case_storage as case_storage_mod
import api_pilot.services.runner_service as runner_mod
from api_pilot.specs.schema_utils import prune_schema_for_prompt, serialize_bounded_json


def test_t19_1_large_dto_pruner_preserves_required_and_never_mutates() -> None:
    props: dict[str, object] = {}
    for i in range(120):
        props[f"optional_field_{i:03d}"] = {
            "type": "string",
            "description": "超长说明" * 60,
            "examples": ["ex1", "ex2"],
            "x-internal-meta": "drop-me",
        }
    props["order_id"] = {"type": "string", "minLength": 4}
    props["amount"] = {"type": "number", "minimum": 0.01, "maximum": 99999}
    props["channel"] = {"type": "string", "enum": ["web", "app"]}
    props["deep"] = {
        "type": "object",
        "properties": {
            "l2": {
                "type": "object",
                "properties": {
                    "l3": {
                        "type": "object",
                        "properties": {
                            "l4": {
                                "type": "object",
                                "properties": {
                                    "l5": {
                                        "type": "object",
                                        "properties": {"l6": {"type": "string"}},
                                    }
                                },
                            }
                        },
                    }
                },
            }
        },
    }
    raw_schema = {
        "type": "object",
        "required": ["order_id"],
        "properties": props,
    }
    snapshot = copy.deepcopy(raw_schema)

    pruned = prune_schema_for_prompt(raw_schema, max_depth=5, max_properties=20, max_chars=6000)
    rendered = json.dumps(pruned, ensure_ascii=False)
    assert len(rendered) <= 6000
    parsed = json.loads(rendered)
    assert parsed["__pruned_optional_fields__"] > 0
    assert "order_id" in parsed["properties"]
    assert "x-internal-meta" not in rendered
    # 绝对不变量：原始 Schema 不得被篡改
    assert raw_schema == snapshot


def test_t19_1_serialize_bounded_json_always_valid_json() -> None:
    huge = {"items": [{"idx": i, "text": "x" * 200} for i in range(200)]}
    out = serialize_bounded_json(huge, max_chars=2000)
    assert len(out) <= 2000
    decoded = json.loads(out)
    assert isinstance(decoded, dict)


def test_t19_2_backend_facade_line_limits_and_exports() -> None:
    targets = {
        "src/api_pilot/core/security.py": 350,
        "src/api_pilot/engine/extractor.py": 450,
        "src/api_pilot/services/ai_generator.py": 550,
        "src/api_pilot/services/runner_service.py": 650,
    }
    for rel, limit in targets.items():
        line_count = len(Path(rel).read_text(encoding="utf-8").splitlines())
        assert line_count < limit, f"{rel} has {line_count} lines (limit < {limit})"

    assert hasattr(sec_mod, "resolve_and_pin_host_ips")
    assert hasattr(sec_mod, "redact_sensitive_payload")
    assert hasattr(sec_mod, "safe_load_yaml_bounded")
    assert hasattr(ext_mod, "render_template")
    assert hasattr(ext_mod, "evaluate_assertions")
    assert hasattr(ext_mod, "extract_variables")
    assert hasattr(ai_gen_mod, "generate_test_cases_for_endpoint")
    assert hasattr(ai_gen_mod, "generate_flow_for_endpoints")
    assert hasattr(runner_mod, "create_and_schedule_suite_run_async")
    assert hasattr(runner_mod, "build_run_execution_context")


def test_t19_3_dead_code_removed() -> None:
    assert not hasattr(sec_mod, "SlidingWindowRateLimiter")
    assert not hasattr(sec_mod, "rate_limiter")
    assert not hasattr(case_storage_mod, "hydrate_case_from_yaml")


def test_eval_prompt_auto_auth_context_and_profile_isolation() -> None:
    """验证环境自动鉴权透传给 Prompt 且命名槽位 export_var 不污染 available_vars。"""
    from api_pilot.models import Environment
    from api_pilot.services.ai_gen.prompts import (
        _SYSTEM_PROMPT,
        build_flow_generation_messages,
        format_environment_context,
    )

    secret_val = "-".join(["secret", "value", "never", "leak"])
    env = Environment(
        id=1,
        project_id=1,
        name="staging",
        base_url="http://127.0.0.1:8001",
        global_vars={"tenant": "acme"},
        secret_vars={"svc_cred": secret_val},
        auth_config={
            "type": "http_login",
            "inject_header": "X-Auth-Token",
            "export_var": "default_tok",
        },
        auth_profiles={
            "admin": {
                "type": "http_login",
                "inject_header": "Authorization",
                "export_var": "admin_only_tok",
            },
            "buyer": {
                "type": "http_login",
                "inject_header": "Authorization",
                "export_var": "buyer_only_tok",
            },
        },
    )
    ctx_text, env_vars = format_environment_context(env)
    assert ctx_text is not None
    assert "auto_auth=enabled" in ctx_text
    assert "inject_header=X-Auth-Token" in ctx_text
    assert "export_var=default_tok" in ctx_text
    assert "auth_profiles=[admin, buyer]" in ctx_text
    assert "default_tok" in env_vars
    # 命名槽位 write_shared_context=False，绝不能写入 available_vars
    assert "admin_only_tok" not in env_vars
    assert "buyer_only_tok" not in env_vars
    assert secret_val not in ctx_text
    assert "Anti-vacuous assertion" in _SYSTEM_PROMPT
    assert "auto_auth=enabled" in _SYSTEM_PROMPT

    flow_msgs = build_flow_generation_messages([], env_context_text=ctx_text)
    assert "auto_auth=enabled" in flow_msgs[1]["content"]


def test_point_planner_strict_positive_non_negative_and_strategy_filter() -> None:
    """验证路径/正数约束移除 2xx 空断言、non-negative 不误收紧，且策略过滤生效。"""
    from api_pilot.models import ApiEndpoint
    from api_pilot.services import coverage_planner
    from api_pilot.services.coverage.point_planner import (
        filter_coverage_points_by_strategies,
        plan_endpoint_coverage,
    )

    assert (
        coverage_planner.filter_coverage_points_by_strategies
        is filter_coverage_points_by_strategies
    )

    ep = ApiEndpoint(
        id=1,
        project_id=1,
        method="POST",
        path="/items/{item_id}",
        summary="创建条目",
        description="Create item with positive hours value.",
        request_schema={
            "path_params": {"item_id": {"required": True, "schema": {"type": "integer"}}},
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["hours"],
                    "properties": {
                        "hours": {"type": "number"},
                        "discount": {
                            "type": "number",
                            "description": "non-negative discount amount (>= 0)",
                        },
                    },
                },
            },
        },
        response_schema={"status_code": "201", "error_codes": ["422"]},
    )
    points = plan_endpoint_coverage(ep)
    by_key = {p.key: p for p in points}

    assert by_key["boundary:non_positive:path.item_id"].expected_statuses == [400, 404, 422]
    assert by_key["boundary:non_positive:body.hours"].expected_statuses == [422]
    assert by_key["boundary:non_positive:body.hours"].source == "contract"
    assert 201 in by_key["boundary:non_positive:body.discount"].expected_statuses

    filtered = filter_coverage_points_by_strategies(
        points, ["positive", "boundary", "negative", "security"]
    )
    categories = {p.category for p in filtered}
    assert "performance" not in categories
    assert "idempotency" not in categories
    assert {"positive", "boundary", "security"} <= categories


def test_single_endpoint_baseline_strips_placeholder_header_when_auto_auth(
    tmp_path: Path,
) -> None:
    """验证环境启用 auth_config 时，基线请求不再泄露虚拟 {{auth_token}} 头。"""
    import asyncio

    from sqlalchemy.orm import sessionmaker

    from api_pilot.core.config import Settings
    from api_pilot.core.db import create_db_engine, init_db
    from api_pilot.core.llm_client import LLMClient, LLMCompletionResult, ResolvedLLMConfig
    from api_pilot.models import ApiEndpoint, Environment, Project
    from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint

    captured_prompts: list[str] = []

    class _SpyClient(LLMClient):
        async def chat_completion(self, db, messages, **kwargs):  # type: ignore[override]
            captured_prompts.append(messages[-1]["content"])
            return LLMCompletionResult(
                content=json.dumps(
                    {
                        "cases": [
                            {
                                "case_code": "TC_DEMO_001",
                                "module": "示例",
                                "name": "正向请求",
                                "case_type": "positive",
                                "priority": "P1",
                                "preconditions": ["已配置自动鉴权"],
                                "steps": ["1. 发送请求"],
                                "expected_result": "返回 200",
                                "request": {"method": "GET", "path": "/items"},
                                "extract": [],
                                "assertions": [
                                    {"type": "status_code", "target": "", "expected": 200}
                                ],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                config=ResolvedLLMConfig(
                    config_id=None,
                    name="spy",
                    provider="spy",
                    base_url="http://127.0.0.1:9999",
                    api_key="",
                    model="spy",
                    timeout_seconds=30,
                    source="env_fallback",
                ),
                mode="mock",
            )

    db_file = tmp_path / "spy.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    try:
        with factory() as db:
            proj = Project(name="SpyProj")
            db.add(proj)
            db.flush()
            env = Environment(
                project_id=proj.id,
                name="env",
                base_url="http://127.0.0.1:9999",
                auth_config={
                    "type": "http_login",
                    "inject_header": "Authorization",
                    "export_var": "svc_token",
                },
            )
            ep = ApiEndpoint(
                project_id=proj.id,
                method="GET",
                path="/items",
                summary="列表",
                request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
                response_schema={"status_code": "200", "error_codes": ["422"]},
            )
            db.add_all([env, ep])
            db.commit()
            db.refresh(env)
            db.refresh(ep)

            asyncio.run(
                generate_test_cases_for_endpoint(
                    db,
                    ep,
                    strategies=["positive", "negative"],
                    env_id=env.id,
                    probe=False,
                    save=False,
                    llm_client=_SpyClient(settings=Settings(llm_mode="mock")),
                )
            )
        assert captured_prompts
        prompt = captured_prompts[0]
        assert "{{auth_token}}" not in prompt
        assert "auto_auth=enabled" in prompt
        assert "performance:load" not in prompt
        assert "idempotency:replay" not in prompt
    finally:
        engine.dispose()


def test_ai_diagnoser_includes_auth_profile_and_real_bug_boundary(tmp_path: Path) -> None:
    """验证诊断上下文携带 auth_profile 与脱敏环境角色，绝不泄露密钥且含越权归因准则。"""
    from sqlalchemy.orm import sessionmaker

    from api_pilot.core.db import create_db_engine, init_db
    from api_pilot.models import CaseResult, Environment, Project, TestCase, TestRun, TestSuite
    from api_pilot.services.ai_diagnoser import (
        _DIAGNOSIS_SYSTEM_PROMPT,
        build_diagnosis_context,
        build_diagnosis_messages,
    )

    secret_val = "-".join(["diag", "secret", "99"])
    db_file = tmp_path / "diag.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    try:
        with factory() as db:
            proj = Project(name="DiagAuth")
            db.add(proj)
            db.flush()
            env = Environment(
                project_id=proj.id,
                name="rbac-env",
                base_url="http://127.0.0.1:8001",
                secret_vars={"admin_cred": secret_val},
                auth_config={
                    "type": "http_login",
                    "inject_header": "Authorization",
                    "export_var": "member_token",
                },
                auth_profiles={"admin": {"type": "http_login"}, "member_b": {"type": "http_login"}},
            )
            tc = TestCase(
                project_id=proj.id,
                name="低权限越权删除",
                case_type="security",
                auth_profile="member_b",
                request_data={"method": "DELETE", "path": "/audit/1"},
                assertions=[{"type": "status_code", "target": "", "expected": 403}],
            )
            db.add_all([env, tc])
            db.flush()
            suite = TestSuite(project_id=proj.id, name="S", case_ids=[tc.id])
            db.add(suite)
            db.flush()
            run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, failed=1)
            db.add(run)
            db.flush()
            cr = CaseResult(
                run_id=run.id,
                case_id=tc.id,
                case_name=tc.name,
                status="failed",
                duration_ms=10,
                actual_request={"method": "DELETE", "path": "/audit/1"},
                actual_response={"status_code": 200, "json": {"code": 0}},
                assertion_results=[
                    {"type": "status_code", "expected": 403, "actual": 200, "passed": False}
                ],
                error_msg="Expected 403 got 200",
            )
            db.add(cr)
            db.commit()

            ctx = build_diagnosis_context(db, cr)
            assert ctx.auth_profile == "member_b"
            assert ctx.env_auth_summary is not None
            assert "auth_profiles=[admin, member_b]" in ctx.env_auth_summary
            assert secret_val not in ctx.env_auth_summary

            msgs = build_diagnosis_messages(ctx)
            user_prompt = msgs[1]["content"]
            assert "- Auth Profile: member_b" in user_prompt
            assert "auth_profiles=[admin, member_b]" in user_prompt
            assert secret_val not in user_prompt
            assert "批量赋值" in _DIAGNOSIS_SYSTEM_PROMPT
            assert '必须归类为 "real_bug"' in _DIAGNOSIS_SYSTEM_PROMPT
    finally:
        engine.dispose()


def test_eval_aggregate_status_never_masks_skipped_as_passed() -> None:
    """验证未配置 skip_if 的 skipped 用例不会被误判为 passed，显式 skip_if 则不算 unexecutable。"""
    from api_pilot.services.llm_eval_service import _aggregate_case_results_status

    status_no_skip, _cr, unexec_no_skip = _aggregate_case_results_status(
        [({"status": "skipped", "error_msg": "Skipped due to setup failure"}, None)],
        has_skip_if=False,
    )
    assert status_no_skip == "skipped"
    assert unexec_no_skip is True

    status_with_skip, _cr2, unexec_with_skip = _aggregate_case_results_status(
        [({"status": "skipped", "error_msg": "skip_if matched"}, None)],
        has_skip_if=True,
    )
    assert status_with_skip == "skipped"
    assert unexec_with_skip is False

    status_ok, _cr3, unexec_ok = _aggregate_case_results_status(
        [({"status": "passed"}, None)],
        has_skip_if=False,
    )
    assert status_ok == "passed"
    assert unexec_ok is False


def test_point_planner_state_transition_enum_dedup_and_mass_assignment_statuses() -> None:
    """验证状态机覆盖点生成、枚举字段去重及 mass_assignment 补齐 401/409 状态码。"""
    from api_pilot.models import ApiEndpoint
    from api_pilot.services.coverage.point_planner import plan_endpoint_coverage

    ep_state = ApiEndpoint(
        project_id=1,
        method="POST",
        path="/orders/{order_id}/cancel",
        summary="取消订单",
        description="Cancel an order; closed tickets cannot reopen.",
        request_schema={
            "path_params": {"order_id": {"required": True, "schema": {"type": "integer"}}},
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["target_status"],
                    "properties": {
                        "target_status": {"type": "string", "enum": ["open", "closed"]},
                    },
                },
            },
        },
        response_schema={"status_code": "200", "error_codes": ["422"]},
    )
    pts_state = {p.key: p for p in plan_endpoint_coverage(ep_state, sibling_methods=["POST"])}
    assert "negative:invalid_state_transition" in pts_state
    st_pt = pts_state["negative:invalid_state_transition"]
    assert st_pt.source == "contract"
    assert st_pt.expected_statuses == [400, 409, 422]
    assert "boundary:string_len:body.target_status" not in pts_state
    assert "param:enum:body.target_status" in pts_state
    mass_pt = pts_state["security:mass_assignment"]
    assert 401 in mass_pt.expected_statuses
    assert 409 in mass_pt.expected_statuses

    ep_plain = ApiEndpoint(
        project_id=1,
        method="POST",
        path="/notes",
        summary="新建便签",
        description="Create a plain text note.",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["title"],
                    "properties": {"title": {"type": "string"}},
                },
            }
        },
        response_schema={"status_code": "201", "error_codes": ["422"]},
    )
    pts_plain = {p.key for p in plan_endpoint_coverage(ep_plain, sibling_methods=["POST"])}
    assert "negative:invalid_state_transition" not in pts_plain
    assert "boundary:string_len:body.title" in pts_plain


def test_eval_order_defers_independent_delete_after_defect_probes() -> None:
    """验证评测编排将无下游依赖的正向 DELETE/teardown 后置到缺陷探测之后。"""
    from api_pilot.models import TestCase
    from api_pilot.services.llm_eval_service import _order_eval_cases

    c_create = TestCase(
        id=1, project_id=1, case_code="F_CREATE", name="创建", case_type="positive",
        request_data={"method": "POST", "path": "/items"},
        extract_rules=[{"var_name": "item_id", "jsonpath": "$.data.id"}],
    )
    c_del_dep = TestCase(
        id=2, project_id=1, case_code="F_DEL_DEP", name="被依赖删除", case_type="positive",
        request_data={"method": "DELETE", "path": "/items/9"},
        extract_rules=[{"var_name": "deleted_tag", "jsonpath": "$.data.tag"}],
    )
    c_verify_dep = TestCase(
        id=3, project_id=1, case_code="F_VERIFY", name="验证删除", case_type="positive",
        depends_on=["F_DEL_DEP"],
        request_data={"method": "GET", "path": "/tags/{{deleted_tag}}"},
    )
    c_del_free = TestCase(
        id=4, project_id=1, case_code="F_DEL_FREE", name="独立删除", case_type="positive",
        request_data={"method": "DELETE", "path": "/items/1"},
    )
    c_teardown = TestCase(
        id=5, project_id=1, case_code="F_TEARDOWN", name="清理", case_type="positive",
        phase="teardown",
        request_data={"method": "POST", "path": "/cleanup"},
    )
    c_probe = TestCase(
        id=6, project_id=1, case_code="P_IDOR", name="越权探测", case_type="security",
        request_data={"method": "DELETE", "path": "/items/1"},
    )

    ordered = _order_eval_cases(
        [c_create, c_del_dep, c_verify_dep, c_del_free, c_teardown, c_probe],
        positive_flow_case_ids={1, 2, 3, 4, 5},
        defect_probe_case_ids={6},
    )
    assert [c.case_code for c in ordered] == [
        "F_CREATE",
        "F_DEL_DEP",
        "F_VERIFY",
        "P_IDOR",
        "F_DEL_FREE",
        "F_TEARDOWN",
    ]


def test_ai_diagnoser_extracts_public_identity_without_leaking_secrets(tmp_path: Path) -> None:
    """验证诊断上下文仅提取白名单公开身份标识，绝不泄露密码/密钥或 {{var}} 占位符。"""
    from sqlalchemy.orm import sessionmaker

    from api_pilot.core.db import create_db_engine, init_db
    from api_pilot.models import CaseResult, Environment, Project, TestCase, TestRun, TestSuite
    from api_pilot.services.ai_diagnoser import build_diagnosis_context

    pw_val = "-".join(["round2", "secret", "88"])
    db_file = tmp_path / "diag_id.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    try:
        with factory() as db:
            proj = Project(name="DiagIdProj")
            db.add(proj)
            db.flush()
            env = Environment(
                project_id=proj.id,
                name="rbac",
                base_url="http://127.0.0.1:8001",
                auth_config={
                    "type": "http_login",
                    "inject_header": "Authorization",
                    "export_var": "member_a_token",
                    "json_body": {"username": "member_a", "password": pw_val},
                },
                auth_profiles={
                    "admin": {
                        "type": "http_login",
                        "json_body": {"username": "admin", "credential": pw_val},
                    },
                    "dynamic_role": {
                        "type": "http_login",
                        "form_body": {"username": "{{dyn_user}}", "password": pw_val},
                    },
                },
            )
            tc = TestCase(
                project_id=proj.id, name="越权删除", case_type="security",
                request_data={"method": "DELETE", "path": "/audit/1"},
                assertions=[{"type": "status_code", "target": "", "expected": 403}],
            )
            db.add_all([env, tc])
            db.flush()
            suite = TestSuite(project_id=proj.id, name="S", case_ids=[tc.id])
            db.add(suite)
            db.flush()
            run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, failed=1)
            db.add(run)
            db.flush()
            cr = CaseResult(
                run_id=run.id, case_id=tc.id, case_name=tc.name, status="failed", duration_ms=5,
                actual_request={"method": "DELETE", "path": "/audit/1"},
                actual_response={"status_code": 200},
                assertion_results=[
                    {"type": "status_code", "expected": 403, "actual": 200, "passed": False}
                ],
                error_msg="Expected 403 got 200",
            )
            db.add(cr)
            db.commit()

            ctx = build_diagnosis_context(db, cr)
            assert ctx.env_auth_summary is not None
            assert "identity=username:member_a" in ctx.env_auth_summary
            assert "admin(username:admin)" in ctx.env_auth_summary
            assert "dynamic_role" in ctx.env_auth_summary
            assert "{{dyn_user}}" not in ctx.env_auth_summary
            assert pw_val not in ctx.env_auth_summary
    finally:
        engine.dispose()


def test_http_header_and_case_hygiene_h6_sanitizes_whitespace_crlf_and_non_ascii() -> None:
    """验证传输层与 H6 清洗头名、尾随空白、CRLF、Cookie、Multipart 及非 ASCII 字符。"""
    from api_pilot.engine.http_transport import (
        _decode_multipart_file_item,
        _merge_request_headers,
        _prepare_request_kwargs,
    )
    from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
    from api_pilot.services.case_hygiene import apply_case_hygiene

    merged = _merge_request_headers(
        {"Authorization": "Bearer default_tok", "X-Env": "dev\r\nInjected: 1"},
        {
            "X:Bad": "drop-me",
            "X-Trailing": "Bearer ' OR 1=1 -- ",
            "X-CN": "测试",
            "X-Clear-Ws": "   ",
        },
        auth_header=("Authorization", "Bearer auto_tok "),
    )
    assert "X:Bad" not in merged
    assert merged["Authorization"] == "Bearer auto_tok"
    assert merged["X-Trailing"] == "Bearer ' OR 1=1 --"
    assert "\r" not in merged["X-Env"] and "\n" not in merged["X-Env"]
    merged["X-CN"].encode("ascii")
    assert "X-Clear-Ws" not in merged

    # 纯空串清除默认鉴权语义不变
    cleared = _merge_request_headers(
        {"X-Base": "1"},
        {"Authorization": ""},
        auth_header=("Authorization", "Bearer secret"),
    )
    assert "Authorization" not in cleared
    assert cleared["X-Base"] == "1"

    # Cookie 拼接同样清洗尾随空白、CRLF 与非 ASCII
    _kwargs, actual_req = _prepare_request_kwargs(
        "http://127.0.0.1:8000",
        {
            "method": "GET",
            "path": "/ping",
            "headers": {"X-Space": "Bearer   "},
            "query": {},
            "json_body": None,
            "cookies": {"sid": "abc\r\nX:1 ", "note": "中文"},
        },
        [],
    )
    assert actual_req["headers"]["X-Space"] == "Bearer"
    actual_req["headers"]["Cookie"].encode("ascii")
    assert "\r" not in actual_req["headers"]["Cookie"]

    # Multipart filename/content_type 剥离 CRLF
    file_tuple, meta = _decode_multipart_file_item(
        "file",
        {"filename": "a.txt\r\nX:1", "content_type": "text/plain\r\nBad: 1", "content": "ok"},
    )
    assert "\r" not in file_tuple[0] and "\n" not in file_tuple[2]
    assert "\r" not in meta["filename"] and "\n" not in meta["content_type"]

    # apply_case_hygiene 在 endpoint=None 时依然执行 H6 与 H5，且 H6 先清脏头名
    unauth_spec = TestCaseSpec(
        case_code="TC_SEC_H6",
        name="未携带凭据访问受保护接口",
        case_type="security",
        request=RequestSpec(
            method="GET",
            path="/me",
            headers={
                "X:Invalid": "1",
                "X-Probe": "Bearer ' OR 1=1 -- ",
                "X-Empty-Bearer": "Bearer   ",
                "X-Blank": "   ",
            },
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=401)],
    )
    cleaned_specs, warnings = apply_case_hygiene([unauth_spec], None, inject_header="Authorization")
    hdrs = cleaned_specs[0].request.headers
    assert "X:Invalid" not in hdrs
    assert hdrs["X-Probe"] == "Bearer ' OR 1=1 --"
    assert hdrs["X-Empty-Bearer"] == "Bearer"
    assert hdrs["X-Blank"] == ""
    assert hdrs["Authorization"] == ""
    rules = {w.rule for w in warnings}
    assert "H6_header_syntax" in rules
    assert "H5_unauth_header_guard" in rules


def test_env_auth_skips_auto_inject_and_refresh_on_login_endpoint() -> None:
    """验证默认自动鉴权跳过登录端点自身注入与 401 续期，且不破坏 auth_registry=None。"""
    import httpx

    from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry
    from api_pilot.engine.test_executor import _execute_single_request_core

    seen_auth_headers: list[tuple[str, str, str | None]] = []
    login_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_calls
        seen_auth_headers.append(
            (request.method, request.url.path, request.headers.get("authorization"))
        )
        if request.url.path == "/token" and request.method == "POST":
            login_calls += 1
            ct = request.headers.get("content-type", "")
            if ct.startswith("application/x-www-form-urlencoded"):
                body_text = request.content.decode("utf-8")
                if "password=wrong" in body_text:
                    return httpx.Response(401, json={"detail": "bad creds"})
            return httpx.Response(200, json={"access_token": "tok-real"})
        if request.url.path == "/me":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        auth_cfg = {
            "type": "http_login",
            "method": "POST",
            "path_or_url": "{{login_path}}",
            "form_body": {"username": "alice", "password": "ok"},
            "extract_source": "json",
            "extract_expr": "$.access_token",
            "inject_header": "Authorization",
            "token_prefix": "Bearer",
            "export_var": "access_token",
        }
        mgr = _EnvAuthManager(
            auth_cfg,
            client=client,
            base_url="http://mock.local",
            service_urls={},
            global_vars={"login_path": "/token"},
            context_vars={},
            sensitive_values=[],
            allow_private_networks=True,
            allowed_target_hosts=(),
            max_response_bytes=1024 * 1024,
        )
        assert mgr.is_auth_endpoint_request({"method": "POST", "path": "/token"}) is True
        assert mgr.is_auth_endpoint_request({"method": "POST", "path": "/token/?a=1"}) is True
        assert mgr.is_auth_endpoint_request({"method": "GET", "path": "/token"}) is False
        assert mgr.is_auth_endpoint_request({"method": "GET", "path": "/me"}) is False
        assert mgr.ensure_initial() is None
        assert login_calls == 1
        assert (
            mgr.should_refresh_for_case(
                {"method": "POST", "path": "/token"},
                [{"type": "status_code", "expected": 200}],
                None,
            )
            is False
        )

        # auth_registry=None 直调：不得抛 UnboundLocalError，登录端点不注入 Authorization 且不续期
        res_login = _execute_single_request_core(
            client,
            "http://mock.local",
            {
                "case_id": 1,
                "case_name": "登录自身",
                "request": {
                    "method": "POST",
                    "path": "/token/",
                    "form_body": {"username": "alice", "password": "wrong"},
                },
                "assertions": [{"type": "status_code", "expected": 200}],
            },
            context_vars={},
            global_vars={"login_path": "/token"},
            allow_private_networks=True,
            allowed_target_hosts=(),
            max_response_bytes=1024 * 1024,
            auth_manager=mgr,
            auth_registry=None,
        )
        assert res_login["status"] == "failed"
        assert res_login["actual_request"]["headers"].get("Authorization") is None
        assert login_calls == 1  # 401 未触发续期

        # 受保护端点正常注入 Authorization
        res_me = _execute_single_request_core(
            client,
            "http://mock.local",
            {
                "case_id": 2,
                "case_name": "受保护",
                "request": {"method": "GET", "path": "/me"},
                "assertions": [{"type": "status_code", "expected": 200}],
            },
            context_vars={},
            global_vars={"login_path": "/token"},
            allow_private_networks=True,
            allowed_target_hosts=(),
            max_response_bytes=1024 * 1024,
            auth_manager=mgr,
            auth_registry=None,
        )
        assert res_me["status"] == "passed"
        assert seen_auth_headers[-1] == ("GET", "/me", "Bearer tok-real")

        # 仅含登录端点自身用例时，ensure_default_if_needed 不触发额外握手
        reg = _MultiProfileAuthRegistry(
            auth_cfg,
            None,
            client=client,
            base_url="http://mock.local",
            service_urls={},
            global_vars={"login_path": "/token"},
            context_vars={},
            sensitive_values=[],
            allow_private_networks=True,
            allowed_target_hosts=(),
            max_response_bytes=1024 * 1024,
        )
        before_calls = login_calls
        assert (
            reg.ensure_default_if_needed(
                [{"request": {"method": "POST", "path": "/token"}, "auth_profile": None}]
            )
            is None
        )
        assert login_calls == before_calls


def test_ai_diagnoser_repairs_broken_json_and_preserves_legacy_compat(tmp_path: Path) -> None:
    """验证诊断器状态机容错修复、单次精简重试降级及旧格式兼容。"""
    import asyncio
    from typing import Any

    from sqlalchemy.orm import sessionmaker

    from api_pilot.core.config import Settings
    from api_pilot.core.db import create_db_engine, init_db
    from api_pilot.core.llm_client import LLMClient, LLMCompletionResult, ResolvedLLMConfig
    from api_pilot.services.ai_diagnoser import (
        _complete_and_normalize_diagnosis,
        _normalize_diagnosis_output,
        _try_parse_diagnosis_dict,
    )

    # 1. 字符串/括号感知：evidence 漏闭合 ] 且内部含 '"suggestion":' 字样不误伤
    broken_bracket = (
        '{"category":"invalid_test_data","confidence":0.82,'
        '"is_repairable_by_case_update":true,'
        '"root_cause":"缺少凭据",'
        '"evidence":["响应包含 \\"suggestion\\": 提示字段", "401 拒绝",'
        '"suggestion":"改用环境变量",}'
    )
    parsed, _cleaned, err = _try_parse_diagnosis_dict(broken_bracket)
    assert err is None and parsed is not None
    assert parsed["category"] == "invalid_test_data"
    assert len(parsed["evidence"]) == 2
    assert "suggestion" in parsed["evidence"][0]

    # 末项数组漏闭合 ] 紧跟 }
    broken_tail = '{"category":"real_bug","confidence":0.9,"evidence":["a","b"}'
    norm_tail, cat_tail = _normalize_diagnosis_output(broken_tail)
    assert cat_tail == "real_bug"
    assert json.loads(norm_tail)["is_repairable_by_case_update"] is False

    # 2. 旧格式合法 JSON 但缺 category：保持 indeterminate 且不触发重试
    legacy_raw = '{"root_cause":"历史说明","evidence":"细节","suggestion":"建议"}'
    legacy_parsed, _lc, legacy_err = _try_parse_diagnosis_dict(legacy_raw)
    assert legacy_err is None and legacy_parsed is not None
    _lt, legacy_cat = _normalize_diagnosis_output(legacy_raw)
    assert legacy_cat == "indeterminate"

    def _mk_result(content: str, mode: str = "openai_compatible") -> LLMCompletionResult:
        return LLMCompletionResult(
            content=content,
            config=ResolvedLLMConfig(
                config_id=None,
                name="spy",
                provider="spy",
                base_url="http://127.0.0.1:9999",
                api_key="",
                model="spy",
                timeout_seconds=30,
                source="env_fallback",
            ),
            mode=mode,
        )

    class _ScriptedClient(LLMClient):
        def __init__(self, responses: list[LLMCompletionResult | Exception]) -> None:
            super().__init__(settings=Settings(llm_mode="mock"))
            self.responses = list(responses)
            self.calls: list[tuple[list[dict[str, str]], dict[str, Any]]] = []

        async def chat_completion(self, db, messages, **kwargs):  # type: ignore[override]
            self.calls.append((list(messages), dict(kwargs)))
            item = self.responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    db_file = tmp_path / "diag_repair.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    try:
        with factory() as db:
            # 3. 严重损坏 -> 单次精简重试恢复（原 messages 未被修改）
            orig_msgs = [{"role": "user", "content": "full context"}]
            c_ok = _ScriptedClient(
                [
                    _mk_result('{"category":"invalid_test_data","evidence":["截断'),
                    _mk_result(
                        '{"category":"invalid_test_data","confidence":0.8,'
                        '"is_repairable_by_case_update":true,'
                        '"root_cause":"凭据错误","evidence":["401"],"suggestion":"配置密钥"}'
                    ),
                ]
            )
            _txt, cat = asyncio.run(
                _complete_and_normalize_diagnosis(
                    db,
                    active_client=c_ok,
                    messages=orig_msgs,
                    llm_config_id=None,
                    mock_context={},
                    operation_type="diagnose",
                    project_id=None,
                    user_id=None,
                    contract_verified_unchanged=False,
                )
            )
            assert cat == "invalid_test_data"
            assert len(c_ok.calls) == 2
            assert len(orig_msgs) == 1
            assert c_ok.calls[1][1].get("max_retries_override") == 0

            # 4. 重试失败抛异常 -> 优雅降级不中断
            c_fail = _ScriptedClient(
                [
                    _mk_result('{"category":"invalid_test_data","evidence":["截断'),
                    RuntimeError("quota exceeded"),
                ]
            )
            fallback_txt, fallback_cat = asyncio.run(
                _complete_and_normalize_diagnosis(
                    db,
                    active_client=c_fail,
                    messages=orig_msgs,
                    llm_config_id=None,
                    mock_context={},
                    operation_type="diagnose",
                    project_id=None,
                    user_id=None,
                    contract_verified_unchanged=False,
                )
            )
            assert fallback_cat == "indeterminate"
            assert "截断" in fallback_txt

            # 5. 旧格式无 category 合法 JSON -> 不触发重试
            c_legacy = _ScriptedClient([_mk_result(legacy_raw)])
            _ltxt, lcat = asyncio.run(
                _complete_and_normalize_diagnosis(
                    db,
                    active_client=c_legacy,
                    messages=orig_msgs,
                    llm_config_id=None,
                    mock_context={},
                    operation_type="diagnose",
                    project_id=None,
                    user_id=None,
                    contract_verified_unchanged=False,
                )
            )
            assert lcat == "indeterminate"
            assert len(c_legacy.calls) == 1
    finally:
        engine.dispose()


def test_prompts_include_header_and_boolean_hygiene_rules() -> None:
    """验证系统提示词包含请求头 ASCII/空白禁令与 boolean 负向非强转选值提示。"""
    from api_pilot.services.ai_gen.prompts import _SYSTEM_PROMPT

    assert "no leading/trailing" in _SYSTEM_PROMPT.lower() or (
        "leading/trailing spaces" in _SYSTEM_PROMPT.lower()
    )
    assert "not_a_boolean" in _SYSTEM_PROMPT
    assert '"yes"' in _SYSTEM_PROMPT
