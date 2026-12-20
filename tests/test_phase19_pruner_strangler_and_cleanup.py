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
