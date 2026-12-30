"""R0-WP04 回归测试：AI 生成 / 诊断 / 自愈外部 Prompt 全链路脱敏。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.llm_client import LLMClient, LLMCompletionResult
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
from api_pilot.services.ai_diagnoser import (
    DiagnosisContext,
    _build_mock_context,
    build_diagnosis_messages,
)
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_gen.prompts import (
    build_flow_generation_messages,
    build_generation_messages,
    format_environment_context,
)
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.ai_repairer import generate_repair_proposal
from api_pilot.services.case_storage import save_project_data_file


class _CaptureLLMClient(LLMClient):
    """离线确定性 Fake LLM，捕获外发 messages 与 mock_context 并返回预置 JSON。"""

    def __init__(self, content: str) -> None:
        super().__init__(settings=get_settings())
        self.content = content
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        db: Session,
        messages: list[dict[str, str]],
        *,
        llm_config_id: int | None = None,
        mock_context: dict[str, Any] | None = None,
        operation_type: str = "unknown",
        project_id: int | None = None,
        user_id: int | None = None,
        **kwargs: Any,
    ) -> LLMCompletionResult:
        self.calls.append({"messages": messages, "mock_context": mock_context})
        cfg = LLMConfig(
            id=1,
            name="fake-r0-wp04",
            provider="fake",
            base_url="https://fake.invalid/v1",
            api_key="",
            model="fake-model",
            is_default=True,
        )
        return LLMCompletionResult(
            content=self.content,
            config=cfg,
            mode="openai_compatible",
            prompt_tokens=10,
            completion_tokens=10,
            total_tokens=20,
            latency_ms=1,
        )


def test_format_environment_context_redacts_nested_and_inline_secrets() -> None:
    env = Environment(
        project_id=1,
        name="staging",
        base_url="https://api.example.com",
        global_vars={
            "tenant": "t1",
            "api_token": "tok_plain_1234",
            "profile": {
                "password": "nested_pw_secret",
                "pass": "nested_pass_999",
                "user": "alice",
            },
            "note": "Bearer raw_bearer_secret_xyz",
            "public_note": "Bearer {{access_token}}",
            "passed": 10,
            "total_tokens": 500,
        },
        secret_vars={"db_secret": "enc..."},
    )

    ctx_text, env_vars = format_environment_context(env)

    assert ctx_text is not None
    assert "api_token=<redacted>" in ctx_text
    assert "db_secret=<secret>" in ctx_text
    for secret in (
        "tok_plain_1234",
        "nested_pw_secret",
        "nested_pass_999",
        "raw_bearer_secret_xyz",
    ):
        assert secret not in ctx_text
    assert "alice" in ctx_text
    assert "passed=10" in ctx_text
    assert "total_tokens=500" in ctx_text
    assert "{{access_token}}" in ctx_text
    assert "db_secret" in env_vars
    assert "api_token" in env_vars


def test_diagnosis_messages_and_mock_context_redact_all_untrusted_fields() -> None:
    context = DiagnosisContext(
        case_result_id=10,
        run_id=20,
        case_id=30,
        endpoint_id=40,
        case_code="TC_R0_AI_DIAG",
        module="auth",
        case_name="登录用例",
        case_type="positive",
        priority="P0",
        preconditions=["已获取账号 password=pre_pw_8888"],
        expected_result="返回 200 且 api_key=expected_key_4242",
        status="failed",
        endpoint_known=True,
        endpoint_method="POST",
        endpoint_path="/login",
        endpoint_summary="Login endpoint",
        endpoint_description="登录接口 api_key=desc_key_7777",
        request_schema={
            "path_params": {},
            "query_params": {},
            "header_params": {
                "Authorization": {
                    "required": True,
                    "schema": {"type": "string", "default": "Bearer schema_tok_9999"},
                }
            },
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "properties": {
                        "password": {
                            "type": "string",
                            "required": True,
                            "example": "schema_pw_secret",
                            "default": "schema_pw_secret",
                        },
                        "note": {
                            "type": "string",
                            "example": "Bearer {{access_token}}",
                        },
                    },
                },
            },
        },
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "access_token": {"type": "string", "example": "resp_schema_tok_1111"}
                },
            },
        },
        expected_assertions=[
            {
                "type": "header_eq",
                "target": "Authorization",
                "expected": "Bearer assert_tok_6666",
            },
            {
                "type": "jsonpath_eq",
                "target": "$.access_token",
                "expected": "plain_assert_tok_5555",
            },
            {
                "type": "header_eq",
                "target": "Authorization",
                "expected": "Bearer {{access_token}}",
            },
        ],
        actual_request={
            "method": "POST",
            "path": "/login",
            "headers": {
                "Authorization": "Bearer {{access_token}}",
                "X-Api-Key": "nested_req_key_1111",
            },
            "json_body": {
                "profile": {
                    "username": "alice",
                    "password": "nested_req_pw_2222",
                }
            },
        },
        actual_response={
            "status_code": 401,
            "json": {"error": "token=resp_err_tok_3333"},
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 200,
                "actual": 401,
                "passed": False,
            }
        ],
        error_msg="请求失败 token=err_tok_5555",
        recent_history=[
            {
                "run_id": 1,
                "passed": False,
                "total_tokens": 120,
                "actual_request": {
                    "headers": {"Authorization": "Bearer history_tok_6666"},
                    "json_body": {"password": "history_pw_7777"},
                },
            }
        ],
        domain_context_text="状态机规则：Authorization: Bearer domain_ctx_tok_8888",
        domain_context_structured={
            "rules": ["password=domain_struct_pw_9999"],
            "states": ["open", "closed"],
        },
    )

    messages = build_diagnosis_messages(context)
    mock_context = _build_mock_context(context)
    messages_text = "\n".join(str(m["content"]) for m in messages)
    mock_text = json.dumps(mock_context, ensure_ascii=False, default=str)

    for secret in (
        "schema_pw_secret",
        "schema_tok_9999",
        "resp_schema_tok_1111",
        "desc_key_7777",
        "pre_pw_8888",
        "expected_key_4242",
        "assert_tok_6666",
        "plain_assert_tok_5555",
        "nested_req_key_1111",
        "nested_req_pw_2222",
        "resp_err_tok_3333",
        "err_tok_5555",
        "history_tok_6666",
        "history_pw_7777",
        "domain_ctx_tok_8888",
        "domain_struct_pw_9999",
    ):
        assert secret not in messages_text
        assert secret not in mock_text

    assert "Bearer {{access_token}}" in messages_text
    assert "Bearer {{access_token}}" in mock_text
    assert "alice" in messages_text
    assert '"passed": false' in messages_text
    assert '"total_tokens": 120' in messages_text
    assert '"passed": false' in mock_text
    assert '"total_tokens": 120' in mock_text
    assert "open" in mock_text and "closed" in mock_text


async def test_generate_repair_proposal_redacts_outbound_messages_and_mock_context(
    db_session: Session,
    tmp_path: Path,
) -> None:
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)

    project = Project(name="R0 WP04 Repair Project")
    db_session.add(project)
    db_session.flush()

    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/login",
        summary="Login with nested credentials",
        request_schema={
            "body": {
                "required": True,
                "schema": {
                    "type": "object",
                    "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string", "example": "u1"},
                        "password": {"type": "string", "example": "ep_secret_2222"},
                    },
                },
            }
        },
        response_schema={"status_code": "200", "schema": {"type": "object"}},
    )
    db_session.add(endpoint)
    db_session.flush()

    data_file_name = "repair_ddt.yaml"
    save_project_data_file(
        project.id,
        data_file_name,
        [
            {
                "username": "u1",
                "password": "ddt_secret_pw_4444",
                "api_key": "ddt_key_3333",
            }
        ],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )

    test_case = TestCase(
        project_id=project.id,
        endpoint_id=endpoint.id,
        case_code="TC_R0_AI_REPAIR",
        module="auth",
        name="登录参数化用例",
        case_type="positive",
        priority="P0",
        data_file=f"data/{data_file_name}",
        request_data={
            "method": "POST",
            "path": "/login",
            "headers": {
                "Authorization": "Bearer hardcoded_header_secret_1111",
                "X-Trace-Id": "{{trace_id}}",
            },
            "json_body": {
                "profile": {
                    "username": "alice",
                    "password": "nested_body_pw_2222",
                    "note": "Bearer {{access_token}}",
                }
            },
        },
        assertions=[
            {
                "type": "header_eq",
                "target": "Authorization",
                "expected": "Bearer static_assert_tok_3333",
            },
            {"type": "status_code", "target": "", "expected": 200},
        ],
    )
    db_session.add(test_case)
    db_session.flush()

    suite = TestSuite(project_id=project.id, name="R0 WP04 Suite", case_ids=[test_case.id])
    db_session.add(suite)
    db_session.flush()
    run = TestRun(suite_id=suite.id, status="completed", total=1, passed=0, failed=1)
    db_session.add(run)
    db_session.flush()

    case_result = CaseResult(
        run_id=run.id,
        case_id=test_case.id,
        case_name=test_case.name,
        status="failed",
        dataset_row_index=0,
        actual_request={
            "method": "POST",
            "path": "/login",
            "headers": {"Authorization": "Bearer repair_actual_tok_5555"},
            "json_body": {"profile": {"password": "repair_actual_pw_6666"}},
        },
        actual_response={
            "status_code": 422,
            "json": {"detail": "api_key=repair_resp_key_7777"},
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": 200,
                "actual": 422,
                "passed": False,
            }
        ],
        error_msg="Validation failed api_key=repair_err_key_8888",
        diagnosis_category="invalid_test_data",
        ai_diagnosis=json.dumps(
            {
                "category": "invalid_test_data",
                "root_cause": "DDT 数据行缺少 password，回退 token=diag_tok_9999",
                "suggestion": "用占位符更新数据行",
            },
            ensure_ascii=False,
        ),
    )
    db_session.add(case_result)
    db_session.commit()
    db_session.refresh(case_result)

    fake_client = _CaptureLLMClient(
        json.dumps(
            {
                "summary": "补齐 DDT 数据行占位符",
                "dataset_row_patch": {
                    "username": "u1",
                    "password": "{{password}}",
                    "api_key": "{{api_key}}",
                },
            },
            ensure_ascii=False,
        )
    )
    proposal = await generate_repair_proposal(
        db_session,
        case_result.id,
        llm_client=fake_client,
        cases_dir=cases_dir,
    )

    assert proposal.id is not None
    assert proposal.target_scope == "data_file"
    assert len(fake_client.calls) == 1
    call = fake_client.calls[0]
    messages_text = "\n".join(str(m["content"]) for m in call["messages"])
    mock_text = json.dumps(call["mock_context"], ensure_ascii=False, default=str)

    for secret in (
        "hardcoded_header_secret_1111",
        "nested_body_pw_2222",
        "static_assert_tok_3333",
        "ddt_secret_pw_4444",
        "ddt_key_3333",
        "ep_secret_2222",
        "repair_actual_tok_5555",
        "repair_actual_pw_6666",
        "repair_resp_key_7777",
        "repair_err_key_8888",
        "diag_tok_9999",
    ):
        assert secret not in messages_text
        assert secret not in mock_text

    for text in (messages_text, mock_text):
        assert "{{trace_id}}" in text
        assert "Bearer {{access_token}}" in text
        assert "alice" in text
        assert "u1" in text
        assert "status_code" in text


async def test_single_endpoint_generation_prompt_and_mock_context_redact_secrets(
    db_session: Session,
) -> None:
    """单端点 Prompt 与 mock_context 零明文外发且保留 Schema 结构键。"""
    project = Project(name="R0 WP04 Single Redaction")
    db_session.add(project)
    db_session.flush()
    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/api/login",
        summary="Login api_key=gen_summary_secret",
        description="api_key=gen_desc_secret",
        tags=["auth"],
        request_schema={
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string", "example": "u1"},
                        "password": {
                            "type": "string",
                            "minLength": 8,
                            "example": "gen_schema_pw_12345",
                        },
                    },
                },
            }
        },
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "access_token": {
                        "type": "string",
                        "example": "gen_resp_tok_67890",
                    }
                },
            },
        },
        domain_context={
            "business_rules": ["Authorization: Bearer gen_domain_tok"],
        },
    )
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)

    builder_messages = build_generation_messages(
        endpoint,
        ["positive"],
        business_rules=["api_key=gen_rule_secret"],
        role_matrix=["admin token=gen_role_secret"],
        domain_context_text="Domain rule: Authorization: Bearer gen_domain_tok",
        probe_context_text="Probe note token=gen_probe_secret",
        coverage_plan_text="Plan note api_key=gen_plan_secret",
        baseline_request={
            "method": "POST",
            "path": "/api/login",
            "headers": {"Authorization": "Bearer {{auth_token}}"},
            "cookies": {"note": "Bearer gen_baseline_tok"},
            "body_payload": {"username": "u1", "password": "gen_baseline_pw"},
            "body_kind": "json",
        },
    )
    builder_text = "\n".join(str(m["content"]) for m in builder_messages)
    for secret in (
        "gen_summary_secret",
        "gen_desc_secret",
        "gen_schema_pw_12345",
        "gen_resp_tok_67890",
        "gen_domain_tok",
        "gen_rule_secret",
        "gen_role_secret",
        "gen_probe_secret",
        "gen_plan_secret",
        "gen_baseline_tok",
        "gen_baseline_pw",
    ):
        assert secret not in builder_text
    assert "Bearer {{auth_token}}" in builder_text
    req_start = builder_text.index("Request Schema:\n") + len("Request Schema:\n")
    req_end = builder_text.index("\n\nResponse Schema:", req_start)
    prompt_req_schema = json.loads(builder_text[req_start:req_end])
    prompt_password = prompt_req_schema["body"]["schema"]["properties"]["password"]
    assert prompt_password["type"] == "string"
    assert prompt_password["minLength"] == 8

    fake_client = _CaptureLLMClient(
        json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_R0_AI_GEN_SINGLE",
                        "module": "auth",
                        "name": "登录-正向",
                        "case_type": "positive",
                        "priority": "P0",
                        "preconditions": ["已准备有效账号"],
                        "steps": ["1. 发送登录请求", "2. 校验响应状态码"],
                        "expected_result": "返回 HTTP 200",
                        "request": {
                            "method": "POST",
                            "path": "/api/login",
                            "json_body": {
                                "username": "u1",
                                "password": "{{password}}",
                            },
                        },
                        "assertions": [
                            {
                                "type": "status_code",
                                "target": "",
                                "expected": 200,
                            }
                        ],
                    }
                ]
            },
            ensure_ascii=False,
        )
    )
    result = await generate_test_cases_for_endpoint(
        db_session,
        endpoint,
        strategies=["positive"],
        business_rules=["api_key=gen_rule_secret"],
        role_matrix=["admin token=gen_role_secret"],
        save=False,
        probe=False,
        llm_client=fake_client,
    )
    assert result.specs
    assert len(fake_client.calls) == 1
    call = fake_client.calls[0]
    messages_text = "\n".join(str(m["content"]) for m in call["messages"])
    mock_context = call["mock_context"]
    assert mock_context is not None
    mock_text = json.dumps(mock_context, ensure_ascii=False, default=str)
    for secret in (
        "gen_summary_secret",
        "gen_desc_secret",
        "gen_schema_pw_12345",
        "gen_resp_tok_67890",
        "gen_domain_tok",
        "gen_rule_secret",
        "gen_role_secret",
    ):
        assert secret not in messages_text
        assert secret not in mock_text
    mock_password = mock_context["endpoint"]["request_schema"]["body"]["schema"][
        "properties"
    ]["password"]
    assert mock_password["type"] == "string"
    assert mock_password["minLength"] == 8


async def test_flow_generation_prompt_and_mock_context_redact_secrets(
    db_session: Session,
) -> None:
    """多端点串联流 Prompt 与 mock_context 对 Schema/描述/场景零明文外发。"""
    project = Project(name="R0 WP04 Flow Redaction")
    db_session.add(project)
    db_session.flush()
    ep_login = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/api/login",
        summary="Flow summary api_key=flow_summary_secret",
        description="api_key=flow_desc_secret",
        tags=["auth"],
        request_schema={
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string", "example": "u1"},
                        "password": {
                            "type": "string",
                            "minLength": 8,
                            "example": "flow_schema_pw_12345",
                        },
                    },
                },
            }
        },
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "access_token": {
                        "type": "string",
                        "example": "flow_resp_tok_67890",
                    }
                },
            },
        },
        domain_context={
            "business_rules": ["Authorization: Bearer flow_domain_tok"],
        },
    )
    ep_items = ApiEndpoint(
        project_id=project.id,
        method="GET",
        path="/api/items",
        summary="Items endpoint",
        description="item secret token=flow_item_desc_secret",
        request_schema={"query_params": {}},
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "api_key": {
                        "type": "string",
                        "example": "flow_item_schema_key",
                    }
                },
            },
        },
    )
    db_session.add_all([ep_login, ep_items])
    db_session.commit()
    db_session.refresh(ep_login)
    db_session.refresh(ep_items)

    scenario = "全链路登录下单 api_key=flow_scenario_secret"
    builder_messages = build_flow_generation_messages(
        [ep_login, ep_items],
        scenario=scenario,
        business_rules=["api_key=flow_rule_secret"],
        role_matrix=["admin token=flow_role_secret"],
        domain_context_text="Domain rule: Authorization: Bearer flow_domain_tok",
        probe_contexts_by_ep={
            ep_login.id: "Probe login token=flow_probe_secret",
            ep_items.id: "Probe items api_key=flow_items_probe_secret",
        },
    )
    builder_text = "\n".join(str(m["content"]) for m in builder_messages)
    for secret in (
        "flow_summary_secret",
        "flow_desc_secret",
        "flow_schema_pw_12345",
        "flow_resp_tok_67890",
        "flow_domain_tok",
        "flow_rule_secret",
        "flow_role_secret",
        "flow_scenario_secret",
        "flow_probe_secret",
        "flow_items_probe_secret",
        "flow_item_desc_secret",
        "flow_item_schema_key",
    ):
        assert secret not in builder_text
    assert '"password"' in builder_text
    assert '"type": "string"' in builder_text

    fake_client = _CaptureLLMClient(
        json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_R0_FLOW_LOGIN",
                        "module": "auth",
                        "name": "登录-正向",
                        "case_type": "positive",
                        "priority": "P0",
                        "preconditions": ["已准备有效账号"],
                        "steps": ["1. 发送登录请求", "2. 校验响应状态码"],
                        "expected_result": "返回 HTTP 200",
                        "request": {
                            "method": "POST",
                            "path": "/api/login",
                            "json_body": {
                                "username": "u1",
                                "password": "{{password}}",
                            },
                        },
                        "assertions": [
                            {
                                "type": "status_code",
                                "target": "",
                                "expected": 200,
                            }
                        ],
                    },
                    {
                        "case_code": "TC_R0_FLOW_ITEMS",
                        "module": "items",
                        "name": "查询条目-正向",
                        "case_type": "positive",
                        "priority": "P0",
                        "preconditions": ["已准备有效凭据"],
                        "steps": ["1. 发送查询请求", "2. 校验响应状态码"],
                        "expected_result": "返回 HTTP 200",
                        "request": {"method": "GET", "path": "/api/items"},
                        "assertions": [
                            {
                                "type": "status_code",
                                "target": "",
                                "expected": 200,
                            }
                        ],
                    },
                ]
            },
            ensure_ascii=False,
        )
    )
    result = await generate_flow_for_endpoints(
        db_session,
        project.id,
        [ep_login, ep_items],
        scenario=scenario,
        business_rules=["api_key=flow_rule_secret"],
        role_matrix=["admin token=flow_role_secret"],
        probe=False,
        save=False,
        llm_client=fake_client,
    )
    assert result.specs
    assert len(fake_client.calls) == 1
    call = fake_client.calls[0]
    messages_text = "\n".join(str(m["content"]) for m in call["messages"])
    mock_context = call["mock_context"]
    assert mock_context is not None
    mock_text = json.dumps(mock_context, ensure_ascii=False, default=str)
    for secret in (
        "flow_summary_secret",
        "flow_desc_secret",
        "flow_schema_pw_12345",
        "flow_resp_tok_67890",
        "flow_domain_tok",
        "flow_rule_secret",
        "flow_role_secret",
        "flow_scenario_secret",
        "flow_item_desc_secret",
        "flow_item_schema_key",
    ):
        assert secret not in messages_text
        assert secret not in mock_text
    mock_login = mock_context["endpoints"][0]
    mock_password = mock_login["request_schema"]["body"]["schema"]["properties"][
        "password"
    ]
    assert mock_password["type"] == "string"
    assert mock_password["minLength"] == 8


def test_diagnosis_case_name_and_mixed_placeholder_redaction() -> None:
    """诊断 case_name 与混合占位符凭据必须零明文外发且保留 Schema 结构。"""
    env = Environment(
        project_id=1,
        name="mixed-placeholder-env",
        base_url="https://api.example.com",
        global_vars={"note": "Bearer {{dummy}}rawsecret"},
    )
    env_ctx_text, _ = format_environment_context(env)
    assert env_ctx_text is not None
    assert "rawsecret" not in env_ctx_text

    context = DiagnosisContext(
        case_result_id=11,
        run_id=22,
        case_id=33,
        endpoint_id=44,
        case_code="TC_R0_AI_DIAG_MIX",
        module="auth",
        case_name="登录 password=case_name_secret",
        case_type="positive",
        priority="P0",
        preconditions=[],
        expected_result="",
        status="failed",
        endpoint_known=True,
        endpoint_method="POST",
        endpoint_path="/login",
        endpoint_summary="Login",
        endpoint_description=None,
        request_schema={
            "body": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "password": {
                            "type": "string",
                            "minLength": 8,
                            "example": "diag_schema_pw_12345",
                        }
                    },
                }
            }
        },
        response_schema={
            "status_code": "200",
            "schema": {
                "type": "object",
                "properties": {
                    "access_token": {
                        "type": "string",
                        "example": "diag_resp_tok_67890",
                    }
                },
            },
        },
        expected_assertions=[],
        actual_request={
            "method": "POST",
            "path": "/login",
            "headers": {"Authorization": "Bearer {{dummy}}rawsecret"},
            "json_body": {"note": "Bearer {{dummy}}rawsecret"},
        },
        actual_response={"status_code": 401, "json": {"error": "denied"}},
        assertion_results=[],
        error_msg=None,
        domain_context_structured={
            "global_vars": {"note": "Bearer {{dummy}}rawsecret"},
        },
    )
    messages = build_diagnosis_messages(context)
    mock_context = _build_mock_context(context)
    messages_text = "\n".join(str(m["content"]) for m in messages)
    mock_text = json.dumps(mock_context, ensure_ascii=False, default=str)
    for secret in (
        "case_name_secret",
        "rawsecret",
        "diag_schema_pw_12345",
        "diag_resp_tok_67890",
    ):
        assert secret not in messages_text
        assert secret not in mock_text
    mock_password = mock_context["endpoint"]["request_schema"]["body"]["schema"][
        "properties"
    ]["password"]
    assert mock_password["type"] == "string"
    assert mock_password["minLength"] == 8
    assert '"type": "string"' in messages_text


def test_generation_prompt_redacts_mixed_bearer_description_and_schema_credentials(
    db_session: Session,
) -> None:
    """混合占位符描述与 credentials/session Schema 示例默认值均不得明文外发。"""
    project = Project(name="R0 FIX2 AI Schema Redaction")
    db_session.add(project)
    db_session.flush()
    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/api/login",
        summary="Login",
        description="Authorization: Bearer {{dummy}} rawsecret",
        tags=["auth"],
        request_schema={
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "properties": {
                        "credentials": {
                            "type": "string",
                            "example": "RAW_CRED",
                        },
                        "session": {
                            "type": "string",
                            "default": "RAW_SESS",
                        },
                    },
                },
            }
        },
        response_schema={"status_code": "200", "schema": {"type": "object"}},
    )
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)

    messages = build_generation_messages(endpoint, ["positive"])
    prompt_text = "\n".join(str(m["content"]) for m in messages)
    for secret in ("rawsecret", "RAW_CRED", "RAW_SESS"):
        assert secret not in prompt_text
    assert "Authorization: Bearer ***" in prompt_text
    assert '"credentials"' in prompt_text
    assert '"session"' in prompt_text
