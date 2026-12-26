"""Phase 25（ADR-039）专项回归测试：覆盖 Gotify v3.2.0 实测暴露的 4 项短板与修复根因透传。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
import yaml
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
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_diagnoser import (
    _detect_non_positive_id_2xx_anomaly,
    _normalize_diagnosis_output,
    build_diagnosis_context,
)
from api_pilot.services.ai_gen.auth_posture import resolve_baseline_strip_auth_headers
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.ai_repairer import generate_repair_proposal
from api_pilot.services.case_hygiene import apply_pre_grounding_hygiene
from api_pilot.services.coverage_planner import build_baseline_request
from api_pilot.services.response_probe import probe_endpoints
from api_pilot.specs.openapi_parser import OpenAPIParseError, parse_openapi_bytes


def _make_local_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


class _FakeLLMClient(LLMClient):
    """离线确定性 Fake LLM，捕获发送的 messages 并返回预置 JSON。"""

    def __init__(self, content: str) -> None:
        super().__init__(settings=get_settings())
        self.content = content
        self.captured_messages: list[list[dict[str, str]]] = []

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
        self.captured_messages.append(messages)
        cfg = LLMConfig(
            id=1,
            name="fake-p25",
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


def _gotify_style_swagger2() -> dict[str, Any]:
    return {
        "swagger": "2.0",
        "info": {"title": "Gotify-Like", "version": "3.2.0"},
        "securityDefinitions": {
            "clientTokenAuthorizationHeader": {
                "type": "apiKey",
                "name": "Authorization",
                "in": "header",
            },
            "clientTokenHeader": {
                "type": "apiKey",
                "name": "X-Gotify-Key",
                "in": "header",
            },
            "clientTokenQuery": {"type": "apiKey", "name": "token", "in": "query"},
            "basicAuth": {"type": "basic"},
        },
        "definitions": {
            "AppItem": {
                "type": "object",
                "required": ["id", "name"],
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string"},
                },
            }
        },
        "paths": {
            "/application": {
                "get": {
                    "summary": "Return all applications",
                    "tags": ["application"],
                    "security": [
                        {"clientTokenAuthorizationHeader": []},
                        {"clientTokenHeader": []},
                        {"clientTokenQuery": []},
                        {"basicAuth": []},
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "schema": {
                                "type": "array",
                                "items": {"$ref": "#/definitions/AppItem"},
                            },
                        },
                        "401": {"description": "Unauthorized"},
                    },
                },
                "post": {
                    "summary": "Create application",
                    "tags": ["application"],
                    "consumes": ["application/json"],
                    "parameters": [
                        {
                            "in": "body",
                            "name": "body",
                            "required": True,
                            "schema": {"$ref": "#/definitions/AppItem"},
                        }
                    ],
                    "responses": {"200": {"description": "OK"}},
                },
            },
            "/application/{id}/image": {
                "post": {
                    "summary": "Upload application image",
                    "tags": ["application"],
                    "consumes": ["multipart/form-data"],
                    "parameters": [
                        {"in": "path", "name": "id", "type": "integer", "required": True},
                        {"in": "formData", "name": "file", "type": "file", "required": True},
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }


# ---------------------------------------------------------------------------
# 短板 1：Swagger 2.0 单文件 JSON/YAML 直传与底层解析器边界
# ---------------------------------------------------------------------------


async def test_openapi_import_accepts_single_swagger2_json_and_yaml(
    client: httpx.AsyncClient,
) -> None:
    swagger_doc = _gotify_style_swagger2()
    # 底层 parse_openapi_bytes 仍严格拒绝 Swagger 2.0
    with pytest.raises(OpenAPIParseError, match="OpenAPI 3.x"):
        parse_openapi_bytes(json.dumps(swagger_doc).encode("utf-8"))

    proj_json = await client.post("/api/v1/projects", json={"name": "P25_SW2_JSON"})
    assert proj_json.status_code == 201
    pid_json = proj_json.json()["id"]

    resp_json = await client.post(
        f"/api/v1/projects/{pid_json}/openapi/import",
        files={
            "file": (
                "spec.json",
                json.dumps(swagger_doc).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert resp_json.status_code == 200
    body_json = resp_json.json()
    assert body_json["total"] == 3
    assert body_json["created"] == 3
    paths = {(ep["method"], ep["path"]) for ep in body_json["endpoints"]}
    assert paths == {
        ("GET", "/application"),
        ("POST", "/application"),
        ("POST", "/application/{id}/image"),
    }

    proj_yaml = await client.post("/api/v1/projects", json={"name": "P25_SW2_YAML"})
    assert proj_yaml.status_code == 201
    pid_yaml = proj_yaml.json()["id"]
    yaml_bytes = yaml.safe_dump(swagger_doc, allow_unicode=True).encode("utf-8")
    resp_yaml = await client.post(
        f"/api/v1/projects/{pid_yaml}/openapi/import",
        files={"file": ("spec.yaml", yaml_bytes, "application/yaml")},
    )
    assert resp_yaml.status_code == 200
    assert resp_yaml.json()["total"] == 3

    # 不支持的规范版本仍返回 400
    bad_resp = await client.post(
        f"/api/v1/projects/{pid_yaml}/openapi/import",
        files={
            "file": (
                "bad.json",
                json.dumps({"swagger": "1.2", "paths": {}}).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert bad_resp.status_code == 400


# ---------------------------------------------------------------------------
# 短板 2：AI 诊断非正主键边界防误判 + 零值逃逸护栏 + ai_repairer 透传诊断根因
# ---------------------------------------------------------------------------


def _seed_diag_case_result(
    db: Session,
    *,
    method: str,
    tpl_path: str,
    actual_path: str,
    case_type: str,
    expected_codes: int | list[int],
    actual_status: int,
    actual_json: dict[str, Any] | None,
    summary: str = "User endpoint",
    description: str | None = None,
    responses: dict[str, Any] | None = None,
    auth_profile: str | None = None,
    diag_category: str | None = None,
    ai_diagnosis: str | None = None,
) -> CaseResult:
    proj = Project(name=f"P25_Diag_{method}_{actual_path}_{case_type}")
    db.add(proj)
    db.flush()
    ep = ApiEndpoint(
        project_id=proj.id,
        method=method,
        path=tpl_path,
        summary=summary,
        description=description,
        request_schema={"path_params": {"id": {"required": True, "schema": {"type": "integer"}}}},
        response_schema={"responses": responses or {"200": {}, "404": {}}},
    )
    db.add(ep)
    db.flush()
    tc = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_P25_DIAG",
        module="user",
        name="边界测试",
        case_type=case_type,
        auth_profile=auth_profile,
        request_data={"method": method, "path": actual_path, "headers": {}, "query": {}},
        assertions=[{"type": "status_code", "target": "", "expected": expected_codes}],
    )
    db.add(tc)
    db.flush()
    suite = TestSuite(project_id=proj.id, name="P25_Suite", case_ids=[tc.id])
    db.add(suite)
    db.flush()
    run = TestRun(suite_id=suite.id, status="completed", total=1, failed=1)
    db.add(run)
    db.flush()
    cr = CaseResult(
        run_id=run.id,
        case_id=tc.id,
        case_name=tc.name,
        status="failed",
        actual_request={"method": method, "path": actual_path, "headers": {}, "query": {}},
        actual_response={
            "status_code": actual_status,
            "json": actual_json,
            "text": json.dumps(actual_json) if actual_json is not None else "",
        },
        assertion_results=[
            {
                "type": "status_code",
                "target": "",
                "expected": expected_codes,
                "actual": actual_status,
                "passed": False,
            }
        ],
        error_msg=f"Expected {expected_codes}, got {actual_status}",
        diagnosis_category=diag_category,
        ai_diagnosis=ai_diagnosis,
    )
    db.add(cr)
    db.commit()
    db.refresh(cr)
    return cr


def test_non_positive_id_2xx_diagnosis_guardrails(db_session: Session) -> None:
    fake_outdated = json.dumps(
        {
            "category": "outdated_case",
            "confidence": 0.86,
            "is_repairable_by_case_update": True,
            "root_cause": "契约未写 minimum=1，视为用例过时。",
            "evidence": ["id=0 返回 200"],
            "suggestion": "把期望改成 200",
        },
        ensure_ascii=False,
    )

    # 强信号：GET /user/0 返回 Go 零值对象 -> 强制改判为 real_bug 且禁自修
    cr_zero_obj = _seed_diag_case_result(
        db_session,
        method="GET",
        tpl_path="/user/{id}",
        actual_path="/user/0",
        case_type="boundary",
        expected_codes=[400, 404],
        actual_status=200,
        actual_json={"id": 0, "name": "", "admin": False, "createdAt": "0001-01-01T00:00:00Z"},
    )
    ctx_zero = build_diagnosis_context(db_session, cr_zero_obj)
    anomaly_zero = _detect_non_positive_id_2xx_anomaly(ctx_zero)
    assert anomaly_zero == "real_bug"
    text_zero, cat_zero = _normalize_diagnosis_output(
        fake_outdated,
        non_positive_id_anomaly=anomaly_zero,
    )
    assert cat_zero == "real_bug"
    parsed_zero = json.loads(text_zero)
    assert parsed_zero["is_repairable_by_case_update"] is False
    assert "[系统护栏改判]" in parsed_zero["root_cause"]

    # 中强信号：DELETE /user/0（契约声明 404，未声明幂等）返 200 空体 -> 改判 indeterminate 且禁自修
    cr_del_zero = _seed_diag_case_result(
        db_session,
        method="DELETE",
        tpl_path="/user/{id}",
        actual_path="/user/0",
        case_type="boundary",
        expected_codes=[400, 404],
        actual_status=200,
        actual_json=None,
        summary="Deletes a user",
    )
    ctx_del = build_diagnosis_context(db_session, cr_del_zero)
    anomaly_del = _detect_non_positive_id_2xx_anomaly(ctx_del)
    assert anomaly_del == "indeterminate"
    text_del, cat_del = _normalize_diagnosis_output(
        fake_outdated,
        non_positive_id_anomaly=anomaly_del,
    )
    assert cat_del == "indeterminate"
    assert json.loads(text_del)["is_repairable_by_case_update"] is False

    # 反例 1：正数 ID 返回 200 不触发改判
    cr_pos = _seed_diag_case_result(
        db_session,
        method="DELETE",
        tpl_path="/user/{id}",
        actual_path="/user/5",
        case_type="boundary",
        expected_codes=[400, 404],
        actual_status=200,
        actual_json=None,
    )
    assert _detect_non_positive_id_2xx_anomaly(build_diagnosis_context(db_session, cr_pos)) is None

    # 反例 2：文档显式声明幂等删除时不触发改判
    cr_idem = _seed_diag_case_result(
        db_session,
        method="DELETE",
        tpl_path="/user/{id}",
        actual_path="/user/0",
        case_type="boundary",
        expected_codes=404,
        actual_status=200,
        actual_json=None,
        summary="Idempotent delete user",
    )
    assert (
        _detect_non_positive_id_2xx_anomaly(build_diagnosis_context(db_session, cr_idem)) is None
    )


async def test_repair_proposal_forwards_redacted_diagnosis_root_cause_and_locks_profile(
    db_session: Session,
) -> None:
    diag_payload = json.dumps(
        {
            "category": "invalid_test_data",
            "root_cause": "用例未绑定 member_b_unelevated，实际落回 default token=secret-abc-12345",
            "suggestion": "人工检查身份绑定",
        },
        ensure_ascii=False,
    )
    cr = _seed_diag_case_result(
        db_session,
        method="GET",
        tpl_path="/user/{id}",
        actual_path="/user/2",
        case_type="negative",
        expected_codes=403,
        actual_status=200,
        actual_json={"id": 2, "name": "qa_member_a"},
        auth_profile="member_a",
        diag_category="invalid_test_data",
        ai_diagnosis=diag_payload,
    )
    tc = db_session.get(TestCase, cr.case_id)
    assert tc is not None
    fake_patch = json.dumps(
        {
            "summary": "补丁摘要测试",
            "patched_case": {
                "case_code": tc.case_code,
                "module": tc.module,
                "name": tc.name,
                "case_type": tc.case_type,
                "auth_profile": "admin",
                "request": {"method": "GET", "path": "/user/2", "headers": {}, "query": {}},
                "assertions": [{"type": "status_code", "target": "", "expected": 403}],
            },
        },
        ensure_ascii=False,
    )
    fake_client = _FakeLLMClient(fake_patch)
    proposal = await generate_repair_proposal(db_session, cr.id, llm_client=fake_client)
    sent_user_prompt = fake_client.captured_messages[0][1]["content"]
    assert "Diagnosis root_cause (read-only context):" in sent_user_prompt
    assert "member_b_unelevated" in sent_user_prompt
    # 安全护栏仍锁定原 auth_profile，不允许 LLM 篡改为 admin
    assert proposal.patch_json["patched_case"]["auth_profile"] == "member_a"


# ---------------------------------------------------------------------------
# 短板 3：H18 文本体断言参数清洗 & H19 鉴权槽位归一化（含双链路验证）
# ---------------------------------------------------------------------------


def test_h18_body_text_assertion_hygiene() -> None:
    spec = TestCaseSpec(
        case_code="TC_H18",
        module="user",
        name="未认证创建用户",
        case_type="security",
        request=RequestSpec(method="POST", path="/user"),
        assertions=[
            AssertionRule(type="status_code", target="", expected=[401, 403]),
            AssertionRule(type="body_not_contains", target='"id"', expected=None),
            AssertionRule(type="body_contains", target="Unauthorized", expected=""),
            AssertionRule(type="body_not_contains", target="", expected=["", None, "Traceback"]),
            AssertionRule(type="body_not_contains", target="", expected=None),
            AssertionRule(type="body_contains", target="  ", expected=""),
        ],
    )
    cleaned, warns = apply_pre_grounding_hygiene([spec], None)
    assert len(cleaned) == 1
    assert [(a.type, a.target, a.expected) for a in cleaned[0].assertions] == [
        ("status_code", "", [401, 403]),
        ("body_not_contains", "", '"id"'),
        ("body_contains", "", "Unauthorized"),
        ("body_not_contains", "", ["Traceback"]),
    ]
    assert all(w.rule == "H18_body_text_assertion_hygiene" and w.auto_fixed for w in warns)


def test_h19_auth_profile_hygiene_cases() -> None:
    def _mk(name: str, profile: str | None) -> TestCaseSpec:
        return TestCaseSpec(
            case_code="TC_H19",
            module="user",
            name=name,
            case_type="positive",
            auth_profile=profile,
            request=RequestSpec(method="GET", path="/user"),
            assertions=[AssertionRule(type="status_code", expected=200)],
        )

    valid_profiles = ("member_a", "member_b")
    specs = [
        _mk("默认字符串", "default"),
        _mk("大写 NONE", "NONE"),
        _mk("大小写误差", "Member_A"),
        _mk("未知 admin 回退默认", "admin"),
        _mk("未知槽位但未携带认证意图", "guest_unknown"),
        _mk("合法保留", "member_b"),
    ]
    # 无环境上下文时不改写
    untouched, uw = apply_pre_grounding_hygiene([specs[3]], None)
    assert untouched[0].auth_profile == "admin"
    assert uw == []

    cleaned, warns = apply_pre_grounding_hygiene(
        specs,
        None,
        valid_auth_profiles=valid_profiles,
        has_default_auth=True,
    )
    assert [s.auth_profile for s in cleaned] == [
        None,
        "none",
        "member_a",
        None,
        "none",
        "member_b",
    ]
    h19_warns = [w for w in warns if w.rule == "H19_invalid_auth_profile"]
    assert len(h19_warns) == 5
    assert all(w.auto_fixed for w in h19_warns)


async def test_single_endpoint_and_flow_apply_h18_h19_and_strip_baseline_api_key(
    db_session: Session,
) -> None:
    proj = Project(name="P25_Gen_Proj")
    db_session.add(proj)
    db_session.flush()
    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/application",
        summary="List apps",
        request_schema={
            "security": [
                {"type": "apiKey", "in": "header", "name": "Authorization"},
                {"type": "apiKey", "in": "header", "name": "X-Gotify-Key"},
            ]
        },
        response_schema={"responses": {"200": {"schema": {"type": "array"}}}},
    )
    env = Environment(
        project_id=proj.id,
        name="gotify-like",
        base_url="http://127.0.0.1:9999",
        auth_config={
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/auth/local/login",
            "extract_source": "json",
            "extract_expr": "$.token",
            "inject_header": "X-Gotify-Key",
            "token_prefix": "",
        },
        auth_profiles={
            "member_a": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/auth/local/login",
                "extract_source": "json",
                "extract_expr": "$.token",
                "inject_header": "X-Gotify-Key",
                "token_prefix": "",
            }
        },
    )
    db_session.add_all([ep, env])
    db_session.commit()

    fake_single_output = json.dumps(
        {
            "cases": [
                {
                    "case_code": "TC_APP_001",
                    "module": "application",
                    "name": "管理员查询应用",
                    "case_type": "positive",
                    "priority": "P0",
                    "preconditions": ["环境已配置默认管理员鉴权"],
                    "steps": ["发送 GET /application 请求", "校验响应状态码与敏感信息防泄露"],
                    "expected_result": "返回 HTTP 200 且不包含 secret 字样",
                    "auth_profile": "admin",
                    "request": {"method": "GET", "path": "/application"},
                    "assertions": [
                        {"type": "status_code", "expected": 200},
                        {"type": "body_not_contains", "target": '"secret"', "expected": None},
                    ],
                }
            ]
        },
        ensure_ascii=False,
    )
    fake_single = _FakeLLMClient(fake_single_output)
    res_single = await generate_test_cases_for_endpoint(
        db_session,
        ep,
        env_id=env.id,
        probe=False,
        save=False,
        llm_client=fake_single,
    )
    assert res_single.specs[0].auth_profile is None
    bnc = [a for a in res_single.specs[0].assertions if a.type == "body_not_contains"]
    assert len(bnc) == 1 and bnc[0].target == "" and bnc[0].expected == '"secret"'
    # Prompt baseline 不再残留 Authorization: {{api_key}}
    user_prompt = fake_single.captured_messages[0][1]["content"]
    assert "{{api_key}}" not in user_prompt

    fake_flow = _FakeLLMClient(fake_single_output)
    res_flow = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [ep],
        env_id=env.id,
        probe=False,
        save=False,
        create_suite=False,
        llm_client=fake_flow,
    )
    assert res_flow.specs[0].auth_profile is None
    bnc_flow = [a for a in res_flow.specs[0].assertions if a.type == "body_not_contains"]
    assert len(bnc_flow) == 1 and bnc_flow[0].target == "" and bnc_flow[0].expected == '"secret"'


# ---------------------------------------------------------------------------
# 短板 4：只读探测剥离默认 auth_config 自定义头对应的多备选 {{api_key}}
# ---------------------------------------------------------------------------


async def test_probe_strips_api_key_placeholder_for_default_custom_header_auth(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_key: list[str] = []

    class _GotifyLikeHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/auth/local/login":
                self._send_json(200, {"token": "gotify-tok-demo"})
                return
            self._send_json(404, {"error": "not found"})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/application":
                key = self.headers.get("X-Gotify-Key", "")
                seen_key.append(key)
                if key == "gotify-tok-demo":
                    self._send_json(200, [{"id": 1, "name": "baseline-app"}])
                    return
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(404, {"error": "not found"})

    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    get_settings.cache_clear()
    server, base_url = _make_local_server(_GotifyLikeHandler)
    try:
        proj = Project(name="P25_Probe_Proj")
        db_session.add(proj)
        db_session.flush()
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/application",
            summary="Return all applications",
            request_schema={
                "security": [
                    {"type": "apiKey", "in": "header", "name": "Authorization"},
                    {"type": "apiKey", "in": "header", "name": "X-Gotify-Key"},
                    {"type": "apiKey", "in": "query", "name": "token"},
                ]
            },
            response_schema={
                "responses": {
                    "200": {
                        "schema": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["id", "name"],
                                "properties": {
                                    "id": {"type": "integer"},
                                    "name": {"type": "string"},
                                },
                            },
                        }
                    }
                }
            },
        )
        env_managed = Environment(
            project_id=proj.id,
            name="gotify-managed-env",
            base_url=base_url,
            auth_config={
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/auth/local/login",
                "extract_source": "json",
                "extract_expr": "$.token",
                "inject_header": "X-Gotify-Key",
                "token_prefix": "",
            },
        )
        env_unmanaged = Environment(
            project_id=proj.id,
            name="gotify-unmanaged-env",
            base_url=base_url,
        )
        db_session.add_all([ep, env_managed, env_unmanaged])
        db_session.commit()

        # 基线辅助函数契约校验
        assert "authorization" in resolve_baseline_strip_auth_headers(env_managed, ep, None)
        assert "x-gotify-key" in resolve_baseline_strip_auth_headers(env_managed, ep, None)
        assert resolve_baseline_strip_auth_headers(env_managed, ep, "none") == frozenset()
        assert resolve_baseline_strip_auth_headers(env_unmanaged, ep, None) == frozenset()
        assert "Authorization" in build_baseline_request(ep)["headers"]

        # 托管默认 auth_config 下：不误跳过，真实带 X-Gotify-Key 探测返回 200 骨架
        obs_ok = await probe_endpoints([ep], env_managed, settings=get_settings())
        assert obs_ok[ep.id].status == "ok"
        assert obs_ok[ep.id].status_code == 200
        assert obs_ok[ep.id].schema_conformance is True
        assert seen_key == ["gotify-tok-demo"]

        # 无鉴权环境仍正确跳过并报告缺少 api_key
        obs_skip = await probe_endpoints([ep], env_unmanaged, settings=get_settings())
        assert obs_skip[ep.id].status == "skipped"
        assert "api_key" in (obs_skip[ep.id].reason or "")
    finally:
        server.shutdown()
        server.server_close()
        get_settings.cache_clear()
