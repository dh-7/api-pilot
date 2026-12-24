"""Phase 21 专项测试：重放断言对齐（H11）、DDT 环境鉴权继承（H12）与无消息体保护（H3/H13）。"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.engine.extraction.assertions import evaluate_assertions
from api_pilot.engine.extractor import OMIT_SENTINEL
from api_pilot.models import ApiEndpoint, Environment, Project
from api_pilot.schemas.test_case import (
    AssertionRule,
    ExtractRule,
    LoadProfile,
    PollConfig,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.auth_posture import (
    resolve_env_managed_auth_headers,
    resolve_primary_auth_header,
    strip_managed_auth_placeholders,
)
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_gen.prompts import format_environment_context
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.coverage_planner import (
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.services.response_probe import ProbeObservation, probe_endpoints


def _mk_spec(
    case_code: str,
    name: str,
    *,
    case_type: str = "positive",
    method: str = "GET",
    path: str = "/api/items",
    headers: dict[str, Any] | None = None,
    assertions: list[AssertionRule] | None = None,
    extract: list[ExtractRule] | None = None,
    repeat: int = 1,
    load_profile: LoadProfile | None = None,
    poll_until: PollConfig | None = None,
    auth_profile: str | None = None,
    parameters: list[dict[str, Any]] | None = None,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="测试模块",
        name=name,
        case_type=case_type,  # type: ignore[arg-type]
        auth_profile=auth_profile,
        load_profile=load_profile,
        parameters=parameters or [],
        request=RequestSpec(
            method=method,
            path=path,
            headers=headers or {},
            repeat=repeat,
            poll_until=poll_until,
        ),
        extract=extract or [],
        assertions=assertions or [AssertionRule(type="status_code", target="", expected=200)],
    )


def _seed_project(db: Session, name: str) -> Project:
    proj = Project(name=name)
    db.add(proj)
    db.commit()
    db.refresh(proj)
    return proj


# ---------------------------------------------------------------------------
# 1. H11 重放断言对齐、展开、互斥冲突与 H8 协同
# ---------------------------------------------------------------------------


def test_h11_expands_scalars_singletons_and_candidate_sets() -> None:
    cases = [
        _mk_spec(
            "TC_SCALAR",
            "标量重放",
            case_type="idempotency",
            repeat=3,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=200)],
        ),
        _mk_spec(
            "TC_SINGLE",
            "单元素重放",
            case_type="idempotency",
            repeat=3,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200])],
        ),
        _mk_spec(
            "TC_NESTED_SINGLE",
            "单元素嵌套重放",
            case_type="idempotency",
            repeat=5,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[[200, 204]])],
        ),
        _mk_spec(
            "TC_CAND_4",
            "4元候选集误写",
            case_type="idempotency",
            repeat=3,
            assertions=[
                AssertionRule(type="repeat_statuses_eq", expected=[200, 400, 409, 422])
            ],
        ),
        _mk_spec(
            "TC_CAND_2",
            "2元候选集误写",
            case_type="idempotency",
            repeat=3,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200, 404])],
        ),
        _mk_spec(
            "TC_R1_CAND",
            "repeat1配4元候选集",
            case_type="idempotency",
            repeat=1,
            assertions=[
                AssertionRule(type="repeat_statuses_eq", expected=[200, 400, 409, 422])
            ],
        ),
    ]
    out, warns = apply_pre_grounding_hygiene(cases, None)
    assert out[0].assertions[0].expected == [200, 200, 200]
    assert out[1].assertions[0].expected == [200, 200, 200]
    assert out[2].assertions[0].expected == [
        [200, 204],
        [200, 204],
        [200, 204],
        [200, 204],
        [200, 204],
    ]
    assert out[3].assertions[0].expected == [
        [200, 400, 409, 422],
        [200, 400, 409, 422],
        [200, 400, 409, 422],
    ]
    assert out[4].assertions[0].expected == [[200, 404], [200, 404], [200, 404]]
    assert out[5].request.repeat == 2
    assert out[5].assertions[0].expected == [[200, 400, 409, 422], [200, 400, 409, 422]]
    assert sum(1 for w in warns if w.rule == "H11_repeat_assertion_guard" and w.auto_fixed) == 6


def test_h11_aligns_repeat_count_handles_conflicts_and_h8_priority() -> None:
    ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/items",
        response_schema={"status_code": "200"},
    )
    cases = [
        _mk_spec(
            "TC_SEQ_R1",
            "序列对齐2",
            case_type="idempotency",
            repeat=1,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200, 200])],
        ),
        _mk_spec(
            "TC_SEQ_NESTED",
            "嵌套序列对齐",
            case_type="idempotency",
            repeat=1,
            method="POST",
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[201, [201, 409]])],
        ),
        _mk_spec(
            "TC_SEQ_R3_TO_2",
            "重复元素序列缩至2",
            case_type="idempotency",
            repeat=3,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200, 200])],
        ),
        _mk_spec(
            "TC_CONS_ONLY",
            "仅一致性断言",
            case_type="idempotency",
            repeat=1,
            assertions=[
                AssertionRule(type="repeat_consistent_jsonpath", target="$.id", expected=None)
            ],
        ),
        _mk_spec(
            "TC_LP_CONFLICT",
            "负载冲突剥离重放",
            case_type="performance",
            load_profile=LoadProfile(concurrency=2, total_requests=4),
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200, 200])],
        ),
        _mk_spec(
            "TC_POLL_CONFLICT",
            "轮询冲突剥离重放",
            case_type="idempotency",
            poll_until=PollConfig(
                until_assertions=[AssertionRule(type="status_code", expected=200)]
            ),
            assertions=[
                AssertionRule(type="repeat_consistent_jsonpath", target="$.state", expected=None)
            ],
        ),
        _mk_spec(
            "TC_IDEM_WITH_LOAD",
            "幂等误带负载断言",
            case_type="idempotency",
            repeat=1,
            assertions=[
                AssertionRule(type="p95_latency_lt", expected=500),
                AssertionRule(type="repeat_statuses_eq", expected=[200, 200]),
            ],
        ),
        _mk_spec(
            "TC_PERF_WITH_REP",
            "性能误带重放断言",
            case_type="performance",
            repeat=1,
            assertions=[
                AssertionRule(type="p95_latency_lt", expected=500),
                AssertionRule(type="repeat_statuses_eq", expected=[200, 200]),
            ],
        ),
        _mk_spec(
            "TC_INVALID_EXP",
            "非法期望剥离",
            case_type="idempotency",
            repeat=2,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected="not-a-list")],
        ),
        _mk_spec(
            "TC_TOO_LONG",
            "超长序列剥离",
            case_type="idempotency",
            repeat=2,
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=[200] * 51)],
        ),
        _mk_spec(
            "TC_CONFLICT_LEN",
            "多条长度矛盾",
            case_type="idempotency",
            repeat=1,
            assertions=[
                AssertionRule(type="repeat_statuses_eq", expected=[200, 200]),
                AssertionRule(type="repeat_statuses_eq", expected=[200, 200, 200]),
            ],
        ),
        _mk_spec(
            "TC_DDT_SKIP",
            "DDT跳过",
            case_type="idempotency",
            repeat=1,
            parameters=[{"expected_status": 200}],
            assertions=[AssertionRule(type="repeat_statuses_eq", expected=200)],
        ),
    ]
    out, warns = apply_pre_grounding_hygiene(cases, ep)
    by_code = {s.case_code: s for s in out}

    assert by_code["TC_SEQ_R1"].request.repeat == 2
    assert by_code["TC_SEQ_NESTED"].request.repeat == 2
    assert by_code["TC_SEQ_R3_TO_2"].request.repeat == 2
    assert by_code["TC_CONS_ONLY"].request.repeat == 2

    # 互斥冲突剥离并保底 status_code
    assert [a.type for a in by_code["TC_LP_CONFLICT"].assertions] == ["status_code"]
    assert [a.type for a in by_code["TC_POLL_CONFLICT"].assertions] == ["status_code"]

    # H8 与 H11 协同优先级：idempotency 让位重放，performance 优先压测
    assert by_code["TC_IDEM_WITH_LOAD"].load_profile is None
    assert by_code["TC_IDEM_WITH_LOAD"].request.repeat == 2
    assert [a.type for a in by_code["TC_IDEM_WITH_LOAD"].assertions] == ["repeat_statuses_eq"]

    assert by_code["TC_PERF_WITH_REP"].load_profile is not None
    assert [a.type for a in by_code["TC_PERF_WITH_REP"].assertions] == ["p95_latency_lt"]

    # 非法/超长剥离保底 status_code；长度矛盾仅告警不盲改
    assert [a.type for a in by_code["TC_INVALID_EXP"].assertions] == ["status_code"]
    assert [a.type for a in by_code["TC_TOO_LONG"].assertions] == ["status_code"]
    assert by_code["TC_CONFLICT_LEN"].request.repeat == 1
    assert any(
        w.case_code == "TC_CONFLICT_LEN" and not w.auto_fixed
        for w in warns
        if w.rule == "H11_repeat_assertion_guard"
    )
    assert by_code["TC_DDT_SKIP"].request.repeat == 1


# ---------------------------------------------------------------------------
# 2. 环境鉴权头统一解析、DDT/合成继承、SEC_DDT 与 response_probe
# ---------------------------------------------------------------------------


def test_env_auth_header_helpers() -> None:
    ep_apikey = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/secure",
        request_schema={
            "security": [{"type": "apiKey", "in": "header", "name": "X-API-Key"}]
        },
    )
    env_def = Environment(
        project_id=1,
        name="def",
        base_url="http://localhost:8000",
        default_headers={"Authorization": "Bearer secret-jwt", "X-Tenant-Id": "t1", "X-Empty": ""},
        auth_profiles={"admin": {"type": "http_login", "inject_header": "X-Admin-Tok"}},
    )
    managed = resolve_env_managed_auth_headers(env_def)
    assert managed == frozenset({"authorization", "x-tenant-id"})
    assert "x-admin-tok" not in managed
    assert resolve_primary_auth_header(env_def, ep_apikey) == "Authorization"

    env_auth_cfg = Environment(
        project_id=1,
        name="cfg",
        base_url="http://localhost:8000",
        auth_config={"type": "http_login", "inject_header": "X-Session"},
        default_headers={"Authorization": "Bearer tok"},
    )
    assert resolve_env_managed_auth_headers(env_auth_cfg) == frozenset(
        {"x-session", "authorization"}
    )
    assert resolve_primary_auth_header(env_auth_cfg, ep_apikey) == "X-Session"
    assert resolve_primary_auth_header(None, ep_apikey) == "X-API-Key"

    cleaned = strip_managed_auth_placeholders(
        {
            "Authorization": "Bearer {{auth_token}}",
            "X-API-Key": "{{api_key}}",
            "X-Custom": "Bearer {{user_b_token}}",
            "X-Empty": "",
            "X-Bad": "Bearer invalid",
        },
        {"authorization"},
    )
    assert "Authorization" not in cleaned
    assert cleaned["X-API-Key"] == "{{api_key}}"
    assert cleaned["X-Custom"] == "Bearer {{user_b_token}}"
    assert cleaned["X-Empty"] == ""
    assert cleaned["X-Bad"] == "Bearer invalid"

    # format_environment_context 输出 default_headers 键名且绝不泄露值
    env_ctx, _vars = format_environment_context(env_def)
    assert env_ctx is not None
    assert "default_headers=[Authorization, X-Tenant-Id]" in env_ctx
    assert "secret-jwt" not in env_ctx


def test_ddt_and_protocol_synthesis_inherit_env_auth_and_sec_ddt_clears_auth() -> None:
    ep = ApiEndpoint(
        id=42,
        project_id=1,
        method="PATCH",
        path="/api/tasks/{id}",
        request_schema={
            "path_params": {"id": {"required": True, "schema": {"type": "integer"}}},
            "header_params": {
                "X-Tenant-Id": {"required": True, "schema": {"type": "string"}}
            },
            "security": [
                {"type": "http", "scheme": "bearer"},
                {"type": "apiKey", "in": "header", "name": "X-API-Key"},
            ],
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["title"],
                    "properties": {
                        "title": {"type": "string"},
                        "done": {"type": "boolean"},
                    },
                },
            },
        },
        response_schema={
            "status_code": "200",
            "schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
        },
    )

    # 未传入 env_managed_auth_headers 时保持原有行为
    default_mats = synthesize_ddt_matrices(ep, strategies=["negative"])
    assert any(
        "auth_token" in str(r.get("h_Authorization", "")) for r in default_mats[0].rows
    )

    # 传入 env_managed_auth_headers 后 NEG/BND/PW 零 {{auth_token}}
    managed = {"authorization", "x-api-key", "x-tenant-id"}
    mats = synthesize_ddt_matrices(
        ep,
        strategies=["positive", "boundary", "negative"],
        env_managed_auth_headers=managed,
    )
    for mat in mats:
        for row in mat.rows:
            assert "auth_token" not in str(row)
            assert "api_key" not in str(row)

    extras = synthesize_protocol_and_non_functional_cases(
        ep,
        strategies=["negative", "security", "performance", "idempotency"],
        env_managed_auth_headers=managed,
    )
    for spec in extras:
        if spec.case_code.endswith("_SEC_DDT_42"):
            by_pt = {}
            for row in spec.parameters:
                by_pt.setdefault(row["probe_point"], []).append(row)
            missing_row = by_pt["security:missing_auth"][0]
            # 显式空串清空多备选安全头，但绝不误清业务 default_header X-Tenant-Id
            assert missing_row["h_Authorization"] == ""
            assert missing_row["h_X_API_Key"] == ""
            assert missing_row["h_X_Tenant_Id"] != ""
            inv_rows = by_pt["security:invalid_token"]
            assert any("invalid.tampered.token" in str(r["h_Authorization"]) for r in inv_rows)
            assert any(r["h_X_API_Key"] == "invalid_tampered_key" for r in inv_rows)
            inj_row = by_pt["security:injection_probe"][0]
            assert inj_row["h_Authorization"] == OMIT_SENTINEL
        else:
            assert "auth_token" not in str(spec.request.headers)
            assert "api_key" not in str(spec.request.headers)
            if "idempotency:replay" in spec.coverage_points:
                rep_rule = next(a for a in spec.assertions if a.type == "repeat_statuses_eq")
                assert rep_rule.expected == [200, [200, 304, 400, 409, 422]]


def test_h12_strips_redundant_auth_and_freezes_tampered_concat() -> None:
    cases = [
        _mk_spec(
            "TC_REDUNDANT",
            "冗余Bearer头",
            headers={"Authorization": "Bearer {{auth_token}}", "X-Trace": "1"},
        ),
        _mk_spec(
            "TC_CONCAT",
            "拼接篡改头",
            case_type="security",
            headers={"Authorization": "Bearer {{auth_token}}tampered"},
        ),
        _mk_spec(
            "TC_BASIC",
            "保留BasicAuth",
            headers={"Authorization": "Basic {{auth_token}}"},
        ),
        _mk_spec(
            "TC_PROFILE",
            "指定身份槽位保留",
            auth_profile="member",
            headers={"Authorization": "Bearer {{auth_token}}"},
        ),
        _mk_spec(
            "TC_EXTRACTED",
            "上游提取变量保留",
            headers={"Authorization": "Bearer {{auth_token}}"},
        ),
    ]
    out, warns = apply_case_hygiene(
        cases,
        None,
        managed_auth_headers={"authorization"},
        extracted_vars=set(),
    )
    by_code = {s.case_code: s for s in out}
    assert "Authorization" not in by_code["TC_REDUNDANT"].request.headers
    assert by_code["TC_REDUNDANT"].request.headers["X-Trace"] == "1"
    assert (
        by_code["TC_CONCAT"].request.headers["Authorization"]
        == "Bearer invalid_tampered_tokentampered"
    )
    assert by_code["TC_BASIC"].request.headers["Authorization"] == "Basic {{auth_token}}"
    assert by_code["TC_PROFILE"].request.headers["Authorization"] == "Bearer {{auth_token}}"
    # TC_REDUNDANT、TC_CONCAT 与（本轮未传入 extracted_vars 的）TC_EXTRACTED 共 3 条触发修复
    assert sum(1 for w in warns if w.rule == "H12_env_managed_auth_header" and w.auto_fixed) == 3

    # 同批/上游提取了 auth_token 时绝不移除
    kept_out, _ = apply_case_hygiene(
        [cases[4]],
        None,
        managed_auth_headers={"authorization"},
        extracted_vars={"auth_token"},
    )
    assert kept_out[0].request.headers["Authorization"] == "Bearer {{auth_token}}"


async def test_response_probe_strips_managed_default_header_placeholders(
    monkeypatch: Any,
) -> None:
    ep = ApiEndpoint(
        id=9,
        project_id=1,
        method="GET",
        path="/api/profile",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    env = Environment(
        id=1,
        project_id=1,
        name="def-hdr",
        base_url="http://127.0.0.1:9999",
        global_vars={},
        secret_vars={},
        default_headers={"Authorization": "Bearer env-managed-jwt"},
    )

    captured: list[dict[str, Any]] = []

    async def _fake_exec(payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        captured.extend(payload.get("cases") or [])
        return {
            "case_results": [
                {
                    "case_id": 9,
                    "actual_response": {"status_code": 200, "json": {"id": 1}, "text": '{"id":1}'},
                }
            ]
        }

    monkeypatch.setattr("api_pilot.services.response_probe.run_isolated_executor", _fake_exec)
    obs = await probe_endpoints(
        [ep],
        env,
        settings=Settings(allow_private_network_urls=True),
    )
    assert obs[9].status == "ok"
    assert captured and "Authorization" not in (captured[0]["request"].get("headers") or {})


# ---------------------------------------------------------------------------
# 3. H3 / H13 无消息体状态码保护、PW_DDT 守卫与 repeat 304 兼容
# ---------------------------------------------------------------------------


def test_h3_h13_protect_304_204_head_without_harming_200_cache_miss() -> None:
    ep_head = ApiEndpoint(
        id=10,
        project_id=1,
        method="HEAD",
        path="/api/files/{id}",
        response_schema={
            "status_code": "200",
            "schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
        },
    )
    obs_200 = ProbeObservation(
        endpoint_id=10,
        method="GET",
        path="/api/filters/1",
        status="ok",
        status_code=200,
        schema_conformance=True,
    )
    c_304_mix = _mk_spec(
        "TC_304_MIX",
        "条件缓存混合",
        headers={"If-None-Match": '"v1"'},
        assertions=[
            AssertionRule(type="status_code", expected=[200, 304]),
            AssertionRule(type="json_schema", expected={}),
            AssertionRule(type="jsonpath_exists", target="$.id", expected=True),
            AssertionRule(type="jsonpath_exists", target="$.err", expected=False),
            AssertionRule(type="header_exists", target="ETag", expected=True),
            AssertionRule(type="repeat_consistent_jsonpath", target="$.id", expected=None),
        ],
    )
    c_304_only = _mk_spec(
        "TC_304_ONLY",
        "纯304",
        assertions=[
            AssertionRule(type="status_code", expected=304),
            AssertionRule(type="json_schema", expected={}),
            AssertionRule(type="body_contains", expected="ok"),
            AssertionRule(type="body_not_contains", expected="Traceback"),
            AssertionRule(type="repeat_consistent_jsonpath", target="$.id", expected=None),
        ],
    )
    c_200_cache_miss = _mk_spec(
        "TC_200_MISS",
        "缓存未命中200",
        headers={"If-None-Match": '"miss"'},
        assertions=[
            AssertionRule(type="status_code", expected=200),
            AssertionRule(type="jsonpath_exists", target="$.id", expected=True),
        ],
    )
    c_head = _mk_spec(
        "TC_HEAD",
        "HEAD请求",
        method="HEAD",
        assertions=[
            AssertionRule(type="status_code", expected=200),
            AssertionRule(type="json_schema", expected={}),
        ],
    )

    pre_out, pre_warns = apply_pre_grounding_hygiene(
        [c_304_mix, c_304_only, c_200_cache_miss, c_head],
        ep_head,
    )
    by_code = {s.case_code: s for s in pre_out}
    # 混合 [200, 304] 移除 json_schema 与正体 JSONPath，保留 exists(False)/header/repeat
    assert [(a.type, a.target) for a in by_code["TC_304_MIX"].assertions] == [
        ("status_code", ""),
        ("jsonpath_exists", "$.err"),
        ("header_exists", "ETag"),
        ("repeat_consistent_jsonpath", "$.id"),
    ]
    # 纯 304 同时移除 body_contains 与 repeat_consistent_jsonpath
    assert [a.type for a in by_code["TC_304_ONLY"].assertions] == [
        "status_code",
        "body_not_contains",
    ]
    # 带 If-None-Match 但期望纯 200 绝不误伤
    assert [a.type for a in by_code["TC_200_MISS"].assertions] == [
        "status_code",
        "jsonpath_exists",
    ]
    assert [a.type for a in by_code["TC_HEAD"].assertions] == ["status_code"]
    assert any(w.rule == "H13_no_body_status_guard" for w in pre_warns)

    # H3 对 304 / [200, 304] / 204 / HEAD 禁止追加 json_schema，仅对纯 200 追加
    c_204 = _mk_spec(
        "TC_204",
        "204无体",
        assertions=[AssertionRule(type="status_code", expected=204)],
    )
    h3_out, _ = apply_case_hygiene(
        [
            by_code["TC_304_MIX"],
            by_code["TC_304_ONLY"],
            c_204,
            by_code["TC_HEAD"],
            c_200_cache_miss,
        ],
        None,
        observation=obs_200,
    )
    h3_map = {s.case_code: s for s in h3_out}
    assert not any(a.type == "json_schema" for a in h3_map["TC_304_MIX"].assertions)
    assert not any(a.type == "json_schema" for a in h3_map["TC_304_ONLY"].assertions)
    assert not any(a.type == "json_schema" for a in h3_map["TC_204"].assertions)
    assert not any(a.type == "json_schema" for a in h3_map["TC_HEAD"].assertions)
    assert any(a.type == "json_schema" for a in h3_map["TC_200_MISS"].assertions)

    # PW_DDT 对 HEAD / 204 不追加 json_schema
    ep_204 = ApiEndpoint(
        id=11,
        project_id=1,
        method="POST",
        path="/api/ack",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "properties": {
                        "a": {"type": "boolean"},
                        "b": {"type": "boolean"},
                    },
                },
            }
        },
        response_schema={
            "status_code": "204",
            "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
        },
    )
    pw_mats = synthesize_ddt_matrices(ep_204, strategies=["positive"])
    assert pw_mats
    assert not any(a.type == "json_schema" for a in pw_mats[0].case_spec.assertions)


def test_repeat_consistent_jsonpath_accepts_304_only_in_non_strict_mode() -> None:
    res_ok = evaluate_assertions(
        [{"type": "repeat_consistent_jsonpath", "target": "$.id", "expected": None}],
        status_code=304,
        response_json=None,
        duration_ms=10,
        repeat_statuses=[200, 304, 304],
        repeat_responses_json=[{"id": 7}, None, None],
    )
    assert res_ok[0]["passed"] is True

    res_strict = evaluate_assertions(
        [{"type": "repeat_consistent_jsonpath", "target": "$.id", "expected": "strict"}],
        status_code=304,
        response_json=None,
        duration_ms=10,
        repeat_statuses=[200, 304, 304],
        repeat_responses_json=[{"id": 7}, None, None],
    )
    assert res_strict[0]["passed"] is False

    res_500 = evaluate_assertions(
        [{"type": "repeat_consistent_jsonpath", "target": "$.id", "expected": None}],
        status_code=500,
        response_json=None,
        duration_ms=10,
        repeat_statuses=[200, 500, 500],
        repeat_responses_json=[{"id": 7}, None, None],
    )
    assert res_500[0]["passed"] is False


# ---------------------------------------------------------------------------
# 4. 端到端 Mock（单接口 + 串联流）
# ---------------------------------------------------------------------------


async def test_e2e_mock_single_and_flow_inherit_default_headers(db_session: Session) -> None:
    proj = _seed_project(db_session, "p21_e2e")
    env = Environment(
        project_id=proj.id,
        name="jwt-header",
        base_url="http://127.0.0.1:9999",
        global_vars={},
        secret_vars={},
        default_headers={"Authorization": "Bearer static-eval-jwt"},
    )
    ep_login = ApiEndpoint(
        project_id=proj.id,
        method="POST",
        path="/api/login",
        request_schema={},
        response_schema={"status_code": "200"},
    )
    ep_tasks = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/tasks",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    db_session.add_all([env, ep_login, ep_tasks])
    db_session.commit()
    db_session.refresh(env)
    db_session.refresh(ep_login)
    db_session.refresh(ep_tasks)

    settings = Settings(llm_mode="mock")
    client = LLMClient(settings=settings)

    single_res = await generate_test_cases_for_endpoint(
        db_session,
        ep_tasks,
        strategies=["positive", "negative", "security", "performance", "idempotency"],
        coverage_level="exhaustive",
        env_id=env.id,
        probe=False,
        save=False,
        llm_client=client,
        settings=settings,
    )
    for spec in single_res.specs:
        assert "auth_token" not in str(spec.request.headers)
        for row in spec.parameters:
            assert "auth_token" not in str(row)

    flow_res = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [ep_login, ep_tasks],
        env_id=env.id,
        probe=False,
        save=False,
        llm_client=client,
        settings=settings,
    )
    assert flow_res.specs
