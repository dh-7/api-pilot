"""Phase 22 (ADR-036) 专项回归：exists 空值语义、非空路径采样、H15 字段豁免与 H16 模板修复。"""

from __future__ import annotations

import pytest

from api_pilot.engine.extraction.assertions import _parse_exists_expected, evaluate_assertions
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    AssertionRule,
    RequestSpec,
    TestCaseSpec,
    build_default_expected_result,
)
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.coverage.point_planner import build_baseline_request
from api_pilot.services.coverage_planner import synthesize_ddt_matrices
from api_pilot.services.pytest_exporter import _HELPERS_PY
from api_pilot.specs.schema_utils import sample_valid_value


def _make_endpoint(
    *,
    ep_id: int = 1,
    method: str = "GET",
    path: str = "/system/time",
    request_schema: dict | None = None,
    response_schema: dict | None = None,
) -> ApiEndpoint:
    return ApiEndpoint(
        id=ep_id,
        project_id=1,
        method=method,
        path=path,
        summary="test",
        tags=["System"],
        request_schema=request_schema or {},
        response_schema=response_schema or {},
    )


def _make_spec(
    *,
    case_code: str = "TC_TEST_001",
    name: str = "测试",
    case_type: str = "positive",
    request: RequestSpec | None = None,
    assertions: list[AssertionRule] | None = None,
    parameters: list[dict] | None = None,
    data_file: str | None = None,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="测试模块",
        name=name,
        case_type=case_type,  # type: ignore[arg-type]
        priority="P1",
        preconditions=["前置就绪"],
        steps=["1. 发送请求"],
        expected_result="校验响应",
        request=request or RequestSpec(method="GET", path="/system/time"),
        assertions=assertions
        or [AssertionRule(type="status_code", target="", expected=200)],
        parameters=parameters or [],
        data_file=data_file,
    )


# ---------------------------------------------------------------------------
# 修复 1：jsonpath_exists / header_exists 空值语义统一与 H14
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected_bool"),
    [
        (None, True),
        ("", True),
        ("   ", True),
        (True, True),
        ("true", True),
        ("TRUE", True),
        ("1", True),
        ("yes", True),
        (False, False),
        ("false", False),
        (" False ", False),
        ("0", False),
        ("no", False),
        (0, False),
        (1, True),
    ],
)
def test_parse_exists_expected_consistency(raw: object, expected_bool: bool) -> None:
    assert _parse_exists_expected(raw) is expected_bool


def test_evaluate_assertions_exists_empty_string_means_true() -> None:
    results = evaluate_assertions(
        [
            {"type": "jsonpath_exists", "target": "$.id", "expected": ""},
            {"type": "jsonpath_exists", "target": "$.missing", "expected": "false"},
            {"type": "header_exists", "target": "Content-Type", "expected": ""},
            {"type": "header_exists", "target": "X-Absent", "expected": False},
        ],
        status_code=200,
        response_json={"id": 42},
        duration_ms=10,
        response_headers={"content-type": "application/json"},
    )
    assert all(item["passed"] for item in results), results


def test_pytest_exporter_helpers_exists_semantics() -> None:
    assert "def _parse_exists_expected(" in _HELPERS_PY
    assert "want_exists = _parse_exists_expected(expected)" in _HELPERS_PY
    assert "has_hdr = target.lower() in {k.lower() for k in resp.headers}" in _HELPERS_PY


def test_default_expected_result_exists_empty_and_false() -> None:
    summary = build_default_expected_result(
        [
            AssertionRule(type="jsonpath_exists", target="$.id", expected=""),
            AssertionRule(type="jsonpath_exists", target="$.secret", expected="false"),
            AssertionRule(type="header_exists", target="Content-Type", expected=""),
            AssertionRule(type="header_exists", target="Server", expected=False),
        ]
    )
    assert "$.id 存在" in summary
    assert "$.secret 不存在" in summary
    assert "响应头 Content-Type 存在" in summary
    assert "响应头 Server 不存在" in summary


def test_h14_normalizes_exists_and_skips_ddt_templates() -> None:
    ep = _make_endpoint()
    s1 = _make_spec(
        case_code="TC_H14_1",
        assertions=[
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_exists", target="$.id", expected=""),
            AssertionRule(type="header_exists", target="Content-Type", expected=""),
            AssertionRule(type="jsonpath_exists", target="$.err", expected="false"),
            AssertionRule(type="jsonpath_exists", target="$.x", expected="{{want_x}}"),
        ],
    )
    cleaned, warns = apply_pre_grounding_hygiene([s1], ep)
    by_target = {a.target: a.expected for a in cleaned[0].assertions}
    assert by_target["$.id"] is True
    assert by_target["Content-Type"] is True
    assert by_target["$.err"] is False
    assert by_target["$.x"] == "{{want_x}}"
    assert sum(1 for w in warns if w.rule == "H14_exists_expected_normalize") == 3


# ---------------------------------------------------------------------------
# 修复 2：路径参数非空枚举采样、可用变量优先绑定与多参数路径安全替换
# ---------------------------------------------------------------------------


def test_sample_valid_value_skips_empty_enum_entry() -> None:
    assert (
        sample_valid_value({"type": "string", "enum": ["", "batteries", "chores"]}) == "batteries"
    )
    assert sample_valid_value({"type": "string", "enum": ["   ", None, "products"]}) == "products"
    assert sample_valid_value({"type": "string", "enum": [""]}) == ""


def test_build_baseline_request_avoids_empty_path_segment_and_binds_available_vars() -> None:
    ep = _make_endpoint(
        ep_id=10,
        method="PUT",
        path="/objects/{entity}/{objectId}",
        request_schema={
            "path_params": {
                "entity": {
                    "required": True,
                    "schema": {"type": "string", "enum": ["", "products"]},
                },
                "objectId": {"required": True, "schema": {"type": "integer"}},
            },
            "body": {"content_type": "application/json", "schema": {"type": "object"}},
        },
    )
    b_no_vars = build_baseline_request(ep)
    assert b_no_vars["path"] == "/objects/products/1"
    assert "//" not in b_no_vars["path"]

    b_with_vars = build_baseline_request(ep, available_vars=["entity", "objectId"])
    assert b_with_vars["path"] == "/objects/{{entity}}/{{objectId}}"


def test_synthesize_ddt_matrices_multi_path_override_has_no_raw_brace() -> None:
    ep = _make_endpoint(
        ep_id=10,
        method="PUT",
        path="/objects/{entity}/{objectId}",
        request_schema={
            "path_params": {
                "entity": {
                    "required": True,
                    "schema": {"type": "string", "enum": ["", "products"]},
                },
                "objectId": {"required": True, "schema": {"type": "integer", "minimum": 1}},
            },
            "body": {
                "content_type": "application/json",
                "schema": {"type": "object", "properties": {"name": {"type": "string"}}},
            },
        },
        response_schema={"status_code": "204", "responses": {"204": {}}},
    )
    matrices = synthesize_ddt_matrices(
        ep,
        strategies=["negative", "boundary", "positive"],
        available_vars=["entity", "objectId"],
    )
    assert matrices
    import re

    raw_single_brace = re.compile(r"(?<!\{)\{[a-zA-Z_][a-zA-Z0-9_]*\}(?!\})")
    for m in matrices:
        for row in m.rows:
            rp = str(row.get("req_path") or "")
            if rp:
                assert "//" not in rp, f"empty path segment in {rp}"
                assert not rp.endswith("/"), f"trailing empty path segment in {rp}"
                assert not raw_single_brace.search(rp), f"unrendered placeholder in {rp}"


# ---------------------------------------------------------------------------
# 修复 3：H15 body_not_contains 与 2xx 合法响应属性名冲突豁免
# ---------------------------------------------------------------------------


def test_h15_removes_conflicting_leak_pattern_only_when_2xx_allowed() -> None:
    ep = _make_endpoint(
        method="GET",
        path="/system/time",
        response_schema={
            "status_code": "200",
            "responses": {
                "200": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "time_local_sqlite3": {"type": "string"},
                            "timezone": {"type": "string"},
                        },
                    }
                }
            },
        },
    )
    mixed_spec = _make_spec(
        case_code="TC_SYSTEM_TIME_004",
        case_type="boundary",
        assertions=[
            AssertionRule(type="status_code", target="", expected=[200, 400]),
            AssertionRule(type="body_not_contains", target="", expected="Traceback"),
            AssertionRule(type="body_not_contains", target="", expected="sqlite3"),
            AssertionRule(
                type="body_not_contains",
                target="",
                expected=["sqlite3", "SQLSyntaxError"],
            ),
        ],
    )
    pure_err_spec = _make_spec(
        case_code="TC_SYSTEM_TIME_ERR",
        case_type="negative",
        assertions=[
            AssertionRule(type="status_code", target="", expected=[400, 500]),
            AssertionRule(type="body_not_contains", target="", expected="sqlite3"),
        ],
    )
    cleaned, warns = apply_case_hygiene([mixed_spec, pure_err_spec], ep)
    mixed_bnc = [a.expected for a in cleaned[0].assertions if a.type == "body_not_contains"]
    assert mixed_bnc == ["Traceback", ["SQLSyntaxError"]]
    assert any(w.rule == "H15_leak_pattern_schema_conflict" for w in warns)

    err_bnc = [a.expected for a in cleaned[1].assertions if a.type == "body_not_contains"]
    assert "sqlite3" in err_bnc


# ---------------------------------------------------------------------------
# 修复 4：H16 模板函数 '$' 前缀修复与未知函数告警
# ---------------------------------------------------------------------------


def test_h16_repairs_known_missing_dollar_and_warns_unknown() -> None:
    ep = _make_endpoint(method="POST", path="/objects/userfields")
    spec = _make_spec(
        case_code="TC_OBJECTS_011_3",
        case_type="positive",
        request=RequestSpec(
            method="POST",
            path="/objects/userfields",
            json_body={
                "name": "uf_{{random_str(6)}}",
                "count": "{{random_int(1, 10)}}",
                "plain_var": "{{uuid}}",
                "ts_var": "{{timestamp}}",
                "unknown": "{{foo_bar(1)}}",
            },
        ),
        assertions=[
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="body_not_contains", target="", expected="{{random_str(4)}}"),
        ],
    )
    cleaned, warns = apply_pre_grounding_hygiene([spec], ep)
    body = cleaned[0].request.json_body
    assert body["name"] == "uf_{{$random_str(6)}}"
    assert body["count"] == "{{$random_int(1, 10)}}"
    assert body["plain_var"] == "{{uuid}}"
    assert body["ts_var"] == "{{timestamp}}"
    assert body["unknown"] == "{{foo_bar(1)}}"
    assert cleaned[0].assertions[1].expected == "{{$random_str(4)}}"
    warn_rules = [w.rule for w in warns]
    assert "H16_template_func_prefix_repair" in warn_rules
    assert "H16_unknown_template_function" in warn_rules
    unknown_w = next(w for w in warns if w.rule == "H16_unknown_template_function")
    assert unknown_w.auto_fixed is False


def test_phase22_pre_and_post_hygiene_combined() -> None:
    ep = _make_endpoint(
        method="POST",
        path="/objects/{entity}",
        request_schema={
            "path_params": {
                "entity": {"required": True, "schema": {"type": "string", "enum": ["", "products"]}}
            }
        },
        response_schema={
            "status_code": "200",
            "responses": {
                "200": {
                    "schema": {
                        "type": "object",
                        "properties": {"time_local_sqlite3": {"type": "string"}},
                    }
                }
            },
        },
    )
    spec = _make_spec(
        request=RequestSpec(
            method="POST",
            path="/objects/products",
            json_body={"name": "item_{{random_str(6)}}"},
        ),
        assertions=[
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_exists", target="$.time_local_sqlite3", expected=""),
            AssertionRule(type="body_not_contains", target="", expected="sqlite3"),
        ],
    )
    pre, w_pre = apply_pre_grounding_hygiene([spec], ep)
    post, w_post = apply_case_hygiene(pre, ep)
    assert post[0].request.json_body["name"] == "item_{{$random_str(6)}}"
    assert post[0].assertions[1].expected is True
    assert not any(
        a.type == "body_not_contains" and a.expected == "sqlite3" for a in post[0].assertions
    )
    rules = {w.rule for w in (*w_pre, *w_post)}
    expected_rules = {
        "H14_exists_expected_normalize",
        "H15_leak_pattern_schema_conflict",
        "H16_template_func_prefix_repair",
    }
    assert expected_rules <= rules
