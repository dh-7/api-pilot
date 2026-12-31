"""R2-FIX5 回归：覆盖率空体、风险路径查询、自愈反放宽、通知业务码与调度锁续期。"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

import pytest

from api_pilot.models import TestCase
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services import scheduler_service
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    validate_no_assertion_weakening,
)
from api_pilot.services.case_risk import assess_case_risk
from api_pilot.services.coverage.evaluator import (
    extract_case_coverage_signals,
    match_case_against_point,
)
from api_pilot.services.coverage.models import PlannedCoveragePoint
from api_pilot.services.notification_service import evaluate_provider_response
from api_pilot.services.scheduler_service import run_with_renewed_lock


def _negative_case(request_data: dict[str, Any]) -> TestCase:
    return TestCase(
        id=1,
        project_id=1,
        case_code="TC_R2_FIX5",
        module="widgets",
        name="missing body field",
        case_type="negative",
        priority="P1",
        request_data=request_data,
        assertions=[{"type": "status_code", "target": "", "expected": 422}],
    )


def _matches_missing_body(case: TestCase) -> bool:
    signal = extract_case_coverage_signals(case)
    point = PlannedCoveragePoint(
        key="param:missing:body.name",
        category="param_validation",
        title="missing body.name",
        description="missing body.name",
        expected_statuses=[400, 422],
    )
    return bool(match_case_against_point(point, [signal]))


def test_p2_042_missing_body_matches_omitted_or_none_json_body() -> None:
    """省略 json_body 或显式 None 且无其他请求体时等价空对象，可命中缺失字段点位。"""
    omitted = _negative_case({"method": "POST", "path": "/widgets"})
    explicit_none = _negative_case(
        {"method": "POST", "path": "/widgets", "json_body": None}
    )
    assert _matches_missing_body(omitted) is True
    assert _matches_missing_body(explicit_none) is True

    form_case = _negative_case(
        {
            "method": "POST",
            "path": "/widgets",
            "form_body": {"name": "alice"},
        }
    )
    assert _matches_missing_body(form_case) is False


def test_p2_050_risk_detects_admin_status_and_embedded_query_roles() -> None:
    """admin 启停路径与路径内嵌查询串角色变更均命中账号高危规则 R2。"""
    admin_status = {
        "name": "PUT /admin/1/status",
        "request": {
            "method": "PUT",
            "path": "/admin/1/status",
            "json_body": {"status": "disabled"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    res_admin = assess_case_risk(admin_status)
    assert res_admin.risk_level == "high"
    assert "R2_account_mutation" in res_admin.matched_rules

    embedded_query = {
        "name": "PATCH /users/1?role=admin",
        "request": {"method": "PATCH", "path": "/users/1?role=admin"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    res_query = assess_case_risk(embedded_query)
    assert res_query.risk_level == "high"
    assert "R2_account_mutation" in res_query.matched_rules


def _schema_spec() -> TestCaseSpec:
    return TestCaseSpec(
        name="SchemaGuardCase",
        case_type="positive",
        request=RequestSpec(method="GET", path="/items"),
        assertions=[
            AssertionRule(
                type="json_schema",
                target="$",
                expected={
                    "type": "object",
                    "required": ["id", "name"],
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                    },
                },
            ),
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_eq", target="$.id", expected=1),
            AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
        ],
    )


def test_p2_051_anti_weakening_blocks_removal_downgrade_and_schema_widening() -> None:
    """删除目标、降级补偿凑数、删 schema 属性或去 type 均必须被反放宽护栏拒绝。"""
    orig = _schema_spec()

    removed_target = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                orig.assertions[1],
                orig.assertions[3],
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(orig, removed_target)

    downgraded_compensated = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                orig.assertions[1],
                AssertionRule(type="jsonpath_exists", target="$.id", expected=True),
                AssertionRule(type="jsonpath_eq", target="$.extra", expected=1),
                orig.assertions[3],
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError, match="downgrade"):
        validate_no_assertion_weakening(orig, downgraded_compensated)

    removed_property = orig.model_copy(
        update={
            "assertions": [
                AssertionRule(
                    type="json_schema",
                    target="$",
                    expected={
                        "type": "object",
                        "required": ["id", "name"],
                        "properties": {"id": {"type": "integer"}},
                    },
                ),
                *orig.assertions[1:],
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(orig, removed_property)

    removed_type = orig.model_copy(
        update={
            "assertions": [
                AssertionRule(
                    type="json_schema",
                    target="$",
                    expected={
                        "type": "object",
                        "required": ["id", "name"],
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {},
                        },
                    },
                ),
                *orig.assertions[1:],
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(orig, removed_type)


def test_p2_051_allows_legitimate_jsonpath_target_rename() -> None:
    """字段重命名（$.order_id -> $.orderId）保持同等强度与强断言总数时允许通过。"""
    orig = TestCaseSpec(
        name="RenameCase",
        case_type="positive",
        request=RequestSpec(method="GET", path="/orders"),
        assertions=[
            AssertionRule(
                type="json_schema",
                target="$",
                expected={
                    "type": "object",
                    "required": ["order_id", "name"],
                    "properties": {
                        "order_id": {"type": "integer"},
                        "name": {"type": "string"},
                    },
                },
            ),
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_eq", target="$.order_id", expected=1),
            AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
        ],
    )
    renamed = orig.model_copy(
        update={
            "assertions": [
                orig.assertions[0],
                orig.assertions[1],
                AssertionRule(type="jsonpath_eq", target="$.orderId", expected=1),
                orig.assertions[3],
            ]
        }
    )
    validate_no_assertion_weakening(orig, renamed)


def _schema_spec_with(schema: dict[str, Any]) -> TestCaseSpec:
    return TestCaseSpec(
        name="SchemaGuardCase",
        case_type="positive",
        request=RequestSpec(method="GET", path="/items"),
        assertions=[
            AssertionRule(type="json_schema", target="$", expected=schema),
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_eq", target="$.id", expected=1),
            AssertionRule(type="jsonpath_eq", target="$.name", expected="alpha"),
        ],
    )


def _patched_schema_spec(orig: TestCaseSpec, schema: dict[str, Any]) -> TestCaseSpec:
    return orig.model_copy(
        update={
            "assertions": [
                AssertionRule(type="json_schema", target="$", expected=schema),
                *orig.assertions[1:],
            ]
        }
    )


@pytest.mark.parametrize(
    ("orig_schema", "new_schema"),
    [
        # additionalProperties：删除、放宽为 true 或删除子 Schema
        (
            {"type": "object", "additionalProperties": False},
            {"type": "object"},
        ),
        (
            {"type": "object", "additionalProperties": False},
            {"type": "object", "additionalProperties": True},
        ),
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "object"},
        ),
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "object", "additionalProperties": True},
        ),
        # 数组边界与 items 子 Schema
        ({"type": "array", "minItems": 2}, {"type": "array"}),
        ({"type": "array", "minItems": 2}, {"type": "array", "minItems": 1}),
        ({"type": "array", "maxItems": 5}, {"type": "array"}),
        ({"type": "array", "maxItems": 5}, {"type": "array", "maxItems": 6}),
        ({"type": "array", "items": {"type": "string"}}, {"type": "array"}),
        (
            {"type": "array", "items": {"type": "string", "minLength": 5}},
            {"type": "array", "items": {"type": "string", "minLength": 3}},
        ),
        (
            {"type": "array", "items": [{"type": "string"}, {"type": "integer"}]},
            {"type": "array", "items": [{"type": "string"}]},
        ),
        # nullable 放宽类型集合
        ({"type": "integer"}, {"type": "integer", "nullable": True}),
        # exclusiveMinimum / exclusiveMaximum（兼容布尔与数值）
        (
            {"type": "integer", "minimum": 0, "exclusiveMinimum": True},
            {"type": "integer", "minimum": 0},
        ),
        (
            {"type": "integer", "minimum": 0, "exclusiveMinimum": True},
            {"type": "integer", "minimum": 0, "exclusiveMinimum": False},
        ),
        (
            {"type": "integer", "exclusiveMinimum": 5},
            {"type": "integer", "exclusiveMinimum": 4},
        ),
        (
            {"type": "integer", "maximum": 10, "exclusiveMaximum": True},
            {"type": "integer", "maximum": 10},
        ),
        (
            {"type": "number", "exclusiveMaximum": 10},
            {"type": "number", "exclusiveMaximum": 11},
        ),
        # multipleOf 删除或放宽
        ({"type": "integer", "multipleOf": 10}, {"type": "integer"}),
        (
            {"type": "integer", "multipleOf": 10},
            {"type": "integer", "multipleOf": 5},
        ),
        (
            {"type": "integer", "multipleOf": 10},
            {"type": "integer", "multipleOf": 1},
        ),
        # uniqueItems
        ({"type": "array", "uniqueItems": True}, {"type": "array"}),
        (
            {"type": "array", "uniqueItems": True},
            {"type": "array", "uniqueItems": False},
        ),
        # const / enum
        ({"type": "string", "const": "fixed"}, {"type": "string"}),
        (
            {"type": "string", "const": "fixed"},
            {"type": "string", "const": "changed"},
        ),
        (
            {"type": "string", "enum": ["a", "b"]},
            {"type": "string", "enum": ["a", "b", "c"]},
        ),
        ({"type": "string", "enum": ["a", "b"]}, {"type": "string"}),
        (
            {"type": "string", "enum": ["a", "b"]},
            {"type": "string", "const": "c"},
        ),
        # minProperties / maxProperties
        ({"type": "object", "minProperties": 1}, {"type": "object"}),
        (
            {"type": "object", "minProperties": 2},
            {"type": "object", "minProperties": 1},
        ),
        ({"type": "object", "maxProperties": 5}, {"type": "object"}),
        (
            {"type": "object", "maxProperties": 5},
            {"type": "object", "maxProperties": 6},
        ),
        # patternProperties：删除正则键与子 Schema 弱化
        (
            {"type": "object", "patternProperties": {"^x-": {"type": "string"}}},
            {"type": "object"},
        ),
        (
            {
                "type": "object",
                "patternProperties": {"^x-": {"type": "string", "minLength": 5}},
            },
            {
                "type": "object",
                "patternProperties": {"^x-": {"type": "string", "minLength": 2}},
            },
        ),
        # prefixItems：删除、缩短与子 Schema 弱化
        (
            {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]},
            {"type": "array"},
        ),
        (
            {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]},
            {"type": "array", "prefixItems": [{"type": "string"}]},
        ),
        (
            {"type": "array", "prefixItems": [{"type": "string", "minLength": 4}]},
            {"type": "array", "prefixItems": [{"type": "string", "minLength": 2}]},
        ),
        # contains / allOf / anyOf / oneOf / not
        (
            {"type": "array", "contains": {"type": "integer"}},
            {"type": "array"},
        ),
        (
            {"type": "object", "allOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object"},
        ),
        (
            {"type": "object", "allOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object", "allOf": [{"required": ["a"]}]},
        ),
        (
            {"type": "object", "allOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object", "allOf": [{"required": ["a"]}, {"type": "object"}]},
        ),
        (
            {"type": "object", "anyOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {
                "type": "object",
                "anyOf": [{"required": ["a"]}, {"required": ["b"]}, {}],
            },
        ),
        (
            {"type": "object", "oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {
                "type": "object",
                "oneOf": [{"required": ["a"]}, {"required": ["b"]}, {}],
            },
        ),
        (
            {"type": "object", "oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object"},
        ),
        (
            {"oneOf": [{"type": "string"}, {"type": "integer"}]},
            {"oneOf": [{"type": "string"}, {"type": "number"}]},
        ),
        (
            {"type": "object", "not": {"required": ["forbidden"]}},
            {"type": "object"},
        ),
        (
            {"type": "object", "not": {"type": "string"}},
            {"type": "object", "not": {"type": "string", "minLength": 5}},
        ),
        # format / pattern
        ({"type": "string", "format": "email"}, {"type": "string"}),
        ({"type": "string", "pattern": "^[a-z]+$"}, {"type": "string"}),
        # 跨键交互：additionalProperties: false 下新增 patternProperties/properties 放行未声明键
        (
            {"type": "object", "additionalProperties": False},
            {
                "type": "object",
                "additionalProperties": False,
                "patternProperties": {"^x-": {}},
            },
        ),
        (
            {"type": "object", "additionalProperties": False},
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {"extra": {"type": "string"}},
            },
        ),
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "properties": {"extra": {"type": "integer"}},
            },
        ),
        # 跨键交互：items: false 或子 Schema 下新增/延长 prefixItems 绕过约束
        (
            {"type": "array", "prefixItems": [{"type": "string"}], "items": False},
            {
                "type": "array",
                "prefixItems": [{"type": "string"}, {}],
                "items": False,
            },
        ),
        (
            {"type": "array", "items": {"type": "string"}},
            {
                "type": "array",
                "items": {"type": "string"},
                "prefixItems": [{"type": "integer"}],
            },
        ),
        (
            {"type": "array", "items": [{"type": "string"}], "additionalItems": False},
            {
                "type": "array",
                "items": [{"type": "string"}, {}],
                "additionalItems": False,
            },
        ),
        # 排他 oneOf：删除或折叠重叠分支会放行原同时命中多分支的非法值
        (
            {"oneOf": [{"type": "integer"}, {"type": "number"}]},
            {"oneOf": [{"type": "number"}]},
        ),
        (
            {"type": "object", "oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object", "oneOf": [{"required": ["a"]}]},
        ),
        (
            {"type": "object", "oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {
                "type": "object",
                "oneOf": [{"required": ["a"]}, {"required": ["a", "c"]}],
            },
        ),
    ],
)
def test_p2_051_rejects_recursive_json_schema_weakening(
    orig_schema: dict[str, Any], new_schema: dict[str, Any]
) -> None:
    """删除或放宽任意层级的 Schema 约束均必须被反放宽护栏拒绝。"""
    orig = _schema_spec_with(orig_schema)
    patched = _patched_schema_spec(orig, new_schema)
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(orig, patched)


@pytest.mark.parametrize(
    ("orig_schema", "new_schema"),
    [
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "object", "additionalProperties": False},
        ),
        ({"type": "array", "minItems": 2}, {"type": "array", "minItems": 3}),
        ({"type": "array", "maxItems": 5}, {"type": "array", "maxItems": 4}),
        ({"type": "array"}, {"type": "array", "uniqueItems": True}),
        ({"type": "integer"}, {"type": "integer", "minimum": 1}),
        (
            {"type": "integer", "multipleOf": 10},
            {"type": "integer", "multipleOf": 20},
        ),
        (
            {"type": "integer", "exclusiveMinimum": 5},
            {"type": "integer", "exclusiveMinimum": 6},
        ),
        (
            {"type": "number", "exclusiveMaximum": 10},
            {"type": "number", "exclusiveMaximum": 9},
        ),
        (
            {"type": "integer", "minimum": 0, "exclusiveMinimum": False},
            {"type": "integer", "minimum": 0, "exclusiveMinimum": True},
        ),
        (
            {"type": "string", "enum": ["a", "b"]},
            {"type": "string", "enum": ["a"]},
        ),
        (
            {"type": "string", "enum": ["a", "b"]},
            {"type": "string", "const": "a"},
        ),
        (
            {"type": "array", "items": {"type": "string"}},
            {"type": "array", "items": {"type": "string", "minLength": 2}},
        ),
        ({"type": ["integer", "null"]}, {"type": "integer"}),
        ({"type": "integer", "nullable": True}, {"type": "integer"}),
        (
            {"type": "object", "allOf": [{"required": ["a"]}]},
            {
                "type": "object",
                "allOf": [{"required": ["a"]}, {"required": ["b"]}],
            },
        ),
        (
            {"type": "object", "anyOf": [{"required": ["a"]}, {"required": ["b"]}]},
            {"type": "object", "anyOf": [{"required": ["a"]}]},
        ),
        (
            {
                "type": "object",
                "oneOf": [
                    {"type": "object", "required": ["a"]},
                    {"type": "object", "required": ["b"]},
                ],
            },
            {
                "type": "object",
                "oneOf": [
                    {"type": "object", "required": ["a", "x"]},
                    {"type": "object", "required": ["b"]},
                ],
            },
        ),
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "properties": {"tag": {"type": "string", "minLength": 2}},
            },
        ),
        (
            {"type": "array", "items": {"type": "string"}},
            {
                "type": "array",
                "items": {"type": "string"},
                "prefixItems": [{"type": "string", "minLength": 3}],
            },
        ),
        (
            {"type": "object", "properties": {"id": {"type": "integer"}}},
            {
                "type": "object",
                "properties": {"id": {"type": "integer", "minimum": 1}},
            },
        ),
        (
            {"type": "array", "prefixItems": [{"type": "string"}]},
            {
                "type": "array",
                "prefixItems": [
                    {"type": "string", "minLength": 1},
                    {"type": "number"},
                ],
            },
        ),
    ],
)
def test_p2_051_allows_recursive_json_schema_tightening(
    orig_schema: dict[str, Any], new_schema: dict[str, Any]
) -> None:
    """收紧 additionalProperties 子 Schema、边界、枚举与组合分支均允许通过。"""
    orig = _schema_spec_with(orig_schema)
    patched = _patched_schema_spec(orig, new_schema)
    validate_no_assertion_weakening(orig, patched)


def test_p2_051_rejects_excessive_json_schema_nesting_depth() -> None:
    """嵌套深度超过 32 层时触发深度保护，防止递归绕过。"""
    orig_schema: dict[str, Any] = {"type": "string"}
    new_schema: dict[str, Any] = {"type": "string"}
    for _ in range(35):
        orig_schema = {"type": "array", "items": orig_schema}
        new_schema = {"type": "array", "items": new_schema}
    orig = _schema_spec_with(orig_schema)
    patched = _patched_schema_spec(orig, new_schema)
    with pytest.raises(RepairNotAllowedError, match="depth"):
        validate_no_assertion_weakening(orig, patched)


@pytest.mark.parametrize("channel", ["feishu", "dingtalk", "wecom"])
def test_p2_059_im_response_missing_business_code_is_rejected(channel: str) -> None:
    """IM 响应缺失业务码键即使 HTTP 200 也必须判失败。"""
    for payload in (b"{}", b'{"message": "ok"}'):
        ok, code, err = evaluate_provider_response(channel, 200, payload)
        assert ok is False
        assert code is None
        assert err
    _, _, missing_err = evaluate_provider_response(channel, 200, b"{}")
    if channel == "feishu":
        assert missing_err == "Feishu response missing code/StatusCode"
    else:
        assert missing_err == f"{channel} response missing errcode"


def test_p2_059_im_response_accepts_explicit_zero_business_code() -> None:
    """显式包含 0 或 "0" 业务码键仍保持成功兼容。"""
    for body in (b'{"code": 0}', b'{"code": "0"}', b'{"StatusCode": 0}'):
        assert evaluate_provider_response("feishu", 200, body) == (True, "0", None)
    for channel in ("dingtalk", "wecom"):
        for body in (b'{"errcode": 0}', b'{"errcode": "0"}'):
            assert evaluate_provider_response(channel, 200, body) == (True, "0", None)


class _TransientRenewCoordinator:
    """前 failures 次续期抛瞬时异常，之后成功并置位事件。"""

    mode = "in_memory"

    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.renew_calls = 0
        self.renewed = threading.Event()
        self.released: list[tuple[str, str]] = []

    def acquire_lock(
        self,
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        _ = (lock_key, ttl_seconds, raise_on_error)
        return "lock-token"

    def renew_lock(self, lock_key: str, token: str, *, ttl_seconds: int = 30) -> bool:
        _ = (lock_key, token, ttl_seconds)
        self.renew_calls += 1
        if self.renew_calls <= self.failures:
            raise ConnectionError("transient redis outage")
        self.renewed.set()
        return True

    def release_lock(self, lock_key: str, token: str) -> None:
        self.released.append((lock_key, token))


class _SteppingTime:
    """可控单调时钟：每次调用按固定步长前进。"""

    def __init__(self, start: float, step: float) -> None:
        self._next = start
        self._step = step

    def monotonic(self) -> float:
        current = self._next
        self._next += self._step
        return current


def test_p2_064_renewer_retries_transient_errors_beyond_old_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """连续 6 次瞬时异常（总耗时小于 TTL）后第 7 次成功，续期线程不得提前退出。"""
    monkeypatch.setattr(scheduler_service, "time", _SteppingTime(100.0, 0.01))
    coord = _TransientRenewCoordinator(failures=6)
    renewed = False

    def _task() -> None:
        nonlocal renewed
        renewed = coord.renewed.wait(timeout=5.0)

    acquired = run_with_renewed_lock(
        coord,
        "maintenance:fix5:exec",
        ttl_seconds=0.3,
        fn=_task,
    )
    assert acquired is True
    assert renewed is True
    assert coord.renew_calls == 7
    assert coord.released == [("maintenance:fix5:exec", "lock-token")]


def test_p2_064_renewer_exits_and_logs_after_ttl_elapsed(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """连续瞬时异常累计超过 TTL 后才退出续期循环并记录错误日志。"""
    monkeypatch.setattr(scheduler_service, "time", _SteppingTime(100.0, 0.5))
    coord = _TransientRenewCoordinator(failures=10)
    caplog.set_level(logging.WARNING, logger=scheduler_service.__name__)

    def _task() -> None:
        time.sleep(0.8)

    acquired = run_with_renewed_lock(
        coord,
        "maintenance:fix5:ttl",
        ttl_seconds=0.6,
        fn=_task,
    )
    assert acquired is True
    assert coord.renew_calls == 3
    messages = [record.getMessage() for record in caplog.records]
    assert any(
        "Giving up renewing maintenance lock" in message
        and "maintenance:fix5:ttl" in message
        for message in messages
    )
