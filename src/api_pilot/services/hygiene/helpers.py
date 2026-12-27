"""用例卫生规则公共模型、上下文、常量与纯辅助函数。"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

import jsonschema
from pydantic import ValidationError

from api_pilot.engine.extractor import _normalize_openapi_schema_for_jsonschema
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    LoadProfile,
    TestCaseSpec,
    build_default_test_data,
)
from api_pilot.services.ai_gen.auth_posture import AuthPosture
from api_pilot.services.response_probe import (
    ProbeObservation,
    normalize_jsonpath_for_comparison,
    resolve_schema_jsonpath_types,
)
from api_pilot.specs.schema_utils import extract_primary_2xx_status

HygieneMode = Literal["single", "flow"]
HygieneStage = Literal["pre", "post"]
HygieneScope = Literal["batch", "case"]

_STACK_TRACE_SENTINEL = "Traceback (most recent call last)"
_UNAUTH_INTENT_RE = re.compile(
    r"(unauth|missing_auth|no_auth|no_token|without_auth|"
    r"未携带|未认证|未登录|无\s*token|无鉴权|缺少认证|缺少鉴权|匿名)",
    re.IGNORECASE,
)
_AUTH_EXCLUDE_RE = re.compile(
    r"(invalid|expired|wrong|malformed|tampered|idor|"
    r"越权|无效|过期|篡改|错误\s*token|错误凭据|权限不足)",
    re.IGNORECASE,
)
_BAD_TOKEN_INTENT_RE = re.compile(
    r"(invalid|expired|wrong|malformed|tampered|"
    r"无效|过期|篡改|错误\s*token|错误凭据|伪造)",
    re.IGNORECASE,
)
_RBAC_EXCLUDE_RE = re.compile(
    r"(idor|越权|权限不足|role|rbac|水平|垂直|跨租户|跨账号)",
    re.IGNORECASE,
)
_LOAD_ASSERTION_TYPES = frozenset(
    {
        "p95_latency_lt",
        "p99_latency_lt",
        "error_rate_lt",
        "rps_gt",
        "success_count_lte",
    }
)
_REPEAT_ASSERTION_TYPES = frozenset({"repeat_statuses_eq", "repeat_consistent_jsonpath"})
_MAX_REPEAT_COUNT = 50
_NO_BODY_STATUS_CODES = frozenset({204, 205, 304})
_BODY_JSONPATH_ASSERTION_TYPES = frozenset(
    {
        "jsonpath_eq",
        "jsonpath_ne",
        "jsonpath_contains",
        "jsonpath_exists",
        "jsonpath_all_eq",
        "jsonpath_any_eq",
        "jsonpath_in",
        "jsonpath_len_eq",
        "jsonpath_len_gte",
        "jsonpath_len_lte",
        "jsonpath_regex",
        "jsonpath_type",
        "jsonpath_gt",
        "jsonpath_gte",
        "jsonpath_lt",
        "jsonpath_lte",
    }
)


@dataclass(slots=True)
class HygieneWarning:
    """单条用例卫生检查记录（含告警或自动修复明细）。"""

    rule: str
    case_code: str
    case_name: str
    message: str
    auto_fixed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "case_code": self.case_code,
            "case_name": self.case_name,
            "message": self.message,
            "auto_fixed": self.auto_fixed,
        }


@dataclass(slots=True)
class HygieneContext:
    """声明式卫生管线共享执行上下文，集中承载阶段依赖避免散落传参。"""

    endpoint: ApiEndpoint | None
    mode: HygieneMode = "single"
    auth_posture: AuthPosture = "unknown"
    observation: ProbeObservation | None = None
    load_profile: LoadProfile | None = None
    inject_header: str = "Authorization"
    valid_auth_profiles: Collection[str] | None = None
    has_default_auth: bool = False
    recommended_auth_profile: str | None = None
    baseline: dict[str, Any] = field(default_factory=dict)
    body_schema: dict[str, Any] | None = None
    body_props: dict[str, dict[str, Any]] = field(default_factory=dict)
    path_types: dict[str, str] = field(default_factory=dict)
    managed_auth_headers: Collection[str] | None = None
    extracted_vars: Collection[str] | None = None
    profile_managed_headers: Mapping[str, Collection[str]] | None = None


def _is_value_valid_for_schema(value: Any, schema: dict[str, Any] | None) -> bool:
    """用 jsonschema 校验单个字段值是否满足该字段声明的 Schema 约束。"""
    if not isinstance(schema, dict) or not schema:
        return True
    normalized = _normalize_openapi_schema_for_jsonschema(schema)
    try:
        jsonschema.validate(instance=value, schema=normalized)
        return True
    except jsonschema.ValidationError:
        return False
    except jsonschema.SchemaError:
        return True


def _is_field_targeted_by_case(field_name: str, spec: TestCaseSpec) -> bool:
    """判断某个字段是否被用例的 coverage_points 或标题明确作为被测目标字段。"""
    fn_lower = field_name.lower()
    for pt in spec.coverage_points:
        pt_lower = pt.lower()
        if (
            pt_lower.endswith(f":{fn_lower}")
            or pt_lower.endswith(f".{fn_lower}")
            or f":{fn_lower}:" in pt_lower
            or f".{fn_lower}:" in pt_lower
        ):
            return True
    # 英文标识符边界匹配，避免 "id" 误命中 "valid"
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(fn_lower)}(?![A-Za-z0-9_])", spec.name.lower()):
        return True
    return False


def _sync_default_test_data(
    spec: TestCaseSpec,
    new_req: Any,
    old_td_was_default: bool,
) -> TestCaseSpec:
    updates: dict[str, Any] = {"request": new_req}
    if old_td_was_default:
        updates["test_data"] = build_default_test_data(new_req)
    return spec.model_copy(update=updates)


def _assertion_expects_401(spec: TestCaseSpec) -> bool:
    for rule in spec.assertions:
        if rule.type != "status_code":
            continue
        exp = rule.expected
        if isinstance(exp, int) and exp == 401:
            return True
        if isinstance(exp, str) and "401" in exp:
            return True
        if isinstance(exp, list) and any(str(x).strip() == "401" for x in exp):
            return True
    return False


def _extract_expected_status_codes(spec: TestCaseSpec) -> list[int]:
    """从 status_code 断言提取全部整型期望状态码。"""
    codes: list[int] = []
    for rule in spec.assertions:
        if rule.type != "status_code":
            continue
        exp = rule.expected
        if isinstance(exp, int) and not isinstance(exp, bool):
            codes.append(exp)
        elif isinstance(exp, list):
            codes.extend(int(c) for c in exp if isinstance(c, int) and not isinstance(c, bool))
    return codes


def _endpoint_2xx_codes(endpoint: ApiEndpoint | None) -> list[int]:
    """提取接口契约声明的全部 2xx 状态码列表（升序去重）。"""
    if endpoint is None:
        return [200]
    resp_schema = endpoint.response_schema or {}
    codes: set[int] = set()
    responses = resp_schema.get("responses")
    if isinstance(responses, dict):
        for raw_code in responses.keys():
            s = str(raw_code).strip()
            if s.isdigit() and 200 <= int(s) < 300:
                codes.add(int(s))
    if codes:
        return sorted(codes)
    return [extract_primary_2xx_status(endpoint.method, resp_schema)]


def _collect_2xx_path_types(
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None,
) -> dict[str, str]:
    """合并 2xx 响应 Schema 与探测骨架的 JSONPath -> 数据类型映射。"""
    path_types: dict[str, str] = {}
    if endpoint is not None and isinstance(endpoint.response_schema, dict):
        resp_schema = endpoint.response_schema
        responses = resp_schema.get("responses")
        if isinstance(responses, dict):
            for code_key, entry in responses.items():
                if str(code_key).startswith("2") and isinstance(entry, dict):
                    schema = entry.get("schema")
                    if isinstance(schema, dict):
                        path_types.update(resolve_schema_jsonpath_types(schema))
        primary = resp_schema.get("schema")
        if isinstance(primary, dict) and primary:
            path_types.update(resolve_schema_jsonpath_types(primary))
        elif "type" in resp_schema or "properties" in resp_schema:
            path_types.update(resolve_schema_jsonpath_types(resp_schema))

    if (
        observation is not None
        and observation.status == "ok"
        and observation.status_code is not None
        and 200 <= observation.status_code < 300
        and observation.skeleton
    ):
        for raw_path, raw_type in observation.skeleton.items():
            norm = normalize_jsonpath_for_comparison(raw_path)
            if norm and raw_type and raw_type != "null":
                path_types[norm] = str(raw_type).lower()
    return path_types


def _validate_or_rollback(
    original: TestCaseSpec,
    candidate: TestCaseSpec,
    *,
    rule: str,
    warnings: list[HygieneWarning],
) -> tuple[TestCaseSpec, bool]:
    """复核 model_copy 后的 TestCaseSpec 互斥约束，失败时回滚并告警。"""
    if candidate == original:
        return original, True
    try:
        validated = TestCaseSpec.model_validate(candidate.model_dump())
    except ValidationError as exc:
        warnings.append(
            HygieneWarning(
                rule=rule,
                case_code=original.case_code,
                case_name=original.name,
                message=f"自动改写未通过契约复核，已回滚原用例：{exc.errors()[0].get('msg', exc)}",
                auto_fixed=False,
            )
        )
        return original, False
    return validated, True


def _collect_schema_property_names(node: Any, out: set[str], *, _depth: int = 0) -> None:
    if _depth > 8 or node is None:
        return
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                ks = str(k).strip().lower()
                if ks:
                    out.add(ks)
                _collect_schema_property_names(v, out, _depth=_depth + 1)
        items = node.get("items")
        if items is not None:
            _collect_schema_property_names(items, out, _depth=_depth + 1)
        for comb in ("allOf", "anyOf", "oneOf"):
            sub = node.get(comb)
            if isinstance(sub, list):
                for br in sub:
                    _collect_schema_property_names(br, out, _depth=_depth + 1)
        add_props = node.get("additionalProperties")
        if isinstance(add_props, dict):
            _collect_schema_property_names(add_props, out, _depth=_depth + 1)
    elif isinstance(node, list):
        for elem in node:
            _collect_schema_property_names(elem, out, _depth=_depth + 1)


def _collect_json_object_keys(node: Any, out: set[str], *, _depth: int = 0) -> None:
    if _depth > 8 or node is None:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            ks = str(k).strip().lower()
            if ks:
                out.add(ks)
            _collect_json_object_keys(v, out, _depth=_depth + 1)
    elif isinstance(node, list):
        for elem in node[:10]:
            _collect_json_object_keys(elem, out, _depth=_depth + 1)


def _collect_2xx_response_property_names(
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None,
) -> set[str]:
    """收集 2xx Response Schema 与实测观察中的所有对象字段名（小写）。"""
    names: set[str] = set()
    if endpoint is not None:
        resp_schema = endpoint.response_schema or {}
        if isinstance(resp_schema, dict):
            if isinstance(resp_schema.get("schema"), dict):
                _collect_schema_property_names(resp_schema["schema"], names)
            responses = resp_schema.get("responses")
            if isinstance(responses, dict):
                for code_key, entry in responses.items():
                    if str(code_key).strip().startswith("2") and isinstance(entry, dict):
                        _collect_schema_property_names(entry.get("schema"), names)
    if observation is not None:
        for attr in ("body_json", "response_json"):
            val = getattr(observation, attr, None)
            if val is not None:
                _collect_json_object_keys(val, names)
        skeleton = getattr(observation, "skeleton", None)
        if skeleton is not None:
            _collect_json_object_keys(skeleton, names)
    return names


def _expected_allows_2xx(spec: TestCaseSpec) -> bool:
    status_rules = [r for r in spec.assertions if r.type == "status_code"]
    if not status_rules:
        return True
    codes: list[int] = []
    for r in status_rules:
        exp = r.expected
        if isinstance(exp, str) and "{{" in exp:
            return True
        if isinstance(exp, int) and not isinstance(exp, bool):
            codes.append(exp)
        elif isinstance(exp, list):
            codes.extend(int(c) for c in exp if isinstance(c, int) and not isinstance(c, bool))
    if not codes:
        return True
    return any(200 <= c < 300 for c in codes)
