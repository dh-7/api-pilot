"""请求载荷、请求头与模板语法领域卫生规则：H1 / H2 / H6 / H16。"""

from __future__ import annotations

import copy
import re
from typing import Any

from api_pilot.engine.functions import KNOWN_DYNAMIC_FUNCTION_NAMES
from api_pilot.engine.http_transport import (
    _sanitize_http_header_name,
    _sanitize_http_header_value,
)
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import AssertionRule, TestCaseSpec, is_default_test_data
from api_pilot.services.hygiene.helpers import (
    HygieneMode,
    HygieneWarning,
    _is_field_targeted_by_case,
    _is_value_valid_for_schema,
    _sync_default_test_data,
    _validate_or_rollback,
)

_CREATE_PATH_RE = re.compile(r"/(register|signup|sign-up|users|accounts)(/|$)", re.IGNORECASE)
_LOGIN_PATH_RE = re.compile(
    r"/(login|signin|sign-in|token|session|logout|verify)(/|$)", re.IGNORECASE
)
_DUPLICATE_CASE_RE = re.compile(
    r"(duplicate|conflict|already|exist|重复|已存在|冲突|409)", re.IGNORECASE
)
_EMAIL_FIELD_RE = re.compile(r"(^|_|-)(e?mail)(_|-$|$)", re.IGNORECASE)
_PHONE_FIELD_RE = re.compile(r"(^|_|-)(phone|mobile|tel)(_|-$|$)", re.IGNORECASE)
_USERNAME_FIELD_RE = re.compile(
    r"^(user_?name|login_?name|account_?name|nick_?name)$", re.IGNORECASE
)
_ANY_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_CALL_TEMPLATE_TOKEN_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*)\)$", re.DOTALL)


def _is_create_endpoint(endpoint: ApiEndpoint) -> bool:
    """判断接口是否属于容易触发唯一键冲突的资源创建/注册类接口。"""
    method = endpoint.method.upper()
    if method not in {"POST", "PUT"}:
        return False
    if _LOGIN_PATH_RE.search(endpoint.path or ""):
        return False
    resp_schema = endpoint.response_schema or {}
    if str(resp_schema.get("status_code", "")) == "201":
        return True
    responses = resp_schema.get("responses")
    if isinstance(responses, dict) and "201" in responses:
        return True
    return bool(_CREATE_PATH_RE.search(endpoint.path or ""))


def _choose_random_template(
    field_name: str,
    field_schema: dict[str, Any] | None,
) -> tuple[str | None, str | None]:
    """返回 (候选随机模板, 跳过替换的原因)；非唯一类字段返回 (None, None)。"""
    schema = field_schema if isinstance(field_schema, dict) else {}
    fmt = str(schema.get("format", "")).lower()

    kind: str | None = None
    if fmt == "email" or _EMAIL_FIELD_RE.search(field_name):
        kind = "email"
    elif _PHONE_FIELD_RE.search(field_name):
        kind = "phone"
    elif _USERNAME_FIELD_RE.match(field_name):
        kind = "username"

    if kind is None:
        return None, None

    if schema.get("pattern") or schema.get("enum"):
        return None, f"字段 '{field_name}' 包含 pattern/enum 约束，未自动替换写死字面量"

    min_len = schema.get("minLength")
    max_len = schema.get("maxLength")
    lo = int(min_len) if isinstance(min_len, int) and min_len > 0 else 1
    hi = int(max_len) if isinstance(max_len, int) and max_len > 0 else None

    if kind == "email":
        if hi is not None and hi < 20:
            return None, f"字段 '{field_name}' maxLength={hi} 过短，未自动替换邮箱模板"
        return "{{$random_email}}", None

    if kind == "phone":
        if hi is not None and hi < 11:
            return None, f"字段 '{field_name}' maxLength={hi} 过短，未自动替换手机号模板"
        return "{{$random_phone}}", None

    # username: 在 [lo, hi] 内选择合适长度
    if hi is not None and hi < 4:
        return None, f"字段 '{field_name}' maxLength={hi} 过短，未自动替换随机用户名"
    target_len = max(8, lo)
    if hi is not None:
        target_len = min(target_len, hi)
    if target_len < lo:
        return None, f"字段 '{field_name}' 长度约束 [{lo}, {hi}] 冲突，未自动替换"
    return f"{{{{$random_str({target_len})}}}}", None


def _apply_h1_unique_randomization(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint,
    body_props: dict[str, dict[str, Any]],
    *,
    mode: HygieneMode,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.case_type == "security":
        return spec, warnings
    if mode != "single":
        return spec, warnings
    if spec.request.method.upper() not in {"POST", "PUT"}:
        return spec, warnings
    if spec.parameters or spec.data_file:
        return spec, warnings
    if _DUPLICATE_CASE_RE.search(spec.name) or _DUPLICATE_CASE_RE.search(spec.expected_result):
        return spec, warnings
    if any(_DUPLICATE_CASE_RE.search(pt) for pt in spec.coverage_points):
        return spec, warnings

    if isinstance(spec.request.json_body, dict):
        body_attr = "json_body"
        body = copy.deepcopy(spec.request.json_body)
    elif isinstance(spec.request.form_body, dict):
        body_attr = "form_body"
        body = copy.deepcopy(spec.request.form_body)
    else:
        return spec, warnings

    is_create = _is_create_endpoint(endpoint)
    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    changed = False

    for fname, fval in list(body.items()):
        if not isinstance(fval, str) or not fval.strip() or "{{" in fval:
            continue
        fschema = body_props.get(fname)
        # 若反向/边界用例正在针对该字段做异常值探测，绝不把异常值替换掉
        if spec.case_type in {"negative", "boundary"}:
            if _is_field_targeted_by_case(fname, spec):
                continue
            if fschema and not _is_value_valid_for_schema(fval, fschema):
                continue

        template, skip_reason = _choose_random_template(fname, fschema)
        if template is None and skip_reason is None:
            continue

        if not is_create:
            continue

        if skip_reason is not None:
            warnings.append(
                HygieneWarning(
                    rule="H1_unique_literal",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=skip_reason,
                    auto_fixed=False,
                )
            )
            continue

        assert template is not None
        body[fname] = template
        changed = True
        warnings.append(
            HygieneWarning(
                rule="H1_unique_literal",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    f"已将创建接口写死字段 '{fname}' 替换为随机模板 {template}，"
                    "以保证重复执行幂等"
                ),
                auto_fixed=True,
            )
        )

    if changed:
        new_req = spec.request.model_copy(update={body_attr: body})
        spec = _sync_default_test_data(spec, new_req, old_td_was_default)
    return spec, warnings


def _apply_h2_single_variable(
    spec: TestCaseSpec,
    body_schema: dict[str, Any] | None,
    baseline: dict[str, Any],
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.case_type not in {"negative", "boundary"}:
        return spec, warnings
    if spec.parameters or spec.data_file or spec.request.raw_body is not None:
        return spec, warnings
    if not isinstance(body_schema, dict) or not isinstance(body_schema.get("properties"), dict):
        return spec, warnings

    if isinstance(spec.request.json_body, dict):
        body_attr = "json_body"
        body = copy.deepcopy(spec.request.json_body)
    elif isinstance(spec.request.form_body, dict):
        body_attr = "form_body"
        body = copy.deepcopy(spec.request.form_body)
    else:
        return spec, warnings

    if not body:
        return spec, warnings

    props = body_schema.get("properties") or {}
    required_fields = {
        str(k) for k in (body_schema.get("required") or []) if isinstance(k, str)
    }

    invalid_fields: list[str] = []
    for req_field in sorted(required_fields):
        if req_field not in body:
            invalid_fields.append(req_field)

    for fname, fval in body.items():
        if isinstance(fval, str) and "{{" in fval:
            continue
        fschema = props.get(fname)
        if isinstance(fschema, dict) and not _is_value_valid_for_schema(fval, fschema):
            if fname not in invalid_fields:
                invalid_fields.append(fname)

    if len(invalid_fields) <= 1:
        return spec, warnings

    targeted = [f for f in invalid_fields if _is_field_targeted_by_case(f, spec)]
    baseline_body = baseline.get("body_payload")
    if len(targeted) == 1 and isinstance(baseline_body, dict):
        target_field = targeted[0]
        restored: list[str] = []
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        for other in invalid_fields:
            if other == target_field:
                continue
            if other in baseline_body:
                body[other] = copy.deepcopy(baseline_body[other])
                restored.append(other)
        if restored and len(restored) == len(invalid_fields) - 1:
            new_req = spec.request.model_copy(update={body_attr: body})
            spec = _sync_default_test_data(spec, new_req, old_td_was_default)
            warnings.append(
                HygieneWarning(
                    rule="H2_multi_variable",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"检测到多变量异常耦合（{', '.join(invalid_fields)}），"
                        f"已保留目标字段 '{target_field}' 并将 "
                        f"{', '.join(restored)} 恢复为基线合法值"
                    ),
                    auto_fixed=True,
                )
            )
            return spec, warnings

    warnings.append(
        HygieneWarning(
            rule="H2_multi_variable",
            case_code=spec.case_code,
            case_name=spec.name,
            message=(
                f"反向/边界用例同时存在 {len(invalid_fields)} 个非法或缺失字段"
                f"（{', '.join(invalid_fields)}），可能因非预期原因被拒绝，建议拆分为单变量用例"
            ),
            auto_fixed=False,
        )
    )
    return spec, warnings


def _apply_h6_header_syntax_hygiene(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H6：清洗请求头非法头名、尾随空白、控制字符及非 ASCII 字符，保留空串清除语义。"""
    raw_headers = spec.request.headers
    if not raw_headers:
        return spec, []

    new_headers: dict[str, Any] = {}
    changed = False
    for raw_k, raw_v in raw_headers.items():
        raw_k_str = str(raw_k)
        clean_k = _sanitize_http_header_name(raw_k)
        if clean_k is None:
            changed = True
            continue
        raw_v_str = "" if raw_v is None else str(raw_v)
        if raw_v_str == "":
            new_headers[clean_k] = ""
            if clean_k != raw_k_str:
                changed = True
            continue
        clean_v = _sanitize_http_header_value(raw_v_str)
        # 纯空白头值清洗后保持 ""，以兼容运行期清空默认/自动鉴权头语义
        new_headers[clean_k] = clean_v
        if clean_k != raw_k_str or clean_v != raw_v_str:
            changed = True

    if not changed:
        return spec, []

    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    new_req = spec.request.model_copy(update={"headers": new_headers})
    spec = _sync_default_test_data(spec, new_req, old_td_was_default)
    warning = HygieneWarning(
        rule="H6_header_syntax",
        case_code=spec.case_code,
        case_name=spec.name,
        message="已规范化 request.headers 中的非法头名、首尾空白、控制字符或非 ASCII 字符",
        auto_fixed=True,
    )
    return spec, [warning]


def _rewrite_missing_dollar_funcs(
    value: Any,
    repaired: list[str],
    unknown: list[str],
) -> Any:
    if isinstance(value, str):
        if "{{" not in value:
            return value

        def _repl(match: re.Match[str]) -> str:
            inner = match.group(1).strip()
            if inner.startswith("$"):
                return match.group(0)
            cm = _CALL_TEMPLATE_TOKEN_RE.match(inner)
            if not cm:
                return match.group(0)
            fname = cm.group(1)
            if fname in KNOWN_DYNAMIC_FUNCTION_NAMES:
                repaired.append(fname)
                return f"{{{{${inner}}}}}"
            unknown.append(fname)
            return match.group(0)

        return _ANY_PLACEHOLDER_RE.sub(_repl, value)
    if isinstance(value, dict):
        return {k: _rewrite_missing_dollar_funcs(v, repaired, unknown) for k, v in value.items()}
    if isinstance(value, list):
        return [_rewrite_missing_dollar_funcs(item, repaired, unknown) for item in value]
    return value


def _apply_h16_template_func_prefix_repair(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H16：补齐白名单函数调用形态占位符缺失的 '$' 前缀，未知函数发告警但不强改。"""
    repaired: list[str] = []
    unknown: list[str] = []

    req_updates: dict[str, Any] = {}
    for field_name in (
        "path",
        "headers",
        "cookies",
        "query",
        "json_body",
        "form_body",
        "multipart_body",
        "raw_body",
    ):
        if not hasattr(spec.request, field_name):
            continue
        old_val = getattr(spec.request, field_name)
        new_val = _rewrite_missing_dollar_funcs(old_val, repaired, unknown)
        if new_val != old_val:
            req_updates[field_name] = new_val

    gql = spec.request.graphql
    if gql is not None:
        new_gql_query = _rewrite_missing_dollar_funcs(gql.query, repaired, unknown)
        new_gql_vars = _rewrite_missing_dollar_funcs(gql.variables, repaired, unknown)
        new_gql_op = _rewrite_missing_dollar_funcs(gql.operation_name, repaired, unknown)
        if (
            new_gql_query != gql.query
            or new_gql_vars != gql.variables
            or new_gql_op != gql.operation_name
        ):
            req_updates["graphql"] = gql.model_copy(
                update={
                    "query": new_gql_query,
                    "variables": new_gql_vars,
                    "operation_name": new_gql_op,
                }
            )

    websocket = spec.request.websocket
    if websocket is not None:
        new_steps: list[Any] = []
        ws_changed = False
        for step in websocket.steps:
            new_data = _rewrite_missing_dollar_funcs(step.data, repaired, unknown)
            new_expect = _rewrite_missing_dollar_funcs(
                step.expect_contains, repaired, unknown
            )
            if new_data != step.data or new_expect != step.expect_contains:
                ws_changed = True
                new_steps.append(
                    step.model_copy(
                        update={"data": new_data, "expect_contains": new_expect}
                    )
                )
            else:
                new_steps.append(step)
        new_subprotocols = _rewrite_missing_dollar_funcs(
            websocket.subprotocols, repaired, unknown
        )
        if new_subprotocols != websocket.subprotocols:
            ws_changed = True
        if ws_changed:
            req_updates["websocket"] = websocket.model_copy(
                update={
                    "steps": new_steps,
                    "subprotocols": new_subprotocols,
                }
            )

    new_assertions: list[AssertionRule] = []
    assert_changed = False
    for rule in spec.assertions:
        new_target = _rewrite_missing_dollar_funcs(rule.target, repaired, unknown)
        new_expected = _rewrite_missing_dollar_funcs(rule.expected, repaired, unknown)
        if new_target != rule.target or new_expected != rule.expected:
            assert_changed = True
            new_assertions.append(
                rule.model_copy(update={"target": new_target, "expected": new_expected})
            )
        else:
            new_assertions.append(rule)

    warnings: list[HygieneWarning] = []
    for fname in dict.fromkeys(unknown):
        warnings.append(
            HygieneWarning(
                rule="H16_unknown_template_function",
                case_code=spec.case_code,
                case_name=spec.name,
                message=f"检测到未注册的模板函数调用形态 '{{{{{fname}(...)}}}}'，请人工确认",
                auto_fixed=False,
            )
        )

    if not req_updates and not assert_changed:
        return spec, warnings

    new_req = spec.request.model_copy(update=req_updates) if req_updates else spec.request
    update_map: dict[str, Any] = {"request": new_req}
    if assert_changed:
        update_map["assertions"] = new_assertions
    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    candidate = spec.model_copy(update=update_map)
    if req_updates:
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H16_template_func_prefix_repair", warnings=[]
    )
    if not ok:
        return spec, warnings
    warnings.append(
        HygieneWarning(
            rule="H16_template_func_prefix_repair",
            case_code=spec.case_code,
            case_name=spec.name,
            message=(
                f"已为缺失 '$' 前缀的动态模板函数补齐前缀: "
                f"{sorted(set(repaired))!r}"
            ),
            auto_fixed=True,
        )
    )
    return checked, warnings
