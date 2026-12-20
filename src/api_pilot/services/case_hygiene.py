"""AI 生成测试用例的后置卫生校验与确定性增强（H1 ~ H5）。

规则清单：
- H1 唯一字段随机化：创建类接口中写死的唯一字段（email/phone/username）替换为安全动态模板；
- H2 单变量检查：反向/边界用例违反多字段约束时，能确定目标字段则恢复背景基线值，否则告警；
- H3 正向契约断言：仅在实测响应已确认符合 OpenAPI response_schema 时自动补充 json_schema 断言；
- H4 反向断言强度与堆栈防线：对有错误体契约却仅测状态码的用例告警，并补全堆栈防泄露断言；
- H5 未授权认证头保护：未携带凭据安全用例显式置空注入头（如 Authorization: ""），
  防止环境自动鉴权覆盖。
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Literal

import jsonschema

from api_pilot.engine.extractor import _normalize_openapi_schema_for_jsonschema
from api_pilot.engine.http_transport import (
    _sanitize_http_header_name,
    _sanitize_http_header_value,
)
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    AssertionRule,
    TestCaseSpec,
    build_default_test_data,
    is_default_test_data,
)
from api_pilot.services.coverage_planner import build_baseline_request
from api_pilot.services.response_probe import ProbeObservation
from api_pilot.specs.schema_walker import walk_request_schema

HygieneMode = Literal["single", "flow"]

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


def _sync_default_test_data(
    spec: TestCaseSpec,
    new_req: Any,
    old_td_was_default: bool,
) -> TestCaseSpec:
    updates: dict[str, Any] = {"request": new_req}
    if old_td_was_default:
        updates["test_data"] = build_default_test_data(new_req)
    return spec.model_copy(update=updates)


def _apply_h1_unique_randomization(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint,
    body_props: dict[str, dict[str, Any]],
    *,
    mode: HygieneMode,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if mode != "single":
        return spec, warnings
    if spec.request.method.upper() not in {"POST", "PUT"}:
        return spec, warnings
    if spec.parameters or spec.data_file:
        return spec, warnings
    # 明确测试重复/冲突的用例需要保留固定值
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
            # 非创建类 POST/PUT（例如登录、查询）只做提示不改写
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

    # 空请求体（专门测空对象 `{}`）不视为多变量耦合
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
            # 模板变量（如 {{$random_email}}）在运行期替换，视为合法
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


def _apply_h3_schema_assertion(
    spec: TestCaseSpec,
    observation: ProbeObservation | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.case_type != "positive":
        return spec, warnings
    if (
        observation is None
        or observation.status != "ok"
        or observation.schema_conformance is not True
    ):
        return spec, warnings
    if any(rule.type == "json_schema" for rule in spec.assertions):
        return spec, warnings

    new_assertions = [*spec.assertions, AssertionRule(type="json_schema", target="", expected={})]
    spec = spec.model_copy(update={"assertions": new_assertions})
    warnings.append(
        HygieneWarning(
            rule="H3_schema_assertion",
            case_code=spec.case_code,
            case_name=spec.name,
            message="实测响应已确认符合 OpenAPI response_schema，已自动补充 json_schema 契约断言",
            auto_fixed=True,
        )
    )
    return spec, warnings


def _apply_h4_negative_assertions(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.case_type not in {"negative", "boundary", "security"}:
        return spec, warnings

    # 检查是否存在预期 4xx/5xx 且契约写明了错误体但用例仅断言 status_code 的弱断言
    expected_codes: list[int] = []
    for rule in spec.assertions:
        if rule.type == "status_code":
            if isinstance(rule.expected, int) and not isinstance(rule.expected, bool):
                expected_codes.append(rule.expected)
            elif isinstance(rule.expected, list):
                expected_codes.extend(
                    int(c) for c in rule.expected if isinstance(c, int) and not isinstance(c, bool)
                )

    non_status_content_asserts = [
        r
        for r in spec.assertions
        if r.type not in {"status_code", "response_time_lt", "body_not_contains"}
    ]
    if expected_codes and all(c >= 400 for c in expected_codes) and not non_status_content_asserts:
        err_map = (endpoint.response_schema or {}).get("error_responses")
        if isinstance(err_map, dict):
            has_doc_err_props = any(
                isinstance(err_map.get(str(code)), dict)
                and isinstance(err_map[str(code)].get("properties"), dict)
                and bool(err_map[str(code)]["properties"])
                for code in expected_codes
            )
            if has_doc_err_props:
                warnings.append(
                    HygieneWarning(
                        rule="H4_weak_negative_assertion",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            "该异常用例仅校验了 HTTP 状态码，但接口契约已声明错误体字段，"
                            "建议补充错误码或错误消息断言以避免因非预期原因通过"
                        ),
                        auto_fixed=False,
                    )
                )

    # 补充防御型堆栈泄露检测断言（若尚无包含 traceback 的 body_not_contains）
    has_traceback_guard = False
    for rule in spec.assertions:
        if rule.type != "body_not_contains":
            continue
        if isinstance(rule.expected, str) and "traceback" in rule.expected.lower():
            has_traceback_guard = True
            break
        if isinstance(rule.expected, list) and any(
            isinstance(item, str) and "traceback" in item.lower() for item in rule.expected
        ):
            has_traceback_guard = True
            break

    if not has_traceback_guard:
        new_assertions = [
            *spec.assertions,
            AssertionRule(
                type="body_not_contains",
                target="",
                expected=_STACK_TRACE_SENTINEL,
            ),
        ]
        spec = spec.model_copy(update={"assertions": new_assertions})

    return spec, warnings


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


def _apply_h5_unauth_header_guard(
    spec: TestCaseSpec,
    *,
    inject_header: str = "Authorization",
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H5：为未携带凭据安全用例显式写入空注入头，阻止 env.auth_config 静默注入合法 Token。"""
    if spec.case_type not in {"security", "negative"}:
        return spec, []
    if (spec.auth_profile or "").strip().lower() == "none":
        return spec, []
    if not _assertion_expects_401(spec):
        return spec, []

    combined_text = " ".join([spec.name, *spec.coverage_points])
    if not _UNAUTH_INTENT_RE.search(combined_text):
        return spec, []
    if _AUTH_EXCLUDE_RE.search(combined_text):
        return spec, []

    header_name = (inject_header or "Authorization").strip() or "Authorization"
    header_lower = header_name.lower()
    existing_headers = dict(spec.request.headers or {})
    if any(str(k).strip().lower() == header_lower for k in existing_headers):
        return spec, []

    existing_headers[header_name] = ""
    new_req = spec.request.model_copy(update={"headers": existing_headers})
    updates: dict[str, Any] = {"request": new_req}
    if is_default_test_data(spec.test_data, spec.request):
        updates["test_data"] = build_default_test_data(new_req)
    spec = spec.model_copy(update=updates)

    warning = HygieneWarning(
        rule="H5_unauth_header_guard",
        case_code=spec.case_code,
        case_name=spec.name,
        message=f"未授权安全用例已自动补全空请求头 '{header_name}: \"\"'，防止环境自动鉴权覆盖",
        auto_fixed=True,
    )
    return spec, [warning]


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


def apply_case_hygiene(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    baseline: dict[str, Any] | None = None,
    observation: ProbeObservation | None = None,
    mode: HygieneMode = "single",
    inject_header: str = "Authorization",
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """对生成用例顺序执行 H1~H6 卫生规则；endpoint 缺失时仍执行 H3/H6/H5。"""
    if not specs:
        return specs, []

    if endpoint is not None:
        walk = walk_request_schema(endpoint.request_schema or {})
        resolved_baseline = (
            baseline if baseline is not None else build_baseline_request(endpoint, walk=walk)
        )
        body_schema = walk.body_schema if isinstance(walk.body_schema, dict) else None
        raw_props = body_schema.get("properties") if isinstance(body_schema, dict) else None
        body_props: dict[str, dict[str, Any]] = (
            {str(k): v for k, v in raw_props.items() if isinstance(v, dict)}
            if isinstance(raw_props, dict)
            else {}
        )
    else:
        resolved_baseline = baseline or {}
        body_schema = None
        body_props = {}

    cleaned: list[TestCaseSpec] = []
    all_warnings: list[HygieneWarning] = []
    for spec in specs:
        current = spec
        if endpoint is not None:
            # H2 先恢复耦合的非法背景字段，再由 H1 对合法背景唯一字段做随机化，避免顺序依赖
            current, w2 = _apply_h2_single_variable(current, body_schema, resolved_baseline)
            all_warnings.extend(w2)

            current, w1 = _apply_h1_unique_randomization(
                current, endpoint, body_props, mode=mode
            )
            all_warnings.extend(w1)

        current, w3 = _apply_h3_schema_assertion(current, observation)
        all_warnings.extend(w3)

        if endpoint is not None:
            current, w4 = _apply_h4_negative_assertions(current, endpoint)
            all_warnings.extend(w4)

        # H6 先于 H5 执行，确保带脏空白的重复头名被归一化后再做未授权头补全判断
        current, w6 = _apply_h6_header_syntax_hygiene(current)
        all_warnings.extend(w6)

        current, w5 = _apply_h5_unauth_header_guard(current, inject_header=inject_header)
        all_warnings.extend(w5)

        cleaned.append(current)

    return cleaned, all_warnings


__all__ = [
    "HygieneMode",
    "HygieneWarning",
    "apply_case_hygiene",
]
