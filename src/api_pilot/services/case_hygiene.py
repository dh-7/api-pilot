"""AI 生成测试用例的后置与前置卫生校验与确定性增强（H1 ~ H19）。

规则清单：
- H1 唯一字段随机化：创建类接口中写死的唯一字段（email/phone/username）替换为安全动态模板；
- H2 单变量检查：反向/边界用例违反多字段约束时，能确定目标字段则恢复背景基线值，否则告警；
- H3 正向契约断言：仅在实测符合 OpenAPI response_schema 且期望有体纯 2xx 时补充 json_schema；
- H4 反向断言强度与堆栈防线：对有错误体契约却仅测状态码的用例告警，并补全堆栈防泄露断言；
- H5 未授权认证头保护：未携带凭据安全用例显式置空注入头（如 Authorization: ""），
  防止环境自动鉴权覆盖；
- H6 请求头语法清洗：规范化非法头名、首尾空白、控制字符与非 ASCII 字符；
- H7 单接口 setup 降级：禁止单接口产出全局 phase='setup'，降级为 main 并补局部 depends_on；
- H8 负载断言档位补齐/剥离：缺失 load_profile 时补齐默认档位（idempotency 重放优先让位 H11）；
- H9 公开接口鉴权改写：公开接口误断言 401/403 改写为匿名/健壮性校验；
- H10 候选列表断言改写：标量字段 jsonpath_eq 候选列表改写为 jsonpath_in；
- H11 重放断言对齐：展开标量/单元素/候选集 repeat_statuses_eq、对齐 request.repeat 或剥离互斥冲突；
- H12 环境接管鉴权头清洗：移除冗余 {{auth_token}}/{{api_key}} 占位符头，固化拼接篡改头；
- H13 无消息体状态码保护：HEAD 或期望含 204/205/304 时剥离 json_schema 与正体 JSONPath 断言；
- H14 exists 断言规范化：将 jsonpath_exists/header_exists 的非布尔 expected 规范为 True/False；
- H15 防泄露模式冲突豁免：预期含 2xx 时移除与响应 Schema 合法属性名子串冲突的 body_not_contains；
- H16 模板函数 '$' 前缀修复：自动补齐白名单调用形态的 '$' 前缀并对未知函数发出告警；
- H17 高危破坏性写操作告警（SSOT 委托 case_risk.py）；
- H18 文本体断言参数清洗：将 body_not_contains/body_contains 错位 target 归位至 expected，
  过滤列表空项并移除双空无效断言；
- H19 鉴权槽位归一化：将 'default' 归 None、'NONE' 归 'none'、大小写偏差唯一对齐，
  并对环境未声明的未知 auth_profile 安全回退并留痕告警。
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Literal

import jsonschema
from pydantic import ValidationError

from api_pilot.engine.extraction.assertions import _parse_exists_expected
from api_pilot.engine.extractor import _normalize_openapi_schema_for_jsonschema
from api_pilot.engine.functions import KNOWN_DYNAMIC_FUNCTION_NAMES
from api_pilot.engine.http_transport import (
    _sanitize_http_header_name,
    _sanitize_http_header_value,
)
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    AssertionRule,
    LoadProfile,
    TestCaseSpec,
    build_default_test_data,
    dump_request_spec,
    is_default_test_data,
)
from api_pilot.services.ai_gen.auth_posture import (
    _AUTH_PLACEHOLDER_TOKEN_RE,
    _DEFAULT_AUTH_PLACEHOLDER_RE,
    AuthPosture,
)
from api_pilot.services.ai_gen.models import _TEMPLATE_VAR_RE
from api_pilot.services.case_risk import assess_case_risk
from api_pilot.services.coverage_planner import (
    build_baseline_request,
    default_load_profile_for_method,
)
from api_pilot.services.response_probe import (
    ProbeObservation,
    normalize_jsonpath_for_comparison,
    resolve_schema_jsonpath_types,
)
from api_pilot.specs.schema_utils import (
    extract_error_response_schema,
    extract_primary_2xx_status,
)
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
    if spec.request.method.upper() == "HEAD":
        return spec, warnings
    expected_codes = _extract_expected_status_codes(spec)
    if expected_codes and (
        any(c in _NO_BODY_STATUS_CODES for c in expected_codes)
        or not all(200 <= c < 300 for c in expected_codes)
    ):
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
            has_doc_err_props = False
            for code in expected_codes:
                doc_schema = extract_error_response_schema(err_map, code)
                if (
                    isinstance(doc_schema, dict)
                    and isinstance(doc_schema.get("properties"), dict)
                    and bool(doc_schema["properties"])
                ):
                    has_doc_err_props = True
                    break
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


def _apply_h7_demote_single_setup(
    specs: list[TestCaseSpec],
    *,
    mode: HygieneMode,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """H7：单接口生成禁止全局 phase='setup'，降级为 main 并建立局部 depends_on 与顺序调整。"""
    if mode != "single" or not specs:
        return specs, []

    warnings: list[HygieneWarning] = []
    updated = list(specs)
    # var_name -> 首个声明该变量的被降级生产者索引
    demoted_indices: set[int] = set()
    producer_vars: dict[str, str] = {}

    for idx, spec in enumerate(updated):
        if spec.phase != "setup":
            continue
        if spec.parameters or spec.data_file:
            continue
        demoted_indices.add(idx)
        code = (spec.case_code or "").strip()
        extract_vars = [
            (ext.var_name or "").strip()
            for ext in spec.extract
            if (ext.var_name or "").strip()
        ]
        candidate = spec.model_copy(update={"phase": "main"})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H7_single_setup_demoted", warnings=warnings
        )
        if not ok:
            demoted_indices.discard(idx)
            continue
        updated[idx] = checked
        if extract_vars and not code:
            warnings.append(
                HygieneWarning(
                    rule="H7_single_setup_demoted",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "已将单接口 phase='setup' 降级为 'main'，"
                        "但该用例缺少 case_code，无法自动为消费者建立 depends_on"
                    ),
                    auto_fixed=False,
                )
            )
        else:
            for vname in extract_vars:
                producer_vars.setdefault(vname, code)
            warnings.append(
                HygieneWarning(
                    rule="H7_single_setup_demoted",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message="已将单接口 phase='setup' 降级为 'main'，避免整套 Fail-Fast 误伤",
                    auto_fixed=True,
                )
            )

    if not demoted_indices or not producer_vars:
        return updated, warnings

    consumers_by_producer: dict[str, list[int]] = {}
    for idx, spec in enumerate(updated):
        if spec.parameters or spec.data_file:
            continue
        own_code = (spec.case_code or "").strip()
        blob = json.dumps(
            {
                "request": dump_request_spec(spec.request),
                "assertions": [a.model_dump() for a in spec.assertions],
            },
            ensure_ascii=False,
        )
        referenced = set(_TEMPLATE_VAR_RE.findall(blob))
        added_deps: list[str] = []
        for var_name in sorted(referenced):
            prod_code = producer_vars.get(var_name)
            if not prod_code or prod_code == own_code:
                continue
            if prod_code not in spec.depends_on and prod_code not in added_deps:
                added_deps.append(prod_code)
            consumers_by_producer.setdefault(prod_code, []).append(idx)
        if added_deps:
            candidate = spec.model_copy(
                update={"depends_on": [*spec.depends_on, *added_deps]}
            )
            checked, ok = _validate_or_rollback(
                spec, candidate, rule="H7_single_setup_demoted", warnings=warnings
            )
            if ok:
                updated[idx] = checked

    # 稳定重排：若被降级生产者位于其首个消费者之后，则前移到该消费者之前
    code_to_pos = {
        (s.case_code or "").strip(): i
        for i, s in enumerate(updated)
        if (s.case_code or "").strip()
    }
    ordered = list(updated)
    for prod_code in list(dict.fromkeys(producer_vars.values())):
        if prod_code not in code_to_pos:
            continue
        prod_spec = updated[code_to_pos[prod_code]]
        consumer_specs = [
            updated[ci] for ci in consumers_by_producer.get(prod_code, []) if ci < len(updated)
        ]
        if not consumer_specs:
            continue
        try:
            prod_pos = ordered.index(prod_spec)
            min_cons_pos = min(ordered.index(cs) for cs in consumer_specs if cs is not prod_spec)
        except ValueError:
            continue
        if prod_pos > min_cons_pos:
            item = ordered.pop(prod_pos)
            ordered.insert(min_cons_pos, item)

    return ordered, warnings


def _apply_h9_public_endpoint_auth(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    auth_posture: AuthPosture,
    inject_header: str,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H9：将公开免鉴权接口上误生成的“须返回 401/403”用例改写为匿名/健壮性校验。"""
    if auth_posture != "public":
        return spec, []
    if spec.parameters or spec.data_file:
        return spec, []
    if spec.case_type not in {"security", "negative"}:
        return spec, []
    expected_codes = _extract_expected_status_codes(spec)
    if not expected_codes or not all(c in {401, 403} for c in expected_codes):
        return spec, []

    combined_text = " ".join([spec.name, *spec.coverage_points])
    ok_codes = _endpoint_2xx_codes(endpoint)
    ok_expected: int | list[int] = ok_codes[0] if len(ok_codes) == 1 else list(ok_codes)
    warnings: list[HygieneWarning] = []

    if _UNAUTH_INTENT_RE.search(combined_text) and not _AUTH_EXCLUDE_RE.search(combined_text):
        new_assertions: list[AssertionRule] = []
        for rule in spec.assertions:
            if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
                continue
            if rule.type == "status_code":
                new_assertions.append(rule.model_copy(update={"expected": ok_expected}))
            else:
                new_assertions.append(rule)
        if not any(r.type == "status_code" for r in new_assertions):
            new_assertions.insert(
                0, AssertionRule(type="status_code", target="", expected=ok_expected)
            )

        header_name = (inject_header or "Authorization").strip() or "Authorization"
        existing_headers = dict(spec.request.headers or {})
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        new_req = spec.request
        if not any(str(k).strip().lower() == header_name.lower() for k in existing_headers):
            existing_headers[header_name] = ""
            new_req = spec.request.model_copy(update={"headers": existing_headers})

        new_cov = [pt for pt in spec.coverage_points if pt != "security:missing_auth"]
        candidate = spec.model_copy(
            update={
                "assertions": new_assertions,
                "coverage_points": new_cov,
                "expected_result": (
                    f"公开接口（契约未声明鉴权）清空凭据仍应正常返回 {ok_expected} 且不泄露堆栈"
                ),
            }
        )
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将缺失凭据断言改写为 {ok_expected} "
                        f"并清空 '{header_name}'，同时移除残留错误体 JSONPath 断言"
                    ),
                    auto_fixed=True,
                )
            )
        return checked, warnings

    if _BAD_TOKEN_INTENT_RE.search(combined_text) and not _RBAC_EXCLUDE_RE.search(combined_text):
        robust_codes = list(dict.fromkeys([*ok_codes, 401, 403]))
        new_assertions = []
        for rule in spec.assertions:
            if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
                continue
            if rule.type == "status_code":
                new_assertions.append(rule.model_copy(update={"expected": robust_codes}))
            else:
                new_assertions.append(rule)
        if not any(r.type == "status_code" for r in new_assertions):
            new_assertions.insert(
                0, AssertionRule(type="status_code", target="", expected=robust_codes)
            )
        new_cov = [pt for pt in spec.coverage_points if pt != "security:invalid_token"]
        candidate = spec.model_copy(
            update={
                "assertions": new_assertions,
                "coverage_points": new_cov,
                "expected_result": (
                    f"公开接口携带无效/过期凭据时应健壮返回 {robust_codes} 且不泄露堆栈"
                ),
            }
        )
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将无效凭据断言改写为健壮性集合 {robust_codes} "
                        "并移除残留错误体 JSONPath 断言"
                    ),
                    auto_fixed=True,
                )
            )
        return checked, warnings

    return spec, []


def _is_scalar_candidate_list(val: Any) -> bool:
    return (
        isinstance(val, list)
        and len(val) >= 2
        and all(v is None or isinstance(v, (bool, int, float, str)) for v in val)
    )


def _dedup_preserving_type(items: list[Any]) -> list[Any]:
    seen: set[tuple[type[Any], Any]] = set()
    out: list[Any] = []
    for item in items:
        key = (type(item), item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _apply_h10_eq_candidate_list(
    spec: TestCaseSpec,
    path_types: dict[str, str],
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H10：将标量字段上误用 jsonpath_eq 传入候选列表的断言转为 jsonpath_in。"""
    if spec.parameters or spec.data_file:
        return spec, []
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False

    for rule in spec.assertions:
        if rule.type == "jsonpath_eq" and _is_scalar_candidate_list(rule.expected):
            norm_path = normalize_jsonpath_for_comparison(rule.target)
            field_type = path_types.get(norm_path)
            all_bools = all(isinstance(v, bool) for v in rule.expected)
            if field_type in {"boolean", "string", "integer", "number"} or (
                field_type is None and all_bools
            ):
                deduped = _dedup_preserving_type(rule.expected)
                new_assertions.append(
                    AssertionRule(type="jsonpath_in", target=rule.target, expected=deduped)
                )
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H10_eq_candidate_list",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"已将 '{rule.target}' 的 jsonpath_eq 候选列表"
                            f" {deduped!r} 改写为 jsonpath_in"
                        ),
                        auto_fixed=True,
                    )
                )
                continue
            warnings.append(
                HygieneWarning(
                    rule="H10_eq_candidate_list",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"'{rule.target}' 类型为 {field_type or 'unknown'}，"
                        "未自动改写 jsonpath_eq 列表断言，请人工核对语义"
                    ),
                    auto_fixed=False,
                )
            )
        elif rule.type == "jsonpath_ne" and _is_scalar_candidate_list(rule.expected):
            warnings.append(
                HygieneWarning(
                    rule="H10_eq_candidate_list",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"'{rule.target}' 对 jsonpath_ne 传入候选列表，"
                        "当前断言不支持集合排除语义，请人工拆分"
                    ),
                    auto_fixed=False,
                )
            )
        new_assertions.append(rule)

    if not changed:
        return spec, warnings
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H10_eq_candidate_list", warnings=warnings
    )
    if not ok:
        return spec, [w for w in warnings if not w.auto_fixed]
    return checked, warnings


def _apply_h8_load_assertion_guard(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    preferred_load_profile: LoadProfile | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H8：负载性能断言缺少 load_profile 时自动补齐默认档位，冲突或非压测用例则剥离。"""
    if spec.parameters or spec.data_file:
        return spec, []
    if spec.load_profile is not None:
        return spec, []
    has_load_assert = any(r.type in _LOAD_ASSERTION_TYPES for r in spec.assertions)
    if not has_load_assert:
        return spec, []

    warnings: list[HygieneWarning] = []
    has_repeat_assert = any(r.type in _REPEAT_ASSERTION_TYPES for r in spec.assertions)
    can_attach_lp = (
        spec.case_type in {"performance", "idempotency"}
        and spec.request.repeat == 1
        and spec.request.retry is None
        and spec.request.poll_until is None
        and spec.for_each is None
        and not (spec.case_type == "idempotency" and has_repeat_assert)
    )
    if can_attach_lp:
        lp = (
            preferred_load_profile.model_copy()
            if preferred_load_profile is not None
            else default_load_profile_for_method(spec.request.method)
        )
        candidate = spec.model_copy(update={"load_profile": lp})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H8_load_assertion_guard", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H8_load_assertion_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "检测到性能指标断言缺少 load_profile，已自动补齐 "
                        f"concurrency={lp.concurrency}, total_requests={lp.total_requests}"
                    ),
                    auto_fixed=True,
                )
            )
            return checked, warnings

    kept = [r for r in spec.assertions if r.type not in _LOAD_ASSERTION_TYPES]
    if not kept:
        primary_2xx = (
            extract_primary_2xx_status(endpoint.method, endpoint.response_schema or {})
            if endpoint is not None
            else 200
        )
        kept = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
    candidate = spec.model_copy(update={"assertions": kept})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H8_load_assertion_guard", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H8_load_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message="用例不满足并发压测条件，已剥离需要 load_profile 的性能指标断言",
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _is_status_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599


def _is_valid_status_slot(slot: Any) -> bool:
    if _is_status_int(slot):
        return True
    return (
        isinstance(slot, list)
        and len(slot) > 0
        and all(_is_status_int(item) for item in slot)
    )


def _is_distinct_status_set(items: list[Any]) -> bool:
    return (
        len(items) >= 2
        and all(_is_status_int(item) for item in items)
        and len(set(items)) == len(items)
    )


def _classify_repeat_statuses_expected(
    expected: Any,
    cur_repeat: int,
) -> str:
    """将 repeat_statuses_eq.expected 分类为标量/单元素/已对齐/候选集/固定序列/非法。"""
    if _is_status_int(expected):
        return "scalar"
    if not isinstance(expected, list) or len(expected) == 0:
        return "invalid"
    if len(expected) == 1:
        return "singleton" if _is_valid_status_slot(expected[0]) else "invalid"
    if len(expected) > _MAX_REPEAT_COUNT:
        return "invalid"
    if not all(_is_valid_status_slot(slot) for slot in expected):
        return "invalid"
    if cur_repeat >= 2 and len(expected) == cur_repeat:
        return "aligned"
    if _is_distinct_status_set(expected) and (
        (cur_repeat >= 2 and len(expected) != cur_repeat)
        or (cur_repeat == 1 and len(expected) >= 3)
    ):
        return "candidate_set"
    return "sequence"


def _apply_h11_repeat_assertion_guard(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H11：对齐 repeat_* 断言与 request.repeat，展开误写的标量/候选集或剥离互斥冲突。"""
    if spec.parameters or spec.data_file:
        return spec, []
    if not any(r.type in _REPEAT_ASSERTION_TYPES for r in spec.assertions):
        return spec, []

    warnings: list[HygieneWarning] = []
    primary_2xx = (
        extract_primary_2xx_status(endpoint.method, endpoint.response_schema or {})
        if endpoint is not None
        else 200
    )

    if spec.load_profile is not None or spec.request.poll_until is not None:
        kept = [r for r in spec.assertions if r.type not in _REPEAT_ASSERTION_TYPES]
        if not kept:
            kept = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
        candidate = spec.model_copy(update={"assertions": kept})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H11_repeat_assertion_guard", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H11_repeat_assertion_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "用例已配置 load_profile 或 poll_until，与重放断言互斥，"
                        "已剥离 repeat_statuses_eq / repeat_consistent_jsonpath"
                    ),
                    auto_fixed=True,
                )
            )
            return checked, warnings
        return spec, warnings

    cur_repeat = spec.request.repeat
    classifications: list[tuple[int, str]] = []
    fixed_lengths: set[int] = set()
    for idx, rule in enumerate(spec.assertions):
        if rule.type != "repeat_statuses_eq":
            continue
        kind = _classify_repeat_statuses_expected(rule.expected, cur_repeat)
        classifications.append((idx, kind))
        if kind in {"aligned", "sequence"}:
            fixed_lengths.add(len(rule.expected))

    if len(fixed_lengths) > 1:
        warnings.append(
            HygieneWarning(
                rule="H11_repeat_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    f"同用例存在长度矛盾的多条 repeat_statuses_eq 断言（{sorted(fixed_lengths)}），"
                    "未自动修改，请人工核对"
                ),
                auto_fixed=False,
            )
        )
        return spec, warnings

    target_repeat = next(iter(fixed_lengths)) if len(fixed_lengths) == 1 else max(cur_repeat, 2)
    class_map = dict(classifications)
    new_assertions: list[AssertionRule] = []
    change_notes: list[str] = []
    assertions_changed = False

    for idx, rule in enumerate(spec.assertions):
        if rule.type != "repeat_statuses_eq":
            new_assertions.append(rule)
            continue
        kind = class_map[idx]
        exp = rule.expected
        if kind == "aligned":
            new_assertions.append(rule)
        elif kind == "sequence":
            new_assertions.append(rule)
        elif kind == "scalar":
            expanded = [exp] * target_repeat
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"标量 {exp!r} 展开为 {expanded!r}")
        elif kind == "singleton":
            expanded = [copy.deepcopy(exp[0]) for _ in range(target_repeat)]
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"单元素 {exp!r} 展开为 {expanded!r}")
        elif kind == "candidate_set":
            expanded = [list(exp) for _ in range(target_repeat)]
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"候选集 {exp!r} 展开为 {target_repeat} 次重放序列")
        else:
            assertions_changed = True
            change_notes.append(f"剥离非法 repeat_statuses_eq 期望 {exp!r}")

    if not new_assertions:
        new_assertions = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
        assertions_changed = True

    repeat_changed = target_repeat != cur_repeat
    if not repeat_changed and not assertions_changed:
        return spec, []

    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    candidate = spec.model_copy(update={"assertions": new_assertions})
    if repeat_changed:
        new_req = spec.request.model_copy(update={"repeat": target_repeat})
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        change_notes.insert(0, f"request.repeat 由 {cur_repeat} 对齐为 {target_repeat}")

    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H11_repeat_assertion_guard", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H11_repeat_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message="；".join(change_notes),
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h13_no_body_status_guard(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H13：HEAD 或期望含 204/205/304 的用例剥离无意义 JSON/Schema 响应体断言。"""
    if spec.parameters or spec.data_file:
        return spec, []
    is_head = spec.request.method.upper() == "HEAD"
    expected_codes = _extract_expected_status_codes(spec)
    has_no_body_code = bool(set(expected_codes) & _NO_BODY_STATUS_CODES)
    if not is_head and not has_no_body_code:
        return spec, []

    strictly_no_body = is_head or (
        bool(expected_codes) and all(c in _NO_BODY_STATUS_CODES for c in expected_codes)
    )
    kept: list[AssertionRule] = []
    removed: list[str] = []
    for rule in spec.assertions:
        if rule.type == "json_schema":
            removed.append("json_schema")
            continue
        if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
            if rule.type == "jsonpath_exists" and rule.expected is False:
                kept.append(rule)
                continue
            removed.append(f"{rule.type}({rule.target})")
            continue
        if strictly_no_body and rule.type in {"body_contains", "repeat_consistent_jsonpath"}:
            removed.append(rule.type)
            continue
        kept.append(rule)

    if not removed:
        return spec, []
    if not kept:
        kept = [r for r in spec.assertions if r.type == "status_code"] or list(
            spec.assertions[:1]
        )

    warnings: list[HygieneWarning] = []
    candidate = spec.model_copy(update={"assertions": kept})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H13_no_body_status_guard", warnings=warnings
    )
    if ok:
        scope = "HEAD 请求" if is_head else f"期望状态码 {expected_codes} 含无体响应"
        warnings.append(
            HygieneWarning(
                rule="H13_no_body_status_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message=f"{scope}，已移除响应体断言：{', '.join(removed)}",
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h12_env_managed_auth_header(
    spec: TestCaseSpec,
    *,
    managed_auth_headers: Collection[str] | None,
    extracted_vars: Collection[str] | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H12：移除环境已接管的冗余 {{auth_token}}/{{api_key}} 头，并固化拼接篡改头。"""
    if spec.parameters or spec.data_file:
        return spec, []
    if not spec.request.headers:
        return spec, []

    profile_key = (spec.auth_profile or "").strip()
    active_managed: Collection[str] | None
    if profile_key:
        if not profile_managed_headers or profile_key not in profile_managed_headers:
            return spec, []
        active_managed = profile_managed_headers[profile_key]
    else:
        active_managed = managed_auth_headers

    if not active_managed:
        return spec, []

    managed_lower = {str(h).strip().lower() for h in active_managed if str(h).strip()}
    if not managed_lower:
        return spec, []
    ext_set = {str(v).strip() for v in (extracted_vars or ()) if str(v).strip()}

    new_headers: dict[str, Any] = {}
    notes: list[str] = []
    changed = False
    for hk, hv in spec.request.headers.items():
        if str(hk).strip().lower() not in managed_lower or not isinstance(hv, str):
            new_headers[hk] = hv
            continue
        exact_m = _DEFAULT_AUTH_PLACEHOLDER_RE.match(hv)
        if exact_m is not None:
            vname = exact_m.group(1)
            if vname not in ext_set:
                changed = True
                notes.append(f"移除冗余环境接管头 '{hk}'")
                continue
            new_headers[hk] = hv
            continue
        if (
            not hv.lstrip().lower().startswith("basic ")
            and _AUTH_PLACEHOLDER_TOKEN_RE.search(hv)
        ):
            replaced_any = False

            def _replace_tok(match: re.Match[str]) -> str:
                nonlocal replaced_any
                tok_name = match.group(1)
                if tok_name in ext_set:
                    return match.group(0)
                replaced_any = True
                return "invalid_tampered_token"

            new_val = _AUTH_PLACEHOLDER_TOKEN_RE.sub(_replace_tok, hv)
            if replaced_any:
                new_headers[hk] = new_val
                changed = True
                notes.append(f"固化拼接篡改头 '{hk}' 中的未定义默认占位符")
                continue
        new_headers[hk] = hv

    if not changed:
        return spec, []

    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    new_req = spec.request.model_copy(update={"headers": new_headers})
    candidate = _sync_default_test_data(spec, new_req, old_td_was_default)
    warnings: list[HygieneWarning] = []
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H12_env_managed_auth_header", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H12_env_managed_auth_header",
                case_code=spec.case_code,
                case_name=spec.name,
                message="；".join(notes),
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


_ANY_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_CALL_TEMPLATE_TOKEN_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*)\)$", re.DOTALL)


def _apply_h14_exists_expected_normalize(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H14：将 jsonpath_exists / header_exists 的非布尔 expected 规范为显式 bool（跳过模板）。"""
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False
    for rule in spec.assertions:
        if rule.type in {"jsonpath_exists", "header_exists"} and not isinstance(
            rule.expected, bool
        ):
            if isinstance(rule.expected, str) and "{{" in rule.expected:
                new_assertions.append(rule)
                continue
            normalized = _parse_exists_expected(rule.expected)
            new_assertions.append(rule.model_copy(update={"expected": normalized}))
            changed = True
            warnings.append(
                HygieneWarning(
                    rule="H14_exists_expected_normalize",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"{rule.type}({rule.target!r}) expected={rule.expected!r} "
                        f"已规范化为 {normalized!r}"
                    ),
                    auto_fixed=True,
                )
            )
        else:
            new_assertions.append(rule)
    if not changed:
        return spec, []
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H14_exists_expected_normalize", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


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


def _apply_h15_leak_pattern_schema_conflict(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H15：预期允许 2xx 时，豁免与合法响应属性名子串冲突的 body_not_contains。"""
    if not _expected_allows_2xx(spec):
        return spec, []
    prop_names = _collect_2xx_response_property_names(endpoint, observation)
    if not prop_names:
        return spec, []

    def _conflicts(needle: str) -> str | None:
        low = needle.strip().lower()
        if len(low) < 3:
            return None
        return next((p for p in prop_names if low in p), None)

    new_assertions: list[AssertionRule] = []
    warnings: list[HygieneWarning] = []
    changed = False
    for rule in spec.assertions:
        if rule.type != "body_not_contains":
            new_assertions.append(rule)
            continue
        exp = rule.expected
        if isinstance(exp, str) and "{{" not in exp:
            hit_prop = _conflicts(exp)
            if hit_prop is not None:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H15_leak_pattern_schema_conflict",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_not_contains({exp!r}) 与合法响应字段 {hit_prop!r} 冲突，已移除"
                        ),
                        auto_fixed=True,
                    )
                )
                continue
            new_assertions.append(rule)
        elif isinstance(exp, list):
            kept: list[Any] = []
            removed: list[str] = []
            for item in exp:
                if isinstance(item, str) and "{{" not in item:
                    hit_prop = _conflicts(item)
                    if hit_prop is not None:
                        removed.append(f"{item}->{hit_prop}")
                        continue
                kept.append(item)
            if removed:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H15_leak_pattern_schema_conflict",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            "body_not_contains 列表中存在与合法响应字段冲突项 "
                            f"{removed!r}，已裁剪"
                        ),
                        auto_fixed=True,
                    )
                )
                if kept:
                    new_assertions.append(rule.model_copy(update={"expected": kept}))
                continue
            new_assertions.append(rule)
        else:
            new_assertions.append(rule)

    if not changed:
        return spec, []
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H15_leak_pattern_schema_conflict", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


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


def _apply_h18_body_text_assertion_hygiene(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H18：修复 body_not_contains / body_contains 的错位 target 与空 expected 无效断言。"""
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False

    for rule in spec.assertions:
        if rule.type == "body_not_contains":
            exp = rule.expected
            target_str = rule.target.strip() if isinstance(rule.target, str) else ""
            if isinstance(exp, list):
                cleaned_items = [
                    str(item) for item in exp if item is not None and str(item) != ""
                ]
                if cleaned_items:
                    if len(cleaned_items) != len(exp):
                        changed = True
                        new_assertions.append(rule.model_copy(update={"expected": cleaned_items}))
                        warnings.append(
                            HygieneWarning(
                                rule="H18_body_text_assertion_hygiene",
                                case_code=spec.case_code,
                                case_name=spec.name,
                                message="已过滤 body_not_contains 列表中的空值项",
                                auto_fixed=True,
                            )
                        )
                    else:
                        new_assertions.append(rule)
                    continue
                # 列表清洗后为空，尝试回退归位非空 target
                if target_str:
                    changed = True
                    new_assertions.append(
                        rule.model_copy(update={"target": "", "expected": target_str})
                    )
                    warnings.append(
                        HygieneWarning(
                            rule="H18_body_text_assertion_hygiene",
                            case_code=spec.case_code,
                            case_name=spec.name,
                            message=(
                                f"body_not_contains expected 为空，已将错位 target {target_str!r} "
                                "归位至 expected"
                            ),
                            auto_fixed=True,
                        )
                    )
                else:
                    changed = True
                    warnings.append(
                        HygieneWarning(
                            rule="H18_body_text_assertion_hygiene",
                            case_code=spec.case_code,
                            case_name=spec.name,
                            message="已移除无有效禁止子串的空 body_not_contains 断言",
                            auto_fixed=True,
                        )
                    )
                continue

            has_expected = exp is not None and str(exp) != ""
            if has_expected:
                new_assertions.append(rule)
            elif target_str:
                changed = True
                new_assertions.append(
                    rule.model_copy(update={"target": "", "expected": target_str})
                )
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_not_contains expected 为空，已将错位 target {target_str!r} "
                            "归位至 expected"
                        ),
                        auto_fixed=True,
                    )
                )
            else:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message="已移除无有效禁止子串的空 body_not_contains 断言",
                        auto_fixed=True,
                    )
                )
            continue

        if rule.type == "body_contains":
            exp = rule.expected
            target_str = rule.target.strip() if isinstance(rule.target, str) else ""
            has_expected = exp is not None and str(exp) != ""
            if has_expected:
                new_assertions.append(rule)
            elif target_str:
                changed = True
                new_assertions.append(
                    rule.model_copy(update={"target": "", "expected": target_str})
                )
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_contains expected 为空，已将错位 target {target_str!r} "
                            "归位至 expected"
                        ),
                        auto_fixed=True,
                    )
                )
            else:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message="已移除无有效子串的空 body_contains 断言",
                        auto_fixed=True,
                    )
                )
            continue

        new_assertions.append(rule)

    if not changed:
        return spec, []
    if not new_assertions:
        kept_status = [r for r in spec.assertions if r.type == "status_code"]
        new_assertions = kept_status or list(spec.assertions[:1])
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H18_body_text_assertion_hygiene", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


def _apply_h19_auth_profile_hygiene(
    spec: TestCaseSpec,
    *,
    valid_auth_profiles: Collection[str] | None,
    has_default_auth: bool = False,
    recommended_auth_profile: str | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H19：对照目标环境已声明的 auth_profiles 归一化或回退非法 auth_profile。"""
    if valid_auth_profiles is None:
        return spec, []
    orig_profile = spec.auth_profile
    if orig_profile is None:
        return spec, []

    raw_profile = str(orig_profile).strip()
    if not raw_profile:
        return spec.model_copy(update={"auth_profile": None}), []

    if raw_profile.lower() == "none":
        if orig_profile == "none":
            return spec, []
        return (
            spec.model_copy(update={"auth_profile": "none"}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=f"已将 auth_profile {orig_profile!r} 规范化为 'none'",
                    auto_fixed=True,
                )
            ],
        )

    if raw_profile.lower() == "default":
        return (
            spec.model_copy(update={"auth_profile": None}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"已将 auth_profile {orig_profile!r} 归一化为默认鉴权（None），"
                        "避免执行器报 Unknown auth_profile 'default'"
                    ),
                    auto_fixed=True,
                )
            ],
        )

    valid_list = [str(p).strip() for p in valid_auth_profiles if str(p).strip()]
    if raw_profile in valid_list:
        if orig_profile == raw_profile:
            return spec, []
        return spec.model_copy(update={"auth_profile": raw_profile}), []

    lower_matches: dict[str, list[str]] = {}
    for pname in valid_list:
        lower_matches.setdefault(pname.lower(), []).append(pname)
    exact_ci = lower_matches.get(raw_profile.lower(), [])
    if len(exact_ci) == 1:
        canonical = exact_ci[0]
        return (
            spec.model_copy(update={"auth_profile": canonical}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=f"已修正 auth_profile 大小写：{orig_profile!r} -> {canonical!r}",
                    auto_fixed=True,
                )
            ],
        )

    # 未声明的未知槽位：按用例意图安全回退并留痕提示人工复核
    intent_text = " ".join(
        [
            spec.name,
            " ".join(spec.preconditions),
            " ".join(spec.coverage_points),
        ]
    )
    fallback: str | None
    fallback_desc: str
    if _UNAUTH_INTENT_RE.search(intent_text) and not _AUTH_EXCLUDE_RE.search(intent_text):
        fallback = "none"
        fallback_desc = "'none'（匿名未授权）"
    elif (
        recommended_auth_profile
        and recommended_auth_profile in valid_list
        and not _RBAC_EXCLUDE_RE.search(intent_text)
    ):
        fallback = recommended_auth_profile
        fallback_desc = repr(recommended_auth_profile)
    else:
        fallback = None
        fallback_desc = (
            "None（环境默认鉴权）" if has_default_auth else "None（无默认鉴权）"
        )

    avail_desc = ", ".join(valid_list) if valid_list else "(空)"
    return (
        spec.model_copy(update={"auth_profile": fallback}),
        [
            HygieneWarning(
                rule="H19_invalid_auth_profile",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    f"检测到目标环境未声明的 auth_profile {orig_profile!r}"
                    f"（可用槽位: [{avail_desc}]），已回退为 {fallback_desc}，请人工确认"
                ),
                auto_fixed=True,
            )
        ],
    )


def apply_pre_grounding_hygiene(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    mode: HygieneMode = "single",
    auth_posture: AuthPosture = "unknown",
    observation: ProbeObservation | None = None,
    load_profile: LoadProfile | None = None,
    inject_header: str = "Authorization",
    valid_auth_profiles: Collection[str] | None = None,
    has_default_auth: bool = False,
    recommended_auth_profile: str | None = None,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """接地清洗前顺序执行前置卫生规则。

    顺序：H7 -> H19 -> H9 -> H10 -> H8 -> H11 -> H13 -> H14 -> H18 -> H16。
    """
    if not specs:
        return specs, []

    all_warnings: list[HygieneWarning] = []
    current_specs, w7 = _apply_h7_demote_single_setup(specs, mode=mode)
    all_warnings.extend(w7)

    path_types = _collect_2xx_path_types(endpoint, observation)
    cleaned: list[TestCaseSpec] = []
    for spec in current_specs:
        current = spec
        current, w19 = _apply_h19_auth_profile_hygiene(
            current,
            valid_auth_profiles=valid_auth_profiles,
            has_default_auth=has_default_auth,
            recommended_auth_profile=recommended_auth_profile,
        )
        all_warnings.extend(w19)

        current, w9 = _apply_h9_public_endpoint_auth(
            current,
            endpoint,
            auth_posture=auth_posture,
            inject_header=inject_header,
        )
        all_warnings.extend(w9)

        current, w10 = _apply_h10_eq_candidate_list(current, path_types)
        all_warnings.extend(w10)

        current, w8 = _apply_h8_load_assertion_guard(
            current,
            endpoint,
            preferred_load_profile=load_profile,
        )
        all_warnings.extend(w8)

        current, w11 = _apply_h11_repeat_assertion_guard(current, endpoint)
        all_warnings.extend(w11)

        current, w13 = _apply_h13_no_body_status_guard(current)
        all_warnings.extend(w13)

        current, w14 = _apply_h14_exists_expected_normalize(current)
        all_warnings.extend(w14)

        current, w18 = _apply_h18_body_text_assertion_hygiene(current)
        all_warnings.extend(w18)

        current, w16 = _apply_h16_template_func_prefix_repair(current)
        all_warnings.extend(w16)
        cleaned.append(current)

    return cleaned, all_warnings


def apply_case_hygiene(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    baseline: dict[str, Any] | None = None,
    observation: ProbeObservation | None = None,
    mode: HygieneMode = "single",
    inject_header: str = "Authorization",
    managed_auth_headers: Collection[str] | None = None,
    extracted_vars: Collection[str] | None = None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """对生成用例顺序执行 H1~H6、H12 卫生规则；endpoint 缺失时仍执行 H3/H6/H12/H5。"""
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

        current, w15 = _apply_h15_leak_pattern_schema_conflict(current, endpoint, observation)
        all_warnings.extend(w15)

        # H6 先于 H12/H5 执行，确保脏空白头名被归一化后再做环境接管与未授权头判断
        current, w6 = _apply_h6_header_syntax_hygiene(current)
        all_warnings.extend(w6)

        current, w12 = _apply_h12_env_managed_auth_header(
            current,
            managed_auth_headers=managed_auth_headers,
            extracted_vars=extracted_vars,
            profile_managed_headers=profile_managed_headers,
        )
        all_warnings.extend(w12)

        current, w5 = _apply_h5_unauth_header_guard(current, inject_header=inject_header)
        all_warnings.extend(w5)

        risk_info = assess_case_risk(
            current,
            endpoint_path=endpoint.path if endpoint is not None else None,
            upstream_extracted_vars=(
                extracted_vars if (mode == "flow" or current.depends_on) else None
            ),
        )
        if risk_info.risk_level == "high":
            all_warnings.append(
                HygieneWarning(
                    rule="H17_high_risk_mutation",
                    case_code=current.case_code,
                    case_name=current.name,
                    message="；".join(risk_info.risk_reasons),
                    auto_fixed=False,
                )
            )

        cleaned.append(current)

    return cleaned, all_warnings


__all__ = [
    "HygieneMode",
    "HygieneWarning",
    "apply_case_hygiene",
    "apply_pre_grounding_hygiene",
]
