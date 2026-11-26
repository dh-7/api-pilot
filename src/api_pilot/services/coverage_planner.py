"""Deterministic OpenAPI coverage planner, DDT matrix synthesizer, and flow orderer."""

from __future__ import annotations

import copy
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.engine.extractor import OMIT_SENTINEL
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.endpoint import (
    CategoryCoverageRead,
    CoveragePointRead,
    EndpointCoverageReport,
    ProjectCoverageReport,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    CaseType,
    RequestSpec,
    TestCaseSpec,
    infer_module_from_path,
)
from api_pilot.services.case_storage import (
    CaseYamlError,
    hydrate_case_from_yaml,
    load_case_dataset_rows,
)

_MAX_BOUNDARY_STR_LEN = 256


@dataclass(slots=True)
class PlannedCoveragePoint:
    """Single deterministic test point derived from an endpoint's contract."""

    key: str
    category: str
    title: str
    description: str
    expected_statuses: list[int] = field(default_factory=list)


@dataclass(slots=True)
class SynthesizedDdtMatrix:
    """Generated DDT dataset rows paired with an executable template TestCaseSpec."""

    filename: str
    data_file: str
    rows: list[dict[str, Any]]
    case_spec: TestCaseSpec


def _resolve_schema_type(schema: dict[str, Any]) -> str:
    """Extract primary JSON Schema type, stripping null from union types."""
    for comp in ("anyOf", "oneOf"):
        variants = schema.get(comp)
        if isinstance(variants, list):
            for item in variants:
                if isinstance(item, dict) and item.get("type") not in {None, "null"}:
                    return _resolve_schema_type(item)
    raw_type = schema.get("type")
    if isinstance(raw_type, list):
        non_null = [str(t) for t in raw_type if t != "null"]
        return non_null[0] if non_null else "string"
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(schema.get("properties"), dict):
        return "object"
    return "string"


def sample_valid_value(schema: Any, *, field_name: str = "") -> Any:
    """Synthesize a deterministic valid sample value adhering to JSON Schema constraints."""
    if not isinstance(schema, dict):
        return "sample"

    if "example" in schema:
        return copy.deepcopy(schema["example"])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return copy.deepcopy(schema["enum"][0])

    for comp in ("anyOf", "oneOf"):
        variants = schema.get(comp)
        if isinstance(variants, list):
            non_null = [v for v in variants if isinstance(v, dict) and v.get("type") != "null"]
            if non_null:
                return sample_valid_value(non_null[0], field_name=field_name)

    schema_type = _resolve_schema_type(schema)
    lowered = field_name.lower()

    if schema_type == "integer":
        minimum = schema.get("minimum")
        exc_min = schema.get("exclusiveMinimum")
        if isinstance(exc_min, (int, float)):
            return int(exc_min) + 1
        if isinstance(minimum, (int, float)):
            return max(1, int(minimum))
        return 1

    if schema_type == "number":
        minimum = schema.get("minimum")
        exc_min = schema.get("exclusiveMinimum")
        if isinstance(exc_min, (int, float)):
            return float(exc_min) + 1.0
        if isinstance(minimum, (int, float)):
            return max(1.0, float(minimum))
        return 10.5

    if schema_type == "boolean":
        return True

    if schema_type == "array":
        min_items = int(schema.get("minItems") or 1)
        item_schema = schema.get("items")
        return [
            sample_valid_value(item_schema, field_name=field_name)
            for _ in range(max(1, min_items))
        ]

    if schema_type == "object":
        props = schema.get("properties")
        if not isinstance(props, dict):
            return {}
        return {
            str(key): sample_valid_value(prop_schema, field_name=str(key))
            for key, prop_schema in props.items()
            if isinstance(prop_schema, dict)
        }

    fmt = str(schema.get("format", "")).lower()
    if fmt == "email" or "email" in lowered:
        return "{{$random_email}}"
    if "phone" in lowered:
        return "{{$random_phone}}"
    if fmt == "uuid":
        return "123e4567-e89b-12d3-a456-426614174000"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "uri":
        return "https://example.com/resource"
    if "password" in lowered:
        return "TestPass123!"
    if "username" in lowered:
        return "user_{{$random_str}}"

    min_len = int(schema.get("minLength") or 1)
    max_len = int(schema.get("maxLength") or 64)
    base = f"{field_name or 'val'}_{{$random_str}}"
    if min_len > 12:
        base = "a" * min(min_len, max_len)
    return base


def _extract_error_statuses(response_schema: dict[str, Any]) -> list[int]:
    """Extract numeric 4xx/5xx status codes declared on endpoint response_schema."""
    codes: list[int] = []
    raw_codes = list(response_schema.get("error_codes") or [])
    err_map = response_schema.get("error_responses")
    if isinstance(err_map, dict):
        raw_codes.extend(str(k) for k in err_map)
    for code in raw_codes:
        s = str(code).strip()
        if s.isdigit() and int(s) >= 400 and int(s) not in codes:
            codes.append(int(s))
    return sorted(codes)


def _extract_primary_2xx_status(method: str, response_schema: dict[str, Any]) -> int:
    raw = str(response_schema.get("status_code", "")).strip()
    if raw.isdigit() and 200 <= int(raw) < 300:
        return int(raw)
    return 201 if method.upper() == "POST" else 200


def _collect_field_specs(request_schema: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten path/query/header/body fields with location and JSON Schema constraints."""
    fields: list[dict[str, Any]] = []

    for loc, container_key in (
        ("path", "path_params"),
        ("query", "query_params"),
        ("header", "header_params"),
    ):
        container = request_schema.get(container_key) or {}
        if not isinstance(container, dict):
            continue
        for name, meta in container.items():
            if not isinstance(meta, dict):
                continue
            schema = meta.get("schema") if isinstance(meta.get("schema"), dict) else {}
            fields.append(
                {
                    "location": loc,
                    "name": str(name),
                    "required": bool(meta.get("required", loc == "path")),
                    "schema": schema,
                }
            )

    body = request_schema.get("body") or {}
    body_schema = body.get("schema") if isinstance(body, dict) else None
    if isinstance(body_schema, dict):
        props = body_schema.get("properties")
        required_set = set(str(x) for x in (body_schema.get("required") or []))
        if isinstance(props, dict):
            for name, prop_schema in props.items():
                if isinstance(prop_schema, dict) and not prop_schema.get("readOnly"):
                    fields.append(
                        {
                            "location": "body",
                            "name": str(name),
                            "required": str(name) in required_set,
                            "schema": prop_schema,
                        }
                    )

    return fields


def plan_endpoint_coverage(endpoint: ApiEndpoint) -> list[PlannedCoveragePoint]:
    """Derive a multi-dimensional checklist of expected test points from OpenAPI schemas."""
    method = endpoint.method.upper()
    path = endpoint.path
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    ok_status = _extract_primary_2xx_status(method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]

    points: list[PlannedCoveragePoint] = [
        PlannedCoveragePoint(
            key="positive:valid",
            category="positive",
            title="正向主流程",
            description=f"{method} {path} 携带合法参数与鉴权信息返回 {ok_status} 且满足响应契约",
            expected_statuses=[ok_status],
        )
    ]

    fields = _collect_field_specs(req_schema)
    has_optional = any(not f["required"] for f in fields)
    if has_optional:
        points.append(
            PlannedCoveragePoint(
                key="positive:optional_params",
                category="positive",
                title="正向可选参数组合",
                description=f"{method} {path} 传入可选过滤/扩展参数正常返回 {ok_status}",
                expected_statuses=[ok_status],
            )
        )

    for f in fields:
        loc = f["location"]
        name = f["name"]
        schema = f["schema"]
        stype = _resolve_schema_type(schema)

        if f["required"] and loc != "path":
            points.append(
                PlannedCoveragePoint(
                    key=f"param:missing:{loc}.{name}",
                    category="param_validation",
                    title=f"缺少必填字段 {loc}.{name}",
                    description=f"省略必填 {loc} 参数 {name}，预期校验拒绝",
                    expected_statuses=validation_statuses,
                )
            )

        if stype in {"integer", "number", "boolean", "array", "object"}:
            points.append(
                PlannedCoveragePoint(
                    key=f"param:type:{loc}.{name}",
                    category="param_validation",
                    title=f"参数类型错误 {loc}.{name}",
                    description=f"向 {stype} 字段 {loc}.{name} 传入不兼容类型，预期校验失败",
                    expected_statuses=validation_statuses,
                )
            )

        if isinstance(schema.get("enum"), list) and schema["enum"]:
            points.append(
                PlannedCoveragePoint(
                    key=f"param:enum:{loc}.{name}",
                    category="param_validation",
                    title=f"非法枚举值 {loc}.{name}",
                    description=f"向 {loc}.{name} 传入超出枚举集合 {schema['enum']!r} 的值",
                    expected_statuses=validation_statuses,
                )
            )

        fmt = str(schema.get("format", "")).lower()
        if fmt in {"email", "uuid", "date-time", "date", "uri"} or schema.get("pattern"):
            rule_hint = fmt or schema.get("pattern")
            points.append(
                PlannedCoveragePoint(
                    key=f"param:format:{loc}.{name}",
                    category="param_validation",
                    title=f"格式/正则校验失败 {loc}.{name}",
                    description=f"向 {loc}.{name} 传入不符合 {rule_hint} 的字符串",
                    expected_statuses=validation_statuses,
                )
            )

        if stype in {"integer", "number"}:
            if "minimum" in schema or "exclusiveMinimum" in schema:
                points.append(
                    PlannedCoveragePoint(
                        key=f"boundary:below_min:{loc}.{name}",
                        category="boundary",
                        title=f"数值下界越界 {loc}.{name}",
                        description=f"向 {loc}.{name} 传入低于最小限制的数值",
                        expected_statuses=validation_statuses,
                    )
                )
            else:
                points.append(
                    PlannedCoveragePoint(
                        key=f"boundary:non_positive:{loc}.{name}",
                        category="boundary",
                        title=f"数值零/负值边界 {loc}.{name}",
                        description=f"测试 {loc}.{name} 为 0 或负数的边界行为",
                        expected_statuses=[ok_status, *validation_statuses],
                    )
                )
            if "maximum" in schema or "exclusiveMaximum" in schema:
                points.append(
                    PlannedCoveragePoint(
                        key=f"boundary:above_max:{loc}.{name}",
                        category="boundary",
                        title=f"数值上界越界 {loc}.{name}",
                        description=f"向 {loc}.{name} 传入超过最大限制的数值",
                        expected_statuses=validation_statuses,
                    )
                )
        elif stype == "string":
            if "minLength" in schema or "maxLength" in schema or f["required"]:
                points.append(
                    PlannedCoveragePoint(
                        key=f"boundary:string_len:{loc}.{name}",
                        category="boundary",
                        title=f"字符串长度边界 {loc}.{name}",
                        description=f"测试 {loc}.{name} 空串/过短/超长边界",
                        expected_statuses=[ok_status, *validation_statuses],
                    )
                )
        elif stype == "array":
            points.append(
                PlannedCoveragePoint(
                    key=f"boundary:array:{loc}.{name}",
                    category="boundary",
                    title=f"数组长度边界 {loc}.{name}",
                    description=f"测试数组字段 {loc}.{name} 为空或超出条目限制",
                    expected_statuses=[ok_status, *validation_statuses],
                )
            )

        if loc == "path":
            points.append(
                PlannedCoveragePoint(
                    key=f"negative:not_found:{name}",
                    category="negative",
                    title=f"资源不存在 ({name})",
                    description=f"路径参数 {name} 使用不存在的标识，预期返回 404",
                    expected_statuses=[404],
                )
            )

    if not any(p.category == "negative" for p in points):
        points.append(
            PlannedCoveragePoint(
                key="negative:method_or_payload",
                category="negative",
                title="异常请求容错",
                description=f"测试 {method} {path} 非法参数、不支持方法或异常场景",
                expected_statuses=[400, 404, 405, 422],
            )
        )

    err_responses = resp_schema.get("error_responses") or {}
    for code in error_statuses:
        desc = ""
        if isinstance(err_responses, dict) and isinstance(err_responses.get(str(code)), dict):
            desc = str(err_responses[str(code)].get("description") or "")
        points.append(
            PlannedCoveragePoint(
                key=f"error_code:{code}",
                category="error_code",
                title=f"错误码 {code} 覆盖",
                description=f"触发并校验 HTTP {code} 响应" + (f"（{desc}）" if desc else ""),
                expected_statuses=[code],
            )
        )

    security_reqs = req_schema.get("security") or []
    if security_reqs:
        points.append(
            PlannedCoveragePoint(
                key="security:missing_auth",
                category="security",
                title="未鉴权访问拦截",
                description="移除所有认证凭据访问接口，预期返回 401/403",
                expected_statuses=[401, 403],
            )
        )
        points.append(
            PlannedCoveragePoint(
                key="security:invalid_token",
                category="security",
                title="无效/伪造认证凭据拦截",
                description="传入非法或篡改后的 Token/API Key，预期拒绝访问",
                expected_statuses=[401, 403],
            )
        )

    if any(_resolve_schema_type(f["schema"]) == "string" for f in fields):
        points.append(
            PlannedCoveragePoint(
                key="security:injection_probe",
                category="security",
                title="注入载荷安全探测",
                description="传入 SQL 注入 / XSS 特殊字符载荷，验证服务安全过滤不崩溃",
                expected_statuses=[ok_status, 400, 401, 403, 422],
            )
        )

    points.append(
        PlannedCoveragePoint(
            key="performance:latency",
            category="performance",
            title="响应耗时 / 并发性能阈值",
            description="校验响应耗时满足 response_time_lt 或并发负载 p95_latency_lt 阈值",
            expected_statuses=[ok_status],
        )
    )

    return points


def _build_baseline_request(endpoint: ApiEndpoint) -> dict[str, Any]:
    """Construct a valid baseline HTTP request structure from an endpoint's schemas."""
    req_schema = dict(endpoint.request_schema or {})
    method = endpoint.method.upper()
    path = endpoint.path

    path_params = req_schema.get("path_params") or {}
    query_params = req_schema.get("query_params") or {}
    header_params = req_schema.get("header_params") or {}
    body_info = req_schema.get("body") or {}
    body_schema = body_info.get("schema") if isinstance(body_info, dict) else None

    rendered_path = path
    for pname, pmeta in path_params.items():
        pschema = pmeta.get("schema", {}) if isinstance(pmeta, dict) else {}
        rendered_path = rendered_path.replace(
            f"{{{pname}}}",
            str(sample_valid_value(pschema, field_name=str(pname))),
        )

    headers: dict[str, Any] = {}
    for hname, hmeta in header_params.items():
        if isinstance(hmeta, dict) and hmeta.get("required"):
            hschema = hmeta.get("schema", {}) if isinstance(hmeta.get("schema"), dict) else {}
            headers[str(hname)] = str(sample_valid_value(hschema, field_name=str(hname)))

    for sec in req_schema.get("security") or []:
        if not isinstance(sec, dict):
            continue
        sec_type = str(sec.get("type", "")).lower()
        sec_scheme = str(sec.get("scheme", "")).lower()
        if sec_type == "http" and sec_scheme == "bearer":
            headers.setdefault("Authorization", "Bearer {{auth_token}}")
            break
        if sec_type == "apikey" and str(sec.get("in", "")).lower() == "header":
            hname = sec.get("name")
            if isinstance(hname, str) and hname:
                headers.setdefault(hname, "{{api_key}}")
                break

    query: dict[str, Any] = {}
    for qname, qmeta in query_params.items():
        if isinstance(qmeta, dict) and qmeta.get("required"):
            qschema = qmeta.get("schema", {}) if isinstance(qmeta.get("schema"), dict) else {}
            query[str(qname)] = sample_valid_value(qschema, field_name=str(qname))

    json_body: Any = None
    if isinstance(body_schema, dict) and body_schema:
        json_body = sample_valid_value(body_schema)

    return {
        "method": method,
        "path": rendered_path,
        "raw_path": path,
        "headers": headers,
        "query": query,
        "json_body": json_body,
    }


def _slug_for_endpoint(endpoint: ApiEndpoint) -> str:
    raw = f"{endpoint.method.lower()}_{endpoint.path}"
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", raw).strip("_")
    return f"ep_{endpoint.id}_{cleaned[:40]}"


def synthesize_ddt_matrices(
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType],
) -> list[SynthesizedDdtMatrix]:
    """Build compact DDT YAML matrices covering negative validation and boundary points."""
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    fields = _collect_field_specs(req_schema)
    baseline = _build_baseline_request(endpoint)
    ok_status = _extract_primary_2xx_status(endpoint.method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]

    module_name = infer_module_from_path(endpoint.path, endpoint.tags)
    slug = _slug_for_endpoint(endpoint)
    results: list[SynthesizedDdtMatrix] = []

    query_keys = list((req_schema.get("query_params") or {}).keys())
    header_keys = [
        str(k)
        for k in (req_schema.get("header_params") or {})
        if str(k) not in baseline["headers"]
    ]
    all_header_keys = list(dict.fromkeys([*baseline["headers"].keys(), *header_keys]))

    def _make_row_template(
        *,
        row_name: str,
        probe_point: str,
        expected_status: int | list[int],
        req_path: str | None = None,
        query_override: dict[str, Any] | None = None,
        header_override: dict[str, Any] | None = None,
        body_override: Any = "__KEEP__",
    ) -> dict[str, Any]:
        row: dict[str, Any] = {
            "row_name": row_name,
            "probe_point": probe_point,
            "req_path": req_path or baseline["path"],
            "expected_status": expected_status,
        }
        effective_query = query_override if query_override is not None else baseline["query"]
        for qk in query_keys:
            row[f"q_{qk}"] = effective_query.get(qk, OMIT_SENTINEL)
        effective_headers = header_override if header_override is not None else baseline["headers"]
        for hk in all_header_keys:
            safe_hk = re.sub(r"[^a-zA-Z0-9_]", "_", hk)
            row[f"h_{safe_hk}"] = effective_headers.get(hk, OMIT_SENTINEL)
        if body_override != "__KEEP__":
            row["body_payload"] = body_override
        elif baseline["json_body"] is not None:
            row["body_payload"] = copy.deepcopy(baseline["json_body"])
        return row

    def _template_request_for_matrix(*, has_body: bool) -> RequestSpec:
        t_headers = {
            hk: f"{{{{h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}}}}}" for hk in all_header_keys
        }
        t_query = {qk: f"{{{{q_{qk}}}}}" for qk in query_keys}
        return RequestSpec(
            method=endpoint.method.upper(),
            path="{{req_path}}",
            headers=t_headers,
            query=t_query,
            json_body="{{body_payload}}" if has_body else None,
        )

    # 1. Negative / Parameter Validation Matrix
    if "negative" in strategies:
        neg_rows: list[dict[str, Any]] = []
        for f in fields:
            loc = f["location"]
            name = f["name"]
            schema = f["schema"]
            stype = _resolve_schema_type(schema)

            if loc == "path":
                neg_rows.append(
                    _make_row_template(
                        row_name=f"路径参数_{name}_资源不存在",
                        probe_point=f"negative:not_found:{name}",
                        expected_status=[404, *validation_statuses],
                        req_path=endpoint.path.replace(f"{{{name}}}", "999999"),
                    )
                )
                if stype == "integer":
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"路径参数_{name}_类型非法",
                            probe_point=f"param:type:path.{name}",
                            expected_status=validation_statuses,
                            req_path=endpoint.path.replace(f"{{{name}}}", "invalid_id"),
                        )
                    )
                continue

            if loc == "body" and isinstance(baseline["json_body"], dict):
                if f["required"]:
                    missing_body = copy.deepcopy(baseline["json_body"])
                    missing_body.pop(name, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填字段_{name}",
                            probe_point=f"param:missing:body.{name}",
                            expected_status=validation_statuses,
                            body_override=missing_body,
                        )
                    )

                if stype in {"integer", "number", "boolean", "array", "object"}:
                    bad_val: Any = (
                        "not_an_int"
                        if stype in {"integer", "number"}
                        else ("not_a_bool" if stype == "boolean" else "invalid_composite")
                    )
                    bad_body = copy.deepcopy(baseline["json_body"])
                    bad_body[name] = bad_val
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"字段类型错误_{name}",
                            probe_point=f"param:type:body.{name}",
                            expected_status=validation_statuses,
                            body_override=bad_body,
                        )
                    )

                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    enum_body = copy.deepcopy(baseline["json_body"])
                    enum_body[name] = "__INVALID_ENUM_VALUE__"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"非法枚举值_{name}",
                            probe_point=f"param:enum:body.{name}",
                            expected_status=validation_statuses,
                            body_override=enum_body,
                        )
                    )

                fmt = str(schema.get("format", "")).lower()
                if fmt in {"email", "uuid", "date-time", "date", "uri"} or schema.get("pattern"):
                    fmt_body = copy.deepcopy(baseline["json_body"])
                    fmt_body[name] = "!@#invalid_format!@#"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"格式校验失败_{name}",
                            probe_point=f"param:format:body.{name}",
                            expected_status=validation_statuses,
                            body_override=fmt_body,
                        )
                    )

            elif loc == "query":
                if f["required"]:
                    q_copy = dict(baseline["query"])
                    q_copy.pop(name, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填查询参数_{name}",
                            probe_point=f"param:missing:query.{name}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )
                if stype in {"integer", "number", "boolean"}:
                    q_copy = dict(baseline["query"])
                    q_copy[name] = "invalid_type_val"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"查询参数类型错误_{name}",
                            probe_point=f"param:type:query.{name}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )

        if neg_rows:
            filename = f"{slug}_negative_matrix.yaml"
            data_file = f"data/{filename}"
            has_body = baseline["json_body"] is not None
            code_slug = re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
            spec = TestCaseSpec(
                case_code=f"TC_{code_slug}_NEG_DDT_{endpoint.id}",
                module=module_name,
                name=f"{endpoint.method.upper()} {endpoint.path} - 参数校验与异常矩阵 (DDT)",
                case_type="negative",
                priority="P1",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 从数据文件 {data_file} 加载参数校验异常测试行",
                    "2. 构造对应缺失/类型错误/非法格式请求并校验预期错误状态码",
                ],
                test_data={"data_file": data_file, "row_count": len(neg_rows)},
                expected_result=f"所有参数校验异常行均返回预期错误状态码 {validation_statuses}",
                data_file=data_file,
                request=_template_request_for_matrix(has_body=has_body),
                assertions=[
                    AssertionRule(type="status_code", target="", expected="{{expected_status}}")
                ],
            )
            results.append(
                SynthesizedDdtMatrix(
                    filename=filename,
                    data_file=data_file,
                    rows=neg_rows,
                    case_spec=spec,
                )
            )

    # 2. Boundary Value Matrix
    if "boundary" in strategies:
        bnd_rows: list[dict[str, Any]] = []
        for f in fields:
            loc = f["location"]
            name = f["name"]
            schema = f["schema"]
            stype = _resolve_schema_type(schema)

            boundary_candidates: list[tuple[str, str, Any, list[int]]] = []
            if stype in {"integer", "number"}:
                if "minimum" in schema or "exclusiveMinimum" in schema:
                    min_raw = schema.get("exclusiveMinimum", schema.get("minimum"))
                    if isinstance(min_raw, (int, float)):
                        below = (min_raw - 1) if stype == "integer" else (min_raw - 0.5)
                        boundary_candidates.append(
                            (
                                f"{name}_低于最小值",
                                f"boundary:below_min:{loc}.{name}",
                                below,
                                validation_statuses,
                            )
                        )
                        if "minimum" in schema and not isinstance(
                            schema.get("exclusiveMinimum"), (int, float)
                        ):
                            boundary_candidates.append(
                                (
                                    f"{name}_恰好最小值",
                                    f"boundary:exact_min:{loc}.{name}",
                                    min_raw,
                                    [ok_status, *validation_statuses],
                                )
                            )
                else:
                    boundary_candidates.append(
                        (
                            f"{name}_零值边界",
                            f"boundary:non_positive:{loc}.{name}",
                            0,
                            [ok_status, *validation_statuses],
                        )
                    )
                    boundary_candidates.append(
                        (
                            f"{name}_负值边界",
                            f"boundary:non_positive:{loc}.{name}",
                            -1,
                            validation_statuses,
                        )
                    )

                if "maximum" in schema or "exclusiveMaximum" in schema:
                    max_raw = schema.get("exclusiveMaximum", schema.get("maximum"))
                    if isinstance(max_raw, (int, float)):
                        above = (max_raw + 1) if stype == "integer" else (max_raw + 0.5)
                        boundary_candidates.append(
                            (
                                f"{name}_超过最大值",
                                f"boundary:above_max:{loc}.{name}",
                                above,
                                validation_statuses,
                            )
                        )
            elif stype == "string":
                if "minLength" in schema or "maxLength" in schema or f["required"]:
                    exp_empty = (
                        [ok_status, *validation_statuses]
                        if not f["required"]
                        else validation_statuses
                    )
                    boundary_candidates.append(
                        (
                            f"{name}_空字符串",
                            f"boundary:string_len:{loc}.{name}",
                            "",
                            exp_empty,
                        )
                    )
                if isinstance(schema.get("minLength"), int) and schema["minLength"] > 1:
                    boundary_candidates.append(
                        (
                            f"{name}_低于最小长度",
                            f"boundary:string_len:{loc}.{name}",
                            "a" * (schema["minLength"] - 1),
                            validation_statuses,
                        )
                    )
                if isinstance(schema.get("maxLength"), int) and schema["maxLength"] > 0:
                    over_len = min(schema["maxLength"] + 1, _MAX_BOUNDARY_STR_LEN)
                    boundary_candidates.append(
                        (
                            f"{name}_超过最大长度",
                            f"boundary:string_len:{loc}.{name}",
                            "a" * over_len,
                            validation_statuses,
                        )
                    )
            elif stype == "array" and loc == "body":
                boundary_candidates.append(
                    (
                        f"{name}_空数组",
                        f"boundary:array:{loc}.{name}",
                        [],
                        [ok_status, *validation_statuses],
                    )
                )

            for label, probe_key, val, exp_statuses in boundary_candidates:
                if loc == "body" and isinstance(baseline["json_body"], dict):
                    b_body = copy.deepcopy(baseline["json_body"])
                    b_body[name] = val
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            body_override=b_body,
                        )
                    )
                elif loc == "query":
                    b_query = dict(baseline["query"])
                    b_query[name] = val
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            query_override=b_query,
                        )
                    )
                elif loc == "path" and stype in {"integer", "number"}:
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=[ok_status, 404, *validation_statuses],
                            req_path=endpoint.path.replace(f"{{{name}}}", str(val)),
                        )
                    )

        if bnd_rows:
            filename = f"{slug}_boundary_matrix.yaml"
            data_file = f"data/{filename}"
            has_body = baseline["json_body"] is not None
            code_slug = re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
            spec = TestCaseSpec(
                case_code=f"TC_{code_slug}_BND_DDT_{endpoint.id}",
                module=module_name,
                name=f"{endpoint.method.upper()} {endpoint.path} - 边界值矩阵 (DDT)",
                case_type="boundary",
                priority="P2",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 从数据文件 {data_file} 加载边界值测试数据行",
                    "2. 逐行发送极值/空值/越界请求并校验响应状态码",
                ],
                test_data={"data_file": data_file, "row_count": len(bnd_rows)},
                expected_result="边界输入均返回符合契约的状态码，不出现 500 未捕获异常",
                data_file=data_file,
                request=_template_request_for_matrix(has_body=has_body),
                assertions=[
                    AssertionRule(type="status_code", target="", expected="{{expected_status}}")
                ],
            )
            results.append(
                SynthesizedDdtMatrix(
                    filename=filename,
                    data_file=data_file,
                    rows=bnd_rows,
                    case_spec=spec,
                )
            )

    return results


def format_coverage_plan_for_prompt(points: Sequence[PlannedCoveragePoint]) -> str:
    """Format planned coverage points into a compact prompt section for LLM guidance."""
    lines = ["Derived Contract Coverage Checklist (aim to cover these points):"]
    for pt in points:
        statuses = ", ".join(str(s) for s in pt.expected_statuses)
        lines.append(
            f"- [{pt.category}] ({pt.key}) {pt.title}: {pt.description} [expected HTTP: {statuses}]"
        )
    return "\n".join(lines)


def _match_case_against_point(
    point: PlannedCoveragePoint,
    cases_info: Sequence[dict[str, Any]],
) -> list[str]:
    """Match an endpoint's existing test cases (and DDT rows) against one CoveragePoint."""
    matched: list[str] = []
    parts = point.key.split(":")
    for item in cases_info:
        label = item["label"]
        case_type = item["case_type"]
        statuses = item["expected_statuses"]
        assertion_types = item["assertion_types"]
        probe_points = item["probe_points"]
        has_load = item["has_load"]
        has_missing_auth = item["has_missing_auth"]
        has_invalid_token = item["has_invalid_token"]
        has_injection = item["has_injection"]
        req_body = item["req_body"]
        req_query = item["req_query"]
        req_path = item["req_path"]

        hit = False
        if point.key in probe_points:
            hit = True
        elif point.category == "positive" and case_type == "positive":
            if point.key == "positive:valid":
                hit = True
            elif point.key == "positive:optional_params" and (
                bool(req_query) or (isinstance(req_body, dict) and len(req_body) > 1)
            ):
                hit = True
        elif point.category == "error_code":
            hit = any(s in statuses for s in point.expected_statuses)
        elif point.category == "param_validation" and case_type == "negative":
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            if kind == "missing":
                if loc == "body" and isinstance(req_body, dict) and field_name not in req_body:
                    hit = True
                elif loc == "query" and isinstance(req_query, dict) and field_name not in req_query:
                    hit = True
            elif kind == "type" and loc == "path" and any(
                seg in req_path for seg in ("invalid", "abc", "bad")
            ):
                hit = True
        elif point.category == "boundary" and case_type == "boundary":
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            if loc == "body" and isinstance(req_body, dict) and field_name in req_body:
                val = req_body[field_name]
                if kind in {"below_min", "non_positive"} and isinstance(val, (int, float)):
                    hit = val <= 0
                elif kind == "above_max" and isinstance(val, (int, float)):
                    hit = val > 0
                elif kind == "string_len" and isinstance(val, str):
                    hit = True
                elif kind == "array" and isinstance(val, list):
                    hit = True
            elif loc == "query" and isinstance(req_query, dict) and field_name in req_query:
                hit = True
            elif loc == "path" and any(seg in req_path for seg in ("/0", "/1", "/-1")):
                hit = True
        elif point.category == "negative" and case_type == "negative":
            if any(s in statuses for s in point.expected_statuses):
                hit = True
        elif point.category == "security" and case_type == "security":
            if point.key == "security:missing_auth" and has_missing_auth:
                hit = True
            elif point.key == "security:invalid_token" and has_invalid_token:
                hit = True
            elif point.key == "security:injection_probe" and has_injection:
                hit = True
            elif point.key not in {
                "security:missing_auth",
                "security:invalid_token",
                "security:injection_probe",
            }:
                hit = True
        elif point.category == "performance":
            if has_load or bool(
                assertion_types
                & {"response_time_lt", "p95_latency_lt", "p99_latency_lt", "rps_gt"}
            ):
                hit = True

        if hit and label not in matched:
            matched.append(label)

    return matched


def _extract_case_coverage_signals(
    case: TestCase,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """Extract normalized coverage signals from a TestCase and its DDT rows."""
    hydrated = hydrate_case_from_yaml(case)
    expected_statuses: set[int] = set()
    assertion_types: set[str] = set()
    for rule in hydrated.assertions or []:
        if not isinstance(rule, dict):
            continue
        atype = str(rule.get("type", ""))
        if atype:
            assertion_types.add(atype)
        if atype == "status_code":
            exp = rule.get("expected")
            if isinstance(exp, int) and not isinstance(exp, bool):
                expected_statuses.add(exp)
            elif isinstance(exp, list):
                for val in exp:
                    if isinstance(val, int) and not isinstance(val, bool):
                        expected_statuses.add(val)

    probe_points: set[str] = set()
    try:
        rows = load_case_dataset_rows(hydrated, cases_dir=cases_dir)
    except CaseYamlError:
        rows = list(hydrated.parameters or [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("probe_point"), str):
            probe_points.add(row["probe_point"])
        row_exp = row.get("expected_status")
        if isinstance(row_exp, int) and not isinstance(row_exp, bool):
            expected_statuses.add(row_exp)
        elif isinstance(row_exp, list):
            for val in row_exp:
                if isinstance(val, int) and not isinstance(val, bool):
                    expected_statuses.add(val)

    req = dict(hydrated.request_data or {})
    raw_headers = req.get("headers")
    headers_dict: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    headers_str = " ".join(f"{k}:{v}" for k, v in headers_dict.items()).lower()
    serialized_req = str(req).lower()
    has_missing_auth = (
        "authorization" not in headers_str
        and "api_key" not in headers_str
        and "x-api-key" not in headers_str
    )
    has_invalid_token = (
        "invalid" in headers_str or "expired" in headers_str or "tamper" in headers_str
    )
    has_injection = any(
        sig in serialized_req for sig in ("' or ", "<script", "../", "union select")
    )

    return {
        "label": f"{hydrated.case_code or f'#{hydrated.id}'}: {hydrated.name}",
        "case_type": hydrated.case_type,
        "expected_statuses": expected_statuses,
        "assertion_types": assertion_types,
        "probe_points": probe_points,
        "has_load": bool(hydrated.load_profile),
        "has_missing_auth": has_missing_auth,
        "has_invalid_token": has_invalid_token,
        "has_injection": has_injection,
        "req_body": req.get("json_body"),
        "req_query": req.get("query") if isinstance(req.get("query"), dict) else {},
        "req_path": str(req.get("path") or ""),
        "has_flow_links": bool(hydrated.extract_rules) or "{{" in str(req),
    }


def evaluate_endpoint_coverage(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    cases: Sequence[TestCase] | None = None,
    cases_dir: Path | None = None,
) -> EndpointCoverageReport:
    """Evaluate contract coverage for a single ApiEndpoint against existing TestCases."""
    if cases is None:
        linked_cases = list(
            db.scalars(
                select(TestCase)
                .where(TestCase.endpoint_id == endpoint.id)
                .order_by(TestCase.id)
            ).all()
        )
    else:
        linked_cases = list(cases)

    planned = plan_endpoint_coverage(endpoint)
    case_signals = [_extract_case_coverage_signals(tc, cases_dir=cases_dir) for tc in linked_cases]

    point_reads: list[CoveragePointRead] = []
    by_cat_total: dict[str, int] = defaultdict(int)
    by_cat_cov: dict[str, int] = defaultdict(int)

    for pt in planned:
        matched = _match_case_against_point(pt, case_signals)
        covered = bool(matched)
        by_cat_total[pt.category] += 1
        if covered:
            by_cat_cov[pt.category] += 1
        point_reads.append(
            CoveragePointRead(
                key=pt.key,
                category=pt.category,
                title=pt.title,
                description=pt.description,
                expected_statuses=list(pt.expected_statuses),
                covered=covered,
                matched_cases=matched,
            )
        )

    total_points = len(point_reads)
    covered_points = sum(1 for p in point_reads if p.covered)
    rate = round((covered_points / total_points) * 100.0, 2) if total_points else 100.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=by_cat_total[cat],
            covered=by_cat_cov[cat],
            rate=round((by_cat_cov[cat] / by_cat_total[cat]) * 100.0, 2)
            if by_cat_total[cat]
            else 100.0,
        )
        for cat in by_cat_total
    ]
    missing = [p for p in point_reads if not p.covered]

    return EndpointCoverageReport(
        endpoint_id=endpoint.id,
        method=endpoint.method,
        path=endpoint.path,
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=rate,
        linked_case_count=len(linked_cases),
        categories=categories,
        points=point_reads,
        missing_points=missing,
    )


def evaluate_project_coverage(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> ProjectCoverageReport:
    """Aggregate coverage metrics across all active endpoints in a project."""
    endpoints = list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.project_id == project_id, ApiEndpoint.is_deprecated.is_(False))
            .order_by(ApiEndpoint.id)
        ).all()
    )
    all_cases = list(
        db.scalars(
            select(TestCase)
            .where(TestCase.project_id == project_id)
            .order_by(TestCase.id)
        ).all()
    )
    cases_by_ep: dict[int, list[TestCase]] = defaultdict(list)
    for tc in all_cases:
        if tc.endpoint_id is not None:
            cases_by_ep[tc.endpoint_id].append(tc)

    ep_reports: list[EndpointCoverageReport] = []
    cat_total: dict[str, int] = defaultdict(int)
    cat_cov: dict[str, int] = defaultdict(int)

    for ep in endpoints:
        rep = evaluate_endpoint_coverage(
            db,
            ep,
            cases=cases_by_ep.get(ep.id, []),
            cases_dir=cases_dir,
        )
        ep_reports.append(rep)
        for c in rep.categories:
            cat_total[c.category] += c.total
            cat_cov[c.category] += c.covered

    # Add project-level flow coverage point
    has_flow = any(
        bool(tc.extract_rules) or "{{" in str(tc.request_data or {}) for tc in all_cases
    )
    if endpoints:
        cat_total["flow"] += 1
        if has_flow:
            cat_cov["flow"] += 1

    total_points = sum(cat_total.values())
    covered_points = sum(cat_cov.values())
    rate = round((covered_points / total_points) * 100.0, 2) if total_points else 0.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=cat_total[cat],
            covered=cat_cov[cat],
            rate=round((cat_cov[cat] / cat_total[cat]) * 100.0, 2) if cat_total[cat] else 0.0,
        )
        for cat in cat_total
    ]

    return ProjectCoverageReport(
        project_id=project_id,
        endpoint_count=len(endpoints),
        total_cases=len(all_cases),
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=rate,
        categories=categories,
        endpoints=ep_reports,
    )


def recommend_flow_order(endpoints: Sequence[ApiEndpoint]) -> list[ApiEndpoint]:
    """Heuristically sort endpoints into a natural lifecycle execution order."""

    def _priority_key(item: tuple[int, ApiEndpoint]) -> tuple[int, int, int]:
        idx, ep = item
        method = ep.method.upper()
        lower_path = ep.path.lower()
        param_count = len(re.findall(r"\{[^{}]+\}", lower_path))

        if method == "POST" and any(kw in lower_path for kw in ("register", "signup")):
            bucket = 0
        elif method == "POST" and any(kw in lower_path for kw in ("login", "token", "signin")):
            bucket = 1
        elif method == "POST" and param_count == 0:
            bucket = 2
        elif method == "GET" and param_count == 0:
            bucket = 3
        elif method == "POST":
            bucket = 4
        elif method == "GET":
            bucket = 5
        elif method in {"PUT", "PATCH"}:
            bucket = 6
        elif method == "DELETE":
            bucket = 7
        else:
            bucket = 8
        return (bucket, param_count, idx)

    return [ep for _, ep in sorted(enumerate(endpoints), key=_priority_key)]
