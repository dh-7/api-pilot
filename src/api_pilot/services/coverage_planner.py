"""Deterministic deep OpenAPI coverage planner, DDT matrix synthesizer, and 7-state evaluator."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.engine.extractor import OMIT_SENTINEL
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.endpoint import (
    EndpointCoverageReport,
    ProjectCoverageReport,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    CaseType,
    GraphQLRequestSpec,
    LoadProfile,
    RequestSpec,
    TestCaseSpec,
    infer_module_from_path,
)
from api_pilot.services.ai_gen.auth_posture import strip_managed_auth_placeholders
from api_pilot.services.coverage.evaluator import (
    evaluate_endpoint_coverage as _eval_endpoint_coverage,
    evaluate_project_coverage as _eval_project_coverage,
    recommend_flow_order as recommend_flow_order,
)
from api_pilot.services.coverage.models import (
    PlannedCoveragePoint as PlannedCoveragePoint,
    SynthesizedDdtMatrix as SynthesizedDdtMatrix,
)
from api_pilot.services.pairwise import generate_pairwise_combinations
from api_pilot.specs.schema_utils import (
    extract_error_statuses as _extract_error_statuses,
    extract_primary_2xx_status as _extract_primary_2xx_status,
    resolve_schema_type as _resolve_schema_type,
    sample_valid_value,
)
from api_pilot.specs.schema_walker import walk_request_schema

# Safety memory cap for maxLength + 1 generation (fixes the old 256 truncation bug).
_MAX_SAFE_STR_LEN = 65_536
_MAX_SAFE_ARRAY_ITEMS = 256
_DEFAULT_MAX_DDT_ROWS = 80
_INFO_LEAK_NEEDLES: tuple[str, ...] = (
    "Traceback (most recent call last)",
    "SQLSyntaxError",
    "OperationalError",
    "sqlalchemy.exc",
    "Internal Server Error",
    "password_hash",
)
_READ_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WRITE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH"})
_STANDARD_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")
_DEFAULT_READ_LOAD_PROFILE: dict[str, Any] = {
    "concurrency": 5, "total_requests": 20, "timeout_seconds": 15.0
}
_DEFAULT_WRITE_LOAD_PROFILE: dict[str, Any] = {
    "concurrency": 3, "total_requests": 6, "timeout_seconds": 15.0
}
_INVALID_FORMATS = frozenset({"email", "uuid", "date-time", "date", "uri", "ipv4"})
_LOC_LABELS = {"header": "请求头", "cookie": "Cookie", "query": "查询参数"}

from api_pilot.services.coverage.point_planner import (  # noqa: E402
    _build_baseline_request as _build_baseline_request,
    _build_unique_string_for_length,
    _collect_pairwise_factors,
    _delete_nested_path,
    _detect_response_id_jsonpath,
    _format_cookie_header,
    _freeze_random_templates,
    _has_nonempty_2xx_response_schema,
    _requires_strict_positive,
    _sample_non_empty_path_segment,
    _set_nested_path,
    build_baseline_request as build_baseline_request,
    filter_coverage_points_by_strategies as filter_coverage_points_by_strategies,
    format_coverage_plan_for_prompt as format_coverage_plan_for_prompt,
    plan_advisory_points as plan_advisory_points,
    plan_endpoint_coverage as plan_endpoint_coverage,
    select_fast_coverage_points as select_fast_coverage_points,
)


def _slug_for_endpoint(endpoint: ApiEndpoint) -> str:
    raw = f"{endpoint.method.lower()}_{endpoint.path}"
    prefix = re.sub(r"[^a-zA-Z0-9]+", "_", raw).strip("_") or "endpoint"
    path_hash = hashlib.sha256(
        f"{endpoint.method.upper()} {endpoint.path}".encode()
    ).hexdigest()[:8]
    ep_id = getattr(endpoint, "id", None)
    if ep_id is not None:
        return f"{prefix[:32]}_e{ep_id}_{path_hash}"
    return f"{prefix[:38]}_{path_hash}"


def _code_slug_for_module(module_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"


def _bad_multiple_of(stype: str, step: float | int) -> int | float:
    return (int(step) + 1) if stype == "integer" and int(step) > 1 else round(float(step) * 1.37, 4)


def _has_format_or_pattern(schema: dict[str, Any]) -> bool:
    return str(schema.get("format", "")).lower() in _INVALID_FORMATS or bool(schema.get("pattern"))


def _make_info_leak_rule() -> AssertionRule:
    return AssertionRule(type="body_not_contains", target="", expected=list(_INFO_LEAK_NEEDLES))


def _on_point_array(schema: dict[str, Any], field_name: str, count: int) -> list[Any]:
    arr = [
        sample_valid_value(schema.get("items"), field_name=f"{field_name}_{i}")
        for i in range(count)
    ]
    if schema.get("uniqueItems") and len(arr) > 1:
        arr = [
            (v + i if isinstance(v, int) and not isinstance(v, bool) else v)
            for i, v in enumerate(arr)
        ]
    return arr


def _raw_content_type(req_schema: dict[str, Any]) -> str:
    body = req_schema.get("body")
    if isinstance(body, dict):
        ct = body.get("content_type")
        if isinstance(ct, str) and ct.strip():
            return ct.strip()
    return "text/plain"


def _coerce_raw_body_text(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if payload is None:
        return ""
    if isinstance(payload, (dict, list)):
        return json.dumps(payload, ensure_ascii=False)
    return str(payload)


def _ensure_raw_content_type_header(
    baseline: dict[str, Any], req_schema: dict[str, Any]
) -> None:
    headers = baseline.get("headers")
    if not isinstance(headers, dict):
        headers = {}
        baseline["headers"] = headers
    if not any(str(k).lower() == "content-type" for k in headers):
        headers["Content-Type"] = _raw_content_type(req_schema)


def _normalize_graphql_payload(payload: Any) -> Any:
    """将 DDT 行 GraphQL 载荷中的内部键 operation_name 规范为标准 operationName。"""
    if not isinstance(payload, dict):
        return payload
    normalized = copy.deepcopy(payload)
    if "operation_name" in normalized:
        raw_op = normalized.pop("operation_name")
        if raw_op not in (None, "") and not normalized.get("operationName"):
            normalized["operationName"] = raw_op
    return normalized


def _graphql_request_spec(payload: Any) -> GraphQLRequestSpec:
    data = payload if isinstance(payload, dict) else {}
    query = str(data.get("query") or "").strip() or "{ __typename }"
    raw_vars = data.get("variables")
    variables: dict[str, Any] = raw_vars if isinstance(raw_vars, dict) else {}
    raw_op = data.get("operation_name") or data.get("operationName")
    op_name = str(raw_op).strip() if raw_op is not None else ""
    return GraphQLRequestSpec(
        query=query,
        variables=variables,
        operation_name=op_name or None,
    )


def _build_ddt_row(
    *,
    baseline: dict[str, Any],
    query_keys: list[str],
    all_header_keys: list[str],
    cookie_keys: list[str],
    has_body: bool,
    row_name: str,
    probe_point: str,
    expected_status: int | list[int],
    req_path: str | None = None,
    query_override: dict[str, Any] | None = None,
    header_override: dict[str, Any] | None = None,
    cookie_override: dict[str, Any] | None = None,
    body_override: Any = "__KEEP__",
    include_req_path: bool = True,
) -> dict[str, Any]:
    row: dict[str, Any] = {"row_name": row_name, "probe_point": probe_point}
    if include_req_path:
        row["req_path"] = req_path or baseline["path"]
    if isinstance(expected_status, list):
        expected_status = list(dict.fromkeys(expected_status))
    row["expected_status"] = expected_status
    eff_q = query_override if query_override is not None else baseline["query"]
    for qk in query_keys:
        row[f"q_{qk}"] = eff_q.get(qk, OMIT_SENTINEL)
    eff_h = dict(header_override if header_override is not None else baseline["headers"])
    eff_c = cookie_override if cookie_override is not None else baseline["cookies"]
    if cookie_keys:
        cookie_str = _format_cookie_header(eff_c)
        eff_h["Cookie"] = cookie_str if cookie_str else OMIT_SENTINEL
    for hk in all_header_keys:
        row[f"h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}"] = eff_h.get(hk, OMIT_SENTINEL)
    if body_override != "__KEEP__":
        row["body_payload"] = body_override
    elif has_body:
        row["body_payload"] = copy.deepcopy(baseline["body_payload"])
    if "body_payload" in row:
        body_kind = baseline.get("body_kind")
        if body_kind == "graphql":
            row["body_payload"] = _normalize_graphql_payload(row["body_payload"])
        elif body_kind == "raw" and isinstance(row["body_payload"], (dict, list)):
            row["body_payload"] = _coerce_raw_body_text(row["body_payload"])
    return row


def _apply_location_override(
    baseline: dict[str, Any],
    loc: str,
    name: str,
    segments: tuple[str, ...],
    val: Any,
    *,
    omit: bool = False,
) -> dict[str, Any]:
    if loc == "body":
        body = (
            _delete_nested_path(baseline["body_payload"], segments)
            if omit
            else _set_nested_path(baseline["body_payload"], segments, val)
        )
        return {"body_override": body}
    key = {"query": "query", "header": "headers", "cookie": "cookies"}[loc]
    copied = dict(baseline[key])
    if omit:
        copied.pop(name, None)
    else:
        copied[name] = str(val) if loc in {"header", "cookie"} else val
    return {f"{loc}_override": copied}


def _extract_security_auth_headers(req_schema: dict[str, Any]) -> list[tuple[str, str]]:
    """收集 OpenAPI security 声明的全部认证请求头与方案类型（不提前 break，覆盖 OR 备选）。"""
    result: list[tuple[str, str]] = []
    idx_by_lower: dict[str, int] = {}
    for sec in req_schema.get("security") or []:
        if not isinstance(sec, dict):
            continue
        sec_type = str(sec.get("type", "")).lower()
        sec_scheme = str(sec.get("scheme", "")).lower()
        pair: tuple[str, str] | None = None
        if sec_type in {"oauth2", "openidconnect"}:
            pair = ("Authorization", "bearer")
        elif sec_type == "http" and sec_scheme == "bearer":
            pair = ("Authorization", "bearer")
        elif sec_type == "http" and sec_scheme == "basic":
            pair = ("Authorization", "basic")
        elif sec_type == "apikey" and str(sec.get("in", "")).lower() == "header":
            hname = str(sec.get("name") or "").strip()
            if hname:
                pair = (hname, "apikey")
        elif sec_type == "apikey" and str(sec.get("in", "")).lower() == "cookie":
            pair = ("Cookie", "cookie")
        if pair is None:
            continue
        low = pair[0].lower()
        if low in idx_by_lower:
            existing_idx = idx_by_lower[low]
            # 同一头名同时存在 bearer 与 basic 时优先保留 bearer 语义
            if result[existing_idx][1] == "basic" and pair[1] == "bearer":
                result[existing_idx] = pair
            continue
        idx_by_lower[low] = len(result)
        result.append(pair)
    return result


def _render_path_with_override(
    raw_path: str,
    path_params: dict[str, Any],
    override_name: str,
    override_value: str,
    available_vars: Collection[str] | None = None,
) -> str:
    """变异单个路径参数时，同时确保其余路径参数也渲染为可用变量或非空合法段值。"""
    rendered = raw_path
    for pname, pmeta in path_params.items():
        pname_str = str(pname)
        if pname_str == override_name:
            rendered = rendered.replace(f"{{{pname_str}}}", override_value)
            continue
        pschema = pmeta.get("schema", {}) if isinstance(pmeta, dict) else {}
        rendered = rendered.replace(
            f"{{{pname_str}}}",
            _sample_non_empty_path_segment(
                pname_str,
                pschema if isinstance(pschema, dict) else {},
                available_vars=available_vars,
            ),
        )
    if f"{{{override_name}}}" in rendered:
        rendered = rendered.replace(f"{{{override_name}}}", override_value)
    return rendered


def synthesize_ddt_matrices(
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType],
    max_ddt_rows: int = _DEFAULT_MAX_DDT_ROWS,
    env_managed_auth_headers: Collection[str] | None = None,
    available_vars: Collection[str] | None = None,
    auth_profile: str | None = None,
) -> list[SynthesizedDdtMatrix]:
    """Build compact DDT YAML matrices covering deep validation, boundaries, and pairwise combos."""
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    walk = walk_request_schema(req_schema)
    fields = walk.fields
    baseline = _build_baseline_request(endpoint, walk, available_vars=available_vars)
    if env_managed_auth_headers and isinstance(baseline.get("headers"), dict):
        baseline["headers"] = strip_managed_auth_placeholders(
            baseline["headers"], env_managed_auth_headers
        )
    body_kind = baseline["body_kind"] if "body_kind" in baseline else "json"
    if body_kind == "raw":
        _ensure_raw_content_type_header(baseline, req_schema)
    elif body_kind == "graphql":
        baseline["body_payload"] = _normalize_graphql_payload(baseline.get("body_payload"))
    ok_status = _extract_primary_2xx_status(endpoint.method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    is_graphql = req_schema.get("protocol") == "graphql"
    has_explicit_4xx = any(400 <= code < 500 for code in error_statuses)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]
    if is_graphql and not has_explicit_4xx:
        validation_statuses = list(dict.fromkeys([200, *validation_statuses]))

    module_name = infer_module_from_path(endpoint.path, endpoint.tags)
    code_slug = _code_slug_for_module(module_name)
    slug = _slug_for_endpoint(endpoint)
    results: list[SynthesizedDdtMatrix] = []

    query_keys = list((req_schema.get("query_params") or {}).keys())
    cookie_keys = list(
        dict.fromkeys([
            *(req_schema.get("cookie_params") or {}).keys(),
            *(baseline.get("cookies") or {}).keys(),
        ])
    )
    header_keys = [
        str(k) for k in (req_schema.get("header_params") or {}) if str(k) not in baseline["headers"]
    ]
    all_header_keys = list(dict.fromkeys([*baseline["headers"].keys(), *header_keys]))
    if cookie_keys and "Cookie" not in all_header_keys:
        all_header_keys.append("Cookie")

    body_kind = baseline["body_kind"]
    has_body = baseline["body_payload"] is not None

    def _row(**kw: Any) -> dict[str, Any]:
        return _build_ddt_row(
            baseline=baseline, query_keys=query_keys, all_header_keys=all_header_keys,
            cookie_keys=cookie_keys, has_body=has_body, **kw,
        )

    def _template_request_for_matrix(*, include_body: bool) -> RequestSpec:
        kwargs: dict[str, Any] = {
            "method": endpoint.method.upper(), "path": "{{req_path}}",
            "headers": {
                hk: f"{{{{h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}}}}}" for hk in all_header_keys
            },
            "query": {qk: f"{{{{q_{qk}}}}}" for qk in query_keys},
        }
        if include_body:
            if body_kind in {"form", "multipart"} and isinstance(baseline["body_payload"], dict):
                kwargs[f"{body_kind}_body"] = {
                    str(k): f"{{{{f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}}}}}"
                    for k in baseline["body_payload"]
                }
            elif body_kind == "form":
                kwargs["form_body"] = {"__raw__": OMIT_SENTINEL}
            elif body_kind == "raw":
                kwargs["raw_body"] = "{{body_payload}}"
            elif body_kind == "graphql":
                kwargs["json_body"] = "{{body_payload}}"
            elif body_kind != "multipart":
                kwargs["json_body"] = "{{body_payload}}"
        return RequestSpec(**kwargs)

    def _flatten_form_fields_into_row(row: dict[str, Any]) -> dict[str, Any]:
        if body_kind in {"form", "multipart"} and isinstance(baseline["body_payload"], dict):
            payload = row.pop("body_payload", None)
            p_dict = payload if isinstance(payload, dict) else {}
            for k in baseline["body_payload"]:
                row[f"f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}"] = p_dict.get(k, OMIT_SENTINEL)
        return row

    def _pack_matrix(
        rows: list[dict[str, Any]],
        *,
        suffix: str,
        code_tag: str,
        title: str,
        case_type: CaseType,
        priority: Any,
        steps: list[str],
        expected_result: str,
        assertions: list[AssertionRule],
        points: list[str] | None = None,
        cap_rows: bool = True,
    ) -> None:
        if not rows:
            return
        truncated = cap_rows and len(rows) > max_ddt_rows
        sliced = rows[:max_ddt_rows] if cap_rows else rows
        final_rows = [_flatten_form_fields_into_row(r) for r in sliced]
        filename = f"{slug}_{suffix}.yaml"
        data_file = f"data/{filename}"
        td: dict[str, Any] = {"data_file": data_file, "row_count": len(final_rows)}
        if cap_rows:
            td["truncated"] = truncated
        cov_pts = points or list(dict.fromkeys(str(r["probe_point"]) for r in final_rows))
        spec = TestCaseSpec(
            case_code=f"TC_{code_slug}_{code_tag}_DDT_{endpoint.id}",
            module=module_name,
            name=f"{endpoint.method.upper()} {endpoint.path} - {title} (DDT)",
            case_type=case_type, priority=priority,
            preconditions=["目标服务可达且鉴权前置变量已就绪"],
            steps=[s.format(data_file=data_file) for s in steps],
            test_data=td, expected_result=expected_result, data_file=data_file,
            coverage_points=cov_pts,
            auth_profile=auth_profile,
            request=_template_request_for_matrix(include_body=has_body),
            assertions=assertions,
        )
        results.append(SynthesizedDdtMatrix(
            filename=filename, data_file=data_file, rows=final_rows,
            case_spec=spec, truncated=truncated,
        ))

    # 1. Negative / Parameter Validation Matrix
    if "negative" in strategies:
        neg_rows: list[dict[str, Any]] = []
        for f in fields:
            loc, fpath, schema = f.location, f.path, f.schema
            stype = _resolve_schema_type(schema)
            tid = f"{loc}.{fpath}"

            if loc == "path":
                path_params_map = req_schema.get("path_params") or {}
                neg_rows.append(_row(
                    row_name=f"路径参数_{f.name}_资源不存在",
                    probe_point=f"negative:not_found:{f.name}",
                    expected_status=[404, *validation_statuses],
                    req_path=_render_path_with_override(
                        endpoint.path,
                        path_params_map,
                        f.name,
                        "999999",
                        available_vars=available_vars,
                    ),
                ))
                if stype in {"integer", "number", "boolean"}:
                    neg_rows.append(_row(
                        row_name=f"路径参数_{f.name}_类型非法",
                        probe_point=f"param:type:{tid}",
                        expected_status=validation_statuses,
                        req_path=_render_path_with_override(
                            endpoint.path,
                            path_params_map,
                            f.name,
                            "invalid_id",
                            available_vars=available_vars,
                        ),
                    ))
                continue

            if loc in _LOC_LABELS:
                lbl = _LOC_LABELS[loc]
                if f.required:
                    neg_rows.append(_row(
                        row_name=f"缺少必填{lbl}_{f.name}", probe_point=f"param:missing:{tid}",
                        expected_status=validation_statuses,
                        **_apply_location_override(
                            baseline, loc, f.name, f.segments, None, omit=True
                        ),
                    ))
                if stype in {"integer", "number", "boolean"}:
                    bad_t = {
                        "header": "invalid_header_val",
                        "cookie": "invalid_cookie_val",
                        "query": "invalid_type_val",
                    }[loc]
                    neg_rows.append(_row(
                        row_name=f"{lbl}类型错误_{f.name}", probe_point=f"param:type:{tid}",
                        expected_status=validation_statuses,
                        **_apply_location_override(baseline, loc, f.name, f.segments, bad_t),
                    ))
                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    neg_rows.append(_row(
                        row_name=f"{lbl}非法枚举_{f.name}", probe_point=f"param:enum:{tid}",
                        expected_status=validation_statuses,
                        **_apply_location_override(
                            baseline, loc, f.name, f.segments, "__INVALID_ENUM__"
                        ),
                    ))
                if _has_format_or_pattern(schema):
                    neg_rows.append(_row(
                        row_name=f"{lbl}格式错误_{f.name}", probe_point=f"param:format:{tid}",
                        expected_status=validation_statuses,
                        **_apply_location_override(
                            baseline, loc, f.name, f.segments, "!@#invalid_format!@#"
                        ),
                    ))
                if (
                    loc == "query" and stype in {"integer", "number"}
                    and isinstance(schema.get("multipleOf"), (int, float))
                    and schema["multipleOf"] > 0
                ):
                    neg_rows.append(_row(
                        row_name=f"{lbl}违背步长_{f.name}", probe_point=f"param:multiple_of:{tid}",
                        expected_status=validation_statuses,
                        **_apply_location_override(
                            baseline, loc, f.name, f.segments,
                            _bad_multiple_of(stype, schema["multipleOf"]),
                        ),
                    ))
                continue

            if loc == "body" and has_body:
                def _add_body(rname: str, ppoint: str, status: list[int], body_val: Any) -> None:
                    neg_rows.append(_row(
                        row_name=rname, probe_point=ppoint,
                        expected_status=status, body_override=body_val,
                    ))

                if f.required:
                    _add_body(f"缺少必填字段_{fpath}", f"param:missing:{tid}", validation_statuses,
                              _delete_nested_path(baseline["body_payload"], f.segments))
                if f.is_file:
                    _add_body(
                        f"非常规文件MIME_{fpath}", f"param:file_mime:{tid}",
                        [ok_status, *validation_statuses, 415],
                        _set_nested_path(baseline["body_payload"], f.segments, {
                            "filename": f"{f.name}.exe", "content": "MZ_invalid_payload",
                            "content_type": "application/x-msdownload",
                        }),
                    )
                    continue
                if stype in {"integer", "number", "boolean", "array", "object"}:
                    bad_val = (
                        "not_an_int" if stype in {"integer", "number"}
                        else ("not_a_bool" if stype == "boolean" else "invalid_composite")
                    )
                    _add_body(f"字段类型错误_{fpath}", f"param:type:{tid}", validation_statuses,
                              _set_nested_path(baseline["body_payload"], f.segments, bad_val))
                if "const" in schema:
                    bad_c: Any = (
                        "__INVALID_CONST__" if schema["const"] != "__INVALID_CONST__" else 999999
                    )
                    _add_body(f"违背常量const_{fpath}", f"param:const:{tid}", validation_statuses,
                              _set_nested_path(baseline["body_payload"], f.segments, bad_c))
                if body_kind == "json" and f.required and schema.get("nullable") is not True:
                    _add_body(f"必填字段传null_{fpath}", f"param:null:{tid}", validation_statuses,
                              _set_nested_path(baseline["body_payload"], f.segments, None))
                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    _add_body(f"非法枚举值_{fpath}", f"param:enum:{tid}", validation_statuses,
                              _set_nested_path(
                                  baseline["body_payload"], f.segments, "__INVALID_ENUM_VALUE__"
                              ))
                if _has_format_or_pattern(schema):
                    _add_body(f"格式校验失败_{fpath}", f"param:format:{tid}", validation_statuses,
                              _set_nested_path(
                                  baseline["body_payload"], f.segments, "!@#invalid_format!@#"
                              ))
                if (
                    stype in {"integer", "number"}
                    and isinstance(schema.get("multipleOf"), (int, float))
                    and schema["multipleOf"] > 0
                ):
                    _add_body(f"违背步长multipleOf_{fpath}", f"param:multiple_of:{tid}",
                              validation_statuses, _set_nested_path(
                                  baseline["body_payload"], f.segments,
                                  _bad_multiple_of(stype, schema["multipleOf"]),
                              ))
                if stype == "array" and schema.get("uniqueItems") is True:
                    elem = sample_valid_value(schema.get("items"), field_name=f.name)
                    _add_body(f"数组重复元素uniqueItems_{fpath}", f"param:unique_items:{tid}",
                              validation_statuses, _set_nested_path(
                                  baseline["body_payload"], f.segments, [elem, copy.deepcopy(elem)]
                              ))

        if has_body:
            for obj_c in walk.object_constraints:
                prefix = f"body.{obj_c.path}" if obj_c.path != "$" else "body"
                for trig_k, req_keys in obj_c.dependent_required.items():
                    for dep_k in req_keys:
                        trig_val = sample_valid_value(
                            obj_c.properties.get(trig_k, {"type": "string"}), field_name=trig_k
                        )
                        dep_body = _delete_nested_path(
                            _set_nested_path(
                                baseline["body_payload"], (*obj_c.segments, trig_k), trig_val
                            ),
                            (*obj_c.segments, dep_k),
                        )
                        neg_rows.append(_row(
                            row_name=f"关联必填缺失_{trig_k}_缺_{dep_k}",
                            probe_point=f"param:dependent_required:{prefix}.{trig_k}->{dep_k}",
                            expected_status=validation_statuses, body_override=dep_body,
                        ))
                if obj_c.additional_properties_forbidden:
                    neg_rows.append(_row(
                        row_name=f"禁止额外字段_{obj_c.path}",
                        probe_point=f"param:additional_props:{prefix}",
                        expected_status=validation_statuses,
                        body_override=_set_nested_path(
                            baseline["body_payload"],
                            (*obj_c.segments, "__unexpected_extra_field__"), "unexpected",
                        ),
                    ))
                if obj_c.min_properties is not None and obj_c.min_properties > 0:
                    neg_rows.append(_row(
                        row_name=f"属性数量低于minProperties_{obj_c.path}",
                        probe_point=f"param:min_props:{prefix}",
                        expected_status=validation_statuses,
                        body_override=_set_nested_path(
                            baseline["body_payload"], obj_c.segments, {}
                        ),
                    ))
                if obj_c.max_properties is not None:
                    base_obj = copy.deepcopy(baseline["body_payload"])
                    if isinstance(base_obj, dict):
                        cur = base_obj
                        for seg in obj_c.segments:
                            if seg != "[]" and isinstance(cur, dict):
                                cur = cur.get(seg, {})
                        if isinstance(cur, dict):
                            for e_idx in range(max(1, (obj_c.max_properties + 1) - len(cur))):
                                cur[f"__extra_prop_{e_idx}"] = "v"
                            neg_rows.append(_row(
                                row_name=f"属性数量超过maxProperties_{obj_c.path}",
                                probe_point=f"param:max_props:{prefix}",
                                expected_status=validation_statuses, body_override=base_obj,
                            ))
            if walk.variants:
                neg_rows.append(_row(
                    row_name="条件Schema无匹配分支", probe_point="param:combinator_invalid:body",
                    expected_status=validation_statuses,
                    body_override={"__unmatched_combinator_key__": 12345},
                ))

        _pack_matrix(
            neg_rows, suffix="negative_matrix", code_tag="NEG",
            title="参数校验与异常矩阵", case_type="negative", priority="P1",
            steps=[
                "1. 从数据文件 {data_file} 加载参数校验异常测试行",
                "2. 构造对应缺失/类型错误/非法格式/嵌套异常请求并校验预期错误状态码",
            ],
            expected_result=f"所有参数校验异常行均返回预期错误状态码 {validation_statuses}",
            assertions=[
                AssertionRule(type="status_code", target="", expected="{{expected_status}}"),
                _make_info_leak_rule(),
            ],
        )

    # 2. Boundary Value Matrix
    if "boundary" in strategies:
        bnd_rows: list[dict[str, Any]] = []
        numeric_bq_count = sum(
            1 for f in fields
            if f.location in {"body", "query"}
            and _resolve_schema_type(f.schema) in {"integer", "number"}
        )
        for f in fields:
            loc, fpath, schema = f.location, f.path, f.schema
            stype = _resolve_schema_type(schema)
            tid = f"{loc}.{fpath}"

            if f.is_file and loc == "body" and has_body:
                bnd_rows.append(_row(
                    row_name=f"{fpath}_空文件上传", probe_point=f"param:file_empty:{tid}",
                    expected_status=[ok_status, *validation_statuses],
                    body_override=_set_nested_path(baseline["body_payload"], f.segments, {
                        "filename": f"{f.name}_empty.txt", "content": "",
                        "content_type": "text/plain",
                    }),
                ))
                continue

            cands: list[tuple[str, str, Any, list[int]]] = []
            if stype in {"integer", "number"}:
                step_delta = 1 if stype == "integer" else 0.5
                if "minimum" in schema or "exclusiveMinimum" in schema:
                    if isinstance(schema.get("exclusiveMinimum"), (int, float)):
                        cands.append((f"{fpath}_等于exclusiveMinimum", f"boundary:below_min:{tid}",
                                      schema["exclusiveMinimum"], validation_statuses))
                    elif isinstance(schema.get("minimum"), (int, float)):
                        cands.append((f"{fpath}_低于最小值", f"boundary:below_min:{tid}",
                                      schema["minimum"] - step_delta, validation_statuses))
                else:
                    strict_positive = _requires_strict_positive(
                        f, endpoint, numeric_body_query_count=numeric_bq_count
                    )
                    zero_statuses = (
                        validation_statuses
                        if strict_positive else [ok_status, *validation_statuses]
                    )
                    neg_statuses = (
                        [ok_status, *validation_statuses]
                        if loc == "query" and not strict_positive
                        else validation_statuses
                    )
                    cands.append((f"{fpath}_零值边界", f"boundary:non_positive:{tid}",
                                  0, zero_statuses))
                    cands.append((f"{fpath}_负值边界", f"boundary:non_positive:{tid}", -1,
                                  neg_statuses))
                if "maximum" in schema or "exclusiveMaximum" in schema:
                    if isinstance(schema.get("exclusiveMaximum"), (int, float)):
                        cands.append((f"{fpath}_等于exclusiveMaximum", f"boundary:above_max:{tid}",
                                      schema["exclusiveMaximum"], validation_statuses))
                    elif isinstance(schema.get("maximum"), (int, float)):
                        cands.append((f"{fpath}_超过最大值", f"boundary:above_max:{tid}",
                                      schema["maximum"] + step_delta, validation_statuses))
                if "multipleOf" not in schema:
                    for key, label in (("minimum", "合法下界OnPoint"),
                                       ("maximum", "合法上界OnPoint")):
                        if isinstance(schema.get(key), (int, float)):
                            cands.append((f"{fpath}_{label}", f"boundary:on_point:{tid}",
                                          schema[key], [ok_status]))
            elif stype == "string":
                raw_min, raw_max = schema.get("minLength"), schema.get("maxLength")
                min_len: int | None = (
                    raw_min
                    if isinstance(raw_min, int) and not isinstance(raw_min, bool)
                    else None
                )
                max_len: int | None = (
                    raw_max
                    if isinstance(raw_max, int) and not isinstance(raw_max, bool)
                    else None
                )
                has_min = min_len is not None and min_len > 0
                if has_min or max_len is not None or f.required:
                    cands.append((f"{fpath}_空字符串", f"boundary:string_len:{tid}", "",
                                  validation_statuses if (has_min or f.required)
                                  else [ok_status, *validation_statuses]))
                    ws_len = max(3, min_len) if min_len is not None else 3
                    if ws_len < _MAX_SAFE_STR_LEN and (
                        max_len is None or ws_len <= max_len
                    ):
                        cands.append((f"{fpath}_纯空白字符串", f"boundary:string_len:{tid}",
                                      " " * ws_len, validation_statuses if schema.get("pattern")
                                      else [ok_status, *validation_statuses]))
                if min_len is not None and 1 < min_len < _MAX_SAFE_STR_LEN:
                    cands.append((f"{fpath}_低于最小长度", f"boundary:string_len:{tid}",
                                  "a" * (min_len - 1), validation_statuses))
                if max_len is not None and 0 < max_len < _MAX_SAFE_STR_LEN:
                    cands.append((f"{fpath}_超过最大长度", f"boundary:string_len:{tid}",
                                  "a" * (max_len + 1), validation_statuses))
                if (
                    ("minLength" in schema or "maxLength" in schema)
                    and not schema.get("pattern") and not schema.get("enum")
                    and "const" not in schema
                ):
                    for ln, lbl in ((min_len, "合法最小长度OnPoint"),
                                    (max_len, "合法最大长度OnPoint")):
                        if (
                            isinstance(ln, int) and not isinstance(ln, bool)
                            and 0 < ln < _MAX_SAFE_STR_LEN
                        ):
                            cands.append((
                                f"{fpath}_{lbl}", f"boundary:on_point:{tid}",
                                _build_unique_string_for_length(
                                    ln, field_name=f.name, schema=schema
                                ),
                                [ok_status],
                            ))
                if (
                    not schema.get("pattern") and not schema.get("enum")
                    and "const" not in schema
                    and str(schema.get("format", "")).lower() not in _INVALID_FORMATS
                    and "email" not in f.name.lower()
                    and (not isinstance(min_len, int) or min_len <= 10)
                    and (not isinstance(max_len, int) or max_len >= 16)
                ):
                    cands.append((f"{fpath}_Unicode与Emoji边界", f"boundary:string_len:{tid}",
                                  "测试_🚀_{{$random_str(4)}}", [ok_status, *validation_statuses]))
            elif stype == "array" and loc == "body":
                min_items, max_items = schema.get("minItems"), schema.get("maxItems")
                has_arr_min = isinstance(min_items, int) and min_items > 0
                cands.append((f"{fpath}_空数组", f"boundary:array:{tid}", [],
                              validation_statuses if has_arr_min
                              else [ok_status, *validation_statuses]))
                if isinstance(max_items, int) and 0 <= max_items < _MAX_SAFE_ARRAY_ITEMS:
                    elem = sample_valid_value(schema.get("items"), field_name=f.name)
                    cands.append((f"{fpath}_超过最大数组长度", f"boundary:array_max:{tid}",
                                  [copy.deepcopy(elem) for _ in range(max_items + 1)],
                                  validation_statuses))
                for cnt, lbl in ((min_items, "合法最小数组长度OnPoint"),
                                 (max_items, "合法最大数组长度OnPoint")):
                    if isinstance(cnt, int) and 0 < cnt < _MAX_SAFE_ARRAY_ITEMS:
                        cands.append((f"{fpath}_{lbl}", f"boundary:on_point:{tid}",
                                      _on_point_array(schema, f.name, cnt), [ok_status]))

            for label, probe_key, val, exp_statuses in cands:
                if loc == "path" and stype in {"integer", "number"}:
                    if ok_status in exp_statuses:
                        path_statuses = list(dict.fromkeys([*exp_statuses, 404]))
                    else:
                        path_statuses = list(dict.fromkeys([404, *exp_statuses]))
                    bnd_rows.append(_row(
                        row_name=label, probe_point=probe_key,
                        expected_status=path_statuses,
                        req_path=_render_path_with_override(
                            endpoint.path,
                            req_schema.get("path_params") or {},
                            f.name,
                            str(val),
                            available_vars=available_vars,
                        ),
                    ))
                elif loc in {"query", "header", "cookie"} or (loc == "body" and has_body):
                    bnd_rows.append(_row(
                        row_name=label, probe_point=probe_key, expected_status=exp_statuses,
                        **_apply_location_override(baseline, loc, f.name, f.segments, val),
                    ))

        _pack_matrix(
            bnd_rows, suffix="boundary_matrix", code_tag="BND",
            title="边界值矩阵", case_type="boundary", priority="P2",
            steps=[
                "1. 从数据文件 {data_file} 加载边界值测试数据行",
                "2. 逐行发送极值/空值/越界请求并校验响应状态码",
            ],
            expected_result="边界输入均返回符合契约的状态码，不出现 500 未捕获异常",
            assertions=[
                AssertionRule(type="status_code", target="", expected="{{expected_status}}")
            ],
        )

    # 3. Pairwise Positive Combination + oneOf/anyOf Combinator Matrix
    if "positive" in strategies:
        pw_factors = _collect_pairwise_factors(fields)
        pos_rows: list[dict[str, Any]] = []
        pos_points: list[str] = []
        if len(pw_factors) >= 2:
            field_by_key = {f"{f.location}.{f.path}": f for f in fields}
            combos = generate_pairwise_combinations(pw_factors, max_rows=32)
            for idx, combo in enumerate(combos, 1):
                q_copy, b_copy = dict(baseline["query"]), copy.deepcopy(baseline["body_payload"])
                for fkey, fval in combo.items():
                    fspec = field_by_key.get(fkey)
                    if fspec is None:
                        continue
                    if fspec.location == "query":
                        q_copy[fspec.name] = fval
                    elif fspec.location == "body" and b_copy is not None:
                        b_copy = _set_nested_path(b_copy, fspec.segments, fval)
                pos_rows.append(_row(
                    row_name=f"正交组合#{idx}", probe_point="positive:pairwise",
                    expected_status=ok_status, query_override=q_copy,
                    body_override=b_copy if has_body else "__KEEP__",
                ))
            pos_points.extend(["positive:pairwise", "positive:optional_params"])

        if walk.variants and has_body:
            for v in walk.variants:
                v_prefix = f"body.{v.path}" if v.path != "$" else "body"
                probe = f"param:combinator:{v_prefix}:{v.combinator}[{v.index}]"
                pos_rows.append(_row(
                    row_name=f"分支_{v.combinator}_{v.index}_{v_prefix}",
                    probe_point=probe, expected_status=ok_status,
                    body_override=_set_nested_path(
                        baseline["body_payload"], v.segments,
                        sample_valid_value(v.schema, field_name=v.path),
                    ),
                ))
                if probe not in pos_points:
                    pos_points.append(probe)

        pos_assertions: list[AssertionRule] = [
            AssertionRule(type="status_code", target="", expected="{{expected_status}}")
        ]
        if (
            endpoint.method.upper() != "HEAD"
            and ok_status not in {204, 205}
            and _has_nonempty_2xx_response_schema(resp_schema)
        ):
            pos_assertions.append(AssertionRule(type="json_schema", target="$", expected=None))
        _pack_matrix(
            pos_rows, suffix="pairwise_matrix", code_tag="PW",
            title="正交与分支组合矩阵", case_type="positive", priority="P1",
            steps=[
                "1. 从数据文件 {data_file} 加载正交组合与条件分支测试行",
                "2. 逐行发送组合请求并校验正常返回与响应契约",
            ],
            expected_result=f"所有正交与分支组合行均正常返回 HTTP {ok_status}",
            assertions=pos_assertions, points=pos_points, cap_rows=False,
        )

    return results


def synthesize_protocol_and_non_functional_cases(
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType],
    sibling_methods: Sequence[str] | None = None,
    load_profile: dict[str, Any] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    env_managed_auth_headers: Collection[str] | None = None,
    available_vars: Collection[str] | None = None,
    auth_profile: str | None = None,
    profile_inject_header: str | None = None,
) -> list[TestCaseSpec]:
    """Synthesize protocol-negative, inline security DDT, performance, and idempotency cases."""
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    walk = walk_request_schema(req_schema)
    fields = walk.fields
    baseline = _build_baseline_request(endpoint, walk, available_vars=available_vars)
    sec_auth_headers = _extract_security_auth_headers(req_schema)
    if env_managed_auth_headers and isinstance(baseline.get("headers"), dict):
        baseline["headers"] = strip_managed_auth_placeholders(
            baseline["headers"], env_managed_auth_headers
        )
    if baseline.get("body_kind") == "raw":
        _ensure_raw_content_type_header(baseline, req_schema)
    elif baseline.get("body_kind") == "graphql":
        baseline["body_payload"] = _normalize_graphql_payload(baseline.get("body_payload"))
    method = endpoint.method.upper()
    ok_status = _extract_primary_2xx_status(method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]
    module_name = infer_module_from_path(endpoint.path, endpoint.tags)
    code_slug = _code_slug_for_module(module_name)
    extra_cases: list[TestCaseSpec] = []

    def _body_kw(payload: Any) -> dict[str, Any]:
        bk = baseline["body_kind"]
        if payload is not None and bk in {"form", "multipart"} and isinstance(payload, dict):
            return {f"{bk}_body": payload}
        if payload is not None and bk == "raw":
            return {"raw_body": _coerce_raw_body_text(payload)}
        if payload is not None and bk == "graphql":
            return {"graphql": _graphql_request_spec(payload)}
        return {"json_body": payload}

    def _synth(
        tag: str, name: str, case_type: CaseType, priority: Any,
        steps: list[str], test_data: dict[str, Any], expected_result: str,
        coverage_points: list[str], request: RequestSpec, assertions: list[AssertionRule],
        *, preconditions: list[str] | None = None,
        parameters: list[dict[str, Any]] | None = None, lp: LoadProfile | None = None,
    ) -> TestCaseSpec:
        return TestCaseSpec(
            case_code=f"TC_{code_slug}_{tag}_{endpoint.id}", module=module_name,
            name=f"{method} {endpoint.path} - {name}", case_type=case_type, priority=priority,
            preconditions=preconditions or ["目标服务可达且鉴权前置变量已就绪"],
            steps=steps, test_data=test_data, expected_result=expected_result,
            coverage_points=coverage_points, auth_profile=auth_profile,
            request=request, assertions=assertions,
            parameters=parameters or [], load_profile=lp,
        )

    def _base_req(
        *, req_method: str | None = None, headers: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None, **kw: Any,
    ) -> RequestSpec:
        return RequestSpec(
            method=req_method or method, path=baseline["path"],
            headers=dict(headers if headers is not None else baseline["headers"]),
            cookies=dict(baseline["cookies"]),
            query=dict(query if query is not None else baseline["query"]),
            **kw,
        )

    # 1. Protocol-level Negative Probes
    if "negative" in strategies:
        if walk.body_kind == "json" and isinstance(walk.body_schema, dict) and walk.body_schema:
            for tag, name, ct, raw_body, exp_st, pts, td, steps, exp_res in (
                ("MALFORMED", "异常 - 畸形原始JSON报文拦截", "application/json", "{malformed_json",
                 validation_statuses, ["negative:malformed_body", "security:info_leak"],
                 {"raw_body": "{malformed_json"},
                 ["1. 构造语法非法的原始 JSON 字符串报文",
                  f"2. 发送 {method} {endpoint.path} 并校验返回 400/422 且无内部堆栈泄露"],
                 f"服务端拦截畸形 JSON 返回 {validation_statuses} 且不泄露内部堆栈"),
                ("BAD_CT", "异常 - 不支持的Content-Type拦截", "text/plain", "plain=text",
                 [400, 415, 422], ["negative:unsupported_content_type"],
                 {"content_type": "text/plain", "raw_body": "plain=text"},
                 ["1. 将 Content-Type 设为 text/plain 并发送非 JSON 文本体",
                  f"2. 发送 {method} {endpoint.path} 并校验返回 400/415/422"],
                 "服务端拒绝不支持的媒体类型，返回 HTTP 400/415/422"),
            ):
                hdrs = {**baseline["headers"], "Content-Type": ct}
                extra_cases.append(_synth(
                    tag, name, "negative", "P2", steps, td, exp_res, pts,
                    _base_req(headers=hdrs, raw_body=raw_body),
                    [AssertionRule(type="status_code", target="", expected=exp_st),
                     _make_info_leak_rule()],
                ))
        if sibling_methods is not None:
            used = {str(m).upper() for m in sibling_methods} | {method}
            disallowed = [m for m in _STANDARD_HTTP_METHODS if m not in used]
            if disallowed:
                dm = disallowed[0]
                extra_cases.append(_synth(
                    "405", f"异常 - 不支持方法 {dm} 返回405", "negative", "P2",
                    [f"1. 使用未注册方法 {dm} 请求 {endpoint.path}",
                     "2. 校验返回 HTTP 405 Method Not Allowed"],
                    {"method": dm, "path": baseline["path"]}, "返回 HTTP 405 且不泄露堆栈信息",
                    ["negative:method_not_allowed"], _base_req(req_method=dm),
                    [AssertionRule(type="status_code", target="", expected=[405, 400, 404]),
                     _make_info_leak_rule()],
                    preconditions=["目标服务可达"],
                ))

    # 2. Inline DDT Security Matrix
    if "security" in strategies:
        sec_rows: list[dict[str, Any]] = []
        query_keys = list((req_schema.get("query_params") or {}).keys())
        sec_auth_header_keys = [h for h, _kind in sec_auth_headers]
        prof_inj_clean = str(profile_inject_header or "").strip() or None
        business_header_lowers = {
            str(k).strip().lower()
            for k in (req_schema.get("header_params") or {})
            if str(k).strip()
        }
        sec_auth_lowers = {h.lower() for h in sec_auth_header_keys}
        if prof_inj_clean:
            sec_auth_lowers.add(prof_inj_clean.lower())
        auth_header_tokens = (
            "auth", "token", "key", "cookie", "session", "secret", "sig", "cred", "jwt", "pass",
        )
        # 仅清空托管鉴权头：排除端点 header_params 显式声明的非鉴权业务头（如 X-Tenant-Id）
        managed_raw = [
            str(h).strip()
            for h in (env_managed_auth_headers or [])
            if str(h).strip()
            and (
                str(h).strip().lower() not in business_header_lowers
                or str(h).strip().lower() in sec_auth_lowers
                or any(tok in str(h).strip().lower() for tok in auth_header_tokens)
            )
        ]
        existing_hdr_lowers = {
            str(k).lower() for k in [*baseline["headers"].keys(), *sec_auth_header_keys]
        }
        all_header_keys = list(dict.fromkeys([*baseline["headers"].keys(), *sec_auth_header_keys]))
        if prof_inj_clean and prof_inj_clean.lower() not in existing_hdr_lowers:
            all_header_keys.append(prof_inj_clean)
        all_header_lowers = {k.lower() for k in all_header_keys}
        for hname in managed_raw:
            if hname.lower() not in all_header_lowers:
                all_header_keys.append(hname)
                all_header_lowers.add(hname.lower())
        managed_header_keys = list(
            dict.fromkeys(
                next((k for k in all_header_keys if k.lower() == h.lower()), h)
                for h in managed_raw
            )
        )
        prof_inj_key: str | None = None
        if prof_inj_clean:
            prof_inj_key = next(
                (k for k in all_header_keys if k.lower() == prof_inj_clean.lower()),
                prof_inj_clean,
            )
        has_body = baseline["body_payload"] is not None

        def _sec_row(**kw: Any) -> dict[str, Any]:
            return _build_ddt_row(
                baseline=baseline, query_keys=query_keys, all_header_keys=all_header_keys,
                cookie_keys=[], has_body=has_body, include_req_path=False, **kw,
            )

        if req_schema.get("security") or prof_inj_key or managed_header_keys:
            # 显式置空安全认证头与环境托管鉴权头，避免 default_headers 自动注入穿透
            no_auth_h = dict(baseline["headers"])
            for hname in sec_auth_header_keys:
                no_auth_h[hname] = ""
            if prof_inj_key:
                no_auth_h[prof_inj_key] = ""
            for hname in managed_header_keys:
                no_auth_h[hname] = ""
            for k in list(no_auth_h):
                if k.lower() in {"authorization", "x-api-key"}:
                    no_auth_h[k] = ""
            tampered_h = dict(baseline["headers"])
            if sec_auth_headers:
                for hname, kind in sec_auth_headers:
                    if kind == "bearer":
                        tampered_h[hname] = "Bearer invalid.tampered.token"
                    elif kind == "basic":
                        tampered_h[hname] = "Basic aW52YWxpZDppbnZhbGlk"
                    elif kind == "cookie":
                        tampered_h[hname] = "session=invalid.tampered.cookie"
                    else:
                        tampered_h[hname] = "invalid_tampered_key"
            else:
                for k in list(tampered_h):
                    if "key" in k.lower() or "token" in k.lower():
                        tampered_h[k] = "invalid_tampered_key"
            for hname in managed_header_keys:
                if hname.lower() == "authorization":
                    tampered_h[hname] = "Bearer invalid.tampered.token"
                else:
                    tampered_h[hname] = "invalid_tampered_key"
            if prof_inj_key:
                if prof_inj_key.lower() == "authorization":
                    tampered_h[prof_inj_key] = "Bearer invalid.tampered.token"
                else:
                    tampered_h[prof_inj_key] = "invalid_apipilot_token_000"
            sec_rows.extend([
                _sec_row(row_name="未携带认证凭据", probe_point="security:missing_auth",
                         expected_status=[401, 403], header_override=no_auth_h),
                _sec_row(row_name="篡改或无效Token", probe_point="security:invalid_token",
                         expected_status=[401, 403], header_override=tampered_h),
            ])
            has_bearer_or_auth = (
                any(kind == "bearer" for _h, kind in sec_auth_headers)
                or any(k.lower() == "authorization" for k in baseline["headers"])
                or any(k.lower() == "authorization" for k in managed_header_keys)
                or (prof_inj_key is not None and prof_inj_key.lower() == "authorization")
            )
            if has_bearer_or_auth:
                expired_jwt = (
                    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                    "eyJzdWIiOiIxIiwiZXhwIjoxfQ.invalid_sig"
                )
                expired_h = {**baseline["headers"], "Authorization": expired_jwt}
                for hname in managed_header_keys:
                    if hname.lower() == "authorization":
                        expired_h[hname] = expired_jwt
                    else:
                        expired_h[hname] = "invalid_tampered_key"
                if prof_inj_key:
                    if prof_inj_key.lower() == "authorization":
                        expired_h[prof_inj_key] = expired_jwt
                    else:
                        expired_h[prof_inj_key] = ""
                sec_rows.append(_sec_row(
                    row_name="过期JWT令牌拦截", probe_point="security:invalid_token",
                    expected_status=[401, 403], header_override=expired_h,
                ))

        string_fields = [
            f for f in fields
            if f.location in {"query", "body"} and not f.is_file
            and _resolve_schema_type(f.schema) == "string"
            and not f.schema.get("enum") and "const" not in f.schema
        ]
        target_str = next(
            (f for f in string_fields if not f.schema.get("pattern")),
            string_fields[0] if string_fields else None,
        )
        if target_str is not None:
            raw_max = target_str.schema.get("maxLength")
            max_l = int(raw_max) if isinstance(raw_max, int) else 256
            for inj_label, inj_val in (
                ("SQL注入探测", "' OR '1'='1"), ("XSS载荷探测", "<script>alert(1)</script>"),
                ("路径遍历探测", "../../etc/passwd"), ("命令注入探测", ";id"),
            ):
                eff_val = inj_val
                if max_l >= len(inj_val) + 6 and any(
                    kw in target_str.name.lower() for kw in ("username", "account", "login")
                ):
                    eff_val = f"{inj_val}_{{$random_str(4)}}"
                elif len(eff_val) > max_l:
                    eff_val = eff_val[:max(1, max_l)]
                if target_str.location == "query" or has_body:
                    f_lbl = target_str.name if target_str.location == "query" else target_str.path
                    sec_rows.append(_sec_row(
                        row_name=f"{f_lbl}_{inj_label}",
                        probe_point="security:injection_probe",
                        expected_status=[ok_status, 400, 401, 403, 422],
                        **_apply_location_override(
                            baseline, target_str.location, target_str.name,
                            target_str.segments, eff_val,
                        ),
                    ))

        root_forbids_extra = any(
            oc.path == "$" and oc.additional_properties_forbidden for oc in walk.object_constraints
        )
        if (
            walk.body_kind == "json"
            and isinstance(baseline["body_payload"], dict)
            and not root_forbids_extra
        ):
            ma_body = {**copy.deepcopy(baseline["body_payload"]), "is_admin": True, "role": "admin"}
            sec_rows.append(_sec_row(
                row_name="MassAssignment特权字段注入", probe_point="security:mass_assignment",
                expected_status=[ok_status, *validation_statuses, 403], body_override=ma_body,
            ))

        if sec_rows:
            sec_kw: dict[str, Any] = {
                "headers": {
                    hk: f"{{{{h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}}}}}" for hk in all_header_keys
                },
                "query": {qk: f"{{{{q_{qk}}}}}" for qk in query_keys},
            }
            bk = baseline["body_kind"]
            if has_body and bk == "json":
                sec_kw["json_body"] = "{{body_payload}}"
            elif has_body and bk == "graphql":
                for row in sec_rows:
                    if isinstance(row.get("body_payload"), dict):
                        row["body_payload"] = _normalize_graphql_payload(row["body_payload"])
                sec_kw["json_body"] = "{{body_payload}}"
            elif has_body and bk == "raw":
                for row in sec_rows:
                    if isinstance(row.get("body_payload"), (dict, list)):
                        row["body_payload"] = _coerce_raw_body_text(row["body_payload"])
                sec_kw["raw_body"] = "{{body_payload}}"
            elif (
                has_body and bk in {"form", "multipart"}
                and isinstance(baseline["body_payload"], dict)
            ):
                for row in sec_rows:
                    p_dict = row.pop("body_payload", {})
                    for k in baseline["body_payload"]:
                        row[f"f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}"] = (
                            p_dict.get(k, OMIT_SENTINEL)
                            if isinstance(p_dict, dict) else OMIT_SENTINEL
                        )
                sec_kw[f"{bk}_body"] = {
                    str(k): f"{{{{f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}}}}}"
                    for k in baseline["body_payload"]
                }
            sec_pts = list(
                dict.fromkeys([*(str(r["probe_point"]) for r in sec_rows), "security:info_leak"])
            )
            extra_cases.append(_synth(
                "SEC_DDT", "安全探测与防泄露矩阵 (DDT)", "security", "P1",
                ["1. 加载内联安全探测参数矩阵（越权/伪造Token/多类注入/Mass Assignment）",
                 "2. 校验响应状态码拦截行为且响应体不泄露敏感堆栈或内部错误"],
                {"inline_rows": len(sec_rows)},
                "安全探测请求均被安全拦截或忽略特权字段，且零敏感堆栈泄露",
                sec_pts, _base_req(**sec_kw),
                [AssertionRule(type="status_code", target="", expected="{{expected_status}}"),
                 _make_info_leak_rule()],
                parameters=sec_rows,
            ))

    # 3. Performance Concurrent Load Baseline
    if "performance" in strategies:
        default_lp = (
            _DEFAULT_READ_LOAD_PROFILE
            if method in _READ_HTTP_METHODS else _DEFAULT_WRITE_LOAD_PROFILE
        )
        lp_model = LoadProfile(**(dict(load_profile) if load_profile else dict(default_lp)))
        extra_cases.append(_synth(
            "PERF", "性能 - 并发吞吐与P95耗时基线", "performance", "P2",
            [f"1. 以 {lp_model.concurrency} 并发共发送 {lp_model.total_requests} 次 "
             f"{method} {endpoint.path} 请求",
             "2. 校验并发错误率 < 5%、P95 响应耗时 < 2000ms 且吞吐量 RPS > 1"],
            {"load_profile": lp_model.model_dump(), "query": dict(baseline["query"])},
            "并发错误率低于 5%，P95 延迟低于 2000ms 且 RPS > 1",
            ["performance:load", "performance:latency"],
            _base_req(**_body_kw(copy.deepcopy(baseline["body_payload"]))),
            [AssertionRule(type="error_rate_lt", target="", expected=0.05),
             AssertionRule(type="p95_latency_lt", target="", expected=2000),
             AssertionRule(type="rps_gt", target="", expected=1)],
            lp=lp_model,
        ))

    # 4. Idempotency Replay & Concurrent Write Race Probes
    if "idempotency" in strategies:
        replay_expected: list[Any] = (
            [ok_status, ok_status]
            if method in _READ_HTTP_METHODS
            else (
                [ok_status, [ok_status, 204, 404]]
                if method == "DELETE"
                else (
                    [ok_status, [ok_status, 304, 400, 409, 422]]
                    if method in {"PUT", "PATCH"}
                    else [ok_status, [ok_status, 400, 409, 422]]
                )
            )
        )
        replay_assertions = [
            AssertionRule(type="repeat_statuses_eq", target="", expected=replay_expected),
            _make_info_leak_rule(),
        ]
        id_jp = _detect_response_id_jsonpath(resp_schema)
        if id_jp:
            replay_assertions.append(
                AssertionRule(type="repeat_consistent_jsonpath", target=id_jp, expected=None)
            )
        extra_cases.append(_synth(
            "IDEM_REPLAY", "幂等 - 重复重放状态与结果一致性", "idempotency", "P1",
            [f"1. 使用相同参数连续 2 次重放 {method} {endpoint.path} 请求",
             "2. 校验两次状态码序列与响应核心标识符合幂等或防重规则"],
            {"repeat": 2, "repeat_rerender": False},
            f"重放状态序列符合 {replay_expected!r}，无 500 或不一致异常",
            ["idempotency:replay"],
            _base_req(repeat=2, repeat_rerender=False,
                      **_body_kw(copy.deepcopy(baseline["body_payload"]))),
            replay_assertions,
        ))
        if method in _WRITE_HTTP_METHODS:
            race_lp = LoadProfile(**dict(_DEFAULT_WRITE_LOAD_PROFILE))
            extra_cases.append(_synth(
                "IDEM_RACE", "幂等 - 并发写入竞态与防重探测", "idempotency", "P1",
                [f"1. 以 {race_lp.concurrency} 并发共发送 {race_lp.total_requests} 次"
                 f"相同写入载荷至 {method} {endpoint.path}",
                 "2. 校验服务端无 5xx 崩溃与敏感堆栈泄露"],
                {"load_profile": race_lp.model_dump(), "frozen_race_payload": True},
                "并发相同写请求均返回合法业务/防重状态码，无 5xx 崩溃",
                ["idempotency:concurrent_race"],
                _base_req(
                    query=_freeze_random_templates(dict(baseline["query"])),
                    **_body_kw(_freeze_random_templates(copy.deepcopy(baseline["body_payload"]))),
                ),
                [AssertionRule(type="status_code", target="", expected=[ok_status, 400, 409, 422]),
                 AssertionRule(
                     type="success_count_lte", target="", expected=race_lp.total_requests
                 ),
                 _make_info_leak_rule()],
                lp=race_lp,
            ))

    _ = business_rules, role_matrix
    return extra_cases


def default_load_profile_for_method(method: str) -> LoadProfile:
    """按 HTTP 方法返回默认轻量化并发压测档位（读/写分离）。"""
    template = (
        _DEFAULT_READ_LOAD_PROFILE
        if str(method or "").upper() in _READ_HTTP_METHODS
        else _DEFAULT_WRITE_LOAD_PROFILE
    )
    return LoadProfile(**dict(template))


def evaluate_endpoint_coverage(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    cases: Sequence[TestCase] | None = None,
    cases_dir: Path | None = None,
    sibling_methods: Sequence[str] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
) -> EndpointCoverageReport:
    """Evaluate contract coverage with 7-state traceability (Facade -> coverage.evaluator)."""
    return _eval_endpoint_coverage(
        db, endpoint,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases=cases, cases_dir=cases_dir, sibling_methods=sibling_methods,
        business_rules=business_rules, role_matrix=role_matrix,
    )


def evaluate_project_coverage(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
    include_spec_deprecated: bool = False,
) -> ProjectCoverageReport:
    """Aggregate project-wide 7-state coverage metrics (Facade -> coverage.evaluator)."""
    return _eval_project_coverage(
        db, project_id,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases_dir=cases_dir, include_spec_deprecated=include_spec_deprecated,
    )
