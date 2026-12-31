"""45 类断言评估器（含 5 类 SSE、4 类 WebSocket 与 3 类变量断言）与 JSON Schema 校验。"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from jsonpath_ng.ext import parse as parse_jsonpath
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry
from referencing.exceptions import Unresolvable

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.engine.extraction.templates import (
    _MAX_REGEX_EXPRESSION_LEN,
    _MAX_REGEX_INPUT_CHARS,
    _is_unsafe_regex_pattern,
    find_unresolved_placeholders,
    render_template,
)

_MAX_STRICT_DEEP_EQUAL_DEPTH = 64


def _strict_deep_equal(actual: Any, expected: Any, *, _depth: int = 0) -> bool:
    """递归严格比较：区分 bool 与 int，深度超限直接判不等防栈溢出。"""
    if _depth > _MAX_STRICT_DEEP_EQUAL_DEPTH:
        return False
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        if actual.keys() != expected.keys():
            return False
        return all(
            _strict_deep_equal(actual[key], expected[key], _depth=_depth + 1)
            for key in actual
        )
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        if isinstance(actual, tuple) != isinstance(expected, tuple):
            return False
        if len(actual) != len(expected):
            return False
        return all(
            _strict_deep_equal(a_item, e_item, _depth=_depth + 1)
            for a_item, e_item in zip(actual, expected, strict=True)
        )
    return bool(actual == expected)


def _json_values_equal(actual: Any, expected: Any) -> bool:
    """JSON 值严格递归比较（区分 bool 与 int）。"""
    return _strict_deep_equal(actual, expected)


def _var_values_equal(actual: Any, expected: Any) -> bool:
    """变量断言比较：布尔严格区分，容器递归严格，标量兼容数字字符串等值。"""
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, (dict, list, tuple)) or isinstance(expected, (dict, list, tuple)):
        return _strict_deep_equal(actual, expected)
    if type(actual) is type(expected):
        return bool(actual == expected)
    if isinstance(actual, (int, float, str)) and isinstance(expected, (int, float, str)):
        return str(actual) == str(expected)
    return bool(actual == expected)


def _resolve_context_var(
    raw_name: str,
    context_vars: dict[str, Any] | None,
    global_vars: dict[str, Any] | None,
) -> tuple[bool, Any]:
    """从 context_vars（优先）与 global_vars 合并视图中解析变量及点路径。"""
    merged: dict[str, Any] = {**(global_vars or {}), **(context_vars or {})}
    key = raw_name.strip()
    if not key:
        return False, None
    if key in merged:
        return True, merged[key]
    if "." in key:
        curr: Any = merged
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def _evaluate_jsonpath_target(
    response_json: Any,
    target: str,
) -> tuple[bool, Any, str | None]:
    """Resolve a JSONPath target and return (matched, value, error_msg)."""
    if response_json is None:
        return False, None, "Response body is not valid JSON"
    if not target:
        return False, None, "Assertion target JSONPath is empty"
    try:
        expr = parse_jsonpath(target)
        matches = expr.find(response_json)
    except Exception as exc:
        return False, None, f"Invalid JSONPath '{target}': {exc}"
    if not matches:
        return False, None, f"JSONPath '{target}' matched no value"
    return True, matches[0].value, None


def _as_finite_number(value: Any) -> float | None:
    """Convert numeric scalar or numeric string to finite float, rejecting booleans."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num if math.isfinite(num) else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            num = float(stripped)
        except ValueError:
            return None
        return num if math.isfinite(num) else None
    return None


_MAX_SCHEMA_NORMALIZE_DEPTH = 32


def _normalize_openapi_schema_for_jsonschema(
    node: Any,
    _depth: int = 0,
    _max_depth: int = _MAX_SCHEMA_NORMALIZE_DEPTH,
) -> Any:
    """Convert OpenAPI 3.0 schema extensions (e.g. nullable: true) into JSON Schema."""
    if _depth > _max_depth:
        # 超深度节点原样保留，交由 _assert_safe_local_json_schema 拒绝，避免递归栈溢出
        return node
    if isinstance(node, list):
        return [
            _normalize_openapi_schema_for_jsonschema(
                item, _depth=_depth + 1, _max_depth=_max_depth
            )
            for item in node
        ]
    if not isinstance(node, dict):
        return node

    normalized: dict[str, Any] = {}
    for key, val in node.items():
        if key == "nullable":
            continue
        normalized[key] = _normalize_openapi_schema_for_jsonschema(
            val, _depth=_depth + 1, _max_depth=_max_depth
        )

    if node.get("nullable") is True:
        schema_type = normalized.get("type")
        if isinstance(schema_type, str):
            if schema_type != "null":
                normalized["type"] = [schema_type, "null"]
        elif isinstance(schema_type, list):
            if "null" not in schema_type:
                normalized["type"] = [*schema_type, "null"]
        else:
            for composite_key in ("anyOf", "oneOf"):
                variants = normalized.get(composite_key)
                if isinstance(variants, list):
                    if not any(
                        isinstance(v, dict) and v.get("type") == "null" for v in variants
                    ):
                        variants.append({"type": "null"})
                    break

    return normalized


def _resolve_json_schema_for_assertion(
    expected: Any,
    status_code: int,
    endpoint_response_schema: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Select an inline JSON Schema from expected or reuse api_endpoints.response_schema."""
    raw_schema: dict[str, Any] | None = None
    if isinstance(expected, dict) and expected:
        raw_schema = expected
    else:
        if (
            expected is not None
            and expected != ""
            and expected != "endpoint"
            and expected != {}
        ):
            return None, f"Invalid json_schema expected value: {expected!r}"

        if not isinstance(endpoint_response_schema, dict) or not endpoint_response_schema:
            return None, "No response_schema available on endpoint or assertion expected"

        responses = endpoint_response_schema.get("responses")
        error_responses = endpoint_response_schema.get("error_responses")
        for source_map in (responses, error_responses):
            if not isinstance(source_map, dict):
                continue
            for candidate_code in (
                str(status_code),
                str(endpoint_response_schema.get("status_code", "")),
                "default",
            ):
                if not candidate_code:
                    continue
                entry = source_map.get(candidate_code)
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("schema"), dict)
                    and entry["schema"]
                ):
                    raw_schema = entry["schema"]
                    break
            if raw_schema is not None:
                break

        if raw_schema is None:
            primary_schema = endpoint_response_schema.get("schema")
            if isinstance(primary_schema, dict) and primary_schema:
                raw_schema = primary_schema
            elif (
                "type" in endpoint_response_schema
                or "properties" in endpoint_response_schema
            ):
                raw_schema = endpoint_response_schema
            else:
                return None, "Endpoint response_schema contains no JSON Schema definition"

    # 必须在归一化递归前完成深度/节点/外联 $ref 安全校验，阻断深度 600 的 RecursionError
    safety_err = _assert_safe_local_json_schema(raw_schema)
    if safety_err is not None:
        return None, safety_err
    return _normalize_openapi_schema_for_jsonschema(raw_schema), None


def _assert_safe_local_json_schema(
    schema_obj: Any,
    *,
    max_depth: int = 32,
    max_nodes: int = 2000,
) -> str | None:
    """静态校验 JSON Schema 仅含本地引用且处于深度与节点预算内，阻断外联 SSRF。"""
    stack: list[tuple[Any, int]] = [(schema_obj, 0)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return f"JSON Schema exceeds maximum nesting depth ({max_depth})"
        visited += 1
        if visited > max_nodes:
            return f"JSON Schema exceeds maximum node budget ({max_nodes})"
        if isinstance(node, dict):
            for ref_key in ("$ref", "$dynamicRef"):
                if ref_key not in node:
                    continue
                ref_val = node[ref_key]
                is_local_ref = (
                    isinstance(ref_val, str)
                    and ref_val.strip().startswith("#")
                    and "://" not in ref_val
                )
                if not is_local_ref:
                    return (
                        f"External or unsupported JSON Schema {ref_key} "
                        f"is forbidden: {ref_val!r}"
                    )
            if "pattern" in node:
                pattern_val = node.get("pattern")
                if isinstance(pattern_val, str):
                    if len(pattern_val) > _MAX_REGEX_EXPRESSION_LEN:
                        return (
                            "JSON Schema rejected regex pattern exceeding maximum "
                            f"length ({_MAX_REGEX_EXPRESSION_LEN}) in 'pattern'"
                        )
                    if _is_unsafe_regex_pattern(pattern_val):
                        return "JSON Schema rejected unsafe regex pattern in 'pattern'"
            if "patternProperties" in node:
                pat_props = node.get("patternProperties")
                if isinstance(pat_props, dict):
                    if len(pat_props) > max_nodes:
                        return f"JSON Schema exceeds maximum node budget ({max_nodes})"
                    for pat_key in pat_props:
                        key_text = str(pat_key)
                        if len(key_text) > _MAX_REGEX_EXPRESSION_LEN:
                            return (
                                "JSON Schema rejected regex pattern exceeding maximum "
                                f"length ({_MAX_REGEX_EXPRESSION_LEN}) in "
                                "'patternProperties'"
                            )
                        if _is_unsafe_regex_pattern(key_text):
                            return (
                                "JSON Schema rejected unsafe regex pattern in "
                                "'patternProperties'"
                            )
            for child in node.values():
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                stack.append((child, depth + 1))
    return None


_SCHEMA_ACTUAL_MAX_BYTES = 4096
_SCHEMA_ACTUAL_PREVIEW_CHARS = 1024


def _summarize_schema_actual(target_data: Any) -> Any:
    """为 json_schema actual 生成有界摘要，避免将大响应整包写入断言结果。"""
    try:
        serialized = json.dumps(target_data, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        try:
            preview = str(target_data)[:_SCHEMA_ACTUAL_PREVIEW_CHARS]
        except RecursionError:
            preview = f"<unserializable {type(target_data).__name__}>"
        return {
            "_truncated": True,
            "type": type(target_data).__name__,
            "approx_bytes": None,
            "preview": preview,
        }
    approx_bytes = len(serialized.encode("utf-8"))
    if approx_bytes <= _SCHEMA_ACTUAL_MAX_BYTES:
        return target_data
    summary: dict[str, Any] = {
        "_truncated": True,
        "type": type(target_data).__name__,
        "approx_bytes": approx_bytes,
        "preview": serialized[:_SCHEMA_ACTUAL_PREVIEW_CHARS],
    }
    while (
        len(json.dumps(summary, ensure_ascii=False, default=str).encode("utf-8"))
        > _SCHEMA_ACTUAL_MAX_BYTES
    ):
        preview = str(summary["preview"])
        if not preview:
            break
        summary["preview"] = preview[: max(0, len(preview) // 2)]
    return summary


_NUM_OPS: dict[str, tuple[Any, str]] = {
    "eq": (lambda a, b: a == b, "equal to"),
    "gt": (lambda a, b: a > b, "greater than"),
    "gte": (lambda a, b: a >= b, "greater than or equal to"),
    "lt": (lambda a, b: a < b, "less than"),
    "lte": (lambda a, b: a <= b, "less than or equal to"),
}
_LOAD_METRIC_MAP: dict[str, tuple[str, str]] = {
    "p95_latency_lt": ("p95_ms", "lt"),
    "p99_latency_lt": ("p99_ms", "lt"),
    "error_rate_lt": ("error_rate", "lt"),
    "rps_gt": ("rps", "gt"),
    "success_count_lte": ("success_count", "lte"),
}
_TYPE_NAME_MAP = {
    bool: "boolean", int: "integer", float: "number",
    str: "string", list: "array", dict: "object",
}
_ALLOWED_JSON_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object", "null", "not_null"}
)


def _parse_exists_expected(expected: Any) -> bool:
    """统一解析 jsonpath_exists / header_exists 的预期布尔值（空串/None 语义为期望存在 True）。"""
    if expected is None:
        return True
    if isinstance(expected, bool):
        return expected
    if isinstance(expected, str):
        unresolved = find_unresolved_placeholders(expected)
        if unresolved:
            raise ValueError(
                "Unresolved template variable(s) in assertion: "
                + ", ".join(unresolved[:6])
            )
        norm = expected.strip().lower()
        if norm in {"", "true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
        raise ValueError(
            f"Invalid boolean expected value for exists assertion: {expected!r}"
        )
    return bool(expected)


def _match_status_code(got: int, expected: Any, *, strict_list: bool = False) -> bool:
    if isinstance(expected, list):
        allowed: list[int] = []
        for item in expected:
            if not isinstance(item, bool) and isinstance(item, (int, float, str)):
                try:
                    allowed.append(int(item))
                except (TypeError, ValueError):
                    if strict_list:
                        return False
                    continue
        return bool(allowed) and got in allowed
    if isinstance(expected, bool) or not isinstance(expected, (int, float, str)):
        return False
    try:
        return got == int(expected)
    except (TypeError, ValueError):
        return False


def _body_text(response_text: str | None, response_json: Any) -> str:
    if response_text is not None:
        return response_text
    return json.dumps(response_json, ensure_ascii=False) if response_json is not None else ""


def _resolve_ws_metrics(
    ws_metrics: dict[str, Any] | None,
    actual_response: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """归一化 WebSocket 指标来源，兼容 ws_metrics 参数与 actual_response['websocket']。"""
    if isinstance(ws_metrics, dict):
        inner = ws_metrics.get("websocket")
        source = inner if isinstance(inner, dict) else ws_metrics
        if "ttfb_ms" in ws_metrics and "ttfb_ms" not in source:
            return {**source, "ttfb_ms": ws_metrics["ttfb_ms"]}
        return source
    if isinstance(actual_response, dict):
        inner = actual_response.get("websocket")
        if isinstance(inner, dict):
            enriched = dict(inner)
            if actual_response.get("ttfb_ms") is not None and enriched.get("ttfb_ms") is None:
                enriched["ttfb_ms"] = actual_response.get("ttfb_ms")
            if actual_response.get("text") is not None and "text" not in enriched:
                enriched["text"] = actual_response.get("text")
            return enriched
    return None


def evaluate_assertions(
    assertions: list[dict[str, Any]],
    *,
    status_code: int,
    response_json: Any,
    duration_ms: int | float,
    response_headers: dict[str, str] | None = None,
    response_text: str | None = None,
    response_byte_length: int | None = None,
    response_sha256: str | None = None,
    endpoint_response_schema: dict[str, Any] | None = None,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    load_metrics: dict[str, Any] | None = None,
    repeat_statuses: list[int] | None = None,
    repeat_responses_json: list[Any] | None = None,
    sse_metrics: dict[str, Any] | None = None,
    ws_metrics: dict[str, Any] | None = None,
    actual_response: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate all configured assertions (rendering {{var}} templates) and return results."""
    results: list[dict[str, Any]] = []
    should_render = context_vars is not None or global_vars is not None
    headers_lower = {
        str(k).strip().lower(): str(v) for k, v in (response_headers or {}).items()
    }

    for rule in assertions:
        assertion_type = str(rule.get("type", ""))
        raw_target = str(rule.get("target", ""))
        raw_expected = rule.get("expected")
        rule_render_errors: list[str] = []
        unresolved_tokens: list[str] = []
        if should_render:
            target = str(
                render_template(
                    raw_target,
                    context_vars=context_vars,
                    global_vars=global_vars,
                    render_errors=rule_render_errors,
                )
            )
            expected = render_template(
                raw_expected,
                context_vars=context_vars,
                global_vars=global_vars,
                render_errors=rule_render_errors,
            )
        else:
            target, expected = raw_target, raw_expected
        unresolved_tokens = find_unresolved_placeholders(
            {"target": target, "expected": expected}
        )
        if rule_render_errors or unresolved_tokens:
            failure_parts: list[str] = []
            if unresolved_tokens:
                failure_parts.append(
                    "Unresolved template variable(s) in assertion: "
                    + ", ".join(str(tok) for tok in unresolved_tokens[:6])
                )
            if rule_render_errors:
                failure_parts.append(
                    "Assertion template render failed: "
                    + "; ".join(rule_render_errors[:3])
                )
            results.append({
                "type": assertion_type,
                "target": target,
                "expected": expected,
                "actual": None,
                "passed": False,
                "error": "; ".join(failure_parts),
            })
            continue
        actual: Any = None
        passed = False
        error: str | None = None

        if assertion_type == "status_code":
            actual = status_code
            norm_exp: Any = expected
            if isinstance(expected, str) and expected.strip().startswith("["):
                try:
                    parsed_codes = bounded_json_loads(expected, max_depth=64)
                    if isinstance(parsed_codes, list):
                        norm_exp = parsed_codes
                except (JsonDepthLimitError, ValueError, RecursionError):
                    pass
            passed = _match_status_code(status_code, norm_exp)
            if not passed:
                error = f"Expected status_code {expected!r}, got {actual}"

        elif assertion_type in {"jsonpath_eq", "jsonpath_ne"}:
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                is_eq = _json_values_equal(actual, expected)
                passed = is_eq if assertion_type == "jsonpath_eq" else not is_eq
                if not passed:
                    lbl = "expected" if assertion_type == "jsonpath_eq" else "expected not equal to"
                    error = f"JSONPath '{target}' {lbl} {expected!r}, got {actual!r}"

        elif assertion_type == "jsonpath_in":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                if not isinstance(expected, list) or not expected:
                    error = (
                        f"jsonpath_in requires a non-empty list as expected, got {expected!r}"
                    )
                else:
                    passed = any(_json_values_equal(actual, item) for item in expected)
                    if not passed:
                        error = (
                            f"JSONPath '{target}' value {actual!r} "
                            f"not in expected set {expected!r}"
                        )

        elif assertion_type == "jsonpath_contains":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                if isinstance(actual, str):
                    passed = str(expected) in actual
                elif isinstance(actual, (list, tuple, set)):
                    passed = any(_json_values_equal(item, expected) for item in actual)
                elif isinstance(actual, dict):
                    passed = (
                        all(k in actual and _json_values_equal(actual[k], v)
                            for k, v in expected.items())
                        if isinstance(expected, dict) else expected in actual
                    )
                else:
                    error = (
                        f"JSONPath '{target}' value of type {type(actual).__name__} "
                        "does not support contains check"
                    )
                if not passed and error is None:
                    error = f"JSONPath '{target}' value {actual!r} does not contain {expected!r}"

        elif assertion_type == "jsonpath_exists":
            try:
                exp_bool = _parse_exists_expected(expected)
            except ValueError as exc:
                actual, error = None, str(exc)
            else:
                if response_json is None:
                    actual, passed = False, not exp_bool
                    if not passed:
                        error = "Response body is not valid JSON"
                elif not target:
                    actual, error = False, "Assertion target JSONPath is empty"
                else:
                    try:
                        actual = bool(parse_jsonpath(target).find(response_json))
                        passed = actual is exp_bool
                        if not passed:
                            error = (
                                f"JSONPath '{target}' existence expected {exp_bool}, "
                                f"got {actual}"
                            )
                    except Exception as exc:
                        actual, error = False, f"Invalid JSONPath '{target}': {exc}"

        elif assertion_type == "response_time_lt":
            actual = duration_ms
            if isinstance(expected, bool) or not isinstance(expected, (int, float, str)):
                error = f"Invalid response_time_lt threshold: {expected!r}"
            else:
                try:
                    passed = float(duration_ms) < float(expected)
                    if not passed:
                        error = f"Response time {duration_ms}ms was not less than {expected}ms"
                except (TypeError, ValueError):
                    error = f"Invalid response_time_lt threshold: {expected!r}"

        elif assertion_type == "json_schema":
            schema_obj, schema_err = _resolve_json_schema_for_assertion(
                expected, status_code, endpoint_response_schema
            )
            if schema_err is not None or schema_obj is None:
                error = schema_err or "Missing JSON Schema"
            else:
                target_data: Any = None
                if target.strip() and target.strip() != "$":
                    matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
                    if not matched:
                        error = lookup_err
                    else:
                        target_data = value
                elif response_json is None:
                    error = "Response body is not valid JSON"
                else:
                    target_data = response_json
                if error is None:
                    actual = _summarize_schema_actual(target_data)
                    safety_err = _assert_safe_local_json_schema(schema_obj)
                    if safety_err is not None:
                        error = safety_err
                    else:
                        try:
                            empty_registry: Registry[Any] = Registry()
                            Draft202012Validator.check_schema(schema_obj)
                            validator = Draft202012Validator(
                                schema_obj, registry=empty_registry
                            )
                            schema_errors = sorted(
                                validator.iter_errors(target_data),
                                key=lambda err: list(err.path),
                            )
                        except SchemaError as exc:
                            error = f"Invalid JSON Schema definition: {exc.message}"
                        except (Unresolvable, RecursionError) as exc:
                            error = f"JSON Schema resolution failed: {exc}"
                        else:
                            if not schema_errors:
                                passed = True
                            else:
                                first_err = schema_errors[0]
                                err_path = ".".join(str(p) for p in first_err.path) or "$"
                                error = (
                                    f"JSON Schema mismatch at '{err_path}': {first_err.message}"
                                )

        elif assertion_type in {"header_eq", "header_exists", "header_contains"}:
            header_name = target.strip()
            if not header_name:
                error = "Assertion target header name is empty"
            elif assertion_type == "header_exists":
                try:
                    exp_bool = _parse_exists_expected(expected)
                except ValueError as exc:
                    error = str(exc)
                else:
                    actual = header_name.lower() in headers_lower
                    passed = actual is exp_bool
                    if not passed:
                        error = (
                            f"Header '{header_name}' existence expected {exp_bool}, "
                            f"got {actual}"
                        )
            elif header_name.lower() not in headers_lower:
                error = f"Response header '{header_name}' not found"
            else:
                actual = headers_lower[header_name.lower()]
                exp_s = "" if expected is None else str(expected)
                if assertion_type == "header_eq":
                    passed = actual == exp_s
                    if not passed:
                        error = f"Header '{header_name}' expected {exp_s!r}, got {actual!r}"
                else:
                    passed = exp_s.lower() in actual.lower()
                    if not passed:
                        error = (
                            f"Header '{header_name}' value {actual!r} does not contain {exp_s!r}"
                        )

        elif assertion_type == "body_not_contains":
            eff_text = _body_text(response_text, response_json)
            if isinstance(expected, list):
                needles = [str(item) for item in expected if item is not None and str(item)]
            elif expected is not None and str(expected):
                needles = [str(expected)]
            else:
                needles = []
            if not needles:
                error = "body_not_contains requires non-empty forbidden substring(s)"
            else:
                lowered = eff_text.lower()
                actual = [n for n in needles if n.lower() in lowered]
                passed = not actual
                if not passed:
                    error = (
                        "Response body contains forbidden leak/error pattern(s): "
                        + ", ".join(repr(x) for x in actual)
                    )

        elif assertion_type == "body_contains":
            eff_text = _body_text(response_text, response_json)
            needle = "" if expected is None else str(expected)
            if not needle:
                error = "body_contains requires a non-empty expected substring"
            else:
                actual = eff_text[:500]
                passed = needle in eff_text
                if not passed:
                    error = f"Response body does not contain {needle!r}"

        elif assertion_type in {"jsonpath_all_eq", "jsonpath_any_eq"}:
            if response_json is None:
                error = "Response body is not valid JSON"
            elif not target:
                error = "Assertion target JSONPath is empty"
            else:
                try:
                    values = [m.value for m in parse_jsonpath(target).find(response_json)]
                except Exception as exc:
                    error = f"Invalid JSONPath '{target}': {exc}"
                else:
                    actual = values
                    if not values:
                        error = f"JSONPath '{target}' matched no elements"
                    else:
                        fn = all if assertion_type == "jsonpath_all_eq" else any
                        passed = fn(_json_values_equal(v, expected) for v in values)
                        if not passed:
                            desc = (
                                "all elements" if assertion_type == "jsonpath_all_eq"
                                else "at least one element"
                            )
                            error = (
                                f"JSONPath '{target}' expected {desc} == {expected!r}, "
                                f"got {values!r}"
                            )

        elif assertion_type in {"jsonpath_len_eq", "jsonpath_len_gte", "jsonpath_len_lte"}:
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            elif not isinstance(value, (list, dict, str)):
                actual = type(value).__name__
                error = f"JSONPath '{target}' value of type {actual} has no length"
            else:
                actual = len(value)
                exp_num = _as_finite_number(expected)
                if exp_num is None or not exp_num.is_integer():
                    error = f"Invalid integer length threshold {expected!r} for {assertion_type}"
                else:
                    op_fn, op_txt = _NUM_OPS[assertion_type.removeprefix("jsonpath_len_")]
                    passed = op_fn(actual, int(exp_num))
                    if not passed:
                        error = (
                            f"JSONPath '{target}' length {actual} was not {op_txt} {int(exp_num)}"
                        )

        elif assertion_type == "jsonpath_regex":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                pattern = "" if expected is None else str(expected)
                actual = value
                if not pattern:
                    error = "jsonpath_regex requires a non-empty regex pattern"
                elif len(pattern) > _MAX_REGEX_EXPRESSION_LEN:
                    error = f"Regex pattern exceeds max length ({_MAX_REGEX_EXPRESSION_LEN})"
                elif _is_unsafe_regex_pattern(pattern):
                    error = "Rejected regex with unsafe nested quantifiers"
                elif not isinstance(value, str):
                    error = (
                        f"JSONPath '{target}' value of type {type(value).__name__} "
                        "cannot match regex"
                    )
                else:
                    try:
                        passed = re.search(pattern, value[:_MAX_REGEX_INPUT_CHARS]) is not None
                        if not passed:
                            error = (
                                f"JSONPath '{target}' value {value!r} "
                                f"did not match regex {pattern!r}"
                            )
                    except re.error as exc:
                        error = f"Invalid regex '{pattern}': {exc}"

        elif assertion_type == "jsonpath_type":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                exp_type = str(expected or "").strip().lower()
                actual = (
                    "null" if value is None
                    else _TYPE_NAME_MAP.get(type(value), type(value).__name__)
                )
                if exp_type not in _ALLOWED_JSON_TYPES:
                    error = f"Unsupported jsonpath_type expected value: {expected!r}"
                else:
                    passed = (
                        value is not None if exp_type == "not_null"
                        else (actual in {"integer", "number"} if exp_type == "number"
                              else actual == exp_type)
                    )
                    if not passed:
                        error = f"JSONPath '{target}' expected type '{exp_type}', got '{actual}'"

        elif assertion_type == "binary_sha256_eq":
            exp_hex = str(expected or "").strip().lower()
            actual = (
                response_sha256.lower() if response_sha256 is not None
                else (hashlib.sha256(response_text.encode("utf-8")).hexdigest()
                      if response_text is not None else "")
            )
            if not exp_hex:
                error = "binary_sha256_eq requires an expected SHA-256 hex digest"
            else:
                passed = actual == exp_hex
                if not passed:
                    error = f"Binary SHA-256 expected {exp_hex!r}, got {actual!r}"

        elif assertion_type == "binary_size_gte":
            actual = (
                response_byte_length if response_byte_length is not None
                else (len(response_text.encode("utf-8")) if response_text is not None else 0)
            )
            exp_num = _as_finite_number(expected)
            if exp_num is None or exp_num < 0:
                error = f"Invalid binary_size_gte threshold: {expected!r}"
            else:
                passed = float(actual) >= exp_num
                if not passed:
                    error = f"Response byte size {actual} was less than {expected!r}"

        elif assertion_type == "repeat_statuses_eq":
            statuses = list(repeat_statuses or [])
            actual = statuses
            if len(statuses) < 2:
                error = "repeat_statuses_eq requires repeat >= 2 execution"
            elif not isinstance(expected, list) or len(expected) != len(statuses):
                error = (
                    f"repeat_statuses_eq expected sequence length {len(statuses)}, got {expected!r}"
                )
            else:
                bad_idx = next(
                    (i for i, (g, e) in enumerate(zip(statuses, expected, strict=True))
                     if not _match_status_code(g, e, strict_list=True)),
                    None,
                )
                passed = bad_idx is None
                if bad_idx is not None:
                    error = (
                        f"Repeat attempt #{bad_idx + 1} expected status "
                        f"{expected[bad_idx]!r}, got {statuses[bad_idx]}"
                    )

        elif assertion_type == "repeat_consistent_jsonpath":
            statuses = list(repeat_statuses or [])
            resp_jsons = list(repeat_responses_json or [])
            if len(statuses) < 2 or len(resp_jsons) < 2:
                error = "repeat_consistent_jsonpath requires repeat >= 2 execution"
            elif not target.strip():
                error = "Assertion target JSONPath is empty"
            else:
                ok_indices = [i for i, code in enumerate(statuses) if 200 <= code < 300]
                if not ok_indices:
                    actual = statuses
                    error = (
                        "repeat_consistent_jsonpath found no 2xx responses across repeat: "
                        f"{statuses!r}"
                    )
                else:
                    vals: list[Any] = []
                    ext_err: str | None = None
                    for idx in ok_indices:
                        rj = resp_jsons[idx] if idx < len(resp_jsons) else None
                        matched, val, lookup_err = _evaluate_jsonpath_target(rj, target)
                        if not matched:
                            ext_err = f"Repeat #{idx + 1}: {lookup_err}"
                            break
                        vals.append(val)
                    actual = vals
                    if ext_err is not None:
                        error = ext_err
                    elif len(ok_indices) >= 2:
                        passed = all(_json_values_equal(vals[0], item) for item in vals[1:])
                        if not passed:
                            error = f"Repeat responses for '{target}' were inconsistent: {vals!r}"
                    else:
                        non_ok = [c for i, c in enumerate(statuses) if i not in ok_indices]
                        if str(expected or "").strip().lower() == "strict":
                            error = f"Strict repeat consistency expected all 2xx, got {statuses!r}"
                        elif ok_indices[0] == 0 and all(
                            c in {304, 400, 409, 422} for c in non_ok
                        ):
                            passed = True
                        else:
                            error = (
                                "Repeat responses did not stay consistent or reject duplicates "
                                f"cleanly: {statuses!r}"
                            )

        elif assertion_type in {"jsonpath_gt", "jsonpath_gte", "jsonpath_lt", "jsonpath_lte"}:
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                a_num, e_num = _as_finite_number(value), _as_finite_number(expected)
                if a_num is None:
                    error = (
                        f"JSONPath '{target}' value {value!r} is not a finite number "
                        f"for {assertion_type}"
                    )
                elif e_num is None:
                    error = f"Invalid numeric threshold {expected!r} for {assertion_type}"
                else:
                    op_fn, op_desc = _NUM_OPS[assertion_type.removeprefix("jsonpath_")]
                    passed = op_fn(a_num, e_num)
                    if not passed:
                        error = (
                            f"JSONPath '{target}' value {actual!r} was not {op_desc} {expected!r}"
                        )

        elif assertion_type in _LOAD_METRIC_MAP:
            metrics = load_metrics if isinstance(load_metrics, dict) else {}
            metric_key, op = _LOAD_METRIC_MAP[assertion_type]
            if metric_key not in metrics:
                error = f"Load metric '{metric_key}' not available (requires load_profile)"
            else:
                actual = metrics[metric_key]
                a_num, e_num = _as_finite_number(actual), _as_finite_number(expected)
                if a_num is None or e_num is None:
                    error = (
                        f"Invalid numeric values for {assertion_type}: "
                        f"actual={actual!r}, expected={expected!r}"
                    )
                else:
                    op_fn, op_desc = _NUM_OPS[op]
                    passed = op_fn(a_num, e_num)
                    if not passed:
                        error = f"{metric_key}={a_num} was not {op_desc} {e_num}"

        elif assertion_type == "ttfb_lt":
            ttfb_source: str | None = None
            ttfb_value: Any = None
            if isinstance(sse_metrics, dict) and sse_metrics.get("ttfb_ms") is not None:
                ttfb_source = "SSE"
                ttfb_value = sse_metrics["ttfb_ms"]
            else:
                ws_info = _resolve_ws_metrics(ws_metrics, actual_response)
                if ws_info is not None and ws_info.get("ttfb_ms") is not None:
                    ttfb_source = "WebSocket"
                    ttfb_value = ws_info["ttfb_ms"]
            if ttfb_source is None:
                if ws_metrics is not None or actual_response is not None:
                    error = (
                        "TTFB metric 'ttfb_ms' not available "
                        "(requires stream_mode='sse' or websocket)"
                    )
                else:
                    error = "SSE metric 'ttfb_ms' not available (requires stream_mode='sse')"
            else:
                actual = ttfb_value
                a_num, e_num = _as_finite_number(actual), _as_finite_number(expected)
                if a_num is None or e_num is None or e_num <= 0:
                    error = f"Invalid ttfb_lt threshold: {expected!r}"
                else:
                    passed = a_num < e_num
                    if not passed:
                        error = (
                            f"{ttfb_source} TTFB {a_num}ms was not less than {e_num}ms"
                        )

        elif assertion_type == "sse_event_count_gte":
            if not isinstance(sse_metrics, dict) or sse_metrics.get("event_count") is None:
                error = "SSE metric 'event_count' not available (requires stream_mode='sse')"
            else:
                actual = int(sse_metrics["event_count"])
                e_num = _as_finite_number(expected)
                if e_num is None or e_num < 0 or not e_num.is_integer():
                    error = f"Invalid integer threshold for sse_event_count_gte: {expected!r}"
                else:
                    passed = actual >= int(e_num)
                    if not passed:
                        error = f"SSE event_count {actual} was less than {int(e_num)}"

        elif assertion_type == "sse_any_data_contains":
            if not isinstance(sse_metrics, dict):
                error = "SSE events not available (requires stream_mode='sse')"
            else:
                needle = "" if expected is None else str(expected)
                if not needle:
                    error = "sse_any_data_contains requires a non-empty expected substring"
                else:
                    raw_events = (
                        sse_metrics.get("all_events")
                        if isinstance(sse_metrics.get("all_events"), list)
                        else sse_metrics.get("events")
                    )
                    events_list = raw_events if isinstance(raw_events, list) else []
                    event_filter = target.strip()
                    matched_data: str | None = None
                    for ev in events_list:
                        if not isinstance(ev, dict) or ev.get("is_sentinel"):
                            continue
                        if event_filter and str(ev.get("event") or "message") != event_filter:
                            continue
                        ev_data = str(ev.get("data") or "")
                        if needle in ev_data:
                            matched_data = ev_data[:500]
                            break
                    passed = matched_data is not None
                    non_sentinel_cnt = sum(
                        1 for e in events_list if isinstance(e, dict) and not e.get("is_sentinel")
                    )
                    actual = (
                        matched_data
                        if matched_data is not None
                        else f"{non_sentinel_cnt} events inspected"
                    )
                    if not passed:
                        scope = f"event='{event_filter}' " if event_filter else ""
                        error = f"No SSE {scope}event data contained {needle!r}"

        elif assertion_type == "sse_concat_contains":
            if not isinstance(sse_metrics, dict):
                error = "SSE concat_text not available (requires stream_mode='sse')"
            else:
                needle = "" if expected is None else str(expected)
                if not needle:
                    error = "sse_concat_contains requires a non-empty expected substring"
                else:
                    full_concat = str(
                        sse_metrics.get("full_concat_text")
                        if sse_metrics.get("full_concat_text") is not None
                        else sse_metrics.get("concat_text") or ""
                    )
                    actual = full_concat[:500]
                    passed = needle in full_concat
                    if not passed:
                        error = f"SSE concatenated text does not contain {needle!r}"

        elif assertion_type == "sse_last_jsonpath_eq":
            if not isinstance(sse_metrics, dict):
                error = "SSE last_event_json not available (requires stream_mode='sse')"
            else:
                last_json = sse_metrics.get("last_event_json")
                if last_json is None:
                    error = "No valid JSON frame found in SSE stream"
                else:
                    matched, value, lookup_err = _evaluate_jsonpath_target(last_json, target)
                    if not matched:
                        error = lookup_err
                    else:
                        actual = value
                        passed = _json_values_equal(actual, expected)
                        if not passed:
                            error = (
                                f"SSE last JSONPath '{target}' expected {expected!r}, "
                                f"got {actual!r}"
                            )

        elif assertion_type == "ws_message_count_gte":
            ws_info = _resolve_ws_metrics(ws_metrics, actual_response)
            if ws_info is None:
                error = "WebSocket metrics not available (requires websocket request)"
            else:
                raw_count = ws_info.get("message_count")
                if raw_count is None and isinstance(ws_info.get("messages"), list):
                    raw_count = len(ws_info["messages"])
                count_num = _as_finite_number(raw_count)
                e_num = _as_finite_number(expected)
                actual = raw_count
                if count_num is None or not count_num.is_integer():
                    error = "WebSocket message_count not available"
                elif e_num is None or e_num < 0 or not e_num.is_integer():
                    error = (
                        f"Invalid integer threshold for ws_message_count_gte: {expected!r}"
                    )
                else:
                    actual = int(count_num)
                    passed = actual >= int(e_num)
                    if not passed:
                        error = (
                            f"WebSocket message_count {actual} was less than {int(e_num)}"
                        )

        elif assertion_type == "ws_any_message_contains":
            ws_info = _resolve_ws_metrics(ws_metrics, actual_response)
            if ws_info is None:
                error = "WebSocket messages not available (requires websocket request)"
            else:
                needle = "" if expected is None else str(expected)
                if not needle:
                    error = "ws_any_message_contains requires a non-empty expected substring"
                else:
                    raw_messages = ws_info.get("messages")
                    message_list = raw_messages if isinstance(raw_messages, list) else []
                    matched_text: str | None = None
                    for msg in message_list:
                        if isinstance(msg, str):
                            if needle in msg:
                                matched_text = msg[:500]
                                break
                            continue
                        if not isinstance(msg, dict):
                            continue
                        candidates: list[str] = []
                        msg_data = msg.get("data")
                        if msg_data is None:
                            msg_data = msg.get("text")
                        if msg_data is not None:
                            candidates.append(str(msg_data))
                        msg_json = msg.get("json")
                        if msg_json is not None:
                            try:
                                candidates.append(json.dumps(msg_json, ensure_ascii=False))
                            except (TypeError, ValueError):
                                pass
                        for candidate in candidates:
                            if needle in candidate:
                                matched_text = candidate[:500]
                                break
                        if matched_text is not None:
                            break
                    passed = matched_text is not None
                    actual = (
                        matched_text
                        if matched_text is not None
                        else f"{len(message_list)} messages inspected"
                    )
                    if not passed:
                        error = f"No WebSocket message contained {needle!r}"

        elif assertion_type == "ws_last_jsonpath_eq":
            ws_info = _resolve_ws_metrics(ws_metrics, actual_response)
            if ws_info is None:
                error = "WebSocket last_json not available (requires websocket request)"
            else:
                last_json = (
                    ws_info.get("last_json")
                    if "last_json" in ws_info
                    else response_json
                )
                if last_json is None:
                    error = "No valid JSON frame found in WebSocket session"
                else:
                    matched, value, lookup_err = _evaluate_jsonpath_target(last_json, target)
                    if not matched:
                        error = lookup_err
                    else:
                        actual = value
                        passed = _json_values_equal(actual, expected)
                        if not passed:
                            error = (
                                f"WebSocket last JSONPath '{target}' expected "
                                f"{expected!r}, got {actual!r}"
                            )

        elif assertion_type == "ws_close_code_eq":
            ws_info = _resolve_ws_metrics(ws_metrics, actual_response)
            if ws_info is None:
                error = "WebSocket close_code not available (requires websocket request)"
            else:
                raw_close_code = ws_info.get("close_code")
                close_num = _as_finite_number(raw_close_code)
                if close_num is None or not close_num.is_integer():
                    error = f"WebSocket close_code unavailable: {raw_close_code!r}"
                else:
                    actual = int(close_num)
                    passed = _match_status_code(actual, expected)
                    if not passed:
                        error = (
                            f"WebSocket close_code expected {expected!r}, got {actual}"
                        )

        elif assertion_type == "var_eq":
            matched_var, value = _resolve_context_var(target, context_vars, global_vars)
            if not matched_var:
                error = f"Variable '{target}' not found in context"
            else:
                actual = value
                passed = _var_values_equal(actual, expected)
                if not passed:
                    error = f"Variable '{target}' expected {expected!r}, got {actual!r}"

        elif assertion_type == "var_contains":
            matched_var, value = _resolve_context_var(target, context_vars, global_vars)
            if not matched_var:
                error = f"Variable '{target}' not found in context"
            else:
                actual = value
                if isinstance(actual, str):
                    passed = str(expected) in actual
                elif isinstance(actual, (list, tuple, set)):
                    passed = any(_json_values_equal(item, expected) for item in actual)
                elif isinstance(actual, dict):
                    passed = (
                        all(
                            k in actual and _json_values_equal(actual[k], v)
                            for k, v in expected.items()
                        )
                        if isinstance(expected, dict)
                        else expected in actual
                    )
                else:
                    error = (
                        f"Variable '{target}' value of type {type(actual).__name__} "
                        "does not support contains check"
                    )
                if not passed and error is None:
                    error = (
                        f"Variable '{target}' value {actual!r} does not contain {expected!r}"
                    )

        elif assertion_type == "var_jsonpath_eq":
            if ":" not in target:
                error = (
                    "var_jsonpath_eq requires target format 'var_name:$.a.b', "
                    f"got {target!r}"
                )
            else:
                var_name, raw_jsonpath = target.split(":", 1)
                variable_name = var_name.strip()
                jsonpath_expr = raw_jsonpath.strip()
                if not variable_name or not jsonpath_expr:
                    error = (
                        "var_jsonpath_eq requires target format 'var_name:$.a.b', "
                        f"got {target!r}"
                    )
                else:
                    matched_var, raw_value = _resolve_context_var(
                        variable_name, context_vars, global_vars
                    )
                    if not matched_var:
                        error = f"Variable '{variable_name}' not found in context"
                    else:
                        parsed_var = raw_value
                        if isinstance(raw_value, str):
                            try:
                                parsed_var = bounded_json_loads(raw_value, max_depth=64)
                            except (JsonDepthLimitError, ValueError, RecursionError):
                                error = (
                                    f"Variable '{variable_name}' is not valid JSON"
                                )
                        if error is None:
                            matched_path, value, lookup_err = _evaluate_jsonpath_target(
                                parsed_var, jsonpath_expr
                            )
                            if not matched_path:
                                error = lookup_err
                            else:
                                actual = value
                                passed = _json_values_equal(actual, expected)
                                if not passed:
                                    error = (
                                        f"Variable '{variable_name}' JSONPath "
                                        f"'{jsonpath_expr}' expected {expected!r}, "
                                        f"got {actual!r}"
                                    )
        else:
            error = f"Unsupported assertion type: {assertion_type}"

        results.append({
            "type": assertion_type, "target": target, "expected": expected,
            "actual": actual, "passed": passed, "error": error,
        })
    return results
