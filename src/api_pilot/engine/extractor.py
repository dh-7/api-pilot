"""Template rendering, Faker generation, JSONPath extraction, and assertion engine."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from faker import Faker
from jsonpath_ng.ext import parse as parse_jsonpath
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

_faker = Faker()

_EXACT_PLACEHOLDER_RE = re.compile(r"^\{\{\s*([^{}]+?)\s*\}\}$")
_INLINE_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_PATH_PARAM_RE = re.compile(r"(?<!\{)\{([^{}]+?)\}(?!\})")
OMIT_SENTINEL = "__APIPILOT_OMIT__"


def _generate_random_value(token: str) -> str | None:
    """Generate a dynamic Faker value for supported $random_* tokens."""
    if token == "$random_phone":
        return _faker.phone_number()
    if token == "$random_email":
        return _faker.email()
    if token == "$random_str":
        return _faker.pystr(min_chars=8, max_chars=12)
    return None


def _render_string(
    text: str,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
) -> Any:
    """Render {{...}} placeholders (and optional {param} path params) in a string."""
    exact_match = _EXACT_PLACEHOLDER_RE.match(text)
    if exact_match:
        token = exact_match.group(1)
        random_val = _generate_random_value(token)
        if random_val is not None:
            return random_val
        if token in merged_vars:
            resolved = merged_vars[token]
            if depth < 2 and isinstance(resolved, (str, list, dict)):
                return _render_value(
                    resolved,
                    merged_vars,
                    replace_path_params=replace_path_params,
                    depth=depth + 1,
                )
            return resolved
        return text

    def _replace_inline(match: re.Match[str]) -> str:
        token = match.group(1)
        random_val = _generate_random_value(token)
        if random_val is not None:
            return random_val
        if token in merged_vars:
            return str(merged_vars[token])
        return match.group(0)

    rendered = _INLINE_PLACEHOLDER_RE.sub(_replace_inline, text)

    if replace_path_params:

        def _replace_path_param(match: re.Match[str]) -> str:
            token = match.group(1).strip()
            if token in merged_vars:
                return str(merged_vars[token])
            return match.group(0)

        rendered = _PATH_PARAM_RE.sub(_replace_path_param, rendered)

    return rendered


def render_template(
    value: Any,
    *,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    replace_path_params: bool = False,
) -> Any:
    """Recursively render template placeholders with context_vars > global_vars priority."""
    merged_vars: dict[str, Any] = {**(global_vars or {}), **(context_vars or {})}
    return _render_value(
        value,
        merged_vars,
        replace_path_params=replace_path_params,
        depth=0,
    )


def _render_value(
    value: Any,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
) -> Any:
    if isinstance(value, str):
        return _render_string(
            value,
            merged_vars,
            replace_path_params=replace_path_params,
            depth=depth,
        )
    if isinstance(value, list):
        return [
            _render_value(
                item,
                merged_vars,
                replace_path_params=replace_path_params,
                depth=depth,
            )
            for item in value
        ]
    if isinstance(value, dict):
        rendered_dict: dict[Any, Any] = {}
        for key, item in value.items():
            rendered_item = _render_value(
                item,
                merged_vars,
                replace_path_params=replace_path_params,
                depth=depth,
            )
            if rendered_item != OMIT_SENTINEL:
                rendered_dict[key] = rendered_item
        return rendered_dict
    return value


def render_request_spec(
    request: dict[str, Any],
    *,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render method, path (including {param}), headers, query, and json_body."""
    raw_path = str(request.get("path", ""))
    rendered_path = str(
        render_template(
            raw_path,
            context_vars=context_vars,
            global_vars=global_vars,
            replace_path_params=True,
        )
    )

    raw_headers = request.get("headers") or {}
    rendered_headers_raw = render_template(
        raw_headers,
        context_vars=context_vars,
        global_vars=global_vars,
    )
    rendered_headers: dict[str, str] = {}
    if isinstance(rendered_headers_raw, dict):
        for key, val in rendered_headers_raw.items():
            if val is not None:
                rendered_headers[str(key)] = str(val)

    raw_query = request.get("query") or {}
    rendered_query = render_template(
        raw_query,
        context_vars=context_vars,
        global_vars=global_vars,
    )
    if not isinstance(rendered_query, dict):
        rendered_query = {}

    raw_body = request.get("json_body")
    rendered_body = (
        render_template(
            raw_body,
            context_vars=context_vars,
            global_vars=global_vars,
        )
        if raw_body is not None
        else None
    )

    raw_form_body = request.get("form_body")
    rendered_form_body: dict[str, Any] | None = None
    if raw_form_body is not None:
        rendered_form_raw = render_template(
            raw_form_body,
            context_vars=context_vars,
            global_vars=global_vars,
        )
        rendered_form_body = (
            dict(rendered_form_raw) if isinstance(rendered_form_raw, dict) else {}
        )

    raw_multipart_body = request.get("multipart_body")
    rendered_multipart_body: dict[str, Any] | None = None
    if raw_multipart_body is not None:
        rendered_mp_raw = render_template(
            raw_multipart_body,
            context_vars=context_vars,
            global_vars=global_vars,
        )
        rendered_multipart_body = (
            dict(rendered_mp_raw) if isinstance(rendered_mp_raw, dict) else {}
        )

    raw_timeout_ms = request.get("timeout_ms")
    timeout_ms = int(raw_timeout_ms) if isinstance(raw_timeout_ms, (int, float)) else None
    raw_repeat = request.get("repeat")
    repeat = (
        max(1, int(raw_repeat))
        if isinstance(raw_repeat, int) and not isinstance(raw_repeat, bool)
        else 1
    )
    raw_delay_ms = request.get("delay_before_ms")
    delay_before_ms = (
        max(0, int(raw_delay_ms))
        if isinstance(raw_delay_ms, (int, float)) and not isinstance(raw_delay_ms, bool)
        else None
    )

    result: dict[str, Any] = {
        "method": str(request.get("method", "GET")).strip().upper(),
        "path": rendered_path,
        "headers": rendered_headers,
        "query": rendered_query,
        "json_body": rendered_body,
    }
    if rendered_form_body is not None:
        result["form_body"] = rendered_form_body
    if rendered_multipart_body is not None:
        result["multipart_body"] = rendered_multipart_body
    if timeout_ms is not None:
        result["timeout_ms"] = timeout_ms
    if repeat != 1:
        result["repeat"] = repeat
    if delay_before_ms is not None:
        result["delay_before_ms"] = delay_before_ms
    return result


def _collect_unresolved(value: Any, seen: list[str]) -> None:
    """Recursively collect distinct unresolved {{var}} placeholders."""
    if isinstance(value, str):
        for match in _INLINE_PLACEHOLDER_RE.finditer(value):
            token = match.group(1)
            if token not in seen:
                seen.append(token)
    elif isinstance(value, list):
        for item in value:
            _collect_unresolved(item, seen)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_unresolved(item, seen)


def find_unresolved_placeholders(value: Any) -> list[str]:
    """Return ordered unique variable names still wrapped in {{...}} after rendering."""
    seen: list[str] = []
    _collect_unresolved(value, seen)
    return seen


def extract_variables(
    response_json: Any,
    extract_rules: list[dict[str, Any]],
    context_vars: dict[str, Any],
) -> dict[str, Any]:
    """Extract variables from a JSON response using JSONPath and update context_vars."""
    extracted: dict[str, Any] = {}
    if response_json is None or not extract_rules:
        return extracted

    for rule in extract_rules:
        var_name = rule.get("var_name")
        jsonpath_expr = rule.get("jsonpath")
        if not var_name or not jsonpath_expr:
            continue
        try:
            expr = parse_jsonpath(str(jsonpath_expr))
            matches = expr.find(response_json)
        except Exception:
            continue
        if matches:
            value = matches[0].value
            context_vars[str(var_name)] = value
            extracted[str(var_name)] = value

    return extracted


def _json_values_equal(actual: Any, expected: Any) -> bool:
    """Compare JSON values while preventing bool/int equivalence (True == 1)."""
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    return bool(actual == expected)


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


def _normalize_openapi_schema_for_jsonschema(node: Any) -> Any:
    """Convert OpenAPI 3.0 schema extensions (e.g. nullable: true) into JSON Schema."""
    if isinstance(node, list):
        return [_normalize_openapi_schema_for_jsonschema(item) for item in node]
    if not isinstance(node, dict):
        return node

    normalized: dict[str, Any] = {}
    for key, val in node.items():
        if key == "nullable":
            continue
        normalized[key] = _normalize_openapi_schema_for_jsonschema(val)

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
    if isinstance(expected, dict) and expected:
        return _normalize_openapi_schema_for_jsonschema(expected), None

    if expected is not None and expected != "" and expected != "endpoint" and expected != {}:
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
                return _normalize_openapi_schema_for_jsonschema(entry["schema"]), None

    primary_schema = endpoint_response_schema.get("schema")
    if isinstance(primary_schema, dict) and primary_schema:
        return _normalize_openapi_schema_for_jsonschema(primary_schema), None

    if "type" in endpoint_response_schema or "properties" in endpoint_response_schema:
        return _normalize_openapi_schema_for_jsonschema(endpoint_response_schema), None

    return None, "Endpoint response_schema contains no JSON Schema definition"


def evaluate_assertions(
    assertions: list[dict[str, Any]],
    *,
    status_code: int,
    response_json: Any,
    duration_ms: int | float,
    response_headers: dict[str, str] | None = None,
    endpoint_response_schema: dict[str, Any] | None = None,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    load_metrics: dict[str, Any] | None = None,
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
        if should_render:
            target = str(
                render_template(
                    raw_target,
                    context_vars=context_vars,
                    global_vars=global_vars,
                )
            )
            expected = render_template(
                raw_expected,
                context_vars=context_vars,
                global_vars=global_vars,
            )
        else:
            target = raw_target
            expected = raw_expected
        actual: Any = None
        passed = False
        error: str | None = None

        if assertion_type == "status_code":
            actual = status_code
            normalized_expected: Any = expected
            if isinstance(expected, str) and expected.strip().startswith("["):
                try:
                    parsed_codes = json.loads(expected)
                    if isinstance(parsed_codes, list):
                        normalized_expected = parsed_codes
                except ValueError:
                    pass

            if isinstance(normalized_expected, list):
                allowed_codes: list[int] = []
                for item in normalized_expected:
                    if not isinstance(item, bool) and isinstance(item, (int, float, str)):
                        try:
                            allowed_codes.append(int(item))
                        except (TypeError, ValueError):
                            continue
                passed = bool(allowed_codes) and status_code in allowed_codes
            elif isinstance(normalized_expected, bool) or not isinstance(
                normalized_expected, (int, float, str)
            ):
                passed = False
            else:
                try:
                    passed = status_code == int(normalized_expected)
                except (TypeError, ValueError):
                    passed = False
            if not passed:
                error = f"Expected status_code {expected!r}, got {actual}"

        elif assertion_type == "jsonpath_eq":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                passed = _json_values_equal(actual, expected)
                if not passed:
                    error = f"JSONPath '{target}' expected {expected!r}, got {actual!r}"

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
                    if isinstance(expected, dict):
                        passed = all(
                            k in actual and _json_values_equal(actual[k], v)
                            for k, v in expected.items()
                        )
                    else:
                        passed = expected in actual
                else:
                    passed = False
                    error = (
                        f"JSONPath '{target}' value of type {type(actual).__name__} "
                        "does not support contains check"
                    )
                if not passed and error is None:
                    error = f"JSONPath '{target}' value {actual!r} does not contain {expected!r}"

        elif assertion_type == "jsonpath_exists":
            expected_bool = True if expected is None else bool(expected)
            if response_json is None:
                actual = False
                passed = actual is expected_bool
                if not passed:
                    error = "Response body is not valid JSON"
            elif not target:
                actual = False
                passed = False
                error = "Assertion target JSONPath is empty"
            else:
                try:
                    expr = parse_jsonpath(target)
                    matches = expr.find(response_json)
                    actual = bool(matches)
                    passed = actual is expected_bool
                    if not passed:
                        error = (
                            f"JSONPath '{target}' existence expected {expected_bool}, "
                            f"got {actual}"
                        )
                except Exception as exc:
                    actual = False
                    passed = False
                    error = f"Invalid JSONPath '{target}': {exc}"

        elif assertion_type == "response_time_lt":
            actual = duration_ms
            if isinstance(expected, bool) or not isinstance(expected, (int, float, str)):
                passed = False
                error = f"Invalid response_time_lt threshold: {expected!r}"
            else:
                try:
                    threshold = float(expected)
                    passed = float(duration_ms) < threshold
                    if not passed:
                        error = (
                            f"Response time {duration_ms}ms was not less than "
                            f"{expected}ms"
                        )
                except (TypeError, ValueError):
                    passed = False
                    error = f"Invalid response_time_lt threshold: {expected!r}"

        elif assertion_type == "json_schema":
            schema_obj, schema_err = _resolve_json_schema_for_assertion(
                expected,
                status_code,
                endpoint_response_schema,
            )
            if schema_err is not None or schema_obj is None:
                passed = False
                error = schema_err or "Missing JSON Schema"
            else:
                if target.strip() and target.strip() != "$":
                    matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
                    if not matched:
                        passed = False
                        error = lookup_err
                        target_data: Any = None
                    else:
                        target_data = value
                elif response_json is None:
                    passed = False
                    error = "Response body is not valid JSON"
                    target_data = None
                else:
                    target_data = response_json

                if error is None:
                    actual = target_data
                    try:
                        Draft202012Validator.check_schema(schema_obj)
                        validator = Draft202012Validator(schema_obj)
                        schema_errors = sorted(
                            validator.iter_errors(target_data),
                            key=lambda err: list(err.path),
                        )
                    except SchemaError as exc:
                        passed = False
                        error = f"Invalid JSON Schema definition: {exc.message}"
                    else:
                        if not schema_errors:
                            passed = True
                        else:
                            first_err = schema_errors[0]
                            err_path = ".".join(str(part) for part in first_err.path) or "$"
                            passed = False
                            error = (
                                f"JSON Schema mismatch at '{err_path}': {first_err.message}"
                            )

        elif assertion_type == "header_eq":
            header_name = target.strip()
            if not header_name:
                passed = False
                error = "Assertion target header name is empty"
            else:
                lookup_key = header_name.lower()
                if lookup_key not in headers_lower:
                    actual = None
                    passed = False
                    error = f"Response header '{header_name}' not found"
                else:
                    actual = headers_lower[lookup_key]
                    expected_str = "" if expected is None else str(expected)
                    passed = actual == expected_str
                    if not passed:
                        error = (
                            f"Header '{header_name}' expected {expected_str!r}, got {actual!r}"
                        )

        elif assertion_type in {"jsonpath_gt", "jsonpath_gte", "jsonpath_lt", "jsonpath_lte"}:
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                actual_num = _as_finite_number(value)
                expected_num = _as_finite_number(expected)
                if actual_num is None:
                    passed = False
                    error = (
                        f"JSONPath '{target}' value {value!r} is not a finite number "
                        f"for {assertion_type}"
                    )
                elif expected_num is None:
                    passed = False
                    error = f"Invalid numeric threshold {expected!r} for {assertion_type}"
                else:
                    if assertion_type == "jsonpath_gt":
                        passed = actual_num > expected_num
                        op_desc = "greater than"
                    elif assertion_type == "jsonpath_gte":
                        passed = actual_num >= expected_num
                        op_desc = "greater than or equal to"
                    elif assertion_type == "jsonpath_lt":
                        passed = actual_num < expected_num
                        op_desc = "less than"
                    else:
                        passed = actual_num <= expected_num
                        op_desc = "less than or equal to"
                    if not passed:
                        error = (
                            f"JSONPath '{target}' value {actual!r} was not {op_desc} "
                            f"{expected!r}"
                        )

        elif assertion_type in {
            "p95_latency_lt",
            "p99_latency_lt",
            "error_rate_lt",
            "rps_gt",
            "success_count_lte",
        }:
            metrics = load_metrics if isinstance(load_metrics, dict) else {}
            metric_key_map = {
                "p95_latency_lt": ("p95_ms", "lt"),
                "p99_latency_lt": ("p99_ms", "lt"),
                "error_rate_lt": ("error_rate", "lt"),
                "rps_gt": ("rps", "gt"),
                "success_count_lte": ("success_count", "lte"),
            }
            metric_key, op = metric_key_map[assertion_type]
            if not metrics or metric_key not in metrics:
                actual = None
                passed = False
                error = f"Load metric '{metric_key}' not available (requires load_profile)"
            else:
                actual = metrics[metric_key]
                actual_num = _as_finite_number(actual)
                expected_num = _as_finite_number(expected)
                if actual_num is None or expected_num is None:
                    passed = False
                    error = (
                        f"Invalid numeric values for {assertion_type}: "
                        f"actual={actual!r}, expected={expected!r}"
                    )
                elif op == "lt":
                    passed = actual_num < expected_num
                    if not passed:
                        error = f"{metric_key}={actual_num} was not less than {expected_num}"
                elif op == "gt":
                    passed = actual_num > expected_num
                    if not passed:
                        error = f"{metric_key}={actual_num} was not greater than {expected_num}"
                else:
                    passed = actual_num <= expected_num
                    if not passed:
                        error = (
                            f"{metric_key}={actual_num} exceeded maximum allowed {expected_num}"
                        )

        else:
            error = f"Unsupported assertion type: {assertion_type}"

        results.append(
            {
                "type": assertion_type,
                "target": target,
                "expected": expected,
                "actual": actual,
                "passed": passed,
                "error": error,
            }
        )

    return results
