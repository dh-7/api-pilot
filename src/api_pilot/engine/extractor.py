"""Template rendering, Faker generation, JSONPath extraction, and assertion engine."""

from __future__ import annotations

import re
from typing import Any

from faker import Faker
from jsonpath_ng.ext import parse as parse_jsonpath

_faker = Faker()

_EXACT_PLACEHOLDER_RE = re.compile(r"^\{\{\s*([^{}]+?)\s*\}\}$")
_INLINE_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_PATH_PARAM_RE = re.compile(r"(?<!\{)\{([^{}]+?)\}(?!\})")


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
) -> Any:
    """Render {{...}} placeholders (and optional {param} path params) in a string."""
    exact_match = _EXACT_PLACEHOLDER_RE.match(text)
    if exact_match:
        token = exact_match.group(1)
        random_val = _generate_random_value(token)
        if random_val is not None:
            return random_val
        if token in merged_vars:
            return merged_vars[token]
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
    )


def _render_value(
    value: Any,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
) -> Any:
    if isinstance(value, str):
        return _render_string(
            value,
            merged_vars,
            replace_path_params=replace_path_params,
        )
    if isinstance(value, list):
        return [
            _render_value(item, merged_vars, replace_path_params=replace_path_params)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: _render_value(item, merged_vars, replace_path_params=replace_path_params)
            for key, item in value.items()
        }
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

    return {
        "method": str(request.get("method", "GET")).strip().upper(),
        "path": rendered_path,
        "headers": rendered_headers,
        "query": rendered_query,
        "json_body": rendered_body,
    }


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


def evaluate_assertions(
    assertions: list[dict[str, Any]],
    *,
    status_code: int,
    response_json: Any,
    duration_ms: int | float,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate all configured assertions (rendering {{var}} templates) and return results."""
    results: list[dict[str, Any]] = []
    should_render = context_vars is not None or global_vars is not None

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
            if isinstance(expected, list):
                passed = status_code in expected
            elif isinstance(expected, bool) or not isinstance(expected, (int, float, str)):
                passed = False
            else:
                try:
                    passed = status_code == int(expected)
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
