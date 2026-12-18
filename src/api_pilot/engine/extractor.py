"""Template rendering, Faker generation, JSONPath extraction, and assertion engine."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any
from urllib.parse import unquote

from jsonpath_ng.ext import parse as parse_jsonpath
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from api_pilot.engine.functions import (
    TemplateFunctionError,
    evaluate_dynamic_function,
    is_dynamic_function_token,
)

_EXACT_PLACEHOLDER_RE = re.compile(r"^\{\{\s*(.+?)\s*\}\}$", re.DOTALL)
_INLINE_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_PATH_PARAM_RE = re.compile(r"(?<!\{)\{([^{}]+?)\}(?!\})")
OMIT_SENTINEL = "__APIPILOT_OMIT__"
_MAX_RENDERED_STRING_CHARS = 1_048_576
_MAX_REGEX_EXPRESSION_LEN = 500
_MAX_REGEX_INPUT_CHARS = 65_536


def _quantifier_bounds(pattern: str, idx: int) -> tuple[int, bool] | None:
    """若 idx 处是正则量词，返回 (消费字符数, 是否无界 +/*/{m,})；? 或 {m}/{m,n} 为有界。"""
    if idx >= len(pattern):
        return None
    ch = pattern[idx]
    if ch in {"+", "*"}:
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True
    if ch == "?":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, False
    if ch == "{":
        close = pattern.find("}", idx + 1)
        if close != -1:
            body = pattern[idx + 1 : close]
            if body and all(c.isdigit() or c == "," for c in body):
                is_unbounded = False
                if "," in body:
                    min_part, max_part = body.split(",", 1)
                    if min_part.isdigit() and max_part == "":
                        is_unbounded = True
                extra = 1 if close + 1 < len(pattern) and pattern[close + 1] in {"?", "+"} else 0
                return (close - idx + 1) + extra, is_unbounded
    return None


def _atom_char_bucket(atom: str) -> str:
    """归类单原子匹配集合，判断紧邻无界量词原子是否可能存在字符交叠。"""
    if atom in {".", r"\w", r"\W", r"\s", r"\S", r"\d", r"\D"}:
        return atom
    if atom.startswith("[") and atom.endswith("]"):
        return "class"
    if atom.startswith(r"\1") or atom.startswith(r"\2") or atom.startswith(r"\3"):
        return "wildcard"
    if len(atom) == 2 and atom.startswith("\\"):
        return f"lit:{atom[1]}"
    if len(atom) == 1:
        return f"lit:{atom}"
    return "wildcard"


def _buckets_can_overlap(b1: str, b2: str) -> bool:
    if "wildcard" in {b1, b2} or "." in {b1, b2} or "class" in {b1, b2}:
        return True
    if b1 == b2:
        return True
    shorthand = {r"\w", r"\W", r"\s", r"\S", r"\d", r"\D"}
    if b1 in shorthand and b2 in shorthand:
        return not (
            {b1, b2} == {r"\d", r"\s"}
            or {b1, b2} == {r"\d", r"\W"}
            or {b1, b2} == {r"\w", r"\s"}
            or {b1, b2} == {r"\w", r"\W"}
            or {b1, b2} == {r"\s", r"\S"}
            or {b1, b2} == {r"\d", r"\D"}
        )
    if b1 in shorthand or b2 in shorthand:
        return True
    return False


def _is_unsafe_regex_pattern(pattern: str) -> bool:
    """线性扫描检测嵌套量词、带量词反向引用及紧邻可交叠无界量词序列（拦截 ReDoS，放行合法正则）。"""
    stack: list[dict[str, Any]] = []
    in_char_class = False
    class_start = -1
    prev_unbounded_bucket: str | None = None
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if in_char_class:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "]":
                in_char_class = False
                atom_tok = pattern[class_start : i + 1]
                q = _quantifier_bounds(pattern, i + 1)
                if q is not None:
                    q_len, unbounded = q
                    if stack:
                        if unbounded:
                            stack[-1]["has_unbounded"] = True
                        stack[-1]["has_quantifier"] = True
                    bucket = _atom_char_bucket(atom_tok)
                    if unbounded:
                        if prev_unbounded_bucket is not None and _buckets_can_overlap(
                            prev_unbounded_bucket, bucket
                        ):
                            return True
                        prev_unbounded_bucket = bucket
                    else:
                        prev_unbounded_bucket = None
                    i += 1 + q_len
                    continue
                prev_unbounded_bucket = None
            i += 1
            continue

        if ch == "[":
            in_char_class = True
            class_start = i
            i += 1
            continue

        if ch == "(":
            prev_unbounded_bucket = None
            # 检查 (?P=name) 命名反向引用
            if pattern[i : i + 4] == "(?P=":
                close = pattern.find(")", i + 4)
                if close != -1:
                    q = _quantifier_bounds(pattern, close + 1)
                    if q is not None and q[1]:
                        return True
                    if stack:
                        stack[-1]["has_backref"] = True
                    i = close + 1 + (q[0] if q is not None else 0)
                    continue
            stack.append(
                {
                    "has_quantifier": False,
                    "has_unbounded": False,
                    "has_alt": False,
                    "has_backref": False,
                }
            )
            # 跳过分组前缀 (?:/(?= 等标志避免 '?' 被误认为量词
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern[i : i + 3] in {"(?:", "(?=", "(?!"}:
                    i += 3
                    continue
                if pattern[i : i + 4] in {"(?<=", "(?<!"}:
                    i += 4
                    continue
                if pattern[i : i + 4] == "(?P<":
                    gt = pattern.find(">", i + 4)
                    if gt != -1:
                        i = gt + 1
                        continue
            i += 1
            continue

        if ch == ")":
            prev_unbounded_bucket = None
            if stack:
                frame = stack.pop()
                q = _quantifier_bounds(pattern, i + 1)
                is_unbounded = q is not None and q[1]
                if is_unbounded and (
                    frame["has_unbounded"]
                    or frame["has_quantifier"]
                    or frame["has_alt"]
                    or frame["has_backref"]
                ):
                    return True
                if stack:
                    stack[-1]["has_unbounded"] = (
                        stack[-1]["has_unbounded"] or frame["has_unbounded"] or is_unbounded
                    )
                    stack[-1]["has_quantifier"] = (
                        stack[-1]["has_quantifier"] or frame["has_quantifier"] or (q is not None)
                    )
                    stack[-1]["has_alt"] = stack[-1]["has_alt"] or frame["has_alt"]
                    stack[-1]["has_backref"] = stack[-1]["has_backref"] or frame["has_backref"]
                i += 1 + (q[0] if q is not None else 0)
                continue
            i += 1
            continue

        if ch == "|":
            prev_unbounded_bucket = None
            if stack:
                stack[-1]["has_alt"] = True
            i += 1
            continue

        if ch in {"^", "$"}:
            prev_unbounded_bucket = None
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            next_ch = pattern[i + 1]
            atom_tok = pattern[i : i + 2]
            is_backref = next_ch.isdigit() and next_ch != "0"
            if is_backref and stack:
                stack[-1]["has_backref"] = True
            q = _quantifier_bounds(pattern, i + 2)
            if q is not None:
                q_len, unbounded = q
                if is_backref and unbounded:
                    return True
                if stack:
                    if unbounded:
                        stack[-1]["has_unbounded"] = True
                    stack[-1]["has_quantifier"] = True
                bucket = _atom_char_bucket(atom_tok)
                if unbounded:
                    if prev_unbounded_bucket is not None and _buckets_can_overlap(
                        prev_unbounded_bucket, bucket
                    ):
                        return True
                    prev_unbounded_bucket = bucket
                else:
                    prev_unbounded_bucket = None
                i += 2 + q_len
                continue
            prev_unbounded_bucket = None
            i += 2
            continue

        atom_tok = ch
        q = _quantifier_bounds(pattern, i + 1)
        if q is not None:
            q_len, unbounded = q
            if stack:
                if unbounded:
                    stack[-1]["has_unbounded"] = True
                stack[-1]["has_quantifier"] = True
            bucket = _atom_char_bucket(atom_tok)
            if unbounded:
                if prev_unbounded_bucket is not None and _buckets_can_overlap(
                    prev_unbounded_bucket, bucket
                ):
                    return True
                prev_unbounded_bucket = bucket
            else:
                prev_unbounded_bucket = None
            i += 1 + q_len
            continue

        prev_unbounded_bucket = None
        i += 1

    return False


def _find_innermost_placeholder(text: str) -> tuple[int, int, str] | None:
    """Find the leftmost innermost {{...}} span containing no nested '{{' or '}}'."""
    start = 0
    while True:
        open_idx = text.find("{{", start)
        if open_idx == -1:
            return None
        close_idx = text.find("}}", open_idx + 2)
        if close_idx == -1:
            return None
        # Check if there is a closer inner '{{' before close_idx
        next_open = text.find("{{", open_idx + 2, close_idx)
        if next_open != -1:
            start = next_open
            continue
        return open_idx, close_idx + 2, text[open_idx + 2 : close_idx].strip()


def _resolve_token(
    token: str,
    merged_vars: dict[str, Any],
    *,
    render_errors: list[str] | None = None,
) -> tuple[bool, Any]:
    """Resolve a single inner token as a dynamic $function or context/global variable."""
    if is_dynamic_function_token(token):
        try:
            return True, evaluate_dynamic_function(token)
        except TemplateFunctionError as exc:
            if render_errors is not None:
                render_errors.append(str(exc))
            return False, None
    if token in merged_vars:
        return True, merged_vars[token]
    if "." in token:
        parts = token.split(".")
        curr: Any = merged_vars
        ok_nested = True
        for part in parts:
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                ok_nested = False
                break
        if ok_nested:
            return True, curr
    return False, None


def _render_string(
    text: str,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
    render_errors: list[str] | None = None,
) -> Any:
    """渲染 {{...}} 占位符（支持嵌套 $functions）及可选的 {param} 路径参数（含防膨胀上限）。"""
    if len(text) > _MAX_RENDERED_STRING_CHARS:
        if render_errors is not None:
            render_errors.append(
                f"Template string exceeds max length ({_MAX_RENDERED_STRING_CHARS} chars)"
            )
        return text[:_MAX_RENDERED_STRING_CHARS]

    # Exact single non-nested placeholder preserves native Python type (int/list/dict/bool)
    if text.startswith("{{") and text.endswith("}}") and text.count("{{") == 1:
        token = text[2:-2].strip()
        ok, resolved = _resolve_token(token, merged_vars, render_errors=render_errors)
        if ok:
            if depth < 2 and isinstance(resolved, (str, list, dict)):
                out_val = _render_value(
                    resolved,
                    merged_vars,
                    replace_path_params=replace_path_params,
                    depth=depth + 1,
                    render_errors=render_errors,
                )
                if isinstance(out_val, str) and len(out_val) > _MAX_RENDERED_STRING_CHARS:
                    if render_errors is not None:
                        render_errors.append(
                            f"Template expansion exceeded max length "
                            f"({_MAX_RENDERED_STRING_CHARS} chars)"
                        )
                    return out_val[:_MAX_RENDERED_STRING_CHARS]
                return out_val
            return resolved
        return text

    # Iterative inside-out evaluation supporting nested calls like {{$hmac_sha256({{k}}, {{m}})}}
    rendered = text
    for _pass in range(8):
        changed = False
        search_from = 0
        out_parts: list[str] = []
        total_len = 0
        exceeded = False
        while True:
            span = _find_innermost_placeholder(rendered[search_from:])
            if span is None:
                tail = rendered[search_from:]
                if total_len + len(tail) > _MAX_RENDERED_STRING_CHARS:
                    exceeded = True
                    out_parts.append(tail[: max(0, _MAX_RENDERED_STRING_CHARS - total_len)])
                else:
                    out_parts.append(tail)
                break
            rel_start, rel_end, token = span
            abs_start = search_from + rel_start
            abs_end = search_from + rel_end
            prefix = rendered[search_from:abs_start]
            out_parts.append(prefix)
            total_len += len(prefix)
            ok, resolved = _resolve_token(token, merged_vars, render_errors=render_errors)
            if ok:
                rep = str(resolved)
                changed = True
            else:
                rep = rendered[abs_start:abs_end]
            if total_len + len(rep) > _MAX_RENDERED_STRING_CHARS:
                exceeded = True
                out_parts.append(rep[: max(0, _MAX_RENDERED_STRING_CHARS - total_len)])
                break
            out_parts.append(rep)
            total_len += len(rep)
            search_from = abs_end
        new_rendered = "".join(out_parts)
        rendered = new_rendered
        if exceeded:
            if render_errors is not None:
                render_errors.append(
                    f"Template expansion exceeded max length ({_MAX_RENDERED_STRING_CHARS} chars)"
                )
            break
        if not changed:
            break

    if replace_path_params:

        def _replace_path_param(match: re.Match[str]) -> str:
            token = match.group(1).strip()
            if token in merged_vars:
                return str(merged_vars[token])
            return match.group(0)

        rendered = _PATH_PARAM_RE.sub(_replace_path_param, rendered)
        if len(rendered) > _MAX_RENDERED_STRING_CHARS:
            if render_errors is not None:
                render_errors.append(
                    f"Template expansion exceeded max length ({_MAX_RENDERED_STRING_CHARS} chars)"
                )
            rendered = rendered[:_MAX_RENDERED_STRING_CHARS]

    return rendered


def render_template(
    value: Any,
    *,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    replace_path_params: bool = False,
    render_errors: list[str] | None = None,
) -> Any:
    """Recursively render template placeholders with context_vars > global_vars priority."""
    merged_vars: dict[str, Any] = {**(global_vars or {}), **(context_vars or {})}
    return _render_value(
        value,
        merged_vars,
        replace_path_params=replace_path_params,
        depth=0,
        render_errors=render_errors,
    )


def _render_value(
    value: Any,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
    render_errors: list[str] | None = None,
) -> Any:
    if isinstance(value, str):
        return _render_string(
            value,
            merged_vars,
            replace_path_params=replace_path_params,
            depth=depth,
            render_errors=render_errors,
        )
    if isinstance(value, list):
        return [
            _render_value(
                item,
                merged_vars,
                replace_path_params=replace_path_params,
                depth=depth,
                render_errors=render_errors,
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
                render_errors=render_errors,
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
    render_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Render method, path (including {param}), headers, cookies, query, and body."""
    raw_path = str(request.get("path", ""))
    rendered_path = str(
        render_template(
            raw_path,
            context_vars=context_vars,
            global_vars=global_vars,
            replace_path_params=True,
            render_errors=render_errors,
        )
    )

    raw_headers = request.get("headers") or {}
    rendered_headers_raw = render_template(
        raw_headers,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    rendered_headers: dict[str, str] = {}
    if isinstance(rendered_headers_raw, dict):
        for key, val in rendered_headers_raw.items():
            if val is not None:
                rendered_headers[str(key)] = str(val)

    raw_cookies = request.get("cookies") or {}
    rendered_cookies_raw = render_template(
        raw_cookies,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    rendered_cookies: dict[str, str] = {}
    if isinstance(rendered_cookies_raw, dict):
        for key, val in rendered_cookies_raw.items():
            if val is not None:
                rendered_cookies[str(key)] = str(val)

    raw_query = request.get("query") or {}
    rendered_query = render_template(
        raw_query,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    if not isinstance(rendered_query, dict):
        rendered_query = {}

    raw_body = request.get("json_body")
    rendered_body = (
        render_template(
            raw_body,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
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
            render_errors=render_errors,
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
            render_errors=render_errors,
        )
        rendered_multipart_body = (
            dict(rendered_mp_raw) if isinstance(rendered_mp_raw, dict) else {}
        )

    raw_text_body = request.get("raw_body")
    rendered_raw_body: str | None = None
    if raw_text_body is not None:
        rendered_raw_val = render_template(
            str(raw_text_body),
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        rendered_raw_body = str(rendered_raw_val)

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
    if rendered_cookies:
        result["cookies"] = rendered_cookies
    if rendered_form_body is not None:
        result["form_body"] = rendered_form_body
    if rendered_multipart_body is not None:
        result["multipart_body"] = rendered_multipart_body
    if rendered_raw_body is not None:
        result["raw_body"] = rendered_raw_body
    if timeout_ms is not None:
        result["timeout_ms"] = timeout_ms
    if repeat != 1:
        result["repeat"] = repeat
    if request.get("repeat_rerender"):
        result["repeat_rerender"] = True
    if delay_before_ms is not None:
        result["delay_before_ms"] = delay_before_ms
    if isinstance(request.get("retry"), dict):
        result["retry"] = dict(request["retry"])
    if isinstance(request.get("poll_until"), dict):
        result["poll_until"] = dict(request["poll_until"])
    return result


def _collect_unresolved(value: Any, seen: list[str]) -> None:
    """Recursively collect distinct unresolved {{var}} or un-evaluated {{$fn}} placeholders."""
    if isinstance(value, str):
        pos = 0
        while True:
            span = _find_innermost_placeholder(value[pos:])
            if span is None:
                break
            _rel_s, rel_e, token = span
            if token and token not in seen:
                seen.append(token)
            pos += rel_e
    elif isinstance(value, list):
        for item in value:
            _collect_unresolved(item, seen)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_unresolved(item, seen)


def find_unresolved_placeholders(value: Any) -> list[str]:
    """Return ordered unique variable/function tokens still wrapped in {{...}} after rendering."""
    seen: list[str] = []
    _collect_unresolved(value, seen)
    return seen


def _parse_content_disposition_filename(headers_lower: dict[str, str]) -> str | None:
    cd = headers_lower.get("content-disposition") or ""
    if not cd:
        return None
    m_star = re.search(r"filename\*\s*=\s*(?:[A-Za-z0-9_-]+''|)([^;]+)", cd, re.IGNORECASE)
    if m_star:
        return unquote(m_star.group(1).strip().strip('"'))
    m_plain = re.search(r'filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;\s]+)', cd, re.IGNORECASE)
    if m_plain:
        return (m_plain.group(1) or m_plain.group(2) or "").strip()
    return None


def extract_variables(
    response_json: Any,
    extract_rules: list[dict[str, Any]],
    context_vars: dict[str, Any],
    *,
    response_headers: dict[str, str] | None = None,
    response_cookies: dict[str, str] | None = None,
    response_text: str | None = None,
    response_bytes: bytes | None = None,
    response_sha256: str | None = None,
    response_byte_length: int | None = None,
    extraction_errors: list[str] | None = None,
    sensitive_values: list[str] | None = None,
) -> dict[str, Any]:
    """Extract variables from JSON, Header, Cookie, Regex, Text, or Binary metadata."""
    extracted: dict[str, Any] = {}
    if not extract_rules:
        return extracted

    headers_lower = {
        str(k).strip().lower(): str(v) for k, v in (response_headers or {}).items()
    }
    cookies_map = {str(k): str(v) for k, v in (response_cookies or {}).items()}
    body_text = response_text if response_text is not None else ""
    effective_byte_len = (
        response_byte_length
        if response_byte_length is not None
        else (len(response_bytes) if response_bytes is not None else len(body_text.encode("utf-8")))
    )
    effective_sha256 = (
        response_sha256
        if response_sha256 is not None
        else (hashlib.sha256(response_bytes).hexdigest() if response_bytes is not None else None)
    )

    for rule in extract_rules:
        if not isinstance(rule, dict):
            continue
        var_name = str(rule.get("var_name") or "").strip()
        if not var_name:
            continue
        source = str(rule.get("source") or "json").strip().lower()
        expression = str(rule.get("expression") or rule.get("jsonpath") or "").strip()
        match_mode = str(rule.get("match_mode") or "first").strip().lower()
        if match_mode not in {"first", "all", "count", "last"}:
            match_mode = "first"
        required = bool(rule.get("required", False))
        has_default = "default" in rule and rule["default"] is not None
        default_val = rule.get("default")
        is_sensitive = bool(rule.get("sensitive", False))

        found = False
        value: Any = None
        err_detail: str | None = None

        if source == "json":
            if response_json is None:
                err_detail = f"Extract '{var_name}': response body is not valid JSON"
            elif not expression:
                err_detail = f"Extract '{var_name}': empty JSONPath expression"
            else:
                try:
                    expr = parse_jsonpath(expression)
                    matches = expr.find(response_json)
                    if match_mode == "count":
                        found = True
                        value = len(matches)
                    elif matches:
                        found = True
                        if match_mode == "all":
                            value = [m.value for m in matches]
                        elif match_mode == "last":
                            value = matches[-1].value
                        else:
                            value = matches[0].value
                    else:
                        err_detail = (
                            f"Extract '{var_name}': JSONPath '{expression}' matched nothing"
                        )
                except Exception as exc:
                    err_detail = f"Extract '{var_name}': invalid JSONPath '{expression}': {exc}"
        elif source == "header":
            hkey = expression.lower()
            if hkey and hkey in headers_lower:
                found = True
                value = headers_lower[hkey]
            else:
                err_detail = f"Extract '{var_name}': header '{expression}' not found"
        elif source == "cookie":
            if expression in cookies_map:
                found = True
                value = cookies_map[expression]
            else:
                err_detail = f"Extract '{var_name}': cookie '{expression}' not found"
        elif source == "regex":
            if not expression:
                err_detail = f"Extract '{var_name}': empty regex pattern"
            elif len(expression) > _MAX_REGEX_EXPRESSION_LEN:
                err_detail = (
                    f"Extract '{var_name}': regex pattern exceeds max length "
                    f"({_MAX_REGEX_EXPRESSION_LEN})"
                )
            elif _is_unsafe_regex_pattern(expression):
                err_detail = (
                    f"Extract '{var_name}': rejected regex with unsafe nested quantifiers"
                )
            else:
                try:
                    m = re.search(expression, body_text[:_MAX_REGEX_INPUT_CHARS])
                    if m:
                        found = True
                        value = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                    else:
                        err_detail = f"Extract '{var_name}': regex '{expression}' matched nothing"
                except re.error as exc:
                    err_detail = f"Extract '{var_name}': invalid regex '{expression}': {exc}"
        elif source == "text":
            found = True
            value = body_text.strip() if expression.lower() == "strip" else body_text
        elif source == "binary":
            key_expr = (expression or "sha256").lower()
            if key_expr == "sha256":
                if effective_sha256 is not None:
                    found = True
                    value = effective_sha256
                else:
                    found = True
                    value = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
            elif key_expr == "byte_length":
                found = True
                value = effective_byte_len
            elif key_expr == "filename":
                fname = _parse_content_disposition_filename(headers_lower)
                if fname:
                    found = True
                    value = fname
                else:
                    err_detail = f"Extract '{var_name}': Content-Disposition filename not found"
            else:
                err_detail = f"Extract '{var_name}': unsupported binary expression '{expression}'"
        else:
            err_detail = f"Extract '{var_name}': unsupported extract source '{source}'"

        if not found and has_default:
            found = True
            value = default_val

        if found:
            context_vars[var_name] = value
            extracted[var_name] = value
            if is_sensitive and sensitive_values is not None and value is not None:
                s_val = str(value)
                if s_val and s_val not in sensitive_values:
                    sensitive_values.append(s_val)
        elif required and extraction_errors is not None:
            extraction_errors.append(
                err_detail or f"Required variable '{var_name}' extraction failed"
            )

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
    response_text: str | None = None,
    response_byte_length: int | None = None,
    response_sha256: str | None = None,
    endpoint_response_schema: dict[str, Any] | None = None,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    load_metrics: dict[str, Any] | None = None,
    repeat_statuses: list[int] | None = None,
    repeat_responses_json: list[Any] | None = None,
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

        elif assertion_type == "header_exists":
            header_name = target.strip()
            expected_bool = True if expected is None else bool(expected)
            if not header_name:
                passed = False
                error = "Assertion target header name is empty"
            else:
                exists = header_name.lower() in headers_lower
                actual = exists
                passed = exists is expected_bool
                if not passed:
                    error = (
                        f"Header '{header_name}' existence expected {expected_bool}, got {exists}"
                    )

        elif assertion_type == "header_contains":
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
                    needle = "" if expected is None else str(expected)
                    passed = needle.lower() in actual.lower()
                    if not passed:
                        error = (
                            f"Header '{header_name}' value {actual!r} "
                            f"does not contain {needle!r}"
                        )

        elif assertion_type == "body_not_contains":
            effective_text = (
                response_text
                if response_text is not None
                else (
                    json.dumps(response_json, ensure_ascii=False)
                    if response_json is not None
                    else ""
                )
            )
            if isinstance(expected, list):
                needles = [str(item) for item in expected if item is not None and str(item)]
            elif expected is not None and str(expected):
                needles = [str(expected)]
            else:
                needles = []

            if not needles:
                passed = False
                error = "body_not_contains requires non-empty forbidden substring(s)"
            else:
                lowered_body = effective_text.lower()
                matched_forbidden = [n for n in needles if n.lower() in lowered_body]
                actual = matched_forbidden
                passed = len(matched_forbidden) == 0
                if not passed:
                    error = (
                        "Response body contains forbidden leak/error pattern(s): "
                        + ", ".join(repr(x) for x in matched_forbidden)
                    )

        elif assertion_type == "body_contains":
            effective_text = (
                response_text
                if response_text is not None
                else (
                    json.dumps(response_json, ensure_ascii=False)
                    if response_json is not None
                    else ""
                )
            )
            needle = "" if expected is None else str(expected)
            if not needle:
                passed = False
                error = "body_contains requires a non-empty expected substring"
            else:
                actual = effective_text[:500]
                passed = needle in effective_text
                if not passed:
                    error = f"Response body does not contain {needle!r}"

        elif assertion_type == "jsonpath_ne":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                actual = value
                passed = not _json_values_equal(actual, expected)
                if not passed:
                    error = (
                        f"JSONPath '{target}' expected not equal to {expected!r}, got {actual!r}"
                    )

        elif assertion_type in {"jsonpath_all_eq", "jsonpath_any_eq"}:
            if response_json is None:
                error = "Response body is not valid JSON"
            elif not target:
                error = "Assertion target JSONPath is empty"
            else:
                try:
                    expr = parse_jsonpath(target)
                    matches = expr.find(response_json)
                except Exception as exc:
                    error = f"Invalid JSONPath '{target}': {exc}"
                else:
                    values = [m.value for m in matches]
                    actual = values
                    if not values:
                        passed = False
                        error = f"JSONPath '{target}' matched no elements"
                    elif assertion_type == "jsonpath_all_eq":
                        passed = all(_json_values_equal(v, expected) for v in values)
                        if not passed:
                            error = (
                                f"JSONPath '{target}' expected all elements == {expected!r}, "
                                f"got {values!r}"
                            )
                    else:
                        passed = any(_json_values_equal(v, expected) for v in values)
                        if not passed:
                            error = (
                                f"JSONPath '{target}' expected at least one element == "
                                f"{expected!r}, got {values!r}"
                            )

        elif assertion_type in {"jsonpath_len_eq", "jsonpath_len_gte", "jsonpath_len_lte"}:
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            elif not isinstance(value, (list, dict, str)):
                actual = type(value).__name__
                passed = False
                error = (
                    f"JSONPath '{target}' value of type {type(value).__name__} "
                    "has no length"
                )
            else:
                length_val = len(value)
                actual = length_val
                expected_num = _as_finite_number(expected)
                if expected_num is None or not expected_num.is_integer():
                    passed = False
                    error = f"Invalid integer length threshold {expected!r} for {assertion_type}"
                else:
                    exp_int = int(expected_num)
                    if assertion_type == "jsonpath_len_eq":
                        passed = length_val == exp_int
                        op_txt = "equal to"
                    elif assertion_type == "jsonpath_len_gte":
                        passed = length_val >= exp_int
                        op_txt = "at least"
                    else:
                        passed = length_val <= exp_int
                        op_txt = "at most"
                    if not passed:
                        error = (
                            f"JSONPath '{target}' length {length_val} was not "
                            f"{op_txt} {exp_int}"
                        )

        elif assertion_type == "jsonpath_regex":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                pattern = "" if expected is None else str(expected)
                actual = value
                if not pattern:
                    passed = False
                    error = "jsonpath_regex requires a non-empty regex pattern"
                elif len(pattern) > _MAX_REGEX_EXPRESSION_LEN:
                    passed = False
                    error = (
                        f"Regex pattern exceeds max length ({_MAX_REGEX_EXPRESSION_LEN})"
                    )
                elif _is_unsafe_regex_pattern(pattern):
                    passed = False
                    error = "Rejected regex with unsafe nested quantifiers"
                elif not isinstance(value, str):
                    passed = False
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
                        passed = False
                        error = f"Invalid regex '{pattern}': {exc}"

        elif assertion_type == "jsonpath_type":
            matched, value, lookup_err = _evaluate_jsonpath_target(response_json, target)
            if not matched:
                error = lookup_err
            else:
                expected_type = str(expected or "").strip().lower()
                if value is None:
                    actual_type = "null"
                elif isinstance(value, bool):
                    actual_type = "boolean"
                elif isinstance(value, int):
                    actual_type = "integer"
                elif isinstance(value, float):
                    actual_type = "number"
                elif isinstance(value, str):
                    actual_type = "string"
                elif isinstance(value, list):
                    actual_type = "array"
                elif isinstance(value, dict):
                    actual_type = "object"
                else:
                    actual_type = type(value).__name__
                actual = actual_type
                allowed_types = {
                    "string",
                    "integer",
                    "number",
                    "boolean",
                    "array",
                    "object",
                    "null",
                    "not_null",
                }
                if expected_type not in allowed_types:
                    passed = False
                    error = f"Unsupported jsonpath_type expected value: {expected!r}"
                elif expected_type == "not_null":
                    passed = value is not None
                elif expected_type == "number":
                    passed = actual_type in {"integer", "number"}
                else:
                    passed = actual_type == expected_type
                if not passed and error is None:
                    error = (
                        f"JSONPath '{target}' expected type '{expected_type}', "
                        f"got '{actual_type}'"
                    )

        elif assertion_type == "binary_sha256_eq":
            expected_hex = str(expected or "").strip().lower()
            actual_hex = (
                response_sha256.lower()
                if response_sha256 is not None
                else (
                    hashlib.sha256(response_text.encode("utf-8")).hexdigest()
                    if response_text is not None
                    else ""
                )
            )
            actual = actual_hex
            if not expected_hex:
                passed = False
                error = "binary_sha256_eq requires an expected SHA-256 hex digest"
            else:
                passed = actual_hex == expected_hex
                if not passed:
                    error = f"Binary SHA-256 expected {expected_hex!r}, got {actual_hex!r}"

        elif assertion_type == "binary_size_gte":
            effective_size = (
                response_byte_length
                if response_byte_length is not None
                else (len(response_text.encode("utf-8")) if response_text is not None else 0)
            )
            actual = effective_size
            expected_num = _as_finite_number(expected)
            if expected_num is None or expected_num < 0:
                passed = False
                error = f"Invalid binary_size_gte threshold: {expected!r}"
            else:
                passed = float(effective_size) >= expected_num
                if not passed:
                    error = (
                        f"Response byte size {effective_size} was less than {expected!r}"
                    )

        elif assertion_type == "repeat_statuses_eq":
            statuses = list(repeat_statuses or [])
            actual = statuses
            if len(statuses) < 2:
                passed = False
                error = "repeat_statuses_eq requires repeat >= 2 execution"
            elif not isinstance(expected, list) or len(expected) != len(statuses):
                passed = False
                error = (
                    f"repeat_statuses_eq expected sequence length {len(statuses)}, "
                    f"got {expected!r}"
                )
            else:
                mismatch_idx: int | None = None
                for idx, (got_code, exp_item) in enumerate(zip(statuses, expected, strict=True)):
                    if isinstance(exp_item, list):
                        try:
                            allowed = [
                                int(c)
                                for c in exp_item
                                if not isinstance(c, bool) and isinstance(c, (int, float, str))
                            ]
                            ok = got_code in allowed
                        except (TypeError, ValueError):
                            ok = False
                    elif not isinstance(exp_item, bool) and isinstance(
                        exp_item, (int, float, str)
                    ):
                        try:
                            ok = got_code == int(exp_item)
                        except (TypeError, ValueError):
                            ok = False
                    else:
                        ok = False
                    if not ok:
                        mismatch_idx = idx
                        break
                passed = mismatch_idx is None
                if not passed and mismatch_idx is not None:
                    error = (
                        f"Repeat attempt #{mismatch_idx + 1} expected status "
                        f"{expected[mismatch_idx]!r}, got {statuses[mismatch_idx]}"
                    )

        elif assertion_type == "repeat_consistent_jsonpath":
            statuses = list(repeat_statuses or [])
            resp_jsons = list(repeat_responses_json or [])
            if len(statuses) < 2 or len(resp_jsons) < 2:
                passed = False
                error = "repeat_consistent_jsonpath requires repeat >= 2 execution"
            elif not target.strip():
                passed = False
                error = "Assertion target JSONPath is empty"
            else:
                ok_indices = [i for i, code in enumerate(statuses) if 200 <= code < 300]
                if not ok_indices:
                    actual = statuses
                    passed = False
                    error = (
                        "repeat_consistent_jsonpath found no 2xx responses across repeat: "
                        f"{statuses!r}"
                    )
                else:
                    extracted_vals: list[Any] = []
                    extract_err: str | None = None
                    for idx in ok_indices:
                        rj = resp_jsons[idx] if idx < len(resp_jsons) else None
                        matched, val, lookup_err = _evaluate_jsonpath_target(rj, target)
                        if not matched:
                            extract_err = f"Repeat #{idx + 1}: {lookup_err}"
                            break
                        extracted_vals.append(val)
                    actual = extracted_vals
                    if extract_err is not None:
                        passed = False
                        error = extract_err
                    elif len(ok_indices) >= 2:
                        first_val = extracted_vals[0]
                        all_equal = all(
                            _json_values_equal(first_val, item) for item in extracted_vals[1:]
                        )
                        passed = all_equal
                        if not passed:
                            error = (
                                f"Repeat responses for '{target}' were inconsistent: "
                                f"{extracted_vals!r}"
                            )
                    else:
                        # Single 2xx (typically attempt #1) + subsequent conflict rejections
                        non_ok_statuses = [
                            code for i, code in enumerate(statuses) if i not in ok_indices
                        ]
                        strict_mode = str(expected or "").strip().lower() == "strict"
                        if strict_mode:
                            passed = False
                            error = (
                                f"Strict repeat consistency expected all 2xx, got {statuses!r}"
                            )
                        elif ok_indices[0] == 0 and all(
                            c in {400, 409, 422} for c in non_ok_statuses
                        ):
                            passed = True
                        else:
                            passed = False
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
