"""多来源响应变量提取引擎（JSONPath/Header/Cookie/Regex/Text/Binary）。"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import unquote

from jsonpath_ng.ext import parse as parse_jsonpath

from api_pilot.engine.extraction.templates import (
    _MAX_REGEX_EXPRESSION_LEN,
    _MAX_REGEX_INPUT_CHARS,
    _is_unsafe_regex_pattern,
)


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
    sse_concat_text: str | None = None,
    extraction_errors: list[str] | None = None,
    sensitive_values: list[str] | None = None,
    ws_concat_text: str | None = None,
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
            expr_low = expression.lower()
            if expr_low == "sse_concat":
                if sse_concat_text is not None:
                    found = True
                    value = sse_concat_text
                else:
                    err_detail = f"Extract '{var_name}': sse_concat requires stream_mode='sse'"
            elif expr_low == "ws_concat":
                if ws_concat_text is not None:
                    found = True
                    value = ws_concat_text
                else:
                    err_detail = f"Extract '{var_name}': ws_concat requires websocket request"
            else:
                found = True
                value = body_text.strip() if expr_low == "strip" else body_text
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
