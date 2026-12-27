"""模板占位符定位、ReDoS 检测、渲染与 RequestSpec 展开。"""

from __future__ import annotations

import re
from typing import Any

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
_MAX_PLACEHOLDER_NESTING_DEPTH = 6
_MAX_TEMPLATE_PASSES = 8
_MAX_VALUE_RECURSION_DEPTH = 16


def _measure_placeholder_nesting_depth(text: str) -> int:
    """线性扫描统计模板字符串中 {{...}} 占位符的最大嵌套层数，拦截恶意深层嵌套 DoS。"""
    depth = 0
    max_depth = 0
    quote_char: str | None = None
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote_char is not None:
            if ch == "\\":
                escaped = True
            elif ch == quote_char:
                quote_char = None
            i += 1
            continue
        if ch in {"'", '"'}:
            # 仅在已进入占位符内部且未直接以 {{ 开头时追踪引号，避免英文撇号干扰外层
            if depth > 0:
                quote_char = ch
            i += 1
            continue
        if ch == "{" and i + 1 < n and text[i + 1] == "{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
            i += 2
            continue
        if ch == "}" and i + 1 < n and text[i + 1] == "}":
            if depth > 0:
                depth -= 1
            i += 2
            continue
        i += 1
    return max_depth

def _quantifier_bounds(pattern: str, idx: int) -> tuple[int, bool, int, int | None] | None:
    """若 idx 处是正则量词，返回 (消费字符数, 无界标志, 最小重复, 最大重复 None 表示无界)。"""
    if idx >= len(pattern):
        return None
    ch = pattern[idx]
    if ch == "+":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 1, None
    if ch == "*":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 0, None
    if ch == "?":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, False, 0, 1
    if ch == "{":
        close = pattern.find("}", idx + 1)
        if close != -1:
            body = pattern[idx + 1 : close]
            if body and all(c.isdigit() or c == "," for c in body):
                is_unbounded = False
                min_repeat = 0
                max_repeat: int | None = 1
                if "," in body:
                    min_part, max_part = body.split(",", 1)
                    if min_part.isdigit():
                        min_repeat = int(min_part)
                    if min_part.isdigit() and max_part == "":
                        is_unbounded = True
                        max_repeat = None
                    elif max_part.isdigit():
                        max_repeat = int(max_part)
                elif body.isdigit():
                    min_repeat = int(body)
                    max_repeat = int(body)
                extra = 1 if close + 1 < len(pattern) and pattern[close + 1] in {"?", "+"} else 0
                return (close - idx + 1) + extra, is_unbounded, min_repeat, max_repeat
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
                    q_len, unbounded, min_repeat, max_repeat = q
                    if stack:
                        if unbounded:
                            stack[-1]["has_unbounded"] = True
                        stack[-1]["has_quantifier"] = True
                        if unbounded or max_repeat is None or min_repeat != max_repeat:
                            stack[-1]["has_variable_quantifier"] = True
                        if max_repeat is None or max_repeat >= 2:
                            stack[-1]["has_multi_quantifier"] = True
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
                    if q is not None and (q[1] or (q[3] is not None and q[3] >= 2)):
                        return True
                    if stack:
                        stack[-1]["has_backref"] = True
                    i = close + 1 + (q[0] if q is not None else 0)
                    continue
            stack.append(
                {
                    "has_quantifier": False,
                    "has_variable_quantifier": False,
                    "has_multi_quantifier": False,
                    "has_unbounded": False,
                    "has_alt": False,
                    "has_backref": False,
                    "nested_repeat_product": 1,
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
                min_repeat = q[2] if q is not None else 1
                max_repeat = q[3] if q is not None else 1
                is_group_variable = is_unbounded or (min_repeat != max_repeat)
                is_multi_bounded = q is not None and not is_unbounded and (
                    max_repeat is None or max_repeat >= 2
                )
                group_product = (
                    frame["nested_repeat_product"] * max_repeat
                    if (is_multi_bounded and max_repeat is not None)
                    else frame["nested_repeat_product"]
                )
                # 拦截无界嵌套量词、可选/有界放大（(a?){25}/(a+){1,25}）及多层有界堆叠
                if is_unbounded and (
                    frame["has_unbounded"]
                    or frame["has_quantifier"]
                    or frame["has_alt"]
                    or frame["has_backref"]
                ):
                    return True
                if is_multi_bounded and (
                    frame["has_unbounded"]
                    or frame["has_backref"]
                    or (
                        max_repeat is not None
                        and max_repeat >= 5
                        and (
                            frame["has_variable_quantifier"]
                            or frame["has_multi_quantifier"]
                            or frame["has_alt"]
                        )
                    )
                    or (frame["nested_repeat_product"] >= 2 and group_product >= 8)
                ):
                    return True
                if stack:
                    stack[-1]["has_unbounded"] = (
                        stack[-1]["has_unbounded"] or frame["has_unbounded"] or is_unbounded
                    )
                    stack[-1]["has_quantifier"] = (
                        stack[-1]["has_quantifier"] or frame["has_quantifier"] or (q is not None)
                    )
                    stack[-1]["has_variable_quantifier"] = (
                        stack[-1]["has_variable_quantifier"]
                        or frame["has_variable_quantifier"]
                        or is_group_variable
                    )
                    stack[-1]["has_multi_quantifier"] = (
                        stack[-1]["has_multi_quantifier"]
                        or frame["has_multi_quantifier"]
                        or is_unbounded
                        or is_multi_bounded
                    )
                    stack[-1]["has_alt"] = stack[-1]["has_alt"] or frame["has_alt"]
                    stack[-1]["has_backref"] = stack[-1]["has_backref"] or frame["has_backref"]
                    if is_multi_bounded and (
                        frame["has_variable_quantifier"]
                        or frame["has_multi_quantifier"]
                        or frame["has_alt"]
                        or frame["nested_repeat_product"] >= 2
                        or is_group_variable
                    ):
                        stack[-1]["nested_repeat_product"] = max(
                            stack[-1]["nested_repeat_product"], group_product
                        )
                    else:
                        stack[-1]["nested_repeat_product"] = max(
                            stack[-1]["nested_repeat_product"], frame["nested_repeat_product"]
                        )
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
                q_len, unbounded, min_repeat, max_repeat = q
                if is_backref and (unbounded or (max_repeat is not None and max_repeat >= 2)):
                    return True
                if stack:
                    if unbounded:
                        stack[-1]["has_unbounded"] = True
                    stack[-1]["has_quantifier"] = True
                    if unbounded or max_repeat is None or min_repeat != max_repeat:
                        stack[-1]["has_variable_quantifier"] = True
                    if max_repeat is None or max_repeat >= 2:
                        stack[-1]["has_multi_quantifier"] = True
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
            q_len, unbounded, min_repeat, max_repeat = q
            if stack:
                if unbounded:
                    stack[-1]["has_unbounded"] = True
                stack[-1]["has_quantifier"] = True
                if unbounded or max_repeat is None or min_repeat != max_repeat:
                    stack[-1]["has_variable_quantifier"] = True
                if max_repeat is None or max_repeat >= 2:
                    stack[-1]["has_multi_quantifier"] = True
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
    """定位最左侧最内层 {{...}}（追踪引号与嵌套 {} 深度，避免参数内 JSON 结尾 '}}' 提前截断）。"""
    length = len(text)
    search_pos = 0
    while search_pos < length:
        open_idx = text.find("{{", search_pos)
        if open_idx == -1:
            return None
        i = open_idx + 2
        brace_depth = 0
        quote_char: str | None = None
        escaped = False
        restarted = False
        while i < length:
            ch = text[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if quote_char is not None:
                if ch == "\\":
                    escaped = True
                elif ch == quote_char:
                    quote_char = None
                i += 1
                continue
            if ch in {"'", '"'}:
                quote_char = ch
                i += 1
                continue
            if ch == "{" and i + 1 < length and text[i + 1] == "{" and brace_depth == 0:
                # 发现更内层占位符 '{{'，从该处重新定位
                search_pos = i
                restarted = True
                break
            if ch == "{":
                brace_depth += 1
                i += 1
                continue
            if ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    i += 1
                    continue
                if i + 1 < length and text[i + 1] == "}":
                    return open_idx, i + 2, text[open_idx + 2 : i].strip()
            i += 1
        if not restarted:
            return None
    return None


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

    if "{{" in text and _measure_placeholder_nesting_depth(text) > _MAX_PLACEHOLDER_NESTING_DEPTH:
        if render_errors is not None:
            render_errors.append(
                f"Template nesting depth exceeds maximum limit ({_MAX_PLACEHOLDER_NESTING_DEPTH})"
            )
        return "{{<nesting_limit_exceeded>}}"

    # Exact single non-nested placeholder preserves native Python type (int/list/dict/bool)
    if text.startswith("{{") and text.endswith("}}") and text.count("{{") == 1:
        token = text[2:-2].strip()
        ok, resolved = _resolve_token(token, merged_vars, render_errors=render_errors)
        if ok:
            if isinstance(resolved, (str, list, dict)):
                if depth >= _MAX_TEMPLATE_PASSES:
                    if (
                        isinstance(resolved, str)
                        and _find_innermost_placeholder(resolved) is not None
                    ):
                        if render_errors is not None:
                            render_errors.append(
                                "Template expansion exceeded max nesting passes "
                                f"({_MAX_TEMPLATE_PASSES})"
                            )
                        return "{{<nesting_limit_exceeded>}}"
                    return resolved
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
    completed_within_limit = False
    for _pass in range(_MAX_TEMPLATE_PASSES):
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
                stripped_tok = token.strip()
                if stripped_tok.startswith("$"):
                    # 动态函数失败时严禁保留已展开内层变量的原文（可能含 secret_vars 明文）
                    fn_head = stripped_tok.split("(", 1)[0].strip()
                    safe_fn = fn_head if re.fullmatch(r"\$[a-zA-Z0-9_]{1,64}", fn_head) else "$fn"
                    rep = f"{{{{<fn_error:{safe_fn}>}}}}"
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
            completed_within_limit = True
            break
        if not changed:
            completed_within_limit = True
            break
    if not completed_within_limit and _find_innermost_placeholder(rendered) is not None:
        if render_errors is not None:
            render_errors.append(
                f"Template expansion exceeded max nesting passes ({_MAX_TEMPLATE_PASSES})"
            )
        rendered = "{{<nesting_limit_exceeded>}}"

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
    container_depth: int = 0,
    render_errors: list[str] | None = None,
) -> Any:
    if container_depth > _MAX_VALUE_RECURSION_DEPTH:
        if render_errors is not None:
            render_errors.append(
                f"Template container depth exceeds maximum limit ({_MAX_VALUE_RECURSION_DEPTH})"
            )
        return value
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
                container_depth=container_depth + 1,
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
                container_depth=container_depth + 1,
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

    raw_graphql = request.get("graphql")
    rendered_graphql: dict[str, Any] | None = None
    if isinstance(raw_graphql, dict):
        gql_query = str(
            render_template(
                str(raw_graphql.get("query") or ""),
                context_vars=context_vars,
                global_vars=global_vars,
                render_errors=render_errors,
            )
        )
        raw_gql_vars = raw_graphql.get("variables")
        rendered_gql_vars = (
            render_template(
                raw_gql_vars,
                context_vars=context_vars,
                global_vars=global_vars,
                render_errors=render_errors,
            )
            if isinstance(raw_gql_vars, dict)
            else {}
        )
        rendered_graphql = {
            "query": gql_query,
            "variables": dict(rendered_gql_vars) if isinstance(rendered_gql_vars, dict) else {},
        }
        raw_op = raw_graphql.get("operation_name")
        if raw_op is not None:
            rendered_op = str(
                render_template(
                    str(raw_op),
                    context_vars=context_vars,
                    global_vars=global_vars,
                    render_errors=render_errors,
                )
            ).strip()
            if rendered_op:
                rendered_graphql["operation_name"] = rendered_op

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
    if rendered_graphql is not None:
        result["graphql"] = rendered_graphql
    if timeout_ms is not None:
        result["timeout_ms"] = timeout_ms
    raw_stream_mode = request.get("stream_mode")
    if isinstance(raw_stream_mode, str) and raw_stream_mode.strip().lower() == "sse":
        result["stream_mode"] = "sse"
    raw_max_events = request.get("max_events")
    if isinstance(raw_max_events, int) and not isinstance(raw_max_events, bool):
        result["max_events"] = max(1, min(500, raw_max_events))
    raw_stream_timeout = request.get("stream_timeout_ms")
    if isinstance(raw_stream_timeout, (int, float)) and not isinstance(raw_stream_timeout, bool):
        result["stream_timeout_ms"] = max(200, min(300_000, int(raw_stream_timeout)))
    raw_stop_on_data = request.get("stop_on_data")
    if raw_stop_on_data is not None:
        rendered_stop = render_template(
            str(raw_stop_on_data),
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        cleaned_stop = str(rendered_stop).strip()
        if cleaned_stop:
            result["stop_on_data"] = cleaned_stop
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
