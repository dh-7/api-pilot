"""防代码注入的独立 pytest + httpx 测试代码包导出器（ZIP）。"""

from __future__ import annotations

import ast
import io
import json
import re
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.sec.redact import _SENSITIVE_HEADER_NAMES, mask_webhook_url
from api_pilot.models import Environment, ProjectDataFile, TestCase, TestSuite
from api_pilot.services.case_storage import read_project_data_file
from api_pilot.services.portable_yaml import (
    _AUTH_META_KEYS,
    _SECRET_KEY_RE,
    _mask_pre_vars_for_export,
    _mask_sensitive_mapping,
)

_IDENT_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9_]")
_PLACEHOLDER_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_SENSITIVE_HEADER_KEYS = _SENSITIVE_HEADER_NAMES
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)",
    re.IGNORECASE,
)
_RAW_SECRET_HINT_RE = re.compile(
    r"(bearer\s+[A-Za-z0-9._\-]{8,}|sk-[A-Za-z0-9_\-]{8,}|"
    r"(password|passwd|secret|token|api[-_]?key)\s*[:=]\s*['\"]?[^\s&'\",{}]{2,})",
    re.IGNORECASE,
)

_HOOKS_PY = '''"""用户自定义本地扩展钩子（代码逃生舱）。

ApiPilot 平台本身严格保持零 eval/exec 与纯数据驱动安全边界；
导出独立 pytest + httpx 工程后，您可在此文件自由编写私有加密/国密硬件签名/本地造数逻辑，
无需修改 test_suite.py 或 helpers.py。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx


def register_custom_functions() -> dict[str, Callable[..., str]]:
    """注册自定义模板动态函数，供 {{$my_func(arg1, arg2)}} 语法在本地包中调用。

    示例:
        return {
            "my_sign": lambda secret, payload: ...,
        }
    """
    return {}


def before_case(
    case_def: dict[str, Any],
    ctx: dict[str, Any],
    config: dict[str, Any],
) -> None:
    """每条用例执行 pre_vars 与发包前调用，可向 ctx 注入自定义动态变量。"""
    _ = (case_def, ctx, config)


def before_request(
    request_kwargs: dict[str, Any],
    case_def: dict[str, Any],
    ctx: dict[str, Any],
) -> None:
    """最终发送 HTTP 请求前调用，可直接修改 request_kwargs（如加密 body 或追加签名头）。"""
    _ = (request_kwargs, case_def, ctx)


def after_response(
    response: httpx.Response,
    case_def: dict[str, Any],
    ctx: dict[str, Any],
) -> None:
    """收到响应后、执行断言前调用，可用于解密响应或记录审计信息。"""
    _ = (response, case_def, ctx)
'''

_HELPERS_PY = '''"""自包含 HTTP 测试执行辅助库（零平台依赖，自动挂载 hooks.py 扩展钩子）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import re
import string
import time
import uuid
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit

import httpx
from jsonpath_ng.ext import parse as jsonpath_parse

try:
    import hooks as _user_hooks
except ImportError:
    _user_hooks = None  # type: ignore[assignment]

_FUNC_RE = re.compile(r"^\\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\\((.*)\\))?$", re.DOTALL)
_MAX_HELPER_TIMEOUT_SECONDS = 10.0
_MAX_HELPER_RESPONSE_BYTES = 262_144


def _split_func_args(raw: str) -> list[str]:
    text = raw.strip()
    if not text:
        return []
    out: list[str] = []
    buf: list[str] = []
    quote_char: str | None = None
    escaped = False
    brace_depth = 0
    bracket_depth = 0
    for ch in text:
        nested = brace_depth > 0 or bracket_depth > 0
        if escaped:
            if nested:
                buf.append("\\\\")
                buf.append(ch)
            elif ch == "n":
                buf.append("\\n")
            elif ch == "r":
                buf.append("\\r")
            elif ch == "t":
                buf.append("\\t")
            else:
                buf.append(ch)
            escaped = False
            continue
        if ch == "\\\\" and quote_char is not None:
            escaped = True
            continue
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
                if nested:
                    buf.append(ch)
            else:
                buf.append(ch)
            continue
        if ch in {"'", '"'}:
            quote_char = ch
            if nested:
                buf.append(ch)
            continue
        if ch == "{":
            brace_depth += 1
            buf.append(ch)
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
            buf.append(ch)
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            buf.append(ch)
            continue
        if ch == "," and not nested:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    out.append("".join(buf).strip())
    return out


def _canonicalize_obj(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            str(k): _canonicalize_obj(v)
            for k, v in sorted(val.items(), key=lambda i: str(i[0]))
        }
    if isinstance(val, list):
        return [_canonicalize_obj(item) for item in val]
    return val


def _eval_func(token: str) -> str:
    m = _FUNC_RE.match(token.strip())
    if not m:
        raise ValueError(f"Unsupported function syntax: {token}")
    name = m.group(1)
    raw = (m.group(2) or "").strip()
    if name == "canonical_json":
        obj = _canonicalize_obj(json.loads(raw))
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if name == "canonical_query":
        pairs: list[tuple[str, str]] = []
        if raw.startswith("{"):
            for k, v in json.loads(raw).items():
                if v is not None:
                    pairs.append((str(k), str(v)))
        else:
            for tok in _split_func_args(raw):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k.strip():
                        pairs.append((k.strip(), v.strip().strip("'\\"")))
        pairs.sort(key=lambda item: item[0])
        return "&".join(f"{k}={v}" for k, v in pairs)

    args = _split_func_args(raw) if raw else []
    if _user_hooks is not None and hasattr(_user_hooks, "register_custom_functions"):
        custom_map = _user_hooks.register_custom_functions() or {}
        if name in custom_map and callable(custom_map[name]):
            return str(custom_map[name](*args))

    if name == "timestamp":
        return str(int(time.time()))
    if name == "timestamp_ms":
        return str(int(time.time() * 1000))
    if name == "uuid":
        return str(uuid.uuid4())
    if name == "random_str":
        length = int(args[0]) if args else 10
        return "".join(random.choices(string.ascii_letters + string.digits, k=max(1, length)))
    if name == "random_int":
        lo = int(args[0]) if len(args) >= 1 else 1
        hi = int(args[1]) if len(args) >= 2 else 1000
        return str(random.randint(lo, hi))
    if name == "random_email":
        return f"qa_{uuid.uuid4().hex[:8]}@example.com"
    if name == "random_phone":
        return "138" + "".join(random.choices(string.digits, k=8))
    if name == "md5" and len(args) == 1:
        return hashlib.md5(args[0].encode("utf-8")).hexdigest()
    if name == "sha256" and len(args) == 1:
        return hashlib.sha256(args[0].encode("utf-8")).hexdigest()
    if name == "hmac_sha1" and len(args) == 2:
        return hmac.new(args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha1).hexdigest()
    if name == "hmac_sha256" and len(args) == 2:
        return hmac.new(
            args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha256
        ).hexdigest()
    if name == "hmac_sha512" and len(args) == 2:
        return hmac.new(
            args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha512
        ).hexdigest()
    if name == "url_encode" and len(args) == 1:
        return quote(args[0], safe="")
    if name == "url_decode" and len(args) == 1:
        return unquote(args[0])
    if name == "base64_encode" and len(args) == 1:
        return base64.b64encode(args[0].encode("utf-8")).decode("ascii")
    if name == "base64_decode" and len(args) == 1:
        return base64.b64decode(args[0].encode("ascii")).decode("utf-8")
    if name == "lower" and len(args) == 1:
        return args[0].lower()
    if name == "upper" and len(args) == 1:
        return args[0].upper()
    if name == "hex_to_base64" and len(args) == 1:
        return base64.b64encode(bytes.fromhex("".join(args[0].split()))).decode("ascii")
    if name == "join" and len(args) >= 2:
        return args[0].join(args[1:])
    if name == "substr" and len(args) in {2, 3}:
        start = int(args[1])
        end = int(args[2]) if len(args) == 3 and args[2] != "" else None
        return args[0][start:end]
    if name == "json_get" and len(args) in {2, 3}:
        loaded = json.loads(args[0])
        expr = args[1] if args[1].startswith("$") else f"$.{args[1]}"
        vals = _jsonpath_values(loaded, expr)
        if not vals:
            if len(args) == 3:
                return args[2]
            raise ValueError(f"$json_get path not found: {args[1]}")
        v = vals[0]
        if v is None:
            return ""
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float, str)):
            return str(v)
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    raise ValueError(
        f"Function ${name} requires ApiPilot extended runtime or hooks.register_custom_functions()"
    )


def _find_innermost_placeholder(text: str) -> tuple[int, int, str] | None:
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
                if ch == "\\\\":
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


def _resolve_var(token: str, ctx: dict[str, Any]) -> tuple[bool, Any]:
    if token.startswith("$"):
        return True, _eval_func(token)
    if token in ctx:
        return True, ctx[token]
    if "." in token:
        curr: Any = ctx
        for part in token.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def render(value: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
        ok, resolved = _resolve_var(stripped[2:-2].strip(), ctx)
        return resolved if ok else value

    rendered = value
    for _ in range(8):
        changed = False
        search_from = 0
        out_parts: list[str] = []
        while True:
            span = _find_innermost_placeholder(rendered[search_from:])
            if span is None:
                out_parts.append(rendered[search_from:])
                break
            rel_s, rel_e, tok = span
            abs_s = search_from + rel_s
            abs_e = search_from + rel_e
            out_parts.append(rendered[search_from:abs_s])
            ok, resolved = _resolve_var(tok, ctx)
            if ok:
                out_parts.append(str(resolved))
                changed = True
            else:
                out_parts.append(rendered[abs_s:abs_e])
            search_from = abs_e
        rendered = "".join(out_parts)
        if not changed:
            break
    return rendered


def resolve_url(base_url: str, service_urls: dict[str, str], raw_path: str) -> str:
    if raw_path.startswith(("http://", "https://")):
        return raw_path
    if raw_path.startswith("@") and "/" in raw_path:
        alias, rest = raw_path[1:].split("/", 1)
        if alias in service_urls:
            return f"{service_urls[alias].rstrip('/')}/{rest}"
    return f"{base_url.rstrip('/')}/{raw_path.lstrip('/')}"


def _parse_exists_expected(expected: Any) -> bool:
    if expected is None:
        return True
    if isinstance(expected, bool):
        return expected
    if isinstance(expected, str):
        norm = expected.strip().lower()
        if norm in {"", "true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
        return True
    return bool(expected)


def _jsonpath_values(data: Any, expr: str) -> list[Any]:
    if data is None or not expr:
        return []
    return [m.value for m in jsonpath_parse(expr).find(data)]


def extract_vars(
    rules: list[dict[str, Any]],
    resp: httpx.Response,
    resp_json: Any,
    ctx: dict[str, Any],
    *,
    sse_concat_text: str | None = None,
) -> None:
    for rule in rules or []:
        var_name = rule.get("var_name")
        if not var_name:
            continue
        source = str(rule.get("source") or "json")
        expr = str(rule.get("expression") or rule.get("jsonpath") or "")
        match_mode = str(rule.get("match_mode") or "first")
        found: list[Any] = []
        if source == "json":
            found = _jsonpath_values(resp_json, expr)
        elif source == "header":
            val = resp.headers.get(expr)
            if val is not None:
                found = [val]
        elif source == "cookie":
            val = resp.cookies.get(expr)
            if val is not None:
                found = [val]
        elif source == "regex":
            m = re.search(expr, resp.text)
            if m:
                found = [m.group(1) if m.groups() else m.group(0)]
        elif source == "text":
            if expr.lower() == "sse_concat":
                if sse_concat_text is not None:
                    found = [sse_concat_text]
            else:
                found = [resp.text.strip() if expr.lower() == "strip" else resp.text]
        if not found:
            if "default" in rule and rule["default"] is not None:
                ctx[var_name] = rule["default"]
            elif rule.get("required"):
                raise AssertionError(
                    f"Required extract var {var_name!r} not found ({source}:{expr})"
                )
            continue
        if match_mode == "all":
            ctx[var_name] = found
        elif match_mode == "count":
            ctx[var_name] = len(found)
        elif match_mode == "last":
            ctx[var_name] = found[-1]
        else:
            ctx[var_name] = found[0]


def check_assertions(
    assertions: list[dict[str, Any]],
    resp: httpx.Response,
    resp_json: Any,
    duration_ms: float,
    ctx: dict[str, Any],
    repeat_statuses: list[int] | None = None,
    sse_metrics: dict[str, Any] | None = None,
) -> None:
    for rule in assertions or []:
        a_type = rule.get("type")
        target = str(render(rule.get("target", ""), ctx))
        expected = render(rule.get("expected"), ctx)
        if a_type == "status_code":
            if isinstance(expected, list):
                assert resp.status_code in expected, f"status {resp.status_code} not in {expected}"
            else:
                assert resp.status_code == expected, f"status {resp.status_code} != {expected}"
        elif a_type == "jsonpath_eq":
            vals = _jsonpath_values(resp_json, target)
            assert vals and vals[0] == expected, f"{target}: {vals} != {expected}"
        elif a_type == "jsonpath_ne":
            vals = _jsonpath_values(resp_json, target)
            assert vals and vals[0] != expected, f"{target}: {vals} == {expected}"
        elif a_type == "jsonpath_in":
            vals = _jsonpath_values(resp_json, target)
            assert vals and isinstance(expected, list) and any(
                vals[0] == item and not (isinstance(vals[0], bool) ^ isinstance(item, bool))
                for item in expected
            ), f"{target}: {vals} not in {expected}"
        elif a_type == "jsonpath_exists":
            vals = _jsonpath_values(resp_json, target)
            want_exists = _parse_exists_expected(expected)
            assert bool(vals) == want_exists, (
                f"{target} existence expected {want_exists}, got {bool(vals)}"
            )
        elif a_type == "jsonpath_contains":
            vals = _jsonpath_values(resp_json, target)
            assert vals and str(expected) in str(vals[0]), (
                f"{target}: {vals} does not contain {expected}"
            )
        elif a_type == "response_time_lt":
            assert duration_ms < float(expected), f"duration {duration_ms}ms >= {expected}ms"
        elif a_type == "header_eq":
            actual = resp.headers.get(target)
            assert actual == str(expected), f"header {target}: {actual!r} != {expected!r}"
        elif a_type == "header_exists":
            want_exists = _parse_exists_expected(expected)
            has_hdr = target.lower() in {k.lower() for k in resp.headers}
            assert has_hdr == want_exists, (
                f"header {target} existence expected {want_exists}, got {has_hdr}"
            )
        elif a_type == "header_contains":
            actual = resp.headers.get(target, "")
            assert str(expected) in actual, f"header {target}: {actual!r} lacks {expected!r}"
        elif a_type == "body_contains":
            assert str(expected) in resp.text, f"body lacks {expected!r}"
        elif a_type == "body_not_contains":
            assert str(expected) not in resp.text, f"body unexpectedly contains {expected!r}"
        elif a_type == "jsonpath_len_eq":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) == int(expected), f"{target} len != {expected}"
        elif a_type == "jsonpath_len_gte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) >= int(expected), f"{target} len < {expected}"
        elif a_type == "jsonpath_len_lte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) <= int(expected), f"{target} len > {expected}"
        elif a_type == "jsonpath_gt":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) > float(expected), f"{target} <= {expected}"
        elif a_type == "jsonpath_gte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) >= float(expected), f"{target} < {expected}"
        elif a_type == "jsonpath_lt":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) < float(expected), f"{target} >= {expected}"
        elif a_type == "jsonpath_lte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) <= float(expected), f"{target} > {expected}"
        elif a_type == "repeat_statuses_eq" and repeat_statuses is not None:
            assert repeat_statuses == expected, f"repeat statuses {repeat_statuses} != {expected}"
        elif a_type == "ttfb_lt":
            assert sse_metrics is not None and sse_metrics.get("ttfb_ms") is not None, (
                "ttfb_lt requires stream_mode='sse'"
            )
            assert float(sse_metrics["ttfb_ms"]) < float(expected), (
                f"ttfb {sse_metrics['ttfb_ms']}ms >= {expected}ms"
            )
        elif a_type == "sse_event_count_gte":
            assert sse_metrics is not None, "sse_event_count_gte requires stream_mode='sse'"
            assert int(sse_metrics.get("event_count") or 0) >= int(expected), (
                f"sse event_count {sse_metrics.get('event_count')} < {expected}"
            )
        elif a_type == "sse_any_data_contains":
            assert sse_metrics is not None, "sse_any_data_contains requires stream_mode='sse'"
            needle = str(expected)
            ev_filter = target.strip()
            events = sse_metrics.get("events") or []
            matched = any(
                (not ev_filter or str(e.get("event") or "message") == ev_filter)
                and needle in str(e.get("data") or "")
                for e in events
                if isinstance(e, dict) and not e.get("is_sentinel")
            )
            assert matched, f"no SSE event contained {needle!r} (filter={ev_filter!r})"
        elif a_type == "sse_concat_contains":
            assert sse_metrics is not None, "sse_concat_contains requires stream_mode='sse'"
            concat = str(sse_metrics.get("concat_text") or "")
            assert str(expected) in concat, f"SSE concat text lacks {expected!r}"
        elif a_type == "sse_last_jsonpath_eq":
            assert sse_metrics is not None, "sse_last_jsonpath_eq requires stream_mode='sse'"
            last_js = sse_metrics.get("last_event_json")
            vals = _jsonpath_values(last_js, target)
            assert vals and vals[0] == expected and not (
                isinstance(vals[0], bool) ^ isinstance(expected, bool)
            ), f"SSE last {target}: {vals} != {expected!r}"


def _should_skip(skip_if: dict[str, Any] | None, ctx: dict[str, Any]) -> str | None:
    if not isinstance(skip_if, dict):
        return None
    var_name = skip_if.get("var")
    if not var_name:
        return None
    op = skip_if.get("op", "not_exists")
    val = ctx.get(var_name)
    if op == "exists" and var_name in ctx and val is not None:
        return f"skip_if: {var_name} exists"
    if op == "not_exists" and (var_name not in ctx or val is None):
        return f"skip_if: {var_name} missing"
    if op == "eq" and val == skip_if.get("value"):
        return f"skip_if: {var_name} == {skip_if.get('value')!r}"
    if op == "ne" and val != skip_if.get("value"):
        return f"skip_if: {var_name} != {skip_if.get('value')!r}"
    return None


def acquire_auth_token(
    client: httpx.Client,
    cfg: dict[str, Any] | None,
    base_url: str,
    service_urls: dict[str, str],
    ctx: dict[str, Any],
) -> tuple[str, str] | None:
    if not isinstance(cfg, dict) or not cfg.get("type"):
        return None
    auth_type = cfg["type"]
    inject_header = str(cfg.get("inject_header") or "Authorization")
    prefix = str(cfg.get("token_prefix") or "Bearer").strip()
    export_var = str(cfg.get("export_var") or "access_token")
    if auth_type == "oauth2_client_credentials":
        url = resolve_url(base_url, service_urls, str(render(cfg.get("token_url", ""), ctx)))
        secret = os.environ.get(str(cfg.get("client_secret_key", "")), "")
        form = {
            "grant_type": "client_credentials",
            "client_id": str(render(cfg.get("client_id", ""), ctx)),
            "client_secret": secret,
        }
        if cfg.get("scope"):
            form["scope"] = str(cfg["scope"])
        resp = client.post(url, data=form)
        resp.raise_for_status()
        tok = str(resp.json().get("access_token") or "")
    elif auth_type == "http_login":
        url = resolve_url(base_url, service_urls, str(render(cfg.get("path_or_url", ""), ctx)))
        method = str(cfg.get("method") or "POST").upper()
        headers = render(cfg.get("headers") or {}, ctx)
        kwargs: dict[str, Any] = {"headers": headers}
        if cfg.get("form_body"):
            kwargs["data"] = render(cfg["form_body"], ctx)
        elif cfg.get("json_body") is not None:
            kwargs["json"] = render(cfg["json_body"], ctx)
        resp = client.request(method, url, **kwargs)
        resp.raise_for_status()
        src = str(cfg.get("extract_source") or "json")
        expr = str(cfg.get("extract_expr") or "$.access_token")
        if src == "header":
            tok = resp.headers.get(expr, "")
        elif src == "cookie":
            tok = resp.cookies.get(expr, "")
        else:
            vals = _jsonpath_values(resp.json(), expr)
            tok = str(vals[0]) if vals else ""
    else:
        return None
    if not tok:
        raise RuntimeError(f"Auth handshake returned empty token for {auth_type}")
    ctx[export_var] = tok
    header_val = f"{prefix} {tok}".strip() if prefix else tok
    return inject_header, header_val


def eval_pre_vars(
    client: httpx.Client,
    case_def: dict[str, Any],
    bundle_config: dict[str, Any],
    ctx: dict[str, Any],
) -> None:
    presets = bundle_config.get("pre_var_presets") or {}
    hooks_cfg = bundle_config.get("helper_hooks") or {}
    steps: list[dict[str, Any]] = []
    for pname in sorted(presets.keys()):
        pobj = presets[pname]
        if isinstance(pobj, dict) and pobj.get("auto_apply"):
            for st in pobj.get("steps") or []:
                if isinstance(st, dict):
                    steps.append(st)
    for raw_st in case_def.get("pre_vars") or []:
        if not isinstance(raw_st, dict):
            continue
        inferred = (
            "preset" if "preset" in raw_st else "helper" if "helper" in raw_st else "expr"
        )
        kind = str(raw_st.get("kind") or inferred)
        if kind == "preset":
            pname = str(raw_st.get("preset") or "")
            pobj = presets.get(pname)
            if not isinstance(pobj, dict):
                raise RuntimeError(f"Unknown pre_var preset: {pname}")
            for st in pobj.get("steps") or []:
                if isinstance(st, dict):
                    steps.append(st)
        else:
            steps.append(raw_st)
    if not steps:
        return
    req = case_def.get("request") or {}
    step_ctx = {
        **ctx,
        "_req_method": str(req.get("method") or "GET").upper(),
        "_req_path": str(req.get("path") or "/"),
    }
    for st in steps:
        kind = str(st.get("kind") or ("helper" if "helper" in st else "expr"))
        if kind == "expr":
            name = str(st.get("name") or "").strip()
            val = render(st.get("expr", ""), step_ctx)
            ctx[name] = val
            step_ctx[name] = val
        elif kind == "helper":
            hname = str(st.get("helper") or "").strip()
            hcfg = hooks_cfg.get(hname)
            if not isinstance(hcfg, dict):
                raise RuntimeError(f"Unknown helper_hook: {hname}")
            base_hurl = str(hcfg.get("url") or "")
            rel = str(st.get("path") or "").strip()
            if rel:
                if rel.startswith("/"):
                    parts = urlsplit(base_hurl)
                    hurl = f"{parts.scheme}://{parts.netloc}{rel}"
                else:
                    hurl = urljoin(base_hurl if base_hurl.endswith("/") else f"{base_hurl}/", rel)
            else:
                hurl = base_hurl
            method = str(hcfg.get("method") or "POST").upper()
            timeout_s = min(_MAX_HELPER_TIMEOUT_SECONDS, float(hcfg.get("timeout_seconds") or 5.0))
            hdrs = render(hcfg.get("headers") or {}, step_ctx)
            sec_hdrs = render(hcfg.get("secret_headers") or {}, step_ctx)
            hdr_items = hdrs.items() if isinstance(hdrs, dict) else []
            sec_items = sec_hdrs.items() if isinstance(sec_hdrs, dict) else []
            merged_hdrs = {
                **{str(k): str(v) for k, v in hdr_items},
                **{str(k): str(v) for k, v in sec_items},
            }
            req_kw: dict[str, Any] = {
                "headers": merged_hdrs or None,
                "params": render(st.get("query") or {}, step_ctx) or None,
                "timeout": timeout_s,
            }
            if method == "POST" and st.get("json_body") is not None:
                req_kw["json"] = render(st["json_body"], step_ctx)
            h_resp = client.request(method, hurl, **req_kw)
            if len(h_resp.content) > _MAX_HELPER_RESPONSE_BYTES:
                raise RuntimeError(f"Helper hook '{hname}' response exceeded 256 KiB limit")
            h_resp.raise_for_status()
            try:
                h_json = h_resp.json()
            except ValueError:
                h_json = None
            extract_vars(st.get("extract") or [], h_resp, h_json, ctx)
            step_ctx.update(ctx)


def run_case(
    client: httpx.Client,
    case_def: dict[str, Any],
    *,
    base_url: str,
    service_urls: dict[str, str],
    default_headers: dict[str, str],
    ctx: dict[str, Any],
    auth_header: tuple[str, str] | None = None,
    bundle_config: dict[str, Any] | None = None,
) -> None:
    skip_reason = _should_skip(case_def.get("skip_if"), ctx)
    if skip_reason:
        import pytest

        pytest.skip(skip_reason)

    for_each = case_def.get("for_each")
    if isinstance(for_each, dict) and for_each.get("items_var"):
        items = ctx.get(str(for_each["items_var"])) or []
        item_var = str(for_each.get("item_var") or for_each.get("item_alias") or "item")
        for entry in items:
            local_ctx = {**ctx, item_var: entry}
            sub = {k: v for k, v in case_def.items() if k != "for_each"}
            run_case(
                client,
                sub,
                base_url=base_url,
                service_urls=service_urls,
                default_headers=default_headers,
                ctx=local_ctx,
                auth_header=auth_header,
                bundle_config=bundle_config,
            )
            ctx.update({k: v for k, v in local_ctx.items() if k != item_var})
        return

    active_cfg = bundle_config or {}
    if _user_hooks is not None and hasattr(_user_hooks, "before_case"):
        _user_hooks.before_case(case_def, ctx, active_cfg)
    eval_pre_vars(client, case_def, active_cfg, ctx)

    req = case_def.get("request") or {}
    method = str(req.get("method") or "GET").upper()
    path = str(render(req.get("path") or "/", ctx))
    url = resolve_url(base_url, service_urls, path)
    rendered_headers = render(req.get("headers") or {}, ctx)
    headers = {**default_headers, **{k: str(v) for k, v in rendered_headers.items()}}
    if auth_header is not None and not any(k.lower() == auth_header[0].lower() for k in headers):
        headers[auth_header[0]] = auth_header[1]
    query = render(req.get("query") or {}, ctx)
    cookies = render(req.get("cookies") or {}, ctx)
    timeout_s = float(req["timeout_ms"]) / 1000.0 if req.get("timeout_ms") else 30.0
    repeat_n = max(1, int(req.get("repeat") or 1))
    retry_cfg = req.get("retry") or {}
    max_retries = max(0, int(retry_cfg.get("max_retries") or 0))
    poll_cfg = req.get("poll_until")

    is_sse = str(req.get("stream_mode") or "").strip().lower() == "sse"
    if is_sse and not any(k.lower() == "accept" for k in headers):
        headers["Accept"] = "text/event-stream"

    def _send_sse_once() -> tuple[httpx.Response, dict[str, Any], float]:
        max_events = max(1, min(500, int(req.get("max_events") or 100)))
        stream_to_s = (
            float(req["stream_timeout_ms"]) / 1000.0
            if req.get("stream_timeout_ms")
            else timeout_s
        )
        stop_raw = render(req.get("stop_on_data"), ctx) if req.get("stop_on_data") else None
        sentinel = str(stop_raw).strip() if stop_raw else None
        kwargs: dict[str, Any] = {
            "headers": dict(headers),
            "params": query or None,
            "cookies": cookies or None,
            "timeout": httpx.Timeout(
                connect=min(10.0, stream_to_s),
                read=stream_to_s,
                write=min(10.0, stream_to_s),
                pool=min(10.0, stream_to_s),
            ),
        }
        if req.get("raw_body") is not None:
            kwargs["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            kwargs["data"] = render(req["form_body"], ctx)
        elif isinstance(req.get("graphql"), dict):
            gql = render(req["graphql"], ctx)
            gql_payload: dict[str, Any] = {
                "query": str(gql.get("query") or ""),
                "variables": dict(gql.get("variables") or {}),
            }
            if gql.get("operation_name"):
                gql_payload["operationName"] = str(gql["operation_name"])
            kwargs["json"] = gql_payload
        elif req.get("json_body") is not None:
            kwargs["json"] = render(req["json_body"], ctx)
        if _user_hooks is not None and hasattr(_user_hooks, "before_request"):
            _user_hooks.before_request(kwargs, case_def, ctx)
        t0 = time.perf_counter()
        deadline = time.monotonic() + stream_to_s
        events: list[dict[str, Any]] = []
        concat_parts: list[str] = []
        raw_lines: list[str] = []
        last_json: Any = None
        ttfb_ms: float | None = None
        ev_type = "message"
        data_lines: list[str] = []
        ev_id: str | None = None

        def _flush_frame() -> bool:
            nonlocal ev_type, data_lines, last_json
            if not data_lines:
                ev_type = "message"
                return False
            data_str = "\\n".join(data_lines)
            data_lines = []
            cur_ev = ev_type or "message"
            ev_type = "message"
            if sentinel is not None and data_str.strip() == sentinel:
                events.append({"event": cur_ev, "id": ev_id, "data": data_str, "is_sentinel": True})
                return True
            parsed = None
            if data_str.strip().startswith(("{", "[")):
                try:
                    parsed = json.loads(data_str)
                    last_json = parsed
                except ValueError:
                    parsed = None
            concat_parts.append(data_str)
            events.append(
                {
                    "event": cur_ev,
                    "id": ev_id,
                    "data": data_str,
                    "json": parsed,
                    "is_sentinel": False,
                }
            )
            return len([e for e in events if not e.get("is_sentinel")]) >= max_events

        with client.stream(method, url, **kwargs) as r:
            hdr_ms = (time.perf_counter() - t0) * 1000.0
            try:
                for line in r.iter_lines():
                    if ttfb_ms is None:
                        ttfb_ms = (time.perf_counter() - t0) * 1000.0
                    raw_lines.append(line)
                    if line == "":
                        if _flush_frame():
                            break
                    elif not line.startswith(":"):
                        fld, sep, val = line.partition(":")
                        if sep == ":" and val.startswith(" "):
                            val = val[1:]
                        if fld == "event":
                            ev_type = val or "message"
                        elif fld == "data":
                            data_lines.append(val)
                        elif fld == "id":
                            ev_id = val
                    if time.monotonic() >= deadline:
                        break
                else:
                    _flush_frame()
            except httpx.ReadTimeout:
                pass
            resp_out = httpx.Response(
                status_code=r.status_code,
                headers=list(r.headers.multi_items()),
                content="\\n".join(raw_lines).encode("utf-8"),
                request=r.request,
            )
        if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
            _user_hooks.after_response(resp_out, case_def, ctx)
        non_sentinel = [e for e in events if not e.get("is_sentinel")]
        metrics = {
            "ttfb_ms": hdr_ms if ttfb_ms is None else ttfb_ms,
            "event_count": len(non_sentinel),
            "concat_text": "".join(concat_parts),
            "last_event_json": last_json,
            "events": events,
        }
        return resp_out, metrics, (time.perf_counter() - t0) * 1000.0

    def _send_once() -> tuple[httpx.Response, float]:
        kwargs: dict[str, Any] = {
            "headers": dict(headers),
            "params": query or None,
            "cookies": cookies or None,
            "timeout": timeout_s,
        }
        if req.get("raw_body") is not None:
            kwargs["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            kwargs["data"] = render(req["form_body"], ctx)
        elif isinstance(req.get("graphql"), dict):
            gql = render(req["graphql"], ctx)
            gql_payload: dict[str, Any] = {
                "query": str(gql.get("query") or ""),
                "variables": dict(gql.get("variables") or {}),
            }
            if gql.get("operation_name"):
                gql_payload["operationName"] = str(gql["operation_name"])
            kwargs["json"] = gql_payload
        elif req.get("json_body") is not None:
            kwargs["json"] = render(req["json_body"], ctx)
        if _user_hooks is not None and hasattr(_user_hooks, "before_request"):
            _user_hooks.before_request(kwargs, case_def, ctx)
        t0 = time.perf_counter()
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                r = client.request(method, url, **kwargs)
                if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
                    _user_hooks.after_response(r, case_def, ctx)
                return r, (time.perf_counter() - t0) * 1000.0
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt >= max_retries:
                    raise
                time.sleep(float(retry_cfg.get("backoff_ms") or 200) / 1000.0)
        assert last_exc is not None
        raise last_exc

    sse_metrics: dict[str, Any] | None = None
    if is_sse:
        resp, sse_metrics, duration_ms = _send_sse_once()
        resp_json = sse_metrics.get("last_event_json")
        repeat_statuses = [resp.status_code]
    elif isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        deadline = time.monotonic() + float(poll_cfg.get("timeout_ms") or 10000) / 1000.0
        interval_s = float(poll_cfg.get("interval_ms") or 500) / 1000.0
        while True:
            resp, duration_ms = _send_once()
            try:
                resp_json = resp.json()
            except ValueError:
                resp_json = None
            try:
                check_assertions(poll_cfg["until_assertions"], resp, resp_json, duration_ms, ctx)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(interval_s)
        repeat_statuses = [resp.status_code]
    else:
        repeat_statuses = []
        resp = None  # type: ignore[assignment]
        duration_ms = 0.0
        for _ in range(repeat_n):
            resp, duration_ms = _send_once()
            repeat_statuses.append(resp.status_code)
        try:
            resp_json = resp.json()
        except ValueError:
            resp_json = None

    extract_vars(
        case_def.get("extract") or [],
        resp,
        resp_json,
        ctx,
        sse_concat_text=(
            str(sse_metrics.get("concat_text") or "") if sse_metrics is not None else None
        ),
    )
    check_assertions(
        case_def.get("assertions") or [],
        resp,
        resp_json,
        duration_ms,
        ctx,
        repeat_statuses=repeat_statuses if repeat_n > 1 else None,
        sse_metrics=sse_metrics,
    )
    if case_def.get("data_checks"):
        import pytest

        pytest.skip("Requires external data_source configuration for data_checks")
'''

_CONFTEST_PY = '''"""Pytest 共享上下文与环境初始化夹具（自动从 .env / 环境变量加载）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from helpers import acquire_auth_token

_BUNDLE_DIR = Path(__file__).resolve().parent


@pytest.fixture(scope="session")
def bundle_config() -> dict[str, Any]:
    return json.loads((_BUNDLE_DIR / "config.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def base_url(bundle_config: dict[str, Any]) -> str:
    return os.environ.get("API_BASE_URL") or str(bundle_config.get("base_url") or "")


@pytest.fixture(scope="session")
def http_client(bundle_config: dict[str, Any]) -> httpx.Client:
    verify_tls = bool(bundle_config.get("verify_tls", True))
    with httpx.Client(verify=verify_tls, timeout=30.0) as client:
        yield client


@pytest.fixture(scope="session")
def shared_ctx(bundle_config: dict[str, Any]) -> dict[str, Any]:
    ctx: dict[str, Any] = dict(bundle_config.get("global_vars") or {})
    for key in bundle_config.get("secret_keys") or []:
        if key in os.environ:
            ctx[key] = os.environ[key]
    return ctx


@pytest.fixture(scope="session")
def auth_cache() -> dict[str, tuple[str, str] | None]:
    return {}


@pytest.fixture(scope="session")
def setup_state(bundle_config: dict[str, Any]) -> dict[str, Any]:
    raw_policy = str(bundle_config.get("setup_failure_policy") or "fail_fast").strip()
    policy = raw_policy if raw_policy in {"fail_fast", "dependents_only"} else "fail_fast"
    return {
        "policy": policy,
        "failed_setup": None,
        "failed_codes": set(),
        "missing_vars": set(),
    }


@pytest.fixture(scope="session")
def get_auth_header(
    http_client: httpx.Client,
    bundle_config: dict[str, Any],
    base_url: str,
    shared_ctx: dict[str, Any],
    auth_cache: dict[str, Any],
):
    def _resolve(profile: str | None) -> tuple[str, str] | None:
        if profile == "none":
            return None
        cache_key = profile or "__default__"
        if cache_key in auth_cache:
            entry = auth_cache[cache_key]
            if isinstance(entry, dict) and entry.get("_auth_failed"):
                pytest.skip(
                    f"Skipped due to failed auth profile '{cache_key}': {entry.get('error')}"
                )
            return entry
        if profile is None:
            cfg = bundle_config.get("auth_config")
        else:
            profiles = bundle_config.get("auth_profiles") or {}
            if profile not in profiles:
                err_msg = f"Unknown auth_profile: {profile}"
                auth_cache[cache_key] = {"_auth_failed": True, "error": err_msg}
                raise RuntimeError(err_msg)
            cfg = profiles[profile]
        local_ctx = dict(shared_ctx) if profile is not None else shared_ctx
        try:
            hdr = acquire_auth_token(
                http_client,
                cfg,
                base_url,
                bundle_config.get("service_urls") or {},
                local_ctx,
            )
        except Exception as exc:
            auth_cache[cache_key] = {"_auth_failed": True, "error": str(exc)}
            raise
        auth_cache[cache_key] = hdr
        return hdr

    return _resolve
'''


def sanitize_test_func_name(case_code: str, case_id: int, used: set[str]) -> str:
    """将任意用例编码消毒为安全合法且唯一的 Python 测试函数标识符。"""
    cleaned = _IDENT_SANITIZE_RE.sub("_", str(case_code or "case")).strip("_") or "case"
    if cleaned[0].isdigit():
        cleaned = f"c_{cleaned}"
    base = f"test_{cleaned.lower()}"
    if base not in used:
        used.add(base)
        return base
    candidate = f"{base}_{case_id}"
    suffix = 2
    while candidate in used:
        candidate = f"{base}_{case_id}_{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _collect_secret_keys_from_cases(
    cases: Sequence[dict[str, Any]],
    env: Environment | None,
) -> list[str]:
    keys: set[str] = set()
    if env is not None:
        for k in (env.secret_vars or {}).keys():
            if str(k).strip():
                keys.add(str(k).strip())
    raw = json.dumps(cases, ensure_ascii=False)
    for var_name in _PLACEHOLDER_VAR_RE.findall(raw):
        if any(tok in var_name.lower() for tok in ("secret", "password", "token", "key")):
            keys.add(var_name)
    return sorted(keys)


def _sanitize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks = str(k)
        vs = str(v)
        if (ks.lower() in _SENSITIVE_HEADER_KEYS or _SECRET_KEY_RE.search(ks)) and "{{" not in vs:
            out[ks] = f"{{{{{ks.lower().replace('-', '_')}}}}}"
        else:
            out[ks] = vs
    return out


def _sanitize_cookies(cookies: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in (cookies or {}).items():
        ks = str(k)
        vs = str(v) if v is not None else ""
        if _SENSITIVE_COOKIE_KEY_RE.search(ks) and "{{" not in vs:
            out[ks] = "***"
        else:
            out[ks] = v
    return out


def _sanitize_raw_body_for_export(raw_body: Any) -> Any:
    if not isinstance(raw_body, str) or not raw_body:
        return raw_body
    if "{{" not in raw_body and _RAW_SECRET_HINT_RE.search(raw_body):
        return "***"
    return raw_body


def _case_to_export_dict(
    case: TestCase,
    db: Session,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    dataset_rows: list[dict[str, Any]] = list(case.parameters or [])
    if case.data_file:
        filename = Path(case.data_file).name
        try:
            dataset_rows = [
                *read_project_data_file(
                    case.project_id,
                    filename,
                    db=db,
                    cases_dir=cases_dir,
                ),
                *dataset_rows,
            ]
        except Exception:
            row = (
                db.query(ProjectDataFile)
                .filter(
                    ProjectDataFile.project_id == case.project_id,
                    ProjectDataFile.filename == filename,
                )
                .first()
            )
            if row and isinstance(row.rows_json, list):
                dataset_rows = [*list(row.rows_json), *dataset_rows]

    req = dict(case.request_data or {})
    if isinstance(req.get("headers"), dict):
        req["headers"] = _sanitize_headers(req["headers"])
    if isinstance(req.get("cookies"), dict):
        req["cookies"] = _sanitize_cookies(req["cookies"])
    for mapping_key in ("query", "json_body", "form_body"):
        if mapping_key in req and req[mapping_key] is not None:
            req[mapping_key] = _mask_sensitive_mapping(req[mapping_key], mask_secrets=True)
    if "raw_body" in req and req["raw_body"] is not None:
        req["raw_body"] = _sanitize_raw_body_for_export(req["raw_body"])
    if isinstance(req.get("graphql"), dict):
        gql_copy = dict(req["graphql"])
        if isinstance(gql_copy.get("variables"), dict):
            gql_copy["variables"] = _mask_sensitive_mapping(
                gql_copy["variables"], mask_secrets=True
            )
        req["graphql"] = gql_copy

    raw_data_checks = list(getattr(case, "data_checks", None) or [])
    sanitized_checks: list[Any] = []
    for chk in raw_data_checks:
        if isinstance(chk, dict) and "params" in chk and chk["params"] is not None:
            next_chk = dict(chk)
            next_chk["params"] = _mask_sensitive_mapping(chk["params"], mask_secrets=True)
            sanitized_checks.append(next_chk)
        else:
            sanitized_checks.append(chk)

    sanitized_pre_vars = _mask_pre_vars_for_export(
        list(getattr(case, "pre_vars", None) or []),
        mask_secrets=True,
    )

    return {
        "case_id": case.id,
        "case_code": case.case_code,
        "name": case.name,
        "phase": case.phase or "main",
        "depends_on": list(case.depends_on or []),
        "auth_profile": getattr(case, "auth_profile", None),
        "skip_if": case.skip_if,
        "for_each": case.for_each,
        "pre_vars": sanitized_pre_vars,
        "request": req,
        "extract": list(case.extract_rules or []),
        "assertions": list(case.assertions or []),
        "dataset_rows": dataset_rows,
        "data_checks": sanitized_checks,
    }


def _expand_suite_cases(db: Session, suite: TestSuite) -> list[TestCase]:
    """按 setup_suite 拓扑展开套件用例列表（防环）。"""
    ordered_ids: list[int] = []
    visited_suites: set[int] = set()

    def _visit(cur: TestSuite) -> None:
        if cur.id in visited_suites:
            return
        visited_suites.add(cur.id)
        if cur.setup_suite_id:
            setup_s = db.get(TestSuite, cur.setup_suite_id)
            if setup_s is not None and setup_s.project_id == cur.project_id:
                _visit(setup_s)
        for cid in cur.case_ids or []:
            if isinstance(cid, int):
                ordered_ids.append(cid)

    _visit(suite)
    if not ordered_ids:
        return []
    found = {
        tc.id: tc
        for tc in db.query(TestCase)
        .filter(TestCase.project_id == suite.project_id, TestCase.id.in_(set(ordered_ids)))
        .all()
    }
    return [found[cid] for cid in ordered_ids if cid in found]


def _build_test_suite_py(func_entries: list[tuple[str, int, bool]]) -> str:
    """生成纯数据驱动测试文件，用户字符串零拼接进 Python 语句/三引号。"""
    lines = [
        '"""由 ApiPilot 导出的独立可执行 pytest 测试脚本（纯数据驱动防注入）。"""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import re",
        "from pathlib import Path",
        "from typing import Any",
        "",
        "import httpx",
        "import pytest",
        "",
        "from helpers import run_case",
        "",
        '_VAR_REF_RE = re.compile(r"\\{\\{\\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\\.[^}]*)?\\s*\\}\\}")',
        '_PATH_BRACE_RE = re.compile(r"\\{([a-zA-Z_][a-zA-Z0-9_]*)\\}")',
        "",
        "_CASES_BY_ID: dict[int, dict[str, Any]] = {",
        '    int(item["case_id"]): item',
        '    for item in json.loads(',
        '        (Path(__file__).resolve().parent / "cases_data.json").read_text(encoding="utf-8")',
        '    )',
        "}",
        "",
        "",
        "def _collect_ref_vars(case_def: dict[str, Any]) -> set[str]:",
        "    found: set[str] = set()",
        "",
        "    def _walk(node: Any) -> None:",
        "        if isinstance(node, str):",
        "            found.update(_VAR_REF_RE.findall(node))",
        "        elif isinstance(node, dict):",
        "            for v in node.values():",
        "                _walk(v)",
        "        elif isinstance(node, list):",
        "            for item in node:",
        "                _walk(item)",
        "",
        '    req = case_def.get("request") or {}',
        "    _walk(req)",
        '    _walk(case_def.get("assertions") or [])',
        '    _walk(case_def.get("dataset_rows") or [])',
        '    _walk(case_def.get("data_checks") or [])',
        '    for_each_cfg = case_def.get("for_each")',
        "    if isinstance(for_each_cfg, dict):",
        '        items_var = str(for_each_cfg.get("items_var") or "").strip()',
        "        if items_var:",
        "            found.add(items_var)",
        '    skip_if_cfg = case_def.get("skip_if")',
        "    if isinstance(skip_if_cfg, dict):",
        "        _walk(skip_if_cfg)",
        '        raw_left = str(skip_if_cfg.get("left") or "").strip()',
        '        if raw_left and "{{" not in raw_left:',
        "            found.add(raw_left)",
        '    if isinstance(req, dict) and isinstance(req.get("path"), str):',
        '        found.update(_PATH_BRACE_RE.findall(req["path"]))',
        "    return found",
        "",
        "",
        "def _record_failure(",
        "    case_def: dict[str, Any], setup_state: dict[str, Any], ctx: dict[str, Any]",
        ") -> None:",
        '    code = str(case_def.get("case_code") or "").strip()',
        '    phase = str(case_def.get("phase") or "main").lower()',
        '    if phase == "setup" and setup_state["failed_setup"] is None:',
        '        setup_state["failed_setup"] = code or str(case_def.get("name") or "setup")',
        "    if code:",
        '        setup_state["failed_codes"].add(code)',
        '    for rule in case_def.get("extract") or []:',
        "        if isinstance(rule, dict):",
        '            vname = str(rule.get("var_name") or "").strip()',
        "            if vname and vname not in ctx:",
        '                setup_state["missing_vars"].add(vname)',
        '    for dc_rule in case_def.get("data_checks") or []:',
        "        if isinstance(dc_rule, dict):",
        '            for ext in dc_rule.get("extract") or []:',
        "                if isinstance(ext, dict):",
        '                    vname = str(ext.get("var_name") or "").strip()',
        "                    if vname and vname not in ctx:",
        '                        setup_state["missing_vars"].add(vname)',
        "",
    ]
    for func_name, case_id, has_data_checks in func_entries:
        if has_data_checks:
            lines.append("# 注意: 该用例包含只读 data_checks，缺少外部数据源配置时将跳过执行。")
        lines.extend(
            [
                f"def {func_name}(",
                "    http_client: httpx.Client,",
                "    bundle_config: dict[str, Any],",
                "    base_url: str,",
                "    shared_ctx: dict[str, Any],",
                "    get_auth_header: Any,",
                "    setup_state: dict[str, Any],",
                ") -> None:",
                f"    case_def = _CASES_BY_ID[{case_id}]",
                '    phase = str(case_def.get("phase") or "main").lower()',
                '    if phase != "teardown":',
                '        if setup_state["policy"] == "fail_fast" and setup_state["failed_setup"]:',
                '            failed_name = setup_state["failed_setup"]',
                '            pytest.skip(f"Skipped due to setup failure: {failed_name}")',
                "        deps = [",
                "            str(d).strip()",
                '            for d in (case_def.get("depends_on") or [])',
                "            if str(d).strip()",
                "        ]",
                '        bad_deps = [d for d in deps if d in setup_state["failed_codes"]]',
                "        if bad_deps:",
                "            _record_failure(case_def, setup_state, shared_ctx)",
                '            pytest.skip(f"Skipped due to failed dependency: {bad_deps[0]}")',
                '        if (',
                '            setup_state["policy"] == "dependents_only"',
                '            and setup_state["missing_vars"]',
                "        ):",
                '            ref_vars = _collect_ref_vars(case_def)',
                '            miss = sorted(',
                '                v',
                '                for v in (ref_vars & setup_state["missing_vars"])',
                '                if v not in shared_ctx',
                '            )',
                "            if miss:",
                "                _record_failure(case_def, setup_state, shared_ctx)",
                '                pytest.skip(f"Skipped due to missing extracted var: {miss[0]}")',
                '    rows = case_def.get("dataset_rows") or [{}]',
                "    try:",
                '        auth_hdr = get_auth_header(case_def.get("auth_profile"))',
                "        for row in rows:",
                "            local_ctx = (",
                "                {**shared_ctx, **row}",
                "                if isinstance(row, dict)",
                "                else dict(shared_ctx)",
                "            )",
                "            run_case(",
                "                http_client,",
                "                case_def,",
                "                base_url=base_url,",
                '                service_urls=bundle_config.get("service_urls") or {},',
                '                default_headers=bundle_config.get("default_headers") or {},',
                "                ctx=local_ctx,",
                "                auth_header=auth_hdr,",
                "                bundle_config=bundle_config,",
                "            )",
                "            if isinstance(row, dict):",
                "                for k, v in local_ctx.items():",
                "                    if k not in row:",
                "                        shared_ctx[k] = v",
                '                        setup_state["missing_vars"].discard(k)',
                "            else:",
                "                shared_ctx.update(local_ctx)",
                "                for k in local_ctx:",
                '                    setup_state["missing_vars"].discard(k)',
                "    except BaseException as exc:",
                "        if isinstance(exc, pytest.skip.Exception):",
                "            raise",
                "        _record_failure(case_def, setup_state, shared_ctx)",
                "        raise",
                "",
            ]
        )
    source = "\n".join(lines)
    # 强制语法门禁，保证绝无代码注入或损坏语法
    ast.parse(source, filename="test_suite.py")
    return source


def export_cases_as_pytest_zip(
    db: Session,
    cases: Sequence[TestCase],
    *,
    env: Environment | None = None,
    bundle_name: str = "apipilot_pytest_bundle",
    cases_dir: Path | None = None,
    setup_failure_policy: str = "fail_fast",
) -> tuple[bytes, str]:
    """将测试用例列表打包为自包含可执行 pytest + httpx ZIP 字节流。"""
    exported_cases = [_case_to_export_dict(tc, db, cases_dir=cases_dir) for tc in cases]
    secret_keys = _collect_secret_keys_from_cases(exported_cases, env)

    # 校验 hooks.py、helpers.py 与 conftest.py 自身语法
    ast.parse(_HOOKS_PY, filename="hooks.py")
    ast.parse(_HELPERS_PY, filename="helpers.py")
    ast.parse(_CONFTEST_PY, filename="conftest.py")

    used_names: set[str] = set()
    func_entries: list[tuple[str, int, bool]] = []
    for item in exported_cases:
        fn_name = sanitize_test_func_name(
            str(item.get("case_code") or "case"),
            int(item["case_id"]),
            used_names,
        )
        func_entries.append((fn_name, int(item["case_id"]), bool(item.get("data_checks"))))

    test_suite_py = _build_test_suite_py(func_entries)

    exported_presets: dict[str, Any] = {}
    if env is not None and isinstance(getattr(env, "pre_var_presets", None), dict):
        for p_name, p_cfg in env.pre_var_presets.items():
            if isinstance(p_cfg, dict):
                p_copy = dict(p_cfg)
                p_copy["steps"] = _mask_pre_vars_for_export(
                    p_cfg.get("steps"), mask_secrets=True
                )
                exported_presets[str(p_name)] = p_copy

    exported_helper_hooks: dict[str, Any] = {}
    helper_secret_env_keys: set[str] = set()
    if env is not None and isinstance(getattr(env, "helper_hooks", None), dict):
        for h_name, h_cfg in env.helper_hooks.items():
            if not isinstance(h_cfg, dict):
                continue
            h_copy = {k: v for k, v in h_cfg.items() if k != "secret_headers"}
            if isinstance(h_copy.get("url"), str):
                h_copy["url"] = mask_webhook_url(h_copy["url"])
            h_copy["headers"] = _sanitize_headers(h_copy.get("headers") or {})
            raw_sec_hdrs = h_cfg.get("secret_headers")
            if isinstance(raw_sec_hdrs, dict) and raw_sec_hdrs:
                placeholder_sec_hdrs: dict[str, str] = {}
                for hk in raw_sec_hdrs:
                    env_key = _IDENT_SANITIZE_RE.sub(
                        "_", f"HELPER_{h_name}_{hk}"
                    ).upper()
                    helper_secret_env_keys.add(env_key)
                    placeholder_sec_hdrs[str(hk)] = f"{{{{{env_key}}}}}"
                h_copy["secret_headers"] = placeholder_sec_hdrs
            exported_helper_hooks[str(h_name)] = h_copy

    all_secret_keys = sorted(set(secret_keys) | helper_secret_env_keys)

    config_payload: dict[str, Any] = {
        "base_url": env.base_url if env is not None else "",
        "verify_tls": bool(env.verify_tls) if env is not None else True,
        "global_vars": (
            _mask_sensitive_mapping(dict(env.global_vars or {}), mask_secrets=True)
            if env is not None
            else {}
        ),
        "secret_keys": all_secret_keys,
        "service_urls": dict(getattr(env, "service_urls", None) or {}) if env is not None else {},
        "default_headers": (
            _sanitize_headers(getattr(env, "default_headers", None) or {})
            if env is not None
            else {}
        ),
        "auth_config": (
            _mask_sensitive_mapping(
                getattr(env, "auth_config", None),
                mask_secrets=True,
                exempt_keys=_AUTH_META_KEYS,
            )
            if env is not None and getattr(env, "auth_config", None) is not None
            else None
        ),
        "auth_profiles": (
            {
                str(k): _mask_sensitive_mapping(
                    v,
                    mask_secrets=True,
                    exempt_keys=_AUTH_META_KEYS,
                )
                for k, v in dict(getattr(env, "auth_profiles", None) or {}).items()
            }
            if env is not None
            else {}
        ),
        "pre_var_presets": exported_presets,
        "helper_hooks": exported_helper_hooks,
        "setup_failure_policy": (
            setup_failure_policy
            if setup_failure_policy in {"fail_fast", "dependents_only"}
            else "fail_fast"
        ),
    }

    env_example_lines = [
        "# 将此文件复制为 .env 并填入真实凭证（本文件不包含任何明文密钥）",
        f"API_BASE_URL={env.base_url if env is not None else 'http://127.0.0.1:8001'}",
    ]
    for key in all_secret_keys:
        env_example_lines.append(f"{key}=")

    requirements_txt = "pytest>=8.3.0\nhttpx>=0.27.2\njsonpath-ng>=1.6.1\n"
    readme_md = (
        f"# {bundle_name}\n\n"
        "由 ApiPilot 导出的独立可执行 `pytest + httpx` 测试包（纯数据驱动，防代码注入）。\n\n"
        "## 快速运行\n"
        "```bash\n"
        "pip install -r requirements.txt\n"
        "cp .env.example .env  # 按需填写密钥与目标地址\n"
        "pytest -v\n"
        "```\n\n"
        "## 本地扩展钩子（`hooks.py` 代码逃生舱）\n"
        "- `register_custom_functions()`：注册自定义 `{{$func(...)}}` 签名/算法函数；\n"
        "- `before_case(case_def, ctx, config)`：单条用例前置变量计算与本地造数；\n"
        "- `before_request(request_kwargs, case_def, ctx)`：最终发包前加密/签名注入；\n"
        "- `after_response(response, case_def, ctx)`：响应后解密/验签钩子。\n\n"
        "## 能力边界说明\n"
        "- 自包含支持：`pre_vars` / `pre_var_presets` / `helper_hooks`、`auth_config` / "
        "`auth_profiles`、`service_urls`、`skip_if`、`for_each`、`poll_until`、`retry`、"
        "`repeat`、多来源变量提取、核心断言及常用纯函数。\n"
        "- 含 `data_checks`（SQL/Redis）的用例在缺少外部数据源配置时将显式 `pytest.skip`。\n"
        "- 依赖平台扩展加密函数（SM3/SM4/RSA/JWT 等）的用例可在 `hooks.py` 中注册实现。\n"
    )

    safe_bundle = _IDENT_SANITIZE_RE.sub("_", bundle_name).strip("_") or "apipilot_pytest_bundle"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hooks.py", _HOOKS_PY)
        zf.writestr("helpers.py", _HELPERS_PY)
        zf.writestr("conftest.py", _CONFTEST_PY)
        zf.writestr("test_suite.py", test_suite_py)
        zf.writestr("cases_data.json", json.dumps(exported_cases, ensure_ascii=False, indent=2))
        zf.writestr("config.json", json.dumps(config_payload, ensure_ascii=False, indent=2))
        zf.writestr("requirements.txt", requirements_txt)
        zf.writestr(".env.example", "\n".join(env_example_lines) + "\n")
        zf.writestr("README.md", readme_md)

    return buf.getvalue(), f"{safe_bundle}.zip"


def export_suite_as_pytest_zip(
    db: Session,
    suite: TestSuite,
    *,
    env: Environment | None = None,
    cases_dir: Path | None = None,
) -> tuple[bytes, str]:
    """按 setup_suite 拓扑展开套件并导出为独立 pytest ZIP 包。"""
    cases = _expand_suite_cases(db, suite)
    return export_cases_as_pytest_zip(
        db,
        cases,
        env=env,
        bundle_name=f"suite_{suite.id}_{suite.name[:32]}",
        cases_dir=cases_dir,
        setup_failure_policy=(
            getattr(suite, "setup_failure_policy", "fail_fast") or "fail_fast"
        ),
    )
