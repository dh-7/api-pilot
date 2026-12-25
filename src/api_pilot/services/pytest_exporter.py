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

from api_pilot.core.sec.redact import _SENSITIVE_HEADER_NAMES
from api_pilot.models import Environment, ProjectDataFile, TestCase, TestSuite
from api_pilot.services.case_storage import read_project_data_file
from api_pilot.services.portable_yaml import (
    _AUTH_META_KEYS,
    _SECRET_KEY_RE,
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

_HELPERS_PY = '''"""自包含 HTTP 测试执行辅助库（零 ApiPilot 平台依赖）。"""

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

import httpx
from jsonpath_ng.ext import parse as jsonpath_parse

_PLACEHOLDER_RE = re.compile(r"\\{\\{\\s*(.+?)\\s*\\}\\}")
_FUNC_RE = re.compile(r"^\\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\\((.*)\\))?$", re.DOTALL)


def _eval_func(token: str) -> str:
    m = _FUNC_RE.match(token.strip())
    if not m:
        raise ValueError(f"Unsupported function syntax: {token}")
    name = m.group(1)
    raw = (m.group(2) or "").strip()
    args = [a.strip().strip("'\\"") for a in raw.split(",")] if raw else []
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
    if name == "hmac_sha256" and len(args) == 2:
        return hmac.new(
            args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha256
        ).hexdigest()
    if name == "base64_encode" and len(args) == 1:
        return base64.b64encode(args[0].encode("utf-8")).decode("ascii")
    if name == "base64_decode" and len(args) == 1:
        return base64.b64decode(args[0].encode("ascii")).decode("utf-8")
    raise ValueError(f"Function ${name} requires ApiPilot extended runtime or custom helper")


def render(value: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
        inner = stripped[2:-2].strip()
        if inner.startswith("$"):
            return _eval_func(inner)
        if inner in ctx:
            return ctx[inner]
        return value

    def _repl(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if inner.startswith("$"):
            return _eval_func(inner)
        if inner in ctx:
            return str(ctx[inner])
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_repl, value)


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
            found = [resp.text]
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


def run_case(
    client: httpx.Client,
    case_def: dict[str, Any],
    *,
    base_url: str,
    service_urls: dict[str, str],
    default_headers: dict[str, str],
    ctx: dict[str, Any],
    auth_header: tuple[str, str] | None = None,
) -> None:
    skip_reason = _should_skip(case_def.get("skip_if"), ctx)
    if skip_reason:
        import pytest

        pytest.skip(skip_reason)

    for_each = case_def.get("for_each")
    if isinstance(for_each, dict) and for_each.get("items_var"):
        items = ctx.get(str(for_each["items_var"])) or []
        item_var = str(for_each.get("item_var") or "item")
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
            )
            ctx.update({k: v for k, v in local_ctx.items() if k != item_var})
        return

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

    def _send_once() -> tuple[httpx.Response, float]:
        kwargs: dict[str, Any] = {
            "headers": headers,
            "params": query or None,
            "cookies": cookies or None,
            "timeout": timeout_s,
        }
        if req.get("raw_body") is not None:
            kwargs["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            kwargs["data"] = render(req["form_body"], ctx)
        elif req.get("json_body") is not None:
            kwargs["json"] = render(req["json_body"], ctx)
        t0 = time.perf_counter()
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                r = client.request(method, url, **kwargs)
                return r, (time.perf_counter() - t0) * 1000.0
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt >= max_retries:
                    raise
                time.sleep(float(retry_cfg.get("backoff_ms") or 200) / 1000.0)
        assert last_exc is not None
        raise last_exc

    if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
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

    extract_vars(case_def.get("extract") or [], resp, resp_json, ctx)
    check_assertions(
        case_def.get("assertions") or [],
        resp,
        resp_json,
        duration_ms,
        ctx,
        repeat_statuses=repeat_statuses if repeat_n > 1 else None,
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

    raw_data_checks = list(getattr(case, "data_checks", None) or [])
    sanitized_checks: list[Any] = []
    for chk in raw_data_checks:
        if isinstance(chk, dict) and "params" in chk and chk["params"] is not None:
            next_chk = dict(chk)
            next_chk["params"] = _mask_sensitive_mapping(chk["params"], mask_secrets=True)
            sanitized_checks.append(next_chk)
        else:
            sanitized_checks.append(chk)

    return {
        "case_id": case.id,
        "case_code": case.case_code,
        "name": case.name,
        "phase": case.phase or "main",
        "depends_on": list(case.depends_on or []),
        "auth_profile": getattr(case, "auth_profile", None),
        "skip_if": case.skip_if,
        "for_each": case.for_each,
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

    # 校验 helpers.py 与 conftest.py 自身语法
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

    config_payload: dict[str, Any] = {
        "base_url": env.base_url if env is not None else "",
        "verify_tls": bool(env.verify_tls) if env is not None else True,
        "global_vars": (
            _mask_sensitive_mapping(dict(env.global_vars or {}), mask_secrets=True)
            if env is not None
            else {}
        ),
        "secret_keys": secret_keys,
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
    for key in secret_keys:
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
        "## 能力边界说明\n"
        "- 自包含支持：`auth_config` / `auth_profiles`、`service_urls`、`skip_if`、`for_each`、"
        "`poll_until`、`retry`、`repeat`、多来源变量提取、核心断言及基础动态函数。\n"
        "- 含 `data_checks`（SQL/Redis）的用例在缺少外部数据源配置时将显式 `pytest.skip`。\n"
        "- 依赖平台扩展加密函数（SM3/SM4/RSA/JWT 等）的用例需在 `helpers.py` 补充对应实现。\n"
    )

    safe_bundle = _IDENT_SANITIZE_RE.sub("_", bundle_name).strip("_") or "apipilot_pytest_bundle"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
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
