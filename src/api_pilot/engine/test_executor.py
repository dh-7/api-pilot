"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import asyncio
import base64
import binascii
import http.cookiejar
import json
import math
import os
import random
import sys
import threading
import time
import urllib.request
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

# Ensure src/ is importable when pytest invokes this script from outside the repo root.
_SRC_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from api_pilot.core.security import (  # noqa: E402
    SSRFBlockedError,
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
    is_same_origin,
    redact_sensitive_payload,
    sanitize_request_snapshot,
    sanitize_response_headers_snapshot,
    strip_cross_origin_headers,
    validate_outbound_url,
)
from api_pilot.engine.extractor import (  # noqa: E402
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
)

_MAX_TEXT_PREVIEW = 4000
_NON_IDEMPOTENT_METHODS = frozenset({"POST", "PATCH"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_EXECUTOR_REDIRECTS = 5
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024


class _NoStoreCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Cookie policy preventing httpx from storing Set-Cookie headers across requests."""

    def set_ok(
        self,
        cookie: http.cookiejar.Cookie,
        request: urllib.request.Request,
    ) -> bool:
        return False


def _disable_cookie_persistence(client: httpx.Client | httpx.AsyncClient) -> None:
    """Clear stored cookies and attach a non-persisting cookie policy."""
    client.cookies.clear()
    client.cookies.jar.set_policy(_NoStoreCookiePolicy())


def _build_target_url(base_url: str, path: str) -> str:
    """Join base_url and rendered request path without stripping base_url path prefixes."""
    if path.startswith(("http://", "https://")):
        return path
    clean_base = base_url.rstrip("/")
    clean_path = path.lstrip("/")
    return f"{clean_base}/{clean_path}" if clean_path else clean_base


_MAX_MULTIPART_B64_CHARS = 14_000_000
_MAX_DDT_ROWS = 1000
_MAX_DDT_LOAD_ROWS = 5
_MAX_PERSISTED_JSON_CHARS = 512 * 1024
_MAX_REPEAT_RESPONSES_STORED = 20


def _bound_persisted_json(response_json: Any, resp_text_full: str) -> Any:
    """限制入库 actual_response['json'] 体积，超 512 KiB 时降级为预览摘要以防 DB/OOM 膨胀。"""
    if response_json is None:
        return None
    try:
        encoded = json.dumps(response_json, ensure_ascii=False)
    except (TypeError, ValueError):
        return {"_truncated": True, "preview": resp_text_full[:4096]}
    if len(encoded) > _MAX_PERSISTED_JSON_CHARS:
        return {"_truncated": True, "preview": resp_text_full[:4096]}
    return response_json


def _build_multipart_payload(
    multipart_body: dict[str, Any],
) -> tuple[dict[str, str], dict[str, tuple[str, bytes, str]], dict[str, Any]]:
    """Split declarative multipart_body into httpx form data, files, and snapshot preview."""
    form_fields: dict[str, str] = {}
    file_parts: dict[str, tuple[str, bytes, str]] = {}
    snapshot: dict[str, Any] = {}

    for field_name, raw_val in multipart_body.items():
        key = str(field_name)
        if isinstance(raw_val, dict) and (
            "filename" in raw_val or "content" in raw_val or "content_base64" in raw_val
        ):
            filename = str(raw_val.get("filename") or f"{key}.bin")
            content_type = str(raw_val.get("content_type") or "application/octet-stream")
            if "content_base64" in raw_val and raw_val["content_base64"] is not None:
                raw_b64 = str(raw_val["content_base64"])
                if len(raw_b64) > _MAX_MULTIPART_B64_CHARS:
                    raise ValueError(
                        f"Multipart field '{key}' content_base64 exceeds max limit "
                        f"({_MAX_MULTIPART_B64_CHARS} chars)"
                    )
                try:
                    raw_bytes = base64.b64decode(raw_b64, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError(
                        f"Multipart field '{key}' has invalid content_base64: {exc}"
                    ) from exc
            else:
                text_content = raw_val.get("content")
                raw_bytes = ("" if text_content is None else str(text_content)).encode("utf-8")
            file_parts[key] = (filename, raw_bytes, content_type)
            snapshot[key] = {
                "filename": filename,
                "content_type": content_type,
                "size_bytes": len(raw_bytes),
            }
        elif raw_val is not None:
            str_val = str(raw_val)
            form_fields[key] = str_val
            snapshot[key] = str_val

    return form_fields, file_parts, snapshot


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute a linear-interpolated percentile from sorted numeric values."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(sorted_values[low], 2)
    fraction = rank - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * fraction
    return round(val, 2)


def _finalize_case_outcome(
    assertion_results: list[dict[str, Any]],
    unresolved_vars: list[str],
    extra_errors: list[str] | None = None,
) -> tuple[bool, str | None]:
    """Aggregate assertion results, unresolved placeholders, render/extraction errors."""
    failed_messages = [
        str(item["error"])
        for item in assertion_results
        if not item.get("passed") and item.get("error")
    ]
    all_passed = all(bool(item.get("passed")) for item in assertion_results)
    if unresolved_vars:
        all_passed = False
        failed_messages.append(
            f"Unresolved template variable(s): {', '.join(unresolved_vars)}"
        )
    for err in extra_errors or []:
        if err:
            all_passed = False
            failed_messages.append(err)
    return all_passed, "; ".join(failed_messages) if failed_messages else None


def _parse_response_cookies(response: httpx.Response) -> dict[str, str]:
    """Extract Set-Cookie name=value pairs from response headers without storing in client jar."""
    cookies: dict[str, str] = {}
    for header_val in response.headers.get_list("set-cookie"):
        first_part = header_val.split(";", 1)[0].strip()
        if "=" in first_part:
            cname, cval = first_part.split("=", 1)
            cname_s = cname.strip()
            if cname_s:
                cookies[cname_s] = cval.strip()
    return cookies


def _prepare_request_kwargs(
    base_url: str,
    rendered_request: dict[str, Any],
    unresolved_vars: list[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build httpx request kwargs and actual_request snapshot."""
    target_url = _build_target_url(base_url, rendered_request["path"])
    headers = dict(rendered_request.get("headers") or {})
    cookies = dict(rendered_request.get("cookies") or {})
    if cookies:
        # Inject explicit Cookie header directly so client cookie jar remains empty & isolated.
        cookie_pairs = "; ".join(f"{k}={v}" for k, v in cookies.items())
        existing_cookie_key = next(
            (k for k in headers if k.lower() == "cookie"),
            None,
        )
        if existing_cookie_key:
            headers[existing_cookie_key] = f"{headers[existing_cookie_key]}; {cookie_pairs}"
        else:
            headers["Cookie"] = cookie_pairs

    request_kwargs: dict[str, Any] = {
        "method": rendered_request["method"],
        "url": target_url,
        "headers": headers or None,
        "params": rendered_request["query"] or None,
    }

    timeout_ms = rendered_request.get("timeout_ms")
    if isinstance(timeout_ms, (int, float)) and timeout_ms > 0:
        request_kwargs["timeout"] = float(timeout_ms) / 1000.0

    actual_request: dict[str, Any] = {
        "method": rendered_request["method"],
        "url": target_url,
        "path": rendered_request["path"],
        "headers": headers,
        "query": rendered_request["query"],
        "json_body": rendered_request["json_body"],
    }
    if cookies:
        actual_request["cookies"] = cookies
    if timeout_ms is not None:
        actual_request["timeout_ms"] = timeout_ms

    if rendered_request.get("multipart_body") is not None:
        mp_data, mp_files, mp_snapshot = _build_multipart_payload(
            rendered_request["multipart_body"]
        )
        if mp_data:
            request_kwargs["data"] = mp_data
        if mp_files:
            request_kwargs["files"] = mp_files
        elif not mp_data:
            request_kwargs["files"] = {}
        actual_request["multipart_body"] = mp_snapshot
    elif rendered_request.get("form_body") is not None:
        form_data = {
            str(k): "" if v is None else str(v)
            for k, v in rendered_request["form_body"].items()
        }
        request_kwargs["data"] = form_data
        actual_request["form_body"] = form_data
    elif rendered_request.get("raw_body") is not None:
        raw_str = str(rendered_request["raw_body"])
        request_kwargs["content"] = raw_str.encode("utf-8")
        actual_request["raw_body"] = raw_str
    elif rendered_request["json_body"] is not None:
        request_kwargs["json"] = rendered_request["json_body"]

    if unresolved_vars:
        actual_request["unresolved_vars"] = unresolved_vars

    return request_kwargs, actual_request


async def _async_send_bounded_request(
    async_client: httpx.AsyncClient,
    request_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """异步执行 HTTP 请求，强制逐跳 SSRF 校验并限制响应体最大字节数。"""
    current_kwargs = dict(request_kwargs)
    current_url = validate_outbound_url(
        str(current_kwargs.get("url") or ""),
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    current_kwargs["url"] = current_url

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        async with async_client.stream(
            follow_redirects=False,
            **current_kwargs,
        ) as resp:
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("location")
                if location:
                    next_url = validate_outbound_url(
                        urljoin(current_url, location.strip()),
                        allow_private_networks=allow_private_networks,
                        allowed_hosts=allowed_target_hosts,
                    )
                    if not is_same_origin(current_url, next_url):
                        if isinstance(current_kwargs.get("headers"), dict):
                            current_kwargs["headers"] = strip_cross_origin_headers(
                                current_kwargs["headers"]
                            )
                        current_kwargs.pop("cookies", None)
                        async_client.cookies.clear()
                    current_url = next_url
                    current_kwargs["url"] = next_url
                    current_kwargs.pop("params", None)
                    if resp.status_code in {301, 302, 303} and str(
                        current_kwargs.get("method", "GET")
                    ).upper() not in {"GET", "HEAD"}:
                        current_kwargs["method"] = "GET"
                        current_kwargs.pop("json", None)
                        current_kwargs.pop("data", None)
                        current_kwargs.pop("files", None)
                        current_kwargs.pop("content", None)
                    continue

            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_response_bytes:
                    raise ValueError(
                        f"Response body exceeded maximum allowed size of {max_response_bytes} bytes"
                    )
                chunks.append(chunk)
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=b"".join(chunks),
                request=resp.request,
            )

    raise SSRFBlockedError(
        f"Too many redirects (>{_MAX_EXECUTOR_REDIRECTS}) while requesting "
        f"{request_kwargs.get('url')!r}"
    )


def _send_bounded_request(
    client: httpx.Client,
    request_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """同步执行 HTTP 请求，强制逐跳 SSRF 校验并限制响应体最大字节数。"""
    current_kwargs = dict(request_kwargs)
    current_url = validate_outbound_url(
        str(current_kwargs.get("url") or ""),
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    current_kwargs["url"] = current_url

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        with client.stream(
            follow_redirects=False,
            **current_kwargs,
        ) as resp:
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("location")
                if location:
                    next_url = validate_outbound_url(
                        urljoin(current_url, location.strip()),
                        allow_private_networks=allow_private_networks,
                        allowed_hosts=allowed_target_hosts,
                    )
                    if not is_same_origin(current_url, next_url):
                        if isinstance(current_kwargs.get("headers"), dict):
                            current_kwargs["headers"] = strip_cross_origin_headers(
                                current_kwargs["headers"]
                            )
                        current_kwargs.pop("cookies", None)
                        client.cookies.clear()
                    current_url = next_url
                    current_kwargs["url"] = next_url
                    current_kwargs.pop("params", None)
                    if resp.status_code in {301, 302, 303} and str(
                        current_kwargs.get("method", "GET")
                    ).upper() not in {"GET", "HEAD"}:
                        current_kwargs["method"] = "GET"
                        current_kwargs.pop("json", None)
                        current_kwargs.pop("data", None)
                        current_kwargs.pop("files", None)
                        current_kwargs.pop("content", None)
                    continue

            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_response_bytes:
                    raise ValueError(
                        f"Response body exceeded maximum allowed size of {max_response_bytes} bytes"
                    )
                chunks.append(chunk)
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=b"".join(chunks),
                request=resp.request,
            )

    raise SSRFBlockedError(
        f"Too many redirects (>{_MAX_EXECUTOR_REDIRECTS}) while requesting "
        f"{request_kwargs.get('url')!r}"
    )


async def _run_concurrent_load(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """Execute concurrent async requests inside subprocess with deterministic sample capture."""
    concurrency = max(1, min(200, int(load_profile.get("concurrency", 5))))
    total_requests = max(1, min(5000, int(load_profile.get("total_requests", 10))))
    timeout_seconds = max(1.0, min(300.0, float(load_profile.get("timeout_seconds", 30.0))))

    semaphore = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    status_counter: Counter[int] = Counter()
    network_errors = 0
    first_ok_response: httpx.Response | None = None
    first_err_response: httpx.Response | None = None
    first_actual_request: dict[str, Any] = {}

    async with create_ssrf_safe_async_httpx_client(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
        timeout=timeout_seconds,
    ) as async_client:
        _disable_cookie_persistence(async_client)

        async def _send_one(idx: int) -> None:
            nonlocal network_errors, first_ok_response, first_err_response, first_actual_request
            async with semaphore:
                req_start = time.perf_counter()
                try:
                    rendered = render_request_spec(
                        raw_request,
                        context_vars=effective_context,
                        global_vars=global_vars,
                    )
                    unresolved = find_unresolved_placeholders(rendered)
                    req_kwargs, req_snapshot = _prepare_request_kwargs(
                        base_url, rendered, unresolved
                    )
                    if idx == 0 and not first_actual_request:
                        first_actual_request = req_snapshot
                    resp = await _async_send_bounded_request(
                        async_client,
                        req_kwargs,
                        allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                        max_response_bytes=max_response_bytes,
                    )
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    status_counter[resp.status_code] += 1
                    if 200 <= resp.status_code < 400 and first_ok_response is None:
                        first_ok_response = resp
                    elif resp.status_code >= 400 and first_err_response is None:
                        first_err_response = resp
                except Exception:
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    network_errors += 1

        suite_start = time.perf_counter()
        await asyncio.gather(*(_send_one(i) for i in range(total_requests)))
        total_wall_ms = max(1, int(round((time.perf_counter() - suite_start) * 1000)))

    sorted_lat = sorted(latencies_ms)
    success_count = sum(cnt for code, cnt in status_counter.items() if 200 <= code < 400)
    failed_http_count = sum(cnt for code, cnt in status_counter.items() if code >= 400)
    total_errors = network_errors + failed_http_count
    avg_ms = round(sum(sorted_lat) / len(sorted_lat), 2) if sorted_lat else 0.0
    rps = round(total_requests / (total_wall_ms / 1000.0), 2)

    sample_resp = first_ok_response if first_ok_response is not None else first_err_response
    load_metrics: dict[str, Any] = {
        "concurrency": concurrency,
        "total_requests": total_requests,
        "success_count": success_count,
        "http_error_count": failed_http_count,
        "network_error_count": network_errors,
        "error_rate": round(total_errors / total_requests, 4),
        "rps": rps,
        "min_ms": round(sorted_lat[0], 2) if sorted_lat else 0.0,
        "avg_ms": avg_ms,
        "p95_ms": _percentile(sorted_lat, 95.0),
        "p99_ms": _percentile(sorted_lat, 99.0),
        "max_ms": round(sorted_lat[-1], 2) if sorted_lat else 0.0,
        "status_counts": {str(k): v for k, v in sorted(status_counter.items())},
        "dominant_status": status_counter.most_common(1)[0][0] if status_counter else 0,
        "total_duration_ms": total_wall_ms,
    }
    return load_metrics, first_actual_request, sample_resp, total_wall_ms


def _send_with_safe_retry(
    client: httpx.Client,
    request_kwargs: dict[str, Any],
    retry_cfg: dict[str, Any] | None,
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[httpx.Response | None, Exception | None, int, list[dict[str, Any]], str | None]:
    """Execute HTTP request honoring RetryPolicy with non-idempotent method protection."""
    method = str(request_kwargs.get("method", "GET")).upper()
    max_retries = 0
    backoff_ms = 200
    multiplier = 2.0
    retry_on_network = True
    retry_statuses: set[int] = {502, 503, 504}
    blocked_reason: str | None = None

    if isinstance(retry_cfg, dict) and int(retry_cfg.get("max_retries") or 0) > 0:
        allow_non_idempotent = bool(retry_cfg.get("allow_non_idempotent", False))
        if method in _NON_IDEMPOTENT_METHODS and not allow_non_idempotent:
            blocked_reason = (
                f"Auto-retry blocked for non-idempotent {method} request "
                "(set retry.allow_non_idempotent=true to override)"
            )
            max_retries = 0
        else:
            max_retries = min(5, max(0, int(retry_cfg.get("max_retries", 0))))
            backoff_ms = max(50, min(10_000, int(retry_cfg.get("backoff_ms", 200))))
            multiplier = max(1.0, min(5.0, float(retry_cfg.get("backoff_multiplier", 2.0))))
            retry_on_network = bool(retry_cfg.get("retry_on_network_error", True))
            raw_codes = retry_cfg.get("retry_on_status_codes")
            if isinstance(raw_codes, list):
                retry_statuses = {int(c) for c in raw_codes if isinstance(c, int)}

    attempt_history: list[dict[str, Any]] = []
    last_resp: httpx.Response | None = None
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        client.cookies.clear()
        t0 = time.perf_counter()
        try:
            resp = _send_bounded_request(
                client,
                request_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
            )
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "status_code": resp.status_code,
                    "duration_ms": elapsed,
                }
            )
            last_resp = resp
            last_exc = None
            if attempt < max_retries and resp.status_code in retry_statuses:
                delay_s = (backoff_ms * (multiplier**attempt)) / 1000.0
                jitter = random.uniform(0.0, min(0.05, delay_s * 0.1))
                time.sleep(delay_s + jitter)
                continue
            return resp, None, attempt + 1, attempt_history, blocked_reason
        except SSRFBlockedError as exc:
            # SSRF 安全拦截属于确定性拒绝，严禁重试
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "error": str(exc),
                    "duration_ms": elapsed,
                }
            )
            return None, exc, attempt + 1, attempt_history, blocked_reason
        except Exception as exc:
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "error": str(exc),
                    "duration_ms": elapsed,
                }
            )
            last_exc = exc
            last_resp = None
            if attempt < max_retries and retry_on_network:
                delay_s = (backoff_ms * (multiplier**attempt)) / 1000.0
                jitter = random.uniform(0.0, min(0.05, delay_s * 0.1))
                time.sleep(delay_s + jitter)
                continue
            return None, exc, attempt + 1, attempt_history, blocked_reason

    return last_resp, last_exc, len(attempt_history) or 1, attempt_history, blocked_reason


def _make_skipped_result(
    case_payload: dict[str, Any],
    *,
    reason: str,
    case_name_override: str | None = None,
    dataset_row_index: int | None = None,
    coverage_points: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "case_id": case_payload.get("case_id"),
        "case_name": case_name_override or str(case_payload.get("name", "")),
        "status": "skipped",
        "duration_ms": 0,
        "actual_request": {},
        "actual_response": {},
        "assertion_results": [],
        "coverage_points": list(coverage_points or case_payload.get("coverage_points") or []),
        "attempts": 0,
        "dataset_row_index": dataset_row_index,
        "error_msg": reason,
    }


def execute_single_case(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    *,
    row_vars: dict[str, Any] | None = None,
    case_name_override: str | None = None,
    mask_request_headers: bool = True,
    sensitive_values: list[str] | None = None,
    dataset_row_index: int | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Execute one standardized test case, update context_vars, and evaluate assertions."""
    case_id = case_payload.get("case_id")
    case_name = case_name_override or str(case_payload.get("name", ""))
    raw_request = dict(case_payload.get("request") or {})
    extract_rules = list(case_payload.get("extract") or [])
    assertions = list(case_payload.get("assertions") or [])
    endpoint_response_schema = case_payload.get("endpoint_response_schema")
    load_profile = case_payload.get("load_profile")
    effective_context = {**context_vars, **(row_vars or {})}
    active_sensitive = sensitive_values if sensitive_values is not None else []

    effective_coverage_points: list[str] = []
    if isinstance(row_vars, dict) and isinstance(row_vars.get("probe_point"), str):
        effective_coverage_points = [row_vars["probe_point"]]
    elif isinstance(case_payload.get("coverage_points"), list):
        effective_coverage_points = [
            str(pt) for pt in case_payload["coverage_points"] if isinstance(pt, str) and pt
        ]

    if isinstance(load_profile, dict) and load_profile:
        load_metrics, actual_request, sample_resp, duration_ms = asyncio.run(
            _run_concurrent_load(
                base_url,
                raw_request,
                effective_context,
                global_vars,
                load_profile,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
            )
        )
        unresolved_vars = list(actual_request.get("unresolved_vars") or [])
        response_json: Any = None
        response_headers: dict[str, str] = {}
        response_cookies: dict[str, str] = {}
        resp_status = 0
        resp_text = ""
        if sample_resp is not None:
            resp_status = int(load_metrics.get("dominant_status") or sample_resp.status_code)
            response_headers = dict(sample_resp.headers)
            response_cookies = _parse_response_cookies(sample_resp)
            resp_text = sample_resp.text[:_MAX_TEXT_PREVIEW]
            try:
                response_json = sample_resp.json()
            except ValueError:
                response_json = None

        extraction_errors: list[str] = []
        extract_variables(
            response_json,
            extract_rules,
            context_vars,
            response_headers=response_headers,
            response_cookies=response_cookies,
            response_text=resp_text,
            extraction_errors=extraction_errors,
            sensitive_values=active_sensitive,
        )

        actual_response: dict[str, Any] = {
            "status_code": resp_status,
            "headers": sanitize_response_headers_snapshot(
                response_headers,
                mask_headers=mask_request_headers,
            ),
            "json": _bound_persisted_json(response_json, resp_text),
            "text": resp_text,
            "duration_ms": duration_ms,
            "load_metrics": load_metrics,
        }
        assertion_results = evaluate_assertions(
            assertions,
            status_code=resp_status,
            response_json=response_json,
            duration_ms=duration_ms,
            response_headers=response_headers,
            response_text=resp_text,
            endpoint_response_schema=(
                endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
            ),
            context_vars=effective_context,
            global_vars=global_vars,
            load_metrics=load_metrics,
        )
        all_passed, error_msg = _finalize_case_outcome(
            assertion_results,
            unresolved_vars,
            extra_errors=extraction_errors,
        )
        safe_response = (
            redact_sensitive_payload(actual_response, active_sensitive)
            if active_sensitive
            else actual_response
        )
        safe_assertions = (
            redact_sensitive_payload(assertion_results, active_sensitive)
            if active_sensitive
            else assertion_results
        )
        safe_error_msg = (
            redact_sensitive_payload(error_msg, active_sensitive)
            if active_sensitive and error_msg is not None
            else error_msg
        )
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "passed" if all_passed else "failed",
            "duration_ms": duration_ms,
            "actual_request": sanitize_request_snapshot(
                actual_request,
                mask_headers=mask_request_headers,
                sensitive_values=active_sensitive,
            ),
            "actual_response": safe_response,
            "assertion_results": safe_assertions,
            "coverage_points": effective_coverage_points,
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": safe_error_msg,
        }

    render_errors: list[str] = []
    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    unresolved_vars = find_unresolved_placeholders(rendered_request)
    try:
        request_kwargs, actual_request = _prepare_request_kwargs(
            base_url,
            rendered_request,
            unresolved_vars,
        )
    except ValueError as prep_exc:
        err_msg = f"Invalid request specification: {prep_exc}"
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": sanitize_request_snapshot(
                dict(rendered_request),
                mask_headers=mask_request_headers,
                sensitive_values=active_sensitive,
            ),
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": effective_coverage_points,
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": (
                redact_sensitive_payload(err_msg, active_sensitive)
                if active_sensitive
                else err_msg
            ),
        }
    delay_before_ms = rendered_request.get("delay_before_ms")
    if isinstance(delay_before_ms, (int, float)) and delay_before_ms > 0:
        time.sleep(float(delay_before_ms) / 1000.0)

    retry_cfg = rendered_request.get("retry")
    poll_cfg = rendered_request.get("poll_until")
    repeat_count = max(1, int(rendered_request.get("repeat") or 1))
    repeat_rerender = bool(rendered_request.get("repeat_rerender", False))

    repeat_statuses: list[int] = []
    repeat_responses_json: list[Any] = []
    attempt_history: list[dict[str, Any]] = []
    retry_blocked_reason: str | None = None
    poll_timed_out = False
    total_attempts = 0
    response: httpx.Response | None = None
    req_exc: Exception | None = None

    started = time.perf_counter()
    if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        interval_s = max(0.05, float(poll_cfg.get("interval_ms", 500)) / 1000.0)
        timeout_s = max(0.2, float(poll_cfg.get("timeout_ms", 15_000)) / 1000.0)
        until_rules = list(poll_cfg.get("until_assertions") or [])
        deadline = time.monotonic() + timeout_s
        while True:
            resp, send_exc, tries, hist, blocked = _send_with_safe_retry(
                client,
                request_kwargs,
                retry_cfg,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
            )
            total_attempts += tries
            attempt_history.extend(hist)
            if blocked:
                retry_blocked_reason = blocked
            response = resp
            req_exc = send_exc
            if resp is not None:
                poll_json: Any = None
                try:
                    poll_json = resp.json()
                except ValueError:
                    poll_json = None
                poll_elapsed = max(0, int(round((time.perf_counter() - started) * 1000)))
                poll_checks = evaluate_assertions(
                    until_rules,
                    status_code=resp.status_code,
                    response_json=poll_json,
                    duration_ms=poll_elapsed,
                    response_headers=dict(resp.headers),
                    endpoint_response_schema=(
                        endpoint_response_schema
                        if isinstance(endpoint_response_schema, dict)
                        else None
                    ),
                    context_vars=effective_context,
                    global_vars=global_vars,
                )
                if poll_checks and all(bool(item.get("passed")) for item in poll_checks):
                    break
            if time.monotonic() >= deadline:
                poll_timed_out = True
                break
            sleep_for = min(interval_s, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                time.sleep(sleep_for)
    else:
        for rep_idx in range(repeat_count):
            if rep_idx > 0 and repeat_rerender:
                rendered_request = render_request_spec(
                    raw_request,
                    context_vars=effective_context,
                    global_vars=global_vars,
                    render_errors=render_errors,
                )
                unresolved_vars = find_unresolved_placeholders(rendered_request)
                try:
                    request_kwargs, actual_request = _prepare_request_kwargs(
                        base_url,
                        rendered_request,
                        unresolved_vars,
                    )
                except ValueError as prep_exc:
                    req_exc = prep_exc
                    break
            resp, send_exc, tries, hist, blocked = _send_with_safe_retry(
                client,
                request_kwargs,
                retry_cfg,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
            )
            total_attempts += tries
            attempt_history.extend(hist)
            if blocked:
                retry_blocked_reason = blocked
            response = resp
            req_exc = send_exc
            if send_exc is not None or resp is None:
                break
            repeat_statuses.append(resp.status_code)
            if len(repeat_responses_json) < _MAX_REPEAT_RESPONSES_STORED:
                try:
                    repeat_responses_json.append(resp.json())
                except ValueError:
                    repeat_responses_json.append(None)

    duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))

    if req_exc is not None or response is None:
        raw_err_response = (
            {
                "attempts": total_attempts or 1,
                "attempt_history": attempt_history,
            }
            if total_attempts > 1 or retry_blocked_reason
            else {}
        )
        raw_err_msg = f"HTTP request failed: {req_exc}"
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "error",
            "duration_ms": duration_ms,
            "actual_request": sanitize_request_snapshot(
                actual_request,
                mask_headers=mask_request_headers,
                sensitive_values=active_sensitive,
            ),
            "actual_response": (
                redact_sensitive_payload(raw_err_response, active_sensitive)
                if active_sensitive and raw_err_response
                else raw_err_response
            ),
            "assertion_results": [],
            "coverage_points": effective_coverage_points,
            "attempts": total_attempts or 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": (
                redact_sensitive_payload(raw_err_msg, active_sensitive)
                if active_sensitive
                else raw_err_msg
            ),
        }

    response_json = None
    try:
        response_json = response.json()
    except ValueError:
        response_json = None

    response_headers = dict(response.headers)
    response_cookies = _parse_response_cookies(response)
    resp_text_full = response.text
    actual_response = {
        "status_code": response.status_code,
        "headers": sanitize_response_headers_snapshot(
            response_headers,
            mask_headers=mask_request_headers,
        ),
        "json": _bound_persisted_json(response_json, resp_text_full),
        "text": resp_text_full[:_MAX_TEXT_PREVIEW],
        "duration_ms": duration_ms,
    }
    if repeat_count > 1:
        actual_response["repeat_count"] = repeat_count
        actual_response["repeat_statuses"] = repeat_statuses
    if total_attempts > 1:
        actual_response["attempts"] = total_attempts
        actual_response["attempt_history"] = attempt_history
    if retry_blocked_reason:
        actual_response["retry_blocked_reason"] = retry_blocked_reason
    if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        actual_response["poll_attempts"] = total_attempts
        actual_response["poll_timed_out"] = poll_timed_out

    extraction_errors = []
    extract_variables(
        response_json,
        extract_rules,
        context_vars,
        response_headers=response_headers,
        response_cookies=response_cookies,
        response_text=resp_text_full,
        extraction_errors=extraction_errors,
        sensitive_values=active_sensitive,
    )

    assertion_results = evaluate_assertions(
        assertions,
        status_code=response.status_code,
        response_json=response_json,
        duration_ms=duration_ms,
        response_headers=response_headers,
        response_text=resp_text_full,
        endpoint_response_schema=(
            endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
        ),
        context_vars=effective_context,
        global_vars=global_vars,
        repeat_statuses=repeat_statuses,
        repeat_responses_json=repeat_responses_json,
    )

    extra_errors = [*render_errors, *extraction_errors]
    if poll_timed_out and isinstance(poll_cfg, dict):
        extra_errors.append(
            f"poll_until timed out after {poll_cfg.get('timeout_ms')}ms ({total_attempts} attempts)"
        )

    all_passed, error_msg = _finalize_case_outcome(
        assertion_results,
        unresolved_vars,
        extra_errors=extra_errors,
    )

    safe_response = (
        redact_sensitive_payload(actual_response, active_sensitive)
        if active_sensitive
        else actual_response
    )
    safe_assertions = (
        redact_sensitive_payload(assertion_results, active_sensitive)
        if active_sensitive
        else assertion_results
    )
    safe_error_msg = (
        redact_sensitive_payload(error_msg, active_sensitive)
        if active_sensitive and error_msg is not None
        else error_msg
    )

    return {
        "case_id": case_id,
        "case_name": case_name,
        "status": "passed" if all_passed else "failed",
        "duration_ms": duration_ms,
        "actual_request": sanitize_request_snapshot(
            actual_request,
            mask_headers=mask_request_headers,
            sensitive_values=active_sensitive,
        ),
        "actual_response": safe_response,
        "assertion_results": safe_assertions,
        "coverage_points": effective_coverage_points,
        "attempts": total_attempts or 1,
        "dataset_row_index": dataset_row_index,
        "error_msg": safe_error_msg,
    }


def _execute_case_entry(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    case_results: list[dict[str, Any]],
    *,
    mask_request_headers: bool = True,
    sensitive_values: list[str] | None = None,
    skip_reason: str | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    on_result: Callable[[dict[str, Any]], None] | None = None,
) -> str:
    """Execute or skip a single case (or expand its DDT rows) and return aggregate status."""
    pre_skip = case_payload.get("pre_skip_reason")
    effective_skip = skip_reason or (
        str(pre_skip) if isinstance(pre_skip, str) and pre_skip.strip() else None
    )
    raw_rows = case_payload.get("dataset_rows")
    dataset_rows = (
        [row for row in raw_rows if isinstance(row, dict)]
        if isinstance(raw_rows, list)
        else []
    )
    if len(dataset_rows) > _MAX_DDT_ROWS:
        err_item: dict[str, Any] = {
            "case_id": (
                case_payload.get("case_id")
                if case_payload.get("case_id") is not None
                else case_payload.get("id")
            ),
            "case_name": str(case_payload.get("name", "")),
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": None,
            "error_msg": (
                f"DDT dataset_rows count ({len(dataset_rows)}) exceeds limit ({_MAX_DDT_ROWS})"
            ),
        }
        case_results.append(err_item)
        if on_result is not None:
            on_result(err_item)
        return "failed"

    lp_cfg = case_payload.get("load_profile")
    if isinstance(lp_cfg, dict) and len(dataset_rows) > _MAX_DDT_LOAD_ROWS:
        effective_reqs = int(lp_cfg.get("total_requests", 10) or 10)
        if effective_reqs > 1:
            err_item = {
                "case_id": (
                    case_payload.get("case_id")
                    if case_payload.get("case_id") is not None
                    else case_payload.get("id")
                ),
                "case_name": str(case_payload.get("name", "")),
                "status": "error",
                "duration_ms": 0,
                "actual_request": {},
                "actual_response": {},
                "assertion_results": [],
                "coverage_points": list(case_payload.get("coverage_points") or []),
                "attempts": 1,
                "dataset_row_index": None,
                "error_msg": (
                    f"Combined load_profile with > {_MAX_DDT_LOAD_ROWS} DDT rows "
                    f"({len(dataset_rows)}) is blocked to prevent amplification"
                ),
            }
            case_results.append(err_item)
            if on_result is not None:
                on_result(err_item)
            return "failed"

    if not dataset_rows:
        if effective_skip is not None:
            res = _make_skipped_result(case_payload, reason=effective_skip)
            case_results.append(res)
            if on_result is not None:
                on_result(res)
            return "skipped"
        result = execute_single_case(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
        )
        case_results.append(result)
        if on_result is not None:
            on_result(result)
        return str(result["status"])

    base_name = str(case_payload.get("name", ""))
    statuses: list[str] = []
    for idx, row in enumerate(dataset_rows):
        row_label = str(
            row.get("row_name")
            or row.get("case_title")
            or row.get("name")
            or f"row#{idx + 1}"
        )
        if effective_skip is not None:
            pts = (
                [str(row["probe_point"])]
                if isinstance(row.get("probe_point"), str)
                else list(case_payload.get("coverage_points") or [])
            )
            res = _make_skipped_result(
                case_payload,
                reason=effective_skip,
                case_name_override=f"{base_name} [{row_label}]",
                dataset_row_index=idx,
                coverage_points=pts,
            )
            case_results.append(res)
            if on_result is not None:
                on_result(res)
            statuses.append("skipped")
            continue

        result = execute_single_case(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=row,
            case_name_override=f"{base_name} [{row_label}]",
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=idx,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
        )
        case_results.append(result)
        if on_result is not None:
            on_result(result)
        statuses.append(str(result["status"]))

    if any(s in {"failed", "error"} for s in statuses):
        return "failed"
    if all(s == "skipped" for s in statuses):
        return "skipped"
    return "passed"


def _is_stateless_independent(
    case_payload: dict[str, Any],
    extracted_vars: set[str],
) -> bool:
    """判定用例是否满足批次内并发安全条件：无上游依赖、不产出变量且不消费上游提取变量。"""
    if case_payload.get("depends_on"):
        return False
    if case_payload.get("extract"):
        return False
    if not extracted_vars:
        return True
    blob = json.dumps(
        {
            "request": case_payload.get("request") or {},
            "assertions": case_payload.get("assertions") or [],
            "dataset_rows": case_payload.get("dataset_rows") or [],
        },
        ensure_ascii=False,
    )
    return not any(var in blob for var in extracted_vars)


def execute_run(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Execute an ordered batch of cases (setup Fail-Fast -> main depends_on -> teardown)."""
    run_id = input_payload.get("run_id")
    base_url = str(input_payload.get("base_url", ""))
    global_vars = dict(input_payload.get("global_vars") or {})
    cases = list(input_payload.get("cases") or [])
    mask_request_headers = bool(input_payload.get("mask_request_headers", True))
    allow_private_networks = bool(input_payload.get("allow_private_network_urls", True))
    raw_allowed = input_payload.get("allowed_target_hosts")
    allowed_target_hosts = (
        tuple(str(h).strip() for h in raw_allowed if isinstance(h, str) and h.strip())
        if isinstance(raw_allowed, list)
        else ()
    )
    max_response_bytes = max(
        1024,
        int(input_payload.get("max_response_bytes") or _DEFAULT_MAX_RESPONSE_BYTES),
    )
    parallelism = max(1, min(20, int(input_payload.get("parallelism") or 1)))

    stream_lock = threading.Lock()
    if stream_path is not None:
        stream_path.parent.mkdir(parents=True, exist_ok=True)
        stream_path.write_text("", encoding="utf-8")

    def _emit_stream_result(item: dict[str, Any]) -> None:
        if stream_path is None:
            return
        line = json.dumps(item, ensure_ascii=False) + "\n"
        with stream_lock:
            with stream_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    setup_cases = [c for c in cases if str(c.get("phase") or "main") == "setup"]
    main_cases = [c for c in cases if str(c.get("phase") or "main") not in {"setup", "teardown"}]
    teardown_cases = [c for c in cases if str(c.get("phase") or "main") == "teardown"]

    extracted_vars: set[str] = set()
    for c_item in cases:
        for rule in c_item.get("extract") or []:
            if isinstance(rule, dict):
                vname = str(rule.get("var_name") or "").strip()
                if vname:
                    extracted_vars.add(vname)

    context_vars: dict[str, Any] = {}
    sensitive_values: list[str] = [
        str(v)
        for v in (input_payload.get("sensitive_values") or [])
        if isinstance(v, str) and v
    ]
    max_load_concurrency = max(1, int(input_payload.get("max_load_concurrency_limit", 200)))
    max_load_requests = max(1, int(input_payload.get("max_load_requests_limit", 5000)))
    per_case_concurrency_cap = max(1, max_load_concurrency // max(1, parallelism))
    for case_item in cases:
        lp = case_item.get("load_profile")
        if isinstance(lp, dict):
            raw_conc = int(lp.get("concurrency", 5) or 5)
            lp["concurrency"] = min(per_case_concurrency_cap, max(1, raw_conc))
            raw_reqs = int(lp.get("total_requests", 10) or 10)
            lp["total_requests"] = min(max_load_requests, max(1, raw_reqs))
    case_results: list[dict[str, Any]] = []
    status_by_code: dict[str, str] = {}
    setup_failed_name: str | None = None
    suite_started = time.perf_counter()

    def _flush_parallel_batch(batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        if len(batch) == 1 or parallelism <= 1:
            for item in batch:
                code = str(item.get("case_code") or "").strip()
                agg = _execute_case_entry(
                    client,
                    base_url,
                    item,
                    global_vars,
                    context_vars,
                    case_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    on_result=_emit_stream_result,
                )
                if code:
                    status_by_code[code] = agg
            return

        frozen_ctx = dict(context_vars)

        def _worker_exec(item: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
            local_results: list[dict[str, Any]] = []
            # 复用外层已禁用 Cookie 持久化的线程安全连接池，
            # 避免每条用例重复初始化 SSLContext 与系统代理开销
            agg = _execute_case_entry(
                client,
                base_url,
                item,
                global_vars,
                dict(frozen_ctx),
                local_results,
                mask_request_headers=mask_request_headers,
                sensitive_values=sensitive_values,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                on_result=_emit_stream_result,
            )
            return agg, local_results

        with ThreadPoolExecutor(max_workers=min(parallelism, len(batch))) as pool:
            futures = [pool.submit(_worker_exec, item) for item in batch]
            for item, fut in zip(batch, futures, strict=True):
                agg, local_results = fut.result()
                case_results.extend(local_results)
                code = str(item.get("case_code") or "").strip()
                if code:
                    status_by_code[code] = agg

    client_limits = httpx.Limits(
        max_connections=max(20, parallelism * 4),
        max_keepalive_connections=max(10, parallelism * 2),
    )
    with create_ssrf_safe_httpx_client(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
        timeout=30.0,
        limits=client_limits,
    ) as client:
        _disable_cookie_persistence(client)
        try:
            # 1. Setup phase (if a setup step fails, fail-fast remaining setup & main cases)
            for case_payload in setup_cases:
                code = str(case_payload.get("case_code") or "").strip()
                skip_reason = (
                    f"Skipped due to setup failure: {setup_failed_name}"
                    if setup_failed_name is not None
                    else None
                )
                agg_status = _execute_case_entry(
                    client,
                    base_url,
                    case_payload,
                    global_vars,
                    context_vars,
                    case_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    skip_reason=skip_reason,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    on_result=_emit_stream_result,
                )
                if code:
                    status_by_code[code] = agg_status
                if setup_failed_name is None and agg_status in {"failed", "error"}:
                    setup_failed_name = str(case_payload.get("name") or code or "setup")

            # 2. Main phase (respect setup Fail-Fast, depends_on, and safe parallelism)
            parallel_batch: list[dict[str, Any]] = []
            for case_payload in main_cases:
                if (
                    parallelism > 1
                    and setup_failed_name is None
                    and _is_stateless_independent(case_payload, extracted_vars)
                ):
                    parallel_batch.append(case_payload)
                    continue

                if parallel_batch:
                    _flush_parallel_batch(parallel_batch)
                    parallel_batch.clear()

                code = str(case_payload.get("case_code") or "").strip()
                skip_reason = None
                if setup_failed_name is not None:
                    skip_reason = f"Skipped due to setup failure: {setup_failed_name}"
                else:
                    raw_deps = case_payload.get("depends_on") or []
                    if isinstance(raw_deps, list):
                        for dep in raw_deps:
                            dep_code = str(dep).strip()
                            if not dep_code:
                                continue
                            dep_status = status_by_code.get(dep_code)
                            if dep_status in {"failed", "error", "skipped"}:
                                skip_reason = (
                                    f"Skipped due to dependency '{dep_code}' ({dep_status})"
                                )
                                break

                agg_status = _execute_case_entry(
                    client,
                    base_url,
                    case_payload,
                    global_vars,
                    context_vars,
                    case_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    skip_reason=skip_reason,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    on_result=_emit_stream_result,
                )
                if code:
                    status_by_code[code] = agg_status

            if parallel_batch:
                _flush_parallel_batch(parallel_batch)
                parallel_batch.clear()
        finally:
            # 3. Teardown phase ALWAYS runs regardless of setup/main failures
            for case_payload in teardown_cases:
                try:
                    _execute_case_entry(
                        client,
                        base_url,
                        case_payload,
                        global_vars,
                        context_vars,
                        case_results,
                        mask_request_headers=mask_request_headers,
                        sensitive_values=sensitive_values,
                        allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                        max_response_bytes=max_response_bytes,
                        on_result=_emit_stream_result,
                    )
                except Exception as exc:
                    safe_td_err = redact_sensitive_payload(
                        f"Teardown execution failed: {exc}",
                        sensitive_values,
                        mask_sensitive_keys=True,
                    )
                    err_item = {
                        "case_id": case_payload.get("case_id"),
                        "case_name": str(case_payload.get("name", "")),
                        "status": "error",
                        "duration_ms": 0,
                        "actual_request": {},
                        "actual_response": {},
                        "assertion_results": [],
                        "coverage_points": list(case_payload.get("coverage_points") or []),
                        "attempts": 1,
                        "dataset_row_index": None,
                        "error_msg": str(safe_td_err),
                    }
                    case_results.append(err_item)
                    _emit_stream_result(err_item)

    total_duration_ms = max(0, int(round((time.perf_counter() - suite_started) * 1000)))
    passed_count = sum(1 for item in case_results if item["status"] == "passed")
    skipped_count = sum(1 for item in case_results if item["status"] == "skipped")
    failed_count = sum(1 for item in case_results if item["status"] in {"failed", "error"})

    return {
        "run_id": run_id,
        "total": len(case_results),
        "passed": passed_count,
        "failed": failed_count,
        "skipped": skipped_count,
        "duration_ms": total_duration_ms,
        "case_results": case_results,
    }


def execute_run_from_files(
    input_path: Path | None,
    output_path: Path,
    *,
    input_payload: dict[str, Any] | None = None,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Read input JSON (from file or memory), stream per-case NDJSON, and persist result JSON."""
    if input_payload is None:
        if input_path is None:
            raise ValueError("Either input_path or input_payload must be provided")
        loaded_payload = json.loads(input_path.read_text(encoding="utf-8"))
    else:
        loaded_payload = input_payload
    result_payload = execute_run(loaded_payload, stream_path=stream_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.with_suffix(".json.tmp")
    tmp_out.write_text(
        json.dumps(result_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    tmp_out.replace(output_path)
    return result_payload


def test_execute_suite() -> None:
    """Pytest entrypoint invoked by runner/worker in an isolated subprocess."""
    input_env = os.environ.get("APIPILOT_RUN_INPUT")
    output_env = os.environ.get("APIPILOT_RUN_OUTPUT")
    stream_env = os.environ.get("APIPILOT_RUN_STREAM")
    assert input_env, "APIPILOT_RUN_INPUT environment variable is required"
    assert output_env, "APIPILOT_RUN_OUTPUT environment variable is required"

    stream_path = Path(stream_env) if stream_env else None
    if input_env == "-":
        stdin_stream = sys.__stdin__ if sys.__stdin__ is not None else sys.stdin
        raw_stdin = stdin_stream.buffer.read().decode("utf-8")
        payload = json.loads(raw_stdin)
        execute_run_from_files(
            None,
            Path(output_env),
            input_payload=payload,
            stream_path=stream_path,
        )
        return

    execute_run_from_files(Path(input_env), Path(output_env), stream_path=stream_path)


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 3:
        raise SystemExit(2)
    if sys.argv[1] == "-":
        raw_in = sys.stdin.buffer.read().decode("utf-8")
        execute_run_from_files(None, Path(sys.argv[2]), input_payload=json.loads(raw_in))
    else:
        execute_run_from_files(Path(sys.argv[1]), Path(sys.argv[2]))
