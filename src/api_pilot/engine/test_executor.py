"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import http.cookiejar
import json
import math
import os
import random
import re
import sys
import threading
import time
import urllib.request
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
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
    _is_sensitive_key_name,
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
    render_template,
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


class _BorrowedTransport(httpx.BaseTransport):
    """借用主 client 底层传输池的轻量代理（close 为 no-op，绝不关闭共享连接池）。"""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


class _AsyncBorrowedTransport(httpx.AsyncBaseTransport):
    """借用主 AsyncClient 底层传输池的轻量代理（aclose 为 no-op，绝不关闭共享连接池）。"""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        return None


def _build_target_url(
    base_url: str,
    path: str,
    *,
    service_urls: dict[str, Any] | None = None,
) -> str:
    """Join base_url (or @service_alias base) and rendered request path cleanly."""
    if path.startswith(("http://", "https://")):
        return path
    if path.startswith("@"):
        raw_after = path[1:]
        split_idx = len(raw_after)
        for sep in ("/", "?"):
            pos = raw_after.find(sep)
            if pos != -1 and pos < split_idx:
                split_idx = pos
        alias = raw_after[:split_idx].strip()
        rest = raw_after[split_idx:]
        if not alias or not isinstance(service_urls, dict) or alias not in service_urls:
            raise ValueError(
                f"Unknown service alias '@{alias}' in path {path!r}: "
                "configure it in Environment.service_urls"
            )
        svc_base = str(service_urls[alias]).rstrip("/")
        if not rest:
            return svc_base
        if rest.startswith(("?", "/")):
            return f"{svc_base}{rest}"
        return f"{svc_base}/{rest}"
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


def _decode_multipart_file_item(
    key: str,
    raw_val: dict[str, Any],
) -> tuple[tuple[str, bytes, str], dict[str, Any]]:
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
    meta = {
        "filename": filename,
        "content_type": content_type,
        "size_bytes": len(raw_bytes),
    }
    return (filename, raw_bytes, content_type), meta


def _build_multipart_payload(
    multipart_body: dict[str, Any],
) -> tuple[dict[str, str], list[tuple[str, tuple[str, bytes, str]]], dict[str, Any]]:
    """Split declarative multipart_body into httpx form data, multi-file tuples, and snapshot."""
    form_fields: dict[str, str] = {}
    file_parts: list[tuple[str, tuple[str, bytes, str]]] = []
    snapshot: dict[str, Any] = {}

    for field_name, raw_val in multipart_body.items():
        key = str(field_name)
        if isinstance(raw_val, dict) and (
            "filename" in raw_val or "content" in raw_val or "content_base64" in raw_val
        ):
            file_tuple, meta = _decode_multipart_file_item(key, raw_val)
            file_parts.append((key, file_tuple))
            snapshot[key] = meta
        elif isinstance(raw_val, list):
            metas: list[dict[str, Any]] = []
            for item in raw_val:
                if isinstance(item, dict) and (
                    "filename" in item or "content" in item or "content_base64" in item
                ):
                    file_tuple, meta = _decode_multipart_file_item(key, item)
                    file_parts.append((key, file_tuple))
                    metas.append(meta)
            snapshot[key] = metas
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


def _merge_request_headers(
    default_headers: dict[str, str] | None,
    case_headers: dict[str, Any] | None,
    *,
    auth_header: tuple[str, str] | None = None,
) -> dict[str, str]:
    """合并环境默认头、自动鉴权头与用例显式头（大小写无关，后者优先，空串可显式清空默认头）。"""
    merged: dict[str, str] = {}
    key_map: dict[str, str] = {}

    if default_headers:
        for k, v in default_headers.items():
            if v is None:
                continue
            ks = str(k)
            lk = ks.lower()
            if lk in key_map:
                merged.pop(key_map[lk], None)
            key_map[lk] = ks
            merged[ks] = str(v)

    if auth_header is not None:
        ak, av = auth_header
        if av:
            lak = ak.lower()
            if lak in key_map:
                merged.pop(key_map[lak], None)
            key_map[lak] = ak
            merged[ak] = av

    if case_headers:
        for k, v in case_headers.items():
            if v is None:
                continue
            ks = str(k)
            lk = ks.lower()
            if str(v) == "":
                # 允许用例用空字符串显式清除默认头/自动鉴权头（如测试 401 未授权场景）
                old_k = key_map.pop(lk, None)
                if old_k is not None:
                    merged.pop(old_k, None)
                continue
            if lk in key_map:
                merged.pop(key_map[lk], None)
            key_map[lk] = ks
            merged[ks] = str(v)

    return merged


def _prepare_request_kwargs(
    base_url: str,
    rendered_request: dict[str, Any],
    unresolved_vars: list[str],
    *,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build httpx request kwargs and actual_request snapshot."""
    target_url = _build_target_url(
        base_url,
        rendered_request["path"],
        service_urls=service_urls,
    )
    headers = _merge_request_headers(
        rendered_default_headers,
        rendered_request.get("headers") or {},
        auth_header=auth_header,
    )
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
    crossed_origin = False

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        if crossed_origin:
            async with httpx.AsyncClient(
                transport=_AsyncBorrowedTransport(async_client._transport),
                follow_redirects=False,
                timeout=async_client.timeout,
            ) as isolated_async:
                _disable_cookie_persistence(isolated_async)
                async with isolated_async.stream(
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

                    chunks_iso: list[bytes] = []
                    total_iso = 0
                    async for chunk in resp.aiter_bytes():
                        total_iso += len(chunk)
                        if total_iso > max_response_bytes:
                            raise ValueError(
                                f"Response body exceeded maximum allowed size of "
                                f"{max_response_bytes} bytes"
                            )
                        chunks_iso.append(chunk)
                    return httpx.Response(
                        status_code=resp.status_code,
                        headers=resp.headers,
                        content=b"".join(chunks_iso),
                        request=resp.request,
                    )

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
                        crossed_origin = True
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
    crossed_origin = False

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        if crossed_origin:
            # 跨源跳转借用独立传输建临时空 CookieJar 客户端，隔离 Cookie 且保留原站 persist_cookies
            with httpx.Client(
                transport=_BorrowedTransport(client._transport),
                follow_redirects=False,
                timeout=client.timeout,
            ) as isolated_sync:
                _disable_cookie_persistence(isolated_sync)
                with isolated_sync.stream(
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

                    chunks_iso: list[bytes] = []
                    total_iso = 0
                    for chunk in resp.iter_bytes():
                        total_iso += len(chunk)
                        if total_iso > max_response_bytes:
                            raise ValueError(
                                f"Response body exceeded maximum allowed size of "
                                f"{max_response_bytes} bytes"
                            )
                        chunks_iso.append(chunk)
                    return httpx.Response(
                        status_code=resp.status_code,
                        headers=resp.headers,
                        content=b"".join(chunks_iso),
                        request=resp.request,
                    )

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
                        crossed_origin = True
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
    verify_tls: bool = True,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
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
        verify=verify_tls,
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
                        base_url,
                        rendered,
                        unresolved,
                        service_urls=service_urls,
                        rendered_default_headers=rendered_default_headers,
                        auth_header=auth_header,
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
    persist_cookies: bool = False,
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


class _EnvAuthManager:
    """环境级自动鉴权与并发单飞 401 透明续期管理器（全程脱敏）。"""

    def __init__(
        self,
        auth_config: dict[str, Any] | None,
        *,
        client: httpx.Client,
        base_url: str,
        service_urls: dict[str, Any] | None,
        global_vars: dict[str, Any],
        context_vars: dict[str, Any],
        sensitive_values: list[str],
        allow_private_networks: bool,
        allowed_target_hosts: tuple[str, ...],
        max_response_bytes: int,
        sensitive_lock: threading.Lock | None = None,
    ) -> None:
        self.cfg = dict(auth_config) if isinstance(auth_config, dict) and auth_config else {}
        self.enabled = bool(self.cfg.get("type"))
        self.client = client
        self.base_url = base_url
        self.service_urls = service_urls or {}
        self.global_vars = global_vars
        self.context_vars = context_vars
        self.sensitive_values = sensitive_values
        self.allow_private_networks = allow_private_networks
        self.allowed_target_hosts = allowed_target_hosts
        self.max_response_bytes = max_response_bytes
        self._sensitive_lock = sensitive_lock
        self._lock = threading.Lock()
        self.token_epoch = 0
        self.refresh_count = 0
        self.max_refreshes = 5
        self.current_token: str | None = None
        self.last_status_code: int | None = None

    @property
    def inject_header(self) -> str:
        return str(self.cfg.get("inject_header") or "Authorization").strip()

    @property
    def token_prefix(self) -> str:
        raw = self.cfg.get("token_prefix")
        return str(raw if raw is not None else "Bearer")

    @property
    def export_var(self) -> str:
        return str(self.cfg.get("export_var") or "access_token").strip()

    @property
    def refresh_on_401(self) -> bool:
        return bool(self.cfg.get("refresh_on_401", True))

    def _add_sensitive(self, raw_val: str | None) -> None:
        if not raw_val:
            return
        with (self._sensitive_lock or nullcontext()):
            if raw_val not in self.sensitive_values:
                self.sensitive_values.append(raw_val)

    def _build_auth_header_locked(self) -> tuple[str, str] | None:
        if not self.enabled or not self.current_token:
            return None
        prefix = self.token_prefix.strip()
        val = f"{prefix} {self.current_token}" if prefix else self.current_token
        return self.inject_header, val

    def get_auth_snapshot(self) -> tuple[int, str | None, tuple[str, str] | None]:
        """原子获取当前 (token_epoch, current_token, auth_header)，消除并发 401 竞态。"""
        with self._lock:
            return self.token_epoch, self.current_token, self._build_auth_header_locked()

    def current_auth_header(self) -> tuple[str, str] | None:
        with self._lock:
            return self._build_auth_header_locked()

    def _perform_handshake(self) -> str:
        auth_type = str(self.cfg.get("type") or "")
        with httpx.Client(
            transport=_BorrowedTransport(self.client._transport),
            follow_redirects=False,
            timeout=self.client.timeout,
        ) as auth_client:
            _disable_cookie_persistence(auth_client)
            if auth_type == "oauth2_client_credentials":
                def _render_oauth_field(field_name: str, raw_value: Any) -> str:
                    normalized = "" if raw_value is None else str(raw_value)
                    rendered = render_template(
                        normalized,
                        context_vars=self.context_vars,
                        global_vars=self.global_vars,
                    )
                    rendered_str = "" if rendered is None else str(rendered)
                    unresolved = find_unresolved_placeholders(rendered_str)
                    if unresolved:
                        raise ValueError(
                            f"OAuth2 {field_name} contains unresolved placeholder(s): "
                            f"{', '.join(unresolved)}"
                        )
                    return rendered_str.strip()

                token_url = _render_oauth_field("token_url", self.cfg.get("token_url"))
                if not token_url:
                    raise ValueError("OAuth2 token_url cannot be empty")
                client_id = _render_oauth_field("client_id", self.cfg.get("client_id"))
                scope = _render_oauth_field("scope", self.cfg.get("scope"))
                audience = _render_oauth_field("audience", self.cfg.get("audience"))
                secret_key = str(self.cfg.get("client_secret_key") or "").strip()
                secret_val = self.context_vars.get(secret_key)
                if secret_val is None:
                    secret_val = self.global_vars.get(secret_key)
                if not secret_val:
                    raise ValueError(
                        f"Environment secret_vars missing key {secret_key!r} for OAuth2 auth_config"
                    )
                secret_str = str(secret_val)
                self._add_sensitive(secret_str)
                form_data: dict[str, str] = {
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": secret_str,
                }
                if scope:
                    form_data["scope"] = scope
                if audience:
                    form_data["audience"] = audience
                target_url = _build_target_url(
                    self.base_url,
                    token_url,
                    service_urls=self.service_urls,
                )
                resp = _send_bounded_request(
                    auth_client,
                    {"method": "POST", "url": target_url, "data": form_data},
                    allow_private_networks=self.allow_private_networks,
                    allowed_target_hosts=self.allowed_target_hosts,
                    max_response_bytes=self.max_response_bytes,
                )
                self.last_status_code = resp.status_code
                if not (200 <= resp.status_code < 300):
                    raise RuntimeError(
                        f"OAuth2 token endpoint returned HTTP {resp.status_code}"
                    )
                body = resp.json()
                if not isinstance(body, dict) or not body.get("access_token"):
                    raise RuntimeError("OAuth2 token response missing 'access_token'")
                token_val = str(body["access_token"])
            elif auth_type == "http_login":
                raw_req = {
                    "method": str(self.cfg.get("method") or "POST"),
                    "path": str(self.cfg.get("path_or_url") or "/login"),
                    "headers": dict(self.cfg.get("headers") or {}),
                    "query": {},
                    "json_body": self.cfg.get("json_body"),
                    "form_body": self.cfg.get("form_body"),
                }
                render_errs: list[str] = []
                rendered = render_request_spec(
                    raw_req,
                    context_vars=self.context_vars,
                    global_vars=self.global_vars,
                    render_errors=render_errs,
                )
                unresolved = find_unresolved_placeholders(rendered)
                if unresolved:
                    joined_unres = ", ".join(unresolved)
                    raise ValueError(
                        f"Unresolved placeholders in http_login auth_config: {joined_unres}"
                    )
                req_kwargs, _snap = _prepare_request_kwargs(
                    self.base_url,
                    rendered,
                    unresolved,
                    service_urls=self.service_urls,
                )
                resp = _send_bounded_request(
                    auth_client,
                    req_kwargs,
                    allow_private_networks=self.allow_private_networks,
                    allowed_target_hosts=self.allowed_target_hosts,
                    max_response_bytes=self.max_response_bytes,
                )
                self.last_status_code = resp.status_code
                if not (200 <= resp.status_code < 300):
                    raise RuntimeError(
                        f"http_login endpoint returned HTTP {resp.status_code}"
                    )
                try:
                    resp_json = resp.json()
                except ValueError:
                    resp_json = None
                tmp_ctx: dict[str, Any] = {}
                extract_errs: list[str] = []
                local_sens: list[str] = []
                extract_variables(
                    resp_json,
                    [
                        {
                            "var_name": self.export_var,
                            "source": str(self.cfg.get("extract_source") or "json"),
                            "expression": str(self.cfg.get("extract_expr") or ""),
                            "required": True,
                            "sensitive": True,
                        }
                    ],
                    tmp_ctx,
                    response_headers=dict(resp.headers),
                    response_cookies=_parse_response_cookies(resp),
                    response_text=resp.text,
                    extraction_errors=extract_errs,
                    sensitive_values=local_sens,
                )
                for sv in local_sens:
                    self._add_sensitive(sv)
                if extract_errs or self.export_var not in tmp_ctx or not tmp_ctx[self.export_var]:
                    raise RuntimeError(
                        f"http_login failed to extract {self.export_var}: "
                        + ("; ".join(extract_errs) if extract_errs else "empty token")
                    )
                token_val = str(tmp_ctx[self.export_var])
            else:
                raise ValueError(f"Unsupported environment auth_config type: {auth_type!r}")

        self.current_token = token_val
        self.context_vars[self.export_var] = token_val
        self._add_sensitive(token_val)
        prefix = self.token_prefix.strip()
        if prefix:
            self._add_sensitive(f"{prefix} {token_val}")
        self.token_epoch += 1
        return token_val

    def ensure_initial(self) -> str | None:
        """执行启动期初始鉴权握手；失败时返回脱敏错误摘要而不抛出异常。"""
        if not self.enabled:
            return None
        try:
            with self._lock:
                self._perform_handshake()
            return None
        except Exception as exc:
            with (self._sensitive_lock or nullcontext()):
                snap_sens = tuple(self.sensitive_values)
            safe_msg = redact_sensitive_payload(
                str(exc),
                snap_sens,
                mask_sensitive_keys=True,
            )
            return f"Environment auth_config handshake failed: {safe_msg}"

    def refresh_if_needed(self, seen_epoch: int) -> bool:
        """并发单飞刷新 Token；若已有其他线程完成刷新则直接复用新 epoch。"""
        if not self.enabled or not self.refresh_on_401:
            return False
        with self._lock:
            if self.token_epoch != seen_epoch:
                return True
            if self.refresh_count >= self.max_refreshes:
                return False
            self.refresh_count += 1
            try:
                self._perform_handshake()
                return True
            except Exception:
                return False

    def should_refresh_for_case(
        self,
        raw_request: dict[str, Any],
        assertions: list[dict[str, Any]],
        poll_cfg: dict[str, Any] | None,
    ) -> bool:
        if not self.enabled or not self.refresh_on_401:
            return False
        # 若用例预期状态码包含 401（如鉴权失败/安全测试），严禁自动刷新掩盖 401
        all_rules = list(assertions)
        if isinstance(poll_cfg, dict) and isinstance(poll_cfg.get("until_assertions"), list):
            all_rules.extend(poll_cfg["until_assertions"])
        for rule in all_rules:
            if not isinstance(rule, dict) or rule.get("type") != "status_code":
                continue
            exp = rule.get("expected")
            if isinstance(exp, int) and exp == 401:
                return False
            if isinstance(exp, str) and "401" in exp:
                return False
            if isinstance(exp, list) and any(str(x).strip() == "401" for x in exp):
                return False

        # 用例显式覆盖注入头时，仅当引用 export_var 才允许自动 401 续期（豁免跨角色与字面量）
        raw_headers = raw_request.get("headers") or {}
        if isinstance(raw_headers, dict):
            inject_lower = self.inject_header.lower()
            export_pattern = re.compile(rf"\{{\{{\s*{re.escape(self.export_var)}\s*\}}\}}")
            for hk, hv in raw_headers.items():
                if str(hk).strip().lower() == inject_lower:
                    hv_str = "" if hv is None else str(hv)
                    if not export_pattern.search(hv_str):
                        return False
        return True


def _resolve_var_path(merged_vars: dict[str, Any], raw_expr: str) -> tuple[bool, Any]:
    """支持扁平变量名与 dot 路径（如 'data.items'）直接查找。"""
    key = raw_expr.strip()
    if key in merged_vars:
        return True, merged_vars[key]
    if "." in key:
        curr: Any = merged_vars
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def _evaluate_skip_if(
    skip_if: dict[str, Any] | None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
) -> str | None:
    """在发包前求值声明式 skip_if 条件，命中时返回跳过原因，否则返回 None。"""
    if not isinstance(skip_if, dict) or not skip_if.get("left"):
        return None
    merged_vars = {**global_vars, **context_vars}
    raw_left = str(skip_if.get("left") or "").strip()
    op = str(skip_if.get("operator") or "eq").strip().lower()
    raw_right = skip_if.get("right", "")
    reason = str(skip_if.get("reason") or "").strip()

    if "{{" not in raw_left:
        found, direct_val = _resolve_var_path(merged_vars, raw_left)
        left_val: Any = direct_val if found else None
    else:
        left_val = render_template(raw_left, context_vars=context_vars, global_vars=global_vars)
        if isinstance(left_val, str) and find_unresolved_placeholders(left_val):
            left_val = None

    right_val = render_template(raw_right, context_vars=context_vars, global_vars=global_vars)

    def _is_empty(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, str):
            return val.strip() == ""
        if isinstance(val, (list, dict, set, tuple)):
            return len(val) == 0
        return False

    matched = False
    if op == "empty":
        matched = _is_empty(left_val)
    elif op == "not_empty":
        matched = not _is_empty(left_val)
    elif op == "eq":
        matched = (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "ne":
        matched = not (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) in left_val
        elif left_val is not None:
            matched = str(right_val) in str(left_val)
    elif op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val not in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) not in left_val
        else:
            matched = left_val is None or str(right_val) not in str(left_val)

    if matched:
        return reason or f"Skipped by skip_if ({raw_left} {op})"
    return None


_DEBUG_MAX_EXTRACTED_VARS = 100
_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS = 4096


def _build_debug_extracted_preview(
    step_extracted: dict[str, Any],
    extract_rules: list[dict[str, Any]],
    *,
    snap_sensitive: tuple[str, ...],
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
) -> dict[str, dict[str, Any]]:
    """为单用例调试生成严格脱敏后的提取变量预览（仅包含本步提取变量，禁止混入环境变量）。"""
    if not step_extracted:
        return {}
    rule_sensitive_map: dict[str, bool] = {}
    rule_source_map: dict[str, str] = {}
    for rule in extract_rules:
        if not isinstance(rule, dict):
            continue
        vname = str(rule.get("var_name") or "").strip()
        if not vname:
            continue
        # 同名规则 sensitive 标记按 OR 合并，防止后续非敏感规则覆盖
        rule_sensitive_map[vname] = rule_sensitive_map.get(vname, False) or bool(
            rule.get("sensitive", False)
        )
        rule_source_map[vname] = str(rule.get("source") or "json")

    previews: dict[str, dict[str, Any]] = {}
    for idx, (var_name, raw_val) in enumerate(step_extracted.items()):
        if idx >= _DEBUG_MAX_EXTRACTED_VARS:
            break
        raw_str = "" if raw_val is None else str(raw_val)
        src = rule_source_map.get(var_name, "json")
        force_mask = (
            rule_sensitive_map.get(var_name, False)
            or _is_sensitive_key_name(var_name)
            or var_name in secret_keys
            or (bool(auth_export_var) and var_name == auth_export_var)
        )
        if force_mask:
            previews[var_name] = {
                "value": "***",
                "masked": True,
                "source": src,
                "length": len(raw_str),
            }
            continue

        redacted = redact_sensitive_payload(
            raw_val,
            snap_sensitive,
            mask_sensitive_keys=True,
        )
        was_masked = redacted != raw_val
        if isinstance(redacted, str):
            preview_val: Any = (
                redacted
                if len(redacted) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                else f"{redacted[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            )
        elif isinstance(redacted, (int, float, bool)) or redacted is None:
            preview_val = redacted
        else:
            try:
                encoded = json.dumps(redacted, ensure_ascii=False)
                if len(encoded) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS:
                    preview_val = redacted
                else:
                    preview_val = f"{encoded[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            except (TypeError, ValueError):
                fallback = str(redacted)
                preview_val = (
                    fallback
                    if len(fallback) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                    else f"{fallback[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
                )
        previews[var_name] = {
            "value": preview_val,
            "masked": was_masked,
            "source": src,
            "length": len(raw_str),
        }
    return previews


def _execute_single_request_core(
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
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
) -> dict[str, Any]:
    """Execute one standardized test case (single or load_profile), handling 401 auto-refresh."""
    case_id = case_payload.get("case_id")
    case_name = case_name_override or str(case_payload.get("name", ""))
    raw_request = dict(case_payload.get("request") or {})
    extract_rules = list(case_payload.get("extract") or [])
    assertions = list(case_payload.get("assertions") or [])
    endpoint_response_schema = case_payload.get("endpoint_response_schema")
    load_profile = case_payload.get("load_profile")
    effective_global_vars = dict(global_vars)
    if service_urls:
        effective_global_vars.setdefault("service_urls", dict(service_urls))
    effective_context = {**context_vars, **(row_vars or {})}
    active_sensitive = sensitive_values if sensitive_values is not None else []

    def _snapshot_sensitive() -> tuple[str, ...]:
        if not active_sensitive:
            return ()
        with (sensitive_lock or nullcontext()):
            return tuple(active_sensitive)

    def _record_sensitive(new_vals: list[str]) -> None:
        if not new_vals or sensitive_values is None:
            return
        with (sensitive_lock or nullcontext()):
            for item in new_vals:
                if item and item not in sensitive_values:
                    sensitive_values.append(item)

    rendered_default_headers: dict[str, str] = {}
    if default_headers:
        raw_def_rendered = render_template(
            default_headers,
            context_vars=effective_context,
            global_vars=effective_global_vars,
        )
        if isinstance(raw_def_rendered, dict):
            rendered_default_headers = {
                str(k): str(v) for k, v in raw_def_rendered.items() if v is not None
            }
    if auth_manager is not None:
        seen_auth_epoch, _, active_auth_header = auth_manager.get_auth_snapshot()
    else:
        seen_auth_epoch, active_auth_header = 0, None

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
                effective_global_vars,
                load_profile,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                verify_tls=verify_tls,
                service_urls=service_urls,
                rendered_default_headers=rendered_default_headers,
                auth_header=active_auth_header,
            )
        )
        unresolved_vars = list(actual_request.get("unresolved_vars") or [])
        response_json: Any = None
        response_headers: dict[str, str] = {}
        response_cookies: dict[str, str] = {}
        resp_status = 0
        resp_text_full = ""
        resp_text_preview = ""
        resp_bytes_raw = b""
        resp_sha256: str | None = None
        resp_byte_len: int | None = None
        if sample_resp is not None:
            resp_status = int(load_metrics.get("dominant_status") or sample_resp.status_code)
            response_headers = dict(sample_resp.headers)
            response_cookies = _parse_response_cookies(sample_resp)
            resp_bytes_raw = sample_resp.content
            resp_byte_len = len(resp_bytes_raw)
            resp_sha256 = hashlib.sha256(resp_bytes_raw).hexdigest()
            resp_text_full = sample_resp.text
            resp_text_preview = resp_text_full[:_MAX_TEXT_PREVIEW]
            try:
                response_json = sample_resp.json()
            except ValueError:
                response_json = None

        extraction_errors: list[str] = []
        local_sens: list[str] = []
        lp_extracted = extract_variables(
            response_json,
            extract_rules,
            context_vars,
            response_headers=response_headers,
            response_cookies=response_cookies,
            response_text=resp_text_full,
            response_bytes=resp_bytes_raw,
            response_sha256=resp_sha256,
            response_byte_length=resp_byte_len,
            extraction_errors=extraction_errors,
            sensitive_values=local_sens,
        )
        _record_sensitive(local_sens)

        actual_response: dict[str, Any] = {
            "status_code": resp_status,
            "headers": sanitize_response_headers_snapshot(
                response_headers,
                mask_headers=mask_request_headers,
            ),
            "json": _bound_persisted_json(response_json, resp_text_full),
            "text": resp_text_preview,
            "duration_ms": duration_ms,
            "load_metrics": load_metrics,
        }
        if resp_byte_len is not None:
            actual_response["byte_length"] = resp_byte_len
        if resp_sha256 is not None:
            actual_response["sha256"] = resp_sha256
        assertion_results = evaluate_assertions(
            assertions,
            status_code=resp_status,
            response_json=response_json,
            duration_ms=duration_ms,
            response_headers=response_headers,
            response_text=resp_text_full,
            response_byte_length=resp_byte_len,
            response_sha256=resp_sha256,
            endpoint_response_schema=(
                endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
            ),
            context_vars=effective_context,
            global_vars=effective_global_vars,
            load_metrics=load_metrics,
        )
        all_passed, error_msg = _finalize_case_outcome(
            assertion_results,
            unresolved_vars,
            extra_errors=extraction_errors,
        )
        snap_sensitive = _snapshot_sensitive()
        safe_response = (
            redact_sensitive_payload(actual_response, snap_sensitive)
            if snap_sensitive
            else actual_response
        )
        safe_assertions = (
            redact_sensitive_payload(assertion_results, snap_sensitive)
            if snap_sensitive
            else assertion_results
        )
        safe_error_msg = (
            redact_sensitive_payload(error_msg, snap_sensitive)
            if snap_sensitive and error_msg is not None
            else error_msg
        )
        lp_result: dict[str, Any] = {
            "case_id": case_id,
            "case_name": case_name,
            "status": "passed" if all_passed else "failed",
            "duration_ms": duration_ms,
            "actual_request": sanitize_request_snapshot(
                actual_request,
                mask_headers=mask_request_headers,
                sensitive_values=snap_sensitive,
            ),
            "actual_response": safe_response,
            "assertion_results": safe_assertions,
            "coverage_points": effective_coverage_points,
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": safe_error_msg,
        }
        if include_extracted_vars:
            lp_result["extracted_vars"] = _build_debug_extracted_preview(
                lp_extracted,
                extract_rules,
                snap_sensitive=snap_sensitive,
                secret_keys=secret_keys,
                auth_export_var=auth_export_var,
            )
        return lp_result

    render_errors: list[str] = []
    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=effective_global_vars,
        render_errors=render_errors,
    )
    unresolved_vars = find_unresolved_placeholders(rendered_request)
    try:
        request_kwargs, actual_request = _prepare_request_kwargs(
            base_url,
            rendered_request,
            unresolved_vars,
            service_urls=service_urls,
            rendered_default_headers=rendered_default_headers,
            auth_header=active_auth_header,
        )
    except ValueError as prep_exc:
        err_msg = f"Invalid request specification: {prep_exc}"
        snap_sensitive = _snapshot_sensitive()
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": sanitize_request_snapshot(
                dict(rendered_request),
                mask_headers=mask_request_headers,
                sensitive_values=snap_sensitive,
            ),
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": effective_coverage_points,
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": (
                redact_sensitive_payload(err_msg, snap_sensitive)
                if snap_sensitive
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
    allow_401_refresh = (
        auth_manager is not None
        and auth_manager.should_refresh_for_case(
            raw_request,
            assertions,
            poll_cfg if isinstance(poll_cfg, dict) else None,
        )
    )

    def _send_once_with_401_refresh(
        cur_kwargs: dict[str, Any],
        cur_actual_req: dict[str, Any],
        used_epoch: int,
    ) -> tuple[
        httpx.Response | None,
        Exception | None,
        int,
        list[dict[str, Any]],
        str | None,
        dict[str, Any],
        dict[str, Any],
        int,
    ]:
        nonlocal unresolved_vars
        resp, send_exc, tries, hist, blocked = _send_with_safe_retry(
            client,
            cur_kwargs,
            retry_cfg,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            persist_cookies=persist_cookies,
        )
        if (
            resp is not None
            and resp.status_code == 401
            and allow_401_refresh
            and auth_manager is not None
            and auth_manager.refresh_if_needed(used_epoch)
        ):
            # 原子读取刷新后新 Token 与新 epoch 并重渲染请求，失败直接报错绝不重放旧凭据
            new_epoch, new_tok, refreshed_header = auth_manager.get_auth_snapshot()
            if new_tok is not None:
                effective_context[auth_manager.export_var] = new_tok
            rerendered_def_headers: dict[str, str] = {}
            if default_headers:
                raw_def = render_template(
                    default_headers,
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                )
                if isinstance(raw_def, dict):
                    rerendered_def_headers = {
                        str(k): str(v) for k, v in raw_def.items() if v is not None
                    }
            rerendered_req = render_request_spec(
                raw_request,
                context_vars=effective_context,
                global_vars=effective_global_vars,
                render_errors=render_errors,
            )
            new_unresolved = find_unresolved_placeholders(rerendered_req)
            unresolved_vars = new_unresolved
            try:
                cur_kwargs, cur_actual_req = _prepare_request_kwargs(
                    base_url,
                    rerendered_req,
                    new_unresolved,
                    service_urls=service_urls,
                    rendered_default_headers=rerendered_def_headers,
                    auth_header=refreshed_header,
                )
            except ValueError as prep_exc:
                return None, prep_exc, tries, hist, blocked, cur_kwargs, cur_actual_req, new_epoch
            resp2, exc2, tries2, hist2, blocked2 = _send_with_safe_retry(
                client,
                cur_kwargs,
                retry_cfg,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                persist_cookies=persist_cookies,
            )
            return (
                resp2,
                exc2,
                tries + tries2,
                [*hist, *hist2],
                blocked2 or blocked,
                cur_kwargs,
                cur_actual_req,
                new_epoch,
            )
        return resp, send_exc, tries, hist, blocked, cur_kwargs, cur_actual_req, used_epoch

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
            (
                resp,
                send_exc,
                tries,
                hist,
                blocked,
                request_kwargs,
                actual_request,
                seen_auth_epoch,
            ) = _send_once_with_401_refresh(request_kwargs, actual_request, seen_auth_epoch)
            total_attempts += tries
            attempt_history.extend(hist)
            if blocked:
                retry_blocked_reason = blocked
            response = resp
            req_exc = send_exc
            if isinstance(send_exc, (ValueError, SSRFBlockedError)):
                break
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
                    global_vars=effective_global_vars,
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
                if auth_manager is not None:
                    seen_auth_epoch, _, rep_auth_header = auth_manager.get_auth_snapshot()
                else:
                    seen_auth_epoch, rep_auth_header = 0, None
                rendered_request = render_request_spec(
                    raw_request,
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                    render_errors=render_errors,
                )
                unresolved_vars = find_unresolved_placeholders(rendered_request)
                try:
                    request_kwargs, actual_request = _prepare_request_kwargs(
                        base_url,
                        rendered_request,
                        unresolved_vars,
                        service_urls=service_urls,
                        rendered_default_headers=rendered_default_headers,
                        auth_header=rep_auth_header,
                    )
                except ValueError as prep_exc:
                    req_exc = prep_exc
                    break
            (
                resp,
                send_exc,
                tries,
                hist,
                blocked,
                request_kwargs,
                actual_request,
                seen_auth_epoch,
            ) = _send_once_with_401_refresh(request_kwargs, actual_request, seen_auth_epoch)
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
        snap_sensitive = _snapshot_sensitive()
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
                sensitive_values=snap_sensitive,
            ),
            "actual_response": (
                redact_sensitive_payload(raw_err_response, snap_sensitive)
                if snap_sensitive and raw_err_response
                else raw_err_response
            ),
            "assertion_results": [],
            "coverage_points": effective_coverage_points,
            "attempts": total_attempts or 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": (
                redact_sensitive_payload(raw_err_msg, snap_sensitive)
                if snap_sensitive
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
    resp_bytes_raw = response.content
    resp_byte_len = len(resp_bytes_raw)
    resp_sha256 = hashlib.sha256(resp_bytes_raw).hexdigest()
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
        "byte_length": resp_byte_len,
        "sha256": resp_sha256,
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
    local_sens_main: list[str] = []
    step_extracted = extract_variables(
        response_json,
        extract_rules,
        context_vars,
        response_headers=response_headers,
        response_cookies=response_cookies,
        response_text=resp_text_full,
        response_bytes=resp_bytes_raw,
        response_sha256=resp_sha256,
        response_byte_length=resp_byte_len,
        extraction_errors=extraction_errors,
        sensitive_values=local_sens_main,
    )
    _record_sensitive(local_sens_main)

    assertion_results = evaluate_assertions(
        assertions,
        status_code=response.status_code,
        response_json=response_json,
        duration_ms=duration_ms,
        response_headers=response_headers,
        response_text=resp_text_full,
        response_byte_length=resp_byte_len,
        response_sha256=resp_sha256,
        endpoint_response_schema=(
            endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
        ),
        context_vars=effective_context,
        global_vars=effective_global_vars,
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

    snap_sensitive = _snapshot_sensitive()
    safe_response = (
        redact_sensitive_payload(actual_response, snap_sensitive)
        if snap_sensitive
        else actual_response
    )
    safe_assertions = (
        redact_sensitive_payload(assertion_results, snap_sensitive)
        if snap_sensitive
        else assertion_results
    )
    safe_error_msg = (
        redact_sensitive_payload(error_msg, snap_sensitive)
        if snap_sensitive and error_msg is not None
        else error_msg
    )

    core_result: dict[str, Any] = {
        "case_id": case_id,
        "case_name": case_name,
        "status": "passed" if all_passed else "failed",
        "duration_ms": duration_ms,
        "actual_request": sanitize_request_snapshot(
            actual_request,
            mask_headers=mask_request_headers,
            sensitive_values=snap_sensitive,
        ),
        "actual_response": safe_response,
        "assertion_results": safe_assertions,
        "coverage_points": effective_coverage_points,
        "attempts": total_attempts or 1,
        "dataset_row_index": dataset_row_index,
        "error_msg": safe_error_msg,
    }
    if include_extracted_vars:
        core_result["extracted_vars"] = _build_debug_extracted_preview(
            step_extracted,
            extract_rules,
            snap_sensitive=snap_sensitive,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
        )
    return core_result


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
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
) -> dict[str, Any]:
    """Execute one standardized test case, evaluating skip_if and aggregating for_each."""
    case_name = case_name_override or str(case_payload.get("name", ""))
    effective_ctx = {**context_vars, **(row_vars or {})}
    skip_reason = _evaluate_skip_if(case_payload.get("skip_if"), effective_ctx, global_vars)
    if skip_reason is not None:
        return _make_skipped_result(
            case_payload,
            reason=skip_reason,
            case_name_override=case_name,
            dataset_row_index=dataset_row_index,
        )

    for_each_cfg = case_payload.get("for_each")
    if not isinstance(for_each_cfg, dict) or not for_each_cfg.get("items_var"):
        return _execute_single_request_core(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=row_vars,
            case_name_override=case_name_override,
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=dataset_row_index,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
        )

    lp_cfg = case_payload.get("load_profile")
    if isinstance(lp_cfg, dict) and lp_cfg:
        return {
            "case_id": case_payload.get("case_id"),
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": "for_each cannot be combined with load_profile",
        }

    items_var = str(for_each_cfg["items_var"]).strip()
    item_alias = str(for_each_cfg.get("item_alias") or "item").strip()
    index_alias = str(for_each_cfg.get("index_alias") or "loop_index").strip()
    max_iter = max(1, min(50, int(for_each_cfg.get("max_iterations") or 20)))

    merged_lookup = {**global_vars, **effective_ctx}
    found, items_val = _resolve_var_path(merged_lookup, items_var)
    if not found or items_val is None or items_val == []:
        return _make_skipped_result(
            case_payload,
            reason=f"Skipped: for_each list '{items_var}' is empty",
            case_name_override=case_name,
            dataset_row_index=dataset_row_index,
        )
    if not isinstance(items_val, list):
        return {
            "case_id": case_payload.get("case_id"),
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": f"for_each items_var '{items_var}' must resolve to a list",
        }

    bounded_items = items_val[:max_iter]
    iterations_summary: list[dict[str, Any]] = []
    merged_extracted_vars: dict[str, Any] = {}
    last_res: dict[str, Any] | None = None
    first_fail_res: dict[str, Any] | None = None
    total_duration = 0
    total_attempts = 0
    all_errors: list[str] = []

    def _preview_loop_item(val: Any) -> Any:
        if isinstance(val, (int, float, bool)) or val is None:
            return val
        if isinstance(val, str):
            return val if len(val) <= 512 else f"{val[:509]}..."
        try:
            encoded = json.dumps(val, ensure_ascii=False)
        except (TypeError, ValueError):
            raw_str = str(val)
            return raw_str if len(raw_str) <= 512 else f"{raw_str[:509]}..."
        return val if len(encoded) <= 512 else f"{encoded[:509]}..."

    for idx, item_val in enumerate(bounded_items):
        iter_row = {**(row_vars or {}), item_alias: item_val, index_alias: idx}
        res = _execute_single_request_core(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=iter_row,
            case_name_override=f"{case_name} [#{idx}]",
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=dataset_row_index,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
        )
        if include_extracted_vars and isinstance(res.get("extracted_vars"), dict):
            merged_extracted_vars.update(res["extracted_vars"])
        last_res = res
        total_duration += int(res.get("duration_ms") or 0)
        total_attempts += int(res.get("attempts") or 1)
        resp_obj = res.get("actual_response") or {}
        iterations_summary.append(
            {
                "index": idx,
                "item": _preview_loop_item(item_val),
                "status": res["status"],
                "status_code": resp_obj.get("status_code"),
                "duration_ms": res.get("duration_ms", 0),
                "error_msg": res.get("error_msg"),
            }
        )
        if res["status"] != "passed":
            if first_fail_res is None:
                first_fail_res = res
            if res.get("error_msg"):
                all_errors.append(f"[#{idx}] {res['error_msg']}")

    anchor = first_fail_res or last_res
    assert anchor is not None
    agg_response = dict(anchor.get("actual_response") or {})
    agg_response["for_each_total"] = len(items_val)
    agg_response["for_each_executed"] = len(bounded_items)
    agg_response["for_each_iterations"] = iterations_summary
    active_sensitive = sensitive_values if sensitive_values is not None else []
    if active_sensitive:
        with (sensitive_lock or nullcontext()):
            snap_sensitive = tuple(active_sensitive)
        agg_response = redact_sensitive_payload(agg_response, snap_sensitive)

    overall_status = "passed"
    if first_fail_res is not None:
        overall_status = "error" if first_fail_res["status"] == "error" else "failed"

    agg_result: dict[str, Any] = {
        "case_id": case_payload.get("case_id"),
        "case_name": case_name,
        "status": overall_status,
        "duration_ms": total_duration,
        "actual_request": anchor.get("actual_request") or {},
        "actual_response": agg_response,
        "assertion_results": anchor.get("assertion_results") or [],
        "coverage_points": list(case_payload.get("coverage_points") or []),
        "attempts": total_attempts or 1,
        "dataset_row_index": dataset_row_index,
        "error_msg": "; ".join(all_errors) if all_errors else None,
    }
    if include_extracted_vars:
        agg_result["extracted_vars"] = merged_extracted_vars
    return agg_result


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
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    on_result: Callable[[dict[str, Any]], None] | None = None,
    init_error_reason: str | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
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
    if init_error_reason is not None:
        base_case_id = (
            case_payload.get("case_id")
            if case_payload.get("case_id") is not None
            else case_payload.get("id")
        )
        base_name = str(case_payload.get("name", ""))
        if not dataset_rows:
            init_err_item: dict[str, Any] = {
                "case_id": base_case_id,
                "case_name": base_name,
                "status": "error",
                "duration_ms": 0,
                "actual_request": {},
                "actual_response": {},
                "assertion_results": [],
                "coverage_points": list(case_payload.get("coverage_points") or []),
                "attempts": 1,
                "dataset_row_index": None,
                "error_msg": init_error_reason,
            }
            case_results.append(init_err_item)
            if on_result is not None:
                on_result(init_err_item)
            return "error"
        for idx, row in enumerate(dataset_rows):
            row_label = str(
                row.get("row_name")
                or row.get("case_title")
                or row.get("name")
                or f"row#{idx + 1}"
            )
            pts = (
                [str(row["probe_point"])]
                if isinstance(row.get("probe_point"), str)
                else list(case_payload.get("coverage_points") or [])
            )
            if idx == 0:
                row_item: dict[str, Any] = {
                    "case_id": base_case_id,
                    "case_name": f"{base_name} [{row_label}]",
                    "status": "error",
                    "duration_ms": 0,
                    "actual_request": {},
                    "actual_response": {},
                    "assertion_results": [],
                    "coverage_points": pts,
                    "attempts": 1,
                    "dataset_row_index": idx,
                    "error_msg": init_error_reason,
                }
            else:
                row_item = _make_skipped_result(
                    case_payload,
                    reason=f"Skipped due to setup failure: {init_error_reason}",
                    case_name_override=f"{base_name} [{row_label}]",
                    dataset_row_index=idx,
                    coverage_points=pts,
                )
            case_results.append(row_item)
            if on_result is not None:
                on_result(row_item)
        return "error"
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
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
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
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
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
    """判定用例是否满足批次内并发安全条件：无上游依赖、不产出变量、无流控且不消费上游提取变量。"""
    if case_payload.get("depends_on"):
        return False
    if case_payload.get("extract"):
        return False
    if case_payload.get("for_each") or case_payload.get("skip_if"):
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
    verify_tls = bool(input_payload.get("verify_tls", True))
    persist_cookies = bool(input_payload.get("persist_cookies", False))
    default_headers = dict(input_payload.get("default_headers") or {})
    service_urls = dict(input_payload.get("service_urls") or {})
    auth_config = input_payload.get("auth_config")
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
    include_extracted_vars = bool(input_payload.get("include_extracted_vars", False))
    secret_keys_set = frozenset(str(k) for k in (input_payload.get("secret_keys") or []))
    auth_export_var = (
        str(auth_config.get("export_var") or "access_token").strip()
        if isinstance(auth_config, dict) and auth_config.get("type")
        else ""
    )

    if input_payload.get("mode") == "test_auth":
        auth_sens_values: list[str] = [
            str(v)
            for v in (input_payload.get("sensitive_values") or [])
            if isinstance(v, str) and v
        ]
        auth_sens_lock = threading.Lock()
        auth_ctx: dict[str, Any] = {}
        auth_started = time.perf_counter()
        with create_ssrf_safe_httpx_client(
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
            verify=verify_tls,
            timeout=20.0,
        ) as auth_test_client:
            _disable_cookie_persistence(auth_test_client)
            probe_auth = _EnvAuthManager(
                auth_config if isinstance(auth_config, dict) else None,
                client=auth_test_client,
                base_url=base_url,
                service_urls=service_urls,
                global_vars=global_vars,
                context_vars=auth_ctx,
                sensitive_values=auth_sens_values,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                sensitive_lock=auth_sens_lock,
            )
            if not probe_auth.enabled:
                return {
                    "mode": "test_auth",
                    "ok": False,
                    "auth_type": None,
                    "status_code": None,
                    "duration_ms": 0,
                    "inject_header": None,
                    "export_var": None,
                    "token_preview": None,
                    "error_msg": "未配置 auth_config",
                }
            init_err = probe_auth.ensure_initial()
            auth_elapsed = max(0, int(round((time.perf_counter() - auth_started) * 1000)))
            auth_type_str = str(probe_auth.cfg.get("type") or "")
            tok = probe_auth.current_token
            if init_err is None and tok:
                return {
                    "mode": "test_auth",
                    "ok": True,
                    "auth_type": auth_type_str,
                    "status_code": probe_auth.last_status_code,
                    "duration_ms": auth_elapsed,
                    "inject_header": probe_auth.inject_header,
                    "export_var": probe_auth.export_var,
                    "token_preview": f"*** (len={len(tok)})",
                    "error_msg": None,
                }
            raw_fail_msg = init_err or "未能获取到有效 Token"
            with auth_sens_lock:
                snap_auth_sens = tuple(auth_sens_values)
            safe_fail_msg = redact_sensitive_payload(
                raw_fail_msg,
                snap_auth_sens,
                mask_sensitive_keys=True,
            )
            return {
                "mode": "test_auth",
                "ok": False,
                "auth_type": auth_type_str or None,
                "status_code": probe_auth.last_status_code,
                "duration_ms": auth_elapsed,
                "inject_header": probe_auth.inject_header,
                "export_var": probe_auth.export_var,
                "token_preview": None,
                "error_msg": str(safe_fail_msg),
            }

    parallelism = max(1, min(20, int(input_payload.get("parallelism") or 1)))
    if persist_cookies:
        parallelism = 1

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
    if isinstance(auth_config, dict) and auth_config.get("type"):
        exp_var = str(auth_config.get("export_var") or "access_token").strip()
        if exp_var:
            extracted_vars.add(exp_var)

    context_vars: dict[str, Any] = {}
    sensitive_values: list[str] = [
        str(v)
        for v in (input_payload.get("sensitive_values") or [])
        if isinstance(v, str) and v
    ]
    sensitive_lock = threading.Lock()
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
    pending_init_error: str | None = None
    suite_started = time.perf_counter()

    client_limits = httpx.Limits(
        max_connections=max(20, parallelism * 4),
        max_keepalive_connections=max(10, parallelism * 2),
    )
    with create_ssrf_safe_httpx_client(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
        verify=verify_tls,
        timeout=30.0,
        limits=client_limits,
    ) as client:
        if not persist_cookies:
            _disable_cookie_persistence(client)

        auth_manager = _EnvAuthManager(
            auth_config if isinstance(auth_config, dict) else None,
            client=client,
            base_url=base_url,
            service_urls=service_urls,
            global_vars=global_vars,
            context_vars=context_vars,
            sensitive_values=sensitive_values,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            sensitive_lock=sensitive_lock,
        )
        auth_init_err = auth_manager.ensure_initial()
        if auth_init_err is not None:
            pending_init_error = auth_init_err
            setup_failed_name = auth_init_err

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
                        verify_tls=verify_tls,
                        persist_cookies=persist_cookies,
                        service_urls=service_urls,
                        default_headers=default_headers,
                        auth_manager=auth_manager,
                        on_result=_emit_stream_result,
                        sensitive_lock=sensitive_lock,
                        include_extracted_vars=include_extracted_vars,
                        secret_keys=secret_keys_set,
                        auth_export_var=auth_export_var,
                    )
                    if code:
                        status_by_code[code] = agg
                return

            frozen_ctx = dict(context_vars)

            def _worker_exec(item: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
                local_results: list[dict[str, Any]] = []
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
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    on_result=_emit_stream_result,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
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

        try:
            # 1. Setup phase (if a setup step fails, fail-fast remaining setup & main cases)
            for case_payload in setup_cases:
                code = str(case_payload.get("case_code") or "").strip()
                consumed_init_err = pending_init_error
                if consumed_init_err is not None:
                    pending_init_error = None
                skip_reason = (
                    f"Skipped due to setup failure: {setup_failed_name}"
                    if consumed_init_err is None and setup_failed_name is not None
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
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    on_result=_emit_stream_result,
                    init_error_reason=consumed_init_err,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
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
                    and pending_init_error is None
                    and _is_stateless_independent(case_payload, extracted_vars)
                ):
                    parallel_batch.append(case_payload)
                    continue

                if parallel_batch:
                    _flush_parallel_batch(parallel_batch)
                    parallel_batch.clear()

                code = str(case_payload.get("case_code") or "").strip()
                consumed_init_err = pending_init_error
                if consumed_init_err is not None:
                    pending_init_error = None
                skip_reason = None
                if consumed_init_err is None:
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
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    on_result=_emit_stream_result,
                    init_error_reason=consumed_init_err,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
                )
                if code:
                    status_by_code[code] = agg_status

            if parallel_batch:
                _flush_parallel_batch(parallel_batch)
                parallel_batch.clear()

            if pending_init_error is not None:
                # 兜底：当套件无任何 setup/main 用例（如空套件或纯 teardown）时仍记录明确 error
                fallback_err_item: dict[str, Any] = {
                    "case_id": None,
                    "case_name": "[Environment Auth Setup]",
                    "status": "error",
                    "duration_ms": 0,
                    "actual_request": {},
                    "actual_response": {},
                    "assertion_results": [],
                    "coverage_points": [],
                    "attempts": 1,
                    "dataset_row_index": None,
                    "error_msg": pending_init_error,
                }
                case_results.append(fallback_err_item)
                _emit_stream_result(fallback_err_item)
                pending_init_error = None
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
                        verify_tls=verify_tls,
                        persist_cookies=persist_cookies,
                        service_urls=service_urls,
                        default_headers=default_headers,
                        auth_manager=auth_manager,
                        on_result=_emit_stream_result,
                        sensitive_lock=sensitive_lock,
                        include_extracted_vars=include_extracted_vars,
                        secret_keys=secret_keys_set,
                        auth_export_var=auth_export_var,
                    )
                except Exception as exc:
                    with sensitive_lock:
                        snap_td_sens = tuple(sensitive_values)
                    safe_td_err = redact_sensitive_payload(
                        f"Teardown execution failed: {exc}",
                        snap_td_sens,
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
