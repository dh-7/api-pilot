"""隔离执行器 HTTP 传输、Cookie 隔离、Multipart 组装、有界请求与安全重试组件。"""

from __future__ import annotations

import base64
import binascii
import http.cookiejar
import json
import random
import re
import time
import urllib.request
from typing import Any
from urllib.parse import quote, urljoin

import httpx

from api_pilot.core.security import (
    SSRFBlockedError,
    is_same_origin,
    strip_cross_origin_headers,
    validate_outbound_url,
)

_MAX_TEXT_PREVIEW = 4000
_NON_IDEMPOTENT_METHODS = frozenset({"POST", "PATCH"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_EXECUTOR_REDIRECTS = 5
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
# RFC 9110 tchar 规则：避免冒号、空白、分隔符与控制字符触发 h11 LocalProtocolError
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _sanitize_http_header_name(raw_key: Any) -> str | None:
    """规范化 HTTP 请求头名；不满足 RFC 9110 token 语法时返回 None 予以丢弃。"""
    cleaned = str(raw_key or "").strip()
    if not cleaned or not _HEADER_NAME_RE.fullmatch(cleaned):
        return None
    return cleaned


def _sanitize_http_header_value(raw_val: Any) -> str:
    """清洗 HTTP 头值：剔除 CR/LF 与控制字符、对非 ASCII 做百分号编码并剥离首尾空白。"""
    parts: list[str] = []
    for ch in str(raw_val or ""):
        code = ord(ch)
        if code == 0x7F or (code < 0x20 and ch != "\t"):
            continue
        if code > 0x7E:
            parts.append(quote(ch, safe=""))
        else:
            parts.append(ch)
    return "".join(parts).strip(" \t")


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
    filename = _sanitize_http_header_value(raw_val.get("filename") or f"{key}.bin") or f"{key}.bin"
    content_type = (
        _sanitize_http_header_value(raw_val.get("content_type") or "application/octet-stream")
        or "application/octet-stream"
    )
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
            ks = _sanitize_http_header_name(k)
            if ks is None:
                continue
            vs = _sanitize_http_header_value(v)
            if not vs:
                continue
            lk = ks.lower()
            if lk in key_map:
                merged.pop(key_map[lk], None)
            key_map[lk] = ks
            merged[ks] = vs

    if auth_header is not None:
        ak_raw, av_raw = auth_header
        ak = _sanitize_http_header_name(ak_raw)
        av = _sanitize_http_header_value(av_raw) if av_raw else ""
        if ak is not None and av:
            lak = ak.lower()
            if lak in key_map:
                merged.pop(key_map[lak], None)
            key_map[lak] = ak
            merged[ak] = av

    if case_headers:
        for k, v in case_headers.items():
            if v is None:
                continue
            ks = _sanitize_http_header_name(k)
            if ks is None:
                continue
            lk = ks.lower()
            vs = _sanitize_http_header_value(v)
            if str(v) == "" or vs == "":
                # 允许用例用空字符串（或仅含空白/控制字符）显式清除默认头/自动鉴权头
                old_k = key_map.pop(lk, None)
                if old_k is not None:
                    merged.pop(old_k, None)
                continue
            if lk in key_map:
                merged.pop(key_map[lk], None)
            key_map[lk] = ks
            merged[ks] = vs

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
        cookie_parts = []
        for ck, cv in cookies.items():
            safe_ck = _sanitize_http_header_value(ck)
            if not safe_ck:
                continue
            safe_cv = _sanitize_http_header_value(cv)
            cookie_parts.append(f"{safe_ck}={safe_cv}")
        if cookie_parts:
            cookie_pairs = "; ".join(cookie_parts)
            existing_cookie_key = next(
                (k for k in headers if k.lower() == "cookie"),
                None,
            )
            if existing_cookie_key:
                headers[existing_cookie_key] = _sanitize_http_header_value(
                    f"{headers[existing_cookie_key]}; {cookie_pairs}"
                )
            else:
                headers["Cookie"] = _sanitize_http_header_value(cookie_pairs)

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

__all__ = [
    "_AsyncBorrowedTransport",
    "_BorrowedTransport",
    "_DEFAULT_MAX_RESPONSE_BYTES",
    "_MAX_EXECUTOR_REDIRECTS",
    "_MAX_TEXT_PREVIEW",
    "_NON_IDEMPOTENT_METHODS",
    "_NoStoreCookiePolicy",
    "_REDIRECT_STATUSES",
    "_async_send_bounded_request",
    "_bound_persisted_json",
    "_build_multipart_payload",
    "_build_target_url",
    "_decode_multipart_file_item",
    "_disable_cookie_persistence",
    "_merge_request_headers",
    "_parse_response_cookies",
    "_prepare_request_kwargs",
    "_sanitize_http_header_name",
    "_sanitize_http_header_value",
    "_send_bounded_request",
    "_send_with_safe_retry",
]
