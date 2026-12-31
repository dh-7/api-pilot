"""隔离执行器 HTTP 传输、Cookie 隔离、Multipart 组装、有界请求与安全重试组件。"""

from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import http.cookiejar
import json
import os
import random
import re
import time
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.security import (
    SSRFBlockedError,
    is_same_origin,
    strip_cross_origin_headers,
    validate_outbound_url,
    validate_outbound_url_async,
)

_NON_IDEMPOTENT_METHODS = frozenset({"POST", "PATCH"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_EXECUTOR_REDIRECTS = 5
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_DEFAULT_SSE_MAX_EVENTS = 100
_DEFAULT_SSE_TIMEOUT_MS = 30_000
_MAX_SSE_STORED_EVENTS = 50
_MAX_SSE_EVENT_DATA_SNAPSHOT_CHARS = 2048
_MAX_SSE_CONCAT_SNAPSHOT_CHARS = 16_384
# RFC 9110 tchar 规则：避免冒号、空白、分隔符与控制字符触发 h11 LocalProtocolError
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_STRICT_BASE_ORIGIN_ENV = "APIPILOT_STRICT_BASE_ORIGIN"
_STRICT_ORIGIN_ERROR = (
    "Strict base origin enabled: cross-origin or cross-port target URL is forbidden"
)
_ABSOLUTE_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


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


def _strict_base_origin_enabled(explicit: bool | None = None) -> bool:
    """解析严格同源模式：显式入参优先，否则读取运行时环境变量开关。"""
    if explicit is not None:
        return explicit
    return os.environ.get(_STRICT_BASE_ORIGIN_ENV) == "1"


def _url_origin_key(url: str) -> tuple[str, str, int] | None:
    """返回 http(s) URL 的 (scheme, hostname.lower(), effective_port)，畸形返回 None。"""
    try:
        parsed = urlsplit((url or "").strip())
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    if scheme not in {"http", "https"} or not hostname:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return scheme, hostname, effective_port


def _looks_like_absolute_url(path: str) -> bool:
    """判断路径是否为含 scheme 的绝对 URL 或协议相对 URL（//host）。"""
    candidate = path.strip()
    if candidate.startswith("//"):
        return True
    return bool(_ABSOLUTE_URL_SCHEME_RE.match(candidate))


def _assert_strict_same_origin(base_url: str, target_url: str) -> None:
    """严格同源模式下校验目标与基准 URL 的 scheme/host/effective_port 完全一致。"""
    base_origin = _url_origin_key(base_url)
    target_origin = _url_origin_key(target_url)
    if base_origin is None or target_origin is None or base_origin != target_origin:
        raise SSRFBlockedError(_STRICT_ORIGIN_ERROR)


def _build_target_url(
    base_url: str,
    path: str,
    *,
    service_urls: dict[str, Any] | None = None,
    strict_base_origin: bool | None = None,
) -> str:
    """Join base_url (or @service_alias base) and rendered request path cleanly."""
    strict = _strict_base_origin_enabled(strict_base_origin)
    clean_input_path = path.split("#", 1)[0]
    if strict and _looks_like_absolute_url(clean_input_path):
        raise SSRFBlockedError(_STRICT_ORIGIN_ERROR)
    if clean_input_path.startswith(("http://", "https://")):
        target = clean_input_path
    elif clean_input_path.startswith("@"):
        raw_after = clean_input_path[1:]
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
            target = svc_base
        elif rest.startswith(("?", "/")):
            target = f"{svc_base}{rest}"
        else:
            target = f"{svc_base}/{rest}"
    else:
        clean_base = base_url.rstrip("/")
        clean_path = clean_input_path.lstrip("/")
        target = f"{clean_base}/{clean_path}" if clean_path else clean_base
    if strict:
        _assert_strict_same_origin(base_url, target)
    return target


_MAX_MULTIPART_B64_CHARS = 14_000_000
_MAX_PERSISTED_JSON_CHARS = 512 * 1024
_MAX_STREAM_FRAME_JSON_BYTES = 4096
_MAX_STREAM_EVENTS_JSON_TOTAL_BYTES = 32_768
_MAX_STREAM_LAST_JSON_BYTES = 16_384

_MAX_PERSISTED_JSON_DEPTH = 64


def _exceeds_json_depth(value: Any, *, max_depth: int = _MAX_PERSISTED_JSON_DEPTH) -> bool:
    """迭代判定 Python 容器嵌套深度是否超限，弥补 C _json 放行极深对象的盲区。"""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                return True
            for child in current.values():
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, next_depth))
        elif isinstance(current, (list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                return True
            for child in current:
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, next_depth))
    return False


def _serialized_json_bytes(value: Any) -> int:
    """计算 JSON 序列化后的 UTF-8 字节数；不可序列化时返回 -1。"""
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        return -1
    return len(encoded.encode("utf-8", errors="replace"))


def _truncated_json_preview(
    preview_text: str,
    *,
    max_bytes: int,
    initial_chars: int = 4096,
) -> dict[str, Any] | None:
    """构造不超过 max_bytes 的截断 JSON 摘要；预算过小时返回 None。"""
    summary: dict[str, Any] = {"_truncated": True, "preview": ""}
    if max_bytes <= 0 or _serialized_json_bytes(summary) > max_bytes:
        return None
    preview = preview_text[:initial_chars]
    summary["preview"] = preview
    while preview and _serialized_json_bytes(summary) > max_bytes:
        preview = preview[: len(preview) // 2]
        summary["preview"] = preview
    if _serialized_json_bytes(summary) > max_bytes:
        return None
    return summary


def _bound_persisted_json(
    response_json: Any,
    resp_text_full: str = "",
    *,
    max_bytes: int = _MAX_PERSISTED_JSON_CHARS,
) -> Any:
    """限制入库 actual_response['json'] 体积与深度，超限时降级为受控预览摘要。"""
    if response_json is None:
        return None
    if _exceeds_json_depth(response_json):
        return _truncated_json_preview(resp_text_full, max_bytes=max_bytes)
    try:
        encoded = json.dumps(response_json, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return _truncated_json_preview(resp_text_full, max_bytes=max_bytes)
    if len(encoded.encode("utf-8", errors="replace")) > max_bytes:
        preview_source = resp_text_full if resp_text_full else encoded
        return _truncated_json_preview(preview_source, max_bytes=max_bytes)
    return response_json


def _bound_stream_frame_json(
    value: Any,
    raw_text: str,
    *,
    max_bytes: int = _MAX_STREAM_FRAME_JSON_BYTES,
    remaining_bytes: int = _MAX_STREAM_EVENTS_JSON_TOTAL_BYTES,
) -> tuple[Any, int, bool]:
    """裁剪流式帧/事件 JSON 预览，返回 ``(值, 占用字节数, 是否截断)``。"""
    if value is None:
        return None, 0, False
    limit = min(max_bytes, remaining_bytes)
    if limit <= 0:
        return None, 0, True
    if _exceeds_json_depth(value):
        summary = _truncated_json_preview(raw_text, max_bytes=limit)
        if summary is None:
            return None, 0, True
        return summary, _serialized_json_bytes(summary), True
    try:
        encoded = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        summary = _truncated_json_preview(raw_text, max_bytes=limit)
        if summary is None:
            return None, 0, True
        return summary, _serialized_json_bytes(summary), True
    size = len(encoded.encode("utf-8", errors="replace"))
    if size <= limit:
        return value, size, False
    summary = _truncated_json_preview(
        raw_text if raw_text else encoded,
        max_bytes=limit,
    )
    if summary is None:
        return None, 0, True
    return summary, _serialized_json_bytes(summary), True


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
    is_sse = str(rendered_request.get("stream_mode") or "").strip().lower() == "sse"
    if is_sse and not any(k.lower() == "accept" for k in headers):
        headers["Accept"] = "text/event-stream"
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
    if is_sse:
        actual_request["stream_mode"] = "sse"
        if rendered_request.get("max_events") is not None:
            actual_request["max_events"] = int(rendered_request["max_events"])
        if rendered_request.get("stream_timeout_ms") is not None:
            actual_request["stream_timeout_ms"] = int(rendered_request["stream_timeout_ms"])
        if rendered_request.get("stop_on_data") is not None:
            actual_request["stop_on_data"] = str(rendered_request["stop_on_data"])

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
    elif isinstance(rendered_request.get("graphql"), dict):
        gql_cfg = rendered_request["graphql"]
        gql_payload: dict[str, Any] = {
            "query": str(gql_cfg.get("query") or ""),
            "variables": dict(gql_cfg.get("variables") or {}),
        }
        if gql_cfg.get("operation_name"):
            gql_payload["operationName"] = str(gql_cfg["operation_name"])
        request_kwargs["json"] = gql_payload
        actual_request["graphql"] = dict(gql_cfg)
        actual_request["json_body"] = gql_payload
    elif rendered_request["json_body"] is not None:
        request_kwargs["json"] = rendered_request["json_body"]

    if unresolved_vars:
        actual_request["unresolved_vars"] = unresolved_vars

    return request_kwargs, actual_request


def _advance_redirect(
    status_code: int,
    location: str | None,
    current_url: str,
    current_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
) -> tuple[bool, str, bool]:
    """校验重定向目标 URL，剥离跨源敏感头与 Cookie，并按 301/302/303 语义降级为 GET。"""
    if status_code not in _REDIRECT_STATUSES or not location:
        return False, current_url, False
    next_url = urljoin(current_url, location.strip())
    if _strict_base_origin_enabled():
        _assert_strict_same_origin(current_url, next_url)
    next_url = validate_outbound_url(
        next_url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    crossed = not is_same_origin(current_url, next_url)
    if crossed:
        if isinstance(current_kwargs.get("headers"), dict):
            current_kwargs["headers"] = strip_cross_origin_headers(current_kwargs["headers"])
        current_kwargs.pop("cookies", None)
    current_kwargs["url"] = next_url
    current_kwargs.pop("params", None)
    if status_code in {301, 302, 303} and str(
        current_kwargs.get("method", "GET")
    ).upper() not in {"GET", "HEAD"}:
        current_kwargs["method"] = "GET"
        for body_key in ("json", "data", "files", "content"):
            current_kwargs.pop(body_key, None)
    return True, next_url, crossed


_HOP_BY_HOP_OR_DECODED_HEADERS = frozenset(
    {"content-encoding", "content-length", "transfer-encoding"}
)


def _append_bounded_chunk(
    chunks: list[bytes], total: int, chunk: bytes, max_response_bytes: int
) -> int:
    total += len(chunk)
    if total > max_response_bytes:
        raise ValueError(
            f"Response body exceeded maximum allowed size of {max_response_bytes} bytes"
        )
    chunks.append(chunk)
    return total


def _build_decoded_response(resp: httpx.Response, chunks: list[bytes]) -> httpx.Response:
    """用已流式解压的明文字节构造 httpx.Response，剔除压缩编码头防止二次解压崩溃。"""
    filtered_headers = [
        (k, v)
        for k, v in resp.headers.multi_items()
        if k.lower() not in _HOP_BY_HOP_OR_DECODED_HEADERS
    ]
    return httpx.Response(
        status_code=resp.status_code,
        headers=filtered_headers,
        content=b"".join(chunks),
        request=resp.request,
    )


async def _advance_redirect_async(
    status_code: int,
    location: str | None,
    current_url: str,
    current_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
) -> tuple[bool, str, bool]:
    """在工作线程中执行重定向目标 SSRF DNS 校验，避免阻塞异步事件循环。"""
    return await asyncio.to_thread(
        _advance_redirect,
        status_code,
        location,
        current_url,
        current_kwargs,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
    )


async def _async_send_bounded_request(
    async_client: httpx.AsyncClient,
    request_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    should_retain_body: Callable[[int], bool] | None = None,
) -> httpx.Response:
    """异步执行 HTTP 请求，强制逐跳 SSRF 校验并限制响应体最大字节数。"""
    current_kwargs = dict(request_kwargs)
    current_url = await validate_outbound_url_async(
        str(current_kwargs.get("url") or ""),
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    current_kwargs["url"] = current_url
    crossed_origin = False

    async def _consume_bounded_response(resp: httpx.Response) -> httpx.Response:
        # 拿到响应头后再决定是否缓存响应体，避免压测样本丢失与首波 OOM
        retain = (
            True if should_retain_body is None else bool(should_retain_body(resp.status_code))
        )
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            if retain:
                total = _append_bounded_chunk(chunks, total, chunk, max_response_bytes)
            else:
                total += len(chunk)
                if total > max_response_bytes:
                    raise ValueError(
                        f"Response body exceeded maximum allowed size of "
                        f"{max_response_bytes} bytes"
                    )
        return _build_decoded_response(resp, chunks)

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        isolated_cm = (
            httpx.AsyncClient(
                transport=_AsyncBorrowedTransport(async_client._transport),
                follow_redirects=False,
                timeout=async_client.timeout,
            )
            if crossed_origin
            else None
        )
        if isolated_cm is not None:
            async with isolated_cm as active:
                _disable_cookie_persistence(active)
                async with active.stream(follow_redirects=False, **current_kwargs) as resp:
                    jumped, current_url, _ = await _advance_redirect_async(
                        resp.status_code, resp.headers.get("location"), current_url,
                        current_kwargs, allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                    )
                    if jumped:
                        continue
                    return await _consume_bounded_response(resp)
        async with async_client.stream(follow_redirects=False, **current_kwargs) as resp:
            jumped, current_url, newly_crossed = await _advance_redirect_async(
                resp.status_code, resp.headers.get("location"), current_url, current_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
            )
            if jumped:
                crossed_origin = crossed_origin or newly_crossed
                continue
            return await _consume_bounded_response(resp)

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
        # 跨源跳转借用独立传输建临时空 CookieJar 客户端，隔离 Cookie 且保留原站 persist_cookies
        if crossed_origin:
            with httpx.Client(
                transport=_BorrowedTransport(client._transport),
                follow_redirects=False,
                timeout=client.timeout,
            ) as active:
                _disable_cookie_persistence(active)
                with active.stream(follow_redirects=False, **current_kwargs) as resp:
                    jumped, current_url, _ = _advance_redirect(
                        resp.status_code, resp.headers.get("location"), current_url,
                        current_kwargs, allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                    )
                    if jumped:
                        continue
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total = _append_bounded_chunk(chunks, total, chunk, max_response_bytes)
                    return _build_decoded_response(resp, chunks)
        with client.stream(follow_redirects=False, **current_kwargs) as resp:
            jumped, current_url, newly_crossed = _advance_redirect(
                resp.status_code, resp.headers.get("location"), current_url, current_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
            )
            if jumped:
                crossed_origin = crossed_origin or newly_crossed
                continue
            chunks = []
            total = 0
            for chunk in resp.iter_bytes():
                total = _append_bounded_chunk(chunks, total, chunk, max_response_bytes)
            return _build_decoded_response(resp, chunks)

    raise SSRFBlockedError(
        f"Too many redirects (>{_MAX_EXECUTOR_REDIRECTS}) while requesting "
        f"{request_kwargs.get('url')!r}"
    )


class _SseFrameDecoder:
    """遵循 WHATWG SSE 规范的增量 UTF-8 按行帧状态机（零无界行缓存，防跨块字符截断）。"""

    def __init__(self) -> None:
        self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line_buf = ""
        self._pending_cr = False
        self._event_type = "message"
        self._data_lines: list[str] = []
        self._last_event_id: str | None = None

    @property
    def last_event_id(self) -> str | None:
        return self._last_event_id

    def _process_line(self, line: str) -> dict[str, Any] | None:
        if line == "":
            return self._dispatch_event()
        if line.startswith(":"):
            return None
        field, sep, value = line.partition(":")
        if sep == ":":
            if value.startswith(" "):
                value = value[1:]
        else:
            value = ""
        if field == "event":
            self._event_type = value or "message"
        elif field == "data":
            self._data_lines.append(value)
        elif field == "id" and "\x00" not in value:
            self._last_event_id = value
        return None

    def _dispatch_event(self) -> dict[str, Any] | None:
        if not self._data_lines:
            self._event_type = "message"
            return None
        data_text = "\n".join(self._data_lines)
        ev = {
            "event": self._event_type or "message",
            "id": self._last_event_id,
            "data": data_text,
        }
        self._event_type = "message"
        self._data_lines = []
        return ev

    def feed_bytes(self, chunk: bytes) -> list[dict[str, Any]]:
        text = self._utf8.decode(chunk, final=False)
        return self._feed_text(text)

    def finish(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        tail = self._utf8.decode(b"", final=True)
        if tail:
            events.extend(self._feed_text(tail))
        if self._line_buf:
            ev = self._process_line(self._line_buf)
            self._line_buf = ""
            if ev is not None:
                events.append(ev)
        ev = self._dispatch_event()
        if ev is not None:
            events.append(ev)
        return events

    def _feed_text(self, text: str) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        idx = 0
        n = len(text)
        if self._pending_cr:
            self._pending_cr = False
            if n > 0 and text[0] == "\n":
                idx = 1
        while idx < n:
            ch = text[idx]
            if ch == "\r":
                ev = self._process_line(self._line_buf)
                self._line_buf = ""
                if ev is not None:
                    events.append(ev)
                if idx + 1 < n and text[idx + 1] == "\n":
                    idx += 2
                else:
                    if idx + 1 == n:
                        self._pending_cr = True
                    idx += 1
                continue
            if ch == "\n":
                ev = self._process_line(self._line_buf)
                self._line_buf = ""
                if ev is not None:
                    events.append(ev)
                idx += 1
                continue
            self._line_buf += ch
            idx += 1
        return events


def _try_parse_sse_json(data_text: str) -> Any:
    stripped = data_text.strip()
    if not stripped or stripped[0] not in {"{", "["}:
        return None
    try:
        return bounded_json_loads(stripped, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError):
        return None


def _send_sse_bounded_request(
    client: httpx.Client,
    request_kwargs: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    max_events: int = _DEFAULT_SSE_MAX_EVENTS,
    stream_timeout_ms: int | None = None,
    stop_on_data: str | None = None,
) -> tuple[httpx.Response, dict[str, Any]]:
    """在既有 SSRF IP Pinning 与体积上限内按行消费 SSE 流并采集 TTFB、事件数与截断快照。"""
    current_kwargs = dict(request_kwargs)
    current_url = validate_outbound_url(
        str(current_kwargs.get("url") or ""),
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    current_kwargs["url"] = current_url

    eff_max_events = max(1, min(500, int(max_events or _DEFAULT_SSE_MAX_EVENTS)))
    base_timeout_s = float(current_kwargs.get("timeout") or (_DEFAULT_SSE_TIMEOUT_MS / 1000.0))
    eff_timeout_s = (
        max(0.2, min(300.0, float(stream_timeout_ms) / 1000.0))
        if stream_timeout_ms is not None
        else max(0.2, min(300.0, base_timeout_s))
    )
    current_kwargs["timeout"] = httpx.Timeout(
        connect=min(10.0, eff_timeout_s),
        read=eff_timeout_s,
        write=min(10.0, eff_timeout_s),
        pool=min(10.0, eff_timeout_s),
    )
    sentinel_clean = (
        stop_on_data.strip()
        if isinstance(stop_on_data, str) and stop_on_data.strip()
        else None
    )
    crossed_origin = False
    started_perf = time.perf_counter()
    deadline = time.monotonic() + eff_timeout_s

    def _consume_sse(resp: httpx.Response) -> tuple[httpx.Response, dict[str, Any]]:
        headers_ms = max(0, int(round((time.perf_counter() - started_perf) * 1000)))
        if resp.status_code >= 400:
            err_chunks: list[bytes] = []
            err_total = 0
            err_truncated_reason: str | None = None
            if time.monotonic() >= deadline:
                err_truncated_reason = "timeout"
            else:
                try:
                    for chunk in resp.iter_bytes():
                        if time.monotonic() >= deadline:
                            err_truncated_reason = "timeout"
                            break
                        if chunk:
                            err_total = _append_bounded_chunk(
                                err_chunks, err_total, chunk, max_response_bytes
                            )
                        if time.monotonic() >= deadline:
                            err_truncated_reason = "timeout"
                            break
                except (httpx.TimeoutException, TimeoutError):
                    err_truncated_reason = "timeout"
            decoded = _build_decoded_response(resp, err_chunks)
            empty_snap: dict[str, Any] = {
                "ttfb_ms": headers_ms,
                "first_event_ms": None,
                "event_count": 0,
                "bytes_read": err_total,
                "stopped_by_sentinel": False,
                "truncated": err_truncated_reason is not None,
                "truncated_reason": err_truncated_reason,
                "last_event_id": None,
                "concat_text": "",
                "last_event_json": None,
                "events_stored": 0,
                "events": [],
            }
            return decoded, {
                "ttfb_ms": headers_ms,
                "first_event_ms": None,
                "event_count": 0,
                "full_concat_text": "",
                "last_event_json": None,
                "all_events": [],
                "snapshot": empty_snap,
            }

        decoder = _SseFrameDecoder()
        raw_chunks: list[bytes] = []
        total_bytes = 0
        ttfb_ms: int | None = None
        first_event_ms: int | None = None
        event_count = 0
        stopped_by_sentinel = False
        truncated_reason: str | None = None
        all_events: list[dict[str, Any]] = []
        stored_events: list[dict[str, Any]] = []
        stored_json_bytes_used = 0
        stored_json_truncated = False
        concat_parts: list[str] = []
        last_event_json: Any = None
        frame_index = 0

        def _handle_events(frames: list[dict[str, Any]], offset_ms: int) -> bool:
            nonlocal first_event_ms, event_count, stopped_by_sentinel
            nonlocal truncated_reason, last_event_json, frame_index
            nonlocal stored_json_bytes_used, stored_json_truncated
            for frame in frames:
                ev_data = str(frame["data"])
                ev_type = str(frame["event"])
                ev_id = frame["id"]
                is_sentinel = bool(
                    sentinel_clean is not None
                    and (ev_data == sentinel_clean or ev_data.strip() == sentinel_clean)
                )
                parsed_json = None if is_sentinel else _try_parse_sse_json(ev_data)
                if is_sentinel:
                    if len(stored_events) < _MAX_SSE_STORED_EVENTS:
                        stored_events.append(
                            {
                                "index": frame_index,
                                "event": ev_type,
                                "id": ev_id,
                                "data": ev_data[:_MAX_SSE_EVENT_DATA_SNAPSHOT_CHARS],
                                "json": None,
                                "offset_ms": offset_ms,
                                "is_sentinel": True,
                            }
                        )
                    frame_index += 1
                    stopped_by_sentinel = True
                    return True

                event_count += 1
                if first_event_ms is None:
                    first_event_ms = offset_ms
                concat_parts.append(ev_data)
                if parsed_json is not None:
                    last_event_json = parsed_json
                all_events.append(
                    {
                        "index": frame_index,
                        "event": ev_type,
                        "id": ev_id,
                        "data": ev_data,
                        "json": parsed_json,
                        "offset_ms": offset_ms,
                        "is_sentinel": False,
                    }
                )
                if len(stored_events) < _MAX_SSE_STORED_EVENTS:
                    remaining_json = max(
                        0,
                        _MAX_STREAM_EVENTS_JSON_TOTAL_BYTES - stored_json_bytes_used,
                    )
                    bounded_json, used_json_bytes, json_truncated = (
                        _bound_stream_frame_json(
                            parsed_json,
                            ev_data,
                            max_bytes=_MAX_STREAM_FRAME_JSON_BYTES,
                            remaining_bytes=remaining_json,
                        )
                    )
                    stored_json_bytes_used += used_json_bytes
                    stored_frame: dict[str, Any] = {
                        "index": frame_index,
                        "event": ev_type,
                        "id": ev_id,
                        "data": ev_data[:_MAX_SSE_EVENT_DATA_SNAPSHOT_CHARS],
                        "json": bounded_json,
                        "offset_ms": offset_ms,
                        "is_sentinel": False,
                    }
                    if json_truncated:
                        stored_frame["json_truncated"] = True
                        stored_json_truncated = True
                    stored_events.append(stored_frame)
                frame_index += 1
                if event_count >= eff_max_events:
                    truncated_reason = "max_events"
                    return True
            return False

        try:
            for chunk in resp.iter_bytes():
                if not chunk:
                    if time.monotonic() >= deadline:
                        truncated_reason = "timeout"
                        break
                    continue
                total_bytes = _append_bounded_chunk(
                    raw_chunks, total_bytes, chunk, max_response_bytes
                )
                now_ms = max(0, int(round((time.perf_counter() - started_perf) * 1000)))
                if ttfb_ms is None:
                    ttfb_ms = now_ms
                should_stop = _handle_events(decoder.feed_bytes(chunk), now_ms)
                if should_stop:
                    break
                if time.monotonic() >= deadline:
                    truncated_reason = "timeout"
                    break
            else:
                end_ms = max(0, int(round((time.perf_counter() - started_perf) * 1000)))
                _handle_events(decoder.finish(), end_ms)
        except httpx.ReadTimeout:
            truncated_reason = "timeout"

        eff_ttfb = headers_ms if ttfb_ms is None else ttfb_ms
        full_concat = "".join(concat_parts)
        bounded_last_event_json, _last_bytes, last_json_truncated = (
            _bound_stream_frame_json(
                last_event_json,
                full_concat,
                max_bytes=_MAX_STREAM_LAST_JSON_BYTES,
                remaining_bytes=_MAX_STREAM_LAST_JSON_BYTES,
            )
        )
        json_budget_truncated = stored_json_truncated or last_json_truncated
        snapshot: dict[str, Any] = {
            "ttfb_ms": eff_ttfb,
            "first_event_ms": first_event_ms,
            "event_count": event_count,
            "bytes_read": total_bytes,
            "stopped_by_sentinel": stopped_by_sentinel,
            "truncated": bool(json_budget_truncated or truncated_reason is not None),
            "truncated_reason": truncated_reason,
            "last_event_id": decoder.last_event_id,
            "concat_text": full_concat[:_MAX_SSE_CONCAT_SNAPSHOT_CHARS],
            "last_event_json": bounded_last_event_json,
            "events_stored": len(stored_events),
            "events": stored_events,
        }
        return _build_decoded_response(resp, raw_chunks), {
            "ttfb_ms": eff_ttfb,
            "first_event_ms": first_event_ms,
            "event_count": event_count,
            "full_concat_text": full_concat,
            "last_event_json": last_event_json,
            "all_events": all_events,
            "snapshot": snapshot,
        }

    for _hop in range(_MAX_EXECUTOR_REDIRECTS + 1):
        if crossed_origin:
            with httpx.Client(
                transport=_BorrowedTransport(client._transport),
                follow_redirects=False,
                timeout=client.timeout,
            ) as active:
                _disable_cookie_persistence(active)
                with active.stream(follow_redirects=False, **current_kwargs) as resp:
                    jumped, current_url, _ = _advance_redirect(
                        resp.status_code, resp.headers.get("location"), current_url,
                        current_kwargs, allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                    )
                    if jumped:
                        continue
                    return _consume_sse(resp)
        with client.stream(follow_redirects=False, **current_kwargs) as resp:
            jumped, current_url, newly_crossed = _advance_redirect(
                resp.status_code, resp.headers.get("location"), current_url, current_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
            )
            if jumped:
                crossed_origin = crossed_origin or newly_crossed
                continue
            return _consume_sse(resp)

    raise SSRFBlockedError(
        f"Too many redirects (>{_MAX_EXECUTOR_REDIRECTS}) while requesting "
        f"{request_kwargs.get('url')!r}"
    )


def _send_sse_with_safe_retry(
    client: httpx.Client,
    request_kwargs: dict[str, Any],
    retry_cfg: dict[str, Any] | None,
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    max_events: int = _DEFAULT_SSE_MAX_EVENTS,
    stream_timeout_ms: int | None = None,
    stop_on_data: str | None = None,
    persist_cookies: bool = False,
) -> tuple[
    httpx.Response | None,
    dict[str, Any] | None,
    Exception | None,
    int,
    list[dict[str, Any]],
    str | None,
]:
    """执行 SSE 流式请求并在建连错误/可恢复状态码阶段遵循非幂等保护重试。"""
    _ = persist_cookies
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
    last_sse: dict[str, Any] | None = None
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        t0 = time.perf_counter()
        try:
            resp, sse_rt = _send_sse_bounded_request(
                client,
                request_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                max_events=max_events,
                stream_timeout_ms=stream_timeout_ms,
                stop_on_data=stop_on_data,
            )
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "status_code": resp.status_code,
                    "duration_ms": elapsed,
                }
            )
            last_resp, last_sse, last_exc = resp, sse_rt, None
            if attempt < max_retries and resp.status_code in retry_statuses:
                delay_s = (backoff_ms * (multiplier**attempt)) / 1000.0
                jitter = random.uniform(0.0, min(0.05, delay_s * 0.1))
                time.sleep(delay_s + jitter)
                continue
            return resp, sse_rt, None, attempt + 1, attempt_history, blocked_reason
        except (SSRFBlockedError, ValueError) as exc:
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {"attempt": attempt + 1, "error": str(exc), "duration_ms": elapsed}
            )
            return None, None, exc, attempt + 1, attempt_history, blocked_reason
        except Exception as exc:
            elapsed = max(0, int(round((time.perf_counter() - t0) * 1000)))
            attempt_history.append(
                {"attempt": attempt + 1, "error": str(exc), "duration_ms": elapsed}
            )
            last_exc, last_resp, last_sse = exc, None, None
            if attempt < max_retries and retry_on_network:
                delay_s = (backoff_ms * (multiplier**attempt)) / 1000.0
                jitter = random.uniform(0.0, min(0.05, delay_s * 0.1))
                time.sleep(delay_s + jitter)
                continue
            return None, None, exc, attempt + 1, attempt_history, blocked_reason

    return last_resp, last_sse, last_exc, len(attempt_history) or 1, attempt_history, blocked_reason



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
    "_DEFAULT_SSE_MAX_EVENTS",
    "_DEFAULT_SSE_TIMEOUT_MS",
    "_MAX_EXECUTOR_REDIRECTS",
    "_MAX_STREAM_EVENTS_JSON_TOTAL_BYTES",
    "_MAX_STREAM_FRAME_JSON_BYTES",
    "_MAX_STREAM_LAST_JSON_BYTES",
    "_NON_IDEMPOTENT_METHODS",
    "_NoStoreCookiePolicy",
    "_REDIRECT_STATUSES",
    "_STRICT_BASE_ORIGIN_ENV",
    "_SseFrameDecoder",
    "_async_send_bounded_request",
    "_bound_persisted_json",
    "_bound_stream_frame_json",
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
    "_send_sse_bounded_request",
    "_send_sse_with_safe_retry",
    "_send_with_safe_retry",
]
