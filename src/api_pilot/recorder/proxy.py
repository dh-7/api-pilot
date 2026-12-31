"""轻量本地回环 HTTP 录制代理：支持反向代理与显式正向代理（零新增依赖）。"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    _is_loopback_ip,
    create_ssrf_safe_async_httpx_client,
    validate_static_outbound_url,
)
from api_pilot.recorder.normalizer import TrafficRecorderStore

logger = logging.getLogger(__name__)

_HOP_BY_HOP_REQUEST_HEADERS = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    }
)
_HOP_BY_HOP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
    }
)
_FORWARD_ALLOWED_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_ALWAYS_BLOCKED_TARGET_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.azure.internal",
        "instance-data",
    }
)
_CONNECT_REJECTION_DETAIL = (
    "CONNECT/HTTPS 隧道已被安全基线拒绝：ApiPilot 录制代理不生成也不劫持自签 CA 证书；"
    "HTTPS 场景请使用 ApiPilotRecorderMiddleware 或反向代理至 TLS 终止后端。"
)


class RecorderProxyError(ValueError):
    """本地录制代理监听地址或目标地址不符合安全约束时抛出。"""


def _normalize_hostname(raw_host: str) -> str:
    """统一主机名归一化：转小写、去方括号与 FQDN 尾点。"""
    cleaned = (raw_host or "").strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    return cleaned.rstrip(".")


def _is_loopback_host(host: str) -> bool:
    """判定主机是否为回环地址（覆盖尾点、IPv4-mapped/6to4/Teredo/NAT64 内嵌回环）。"""
    cleaned = _normalize_hostname(host)
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    candidate = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return _is_loopback_ip(ip_obj)


def _validate_proxy_listen_binding(listen_host: str, listen_port: int) -> None:
    """公共入口强制校验监听地址仅限回环、端口在合法范围（0 表示临时端口）。"""
    if not _is_loopback_host(listen_host):
        raise RecorderProxyError(
            f"出于安全基线，录制代理仅允许绑定本机回环地址（127.0.0.1 / localhost / ::1），"
            f"已拒绝监听地址: {listen_host!r}"
        )
    if isinstance(listen_port, bool) or not isinstance(listen_port, int):
        raise RecorderProxyError(f"监听端口非法: {listen_port!r}")
    if not (0 <= listen_port <= 65535):
        raise RecorderProxyError(f"监听端口必须在 0~65535 之间，收到: {listen_port}")


def parse_listen_address(raw_listen: str) -> tuple[str, int]:
    """解析并校验 --listen host:port，强制仅允许回环地址（防开放代理风险）。"""
    cleaned = (raw_listen or "").strip()
    if not cleaned:
        raise RecorderProxyError("--listen 不能为空，示例：127.0.0.1:8888")

    host: str
    port_str: str
    if cleaned.startswith("["):
        if "]:" not in cleaned:
            raise RecorderProxyError(f"IPv6 监听地址格式应为 [::1]:8888，收到: {cleaned!r}")
        host_part, port_str = cleaned[1:].split("]:", 1)
        host = host_part.strip()
    elif ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        host = host_part.strip()
    else:
        raise RecorderProxyError(
            f"--listen 格式应为 host:port（如 127.0.0.1:8888），收到: {cleaned!r}"
        )

    if not _is_loopback_host(host):
        raise RecorderProxyError(
            f"出于安全基线，录制代理仅允许绑定本机回环地址（127.0.0.1 / localhost / ::1），"
            f"已拒绝监听地址: {host!r}"
        )
    if not port_str.strip().isdigit():
        raise RecorderProxyError(f"监听端口非法: {port_str!r}")
    port = int(port_str.strip())
    if not (1 <= port <= 65535):
        raise RecorderProxyError(f"监听端口必须在 1~65535 之间，收到: {port}")
    return _normalize_hostname(host), port


def validate_proxy_target_url(
    raw_target: str,
    *,
    listen_host: str,
    listen_port: int,
) -> str:
    """校验上游转发目标基址：仅允许 http(s)，永久封禁云元数据并拦截代理自环。"""
    cleaned = (raw_target or "").strip()
    if not cleaned:
        raise RecorderProxyError("--target 不能为空，示例：http://127.0.0.1:8001")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise RecorderProxyError(f"--target 必须为合法 http:// 或 https:// URL，收到: {cleaned!r}")
    if parsed.username is not None or parsed.password is not None:
        raise RecorderProxyError("禁止在 --target 中嵌入 userinfo 凭据")
    if parsed.query or parsed.fragment:
        raise RecorderProxyError("--target 基址不得包含 query 参数或 #fragment")
    try:
        target_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise RecorderProxyError(f"--target 端口非法: {cleaned!r}") from exc

    try:
        validate_static_outbound_url(cleaned, allow_private_networks=True)
    except SSRFBlockedError as exc:
        raise RecorderProxyError(f"--target 被安全策略拦截: {exc}") from exc

    target_host = _normalize_hostname(parsed.hostname or "")
    if (
        _is_loopback_host(target_host)
        and _is_loopback_host(listen_host)
        and target_port == listen_port
    ):
        raise RecorderProxyError(
            f"--target 指向了代理自身监听端口（{listen_host}:{listen_port}），已阻断转发自环"
        )

    normalized_path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, normalized_path, "", ""))


def _entry_matches_host(entry: str, host: str, port: int) -> bool:
    """判断单条 --allow-host 白名单项（host / host:port / *.domain / CIDR）是否命中目标。"""
    cleaned = (entry or "").strip().lower()
    if not cleaned:
        return False
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).netloc
    host_part = cleaned
    entry_port: int | None = None
    if cleaned.startswith("["):
        if "]:" in cleaned:
            inner, port_text = cleaned[1:].split("]:", 1)
            host_part = inner
            if port_text.isdigit():
                entry_port = int(port_text)
        else:
            host_part = cleaned.strip("[]")
    elif cleaned.count(":") == 1:
        maybe_host, maybe_port = cleaned.rsplit(":", 1)
        if maybe_port.isdigit():
            host_part = maybe_host
            entry_port = int(maybe_port)

    if entry_port is not None and entry_port != port:
        return False
    host_part = host_part.strip().rstrip(".")
    if not host_part:
        return False
    if host_part.startswith("*."):
        suffix = host_part[1:]
        return host.endswith(suffix) and host != suffix.lstrip(".")
    if host == host_part:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    try:
        network = ipaddress.ip_network(host_part, strict=False)
    except ValueError:
        return False
    target_ip = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    return target_ip in network


def _extract_ssrf_allowed_ips_and_cidrs(allow_hosts: Sequence[str]) -> tuple[str, ...]:
    """仅提取白名单中的 IP/CIDR（附回环基础集），域名/通配符不得豁免建连期 SSRF 校验。"""
    entries: list[str] = ["127.0.0.1", "::1", "localhost"]
    seen = set(entries)
    for raw_entry in allow_hosts:
        cleaned = str(raw_entry or "").strip().lower()
        if not cleaned:
            continue
        if "://" in cleaned:
            cleaned = urlsplit(cleaned).netloc
        host_part = cleaned
        if cleaned.startswith("["):
            if "]:" in cleaned:
                host_part = cleaned[1:].split("]:", 1)[0]
            else:
                host_part = cleaned.strip("[]")
        elif cleaned.count(":") == 1 and "/" not in cleaned:
            maybe_host, maybe_port = cleaned.rsplit(":", 1)
            if maybe_port.isdigit():
                host_part = maybe_host
        candidate = host_part.strip().rstrip(".")
        if not candidate:
            continue
        normalized = ""
        try:
            normalized = str(ipaddress.ip_address(candidate))
        except ValueError:
            try:
                normalized = str(ipaddress.ip_network(candidate, strict=False))
            except ValueError:
                continue
        if normalized not in seen:
            seen.add(normalized)
            entries.append(normalized)
    return tuple(entries)


def validate_forward_target_url(
    raw_url: str,
    *,
    listen_host: str = "127.0.0.1",
    listen_port: int = 0,
    allow_hosts: Sequence[str] = (),
) -> str:
    """校验正向代理的明文绝对请求 URI：仅回环/白名单主机，永久封禁元数据与自环。"""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise RecorderProxyError("正向代理请求缺少目标 URL")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "http" or not parsed.netloc:
        raise RecorderProxyError(
            f"正向代理仅支持明文 http:// 绝对请求 URI，收到: {cleaned!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise RecorderProxyError("正向代理目标 URL 禁止嵌入 userinfo 凭据")
    host = _normalize_hostname(parsed.hostname or "")
    if not host:
        raise RecorderProxyError(f"正向代理目标 URL 缺少主机名: {cleaned!r}")
    try:
        port = parsed.port or 80
    except ValueError as exc:
        raise RecorderProxyError(f"正向代理目标端口非法: {cleaned!r}") from exc
    if not (1 <= port <= 65535):
        raise RecorderProxyError(f"正向代理目标端口必须在 1~65535 之间: {port}")

    if host in _ALWAYS_BLOCKED_TARGET_HOSTS:
        raise RecorderProxyError(f"目标主机被安全策略永久封禁: {host!r}")
    try:
        validate_static_outbound_url(cleaned, allow_private_networks=True)
    except SSRFBlockedError as exc:
        raise RecorderProxyError(f"目标地址被安全策略永久封禁: {exc}") from exc

    if _is_loopback_host(host) and listen_port and port == listen_port:
        raise RecorderProxyError(
            f"目标 {host}:{port} 指向代理自身监听端口（{listen_host}:{listen_port}），已阻断自环"
        )
    if not _is_loopback_host(host):
        if not any(_entry_matches_host(entry, host, port) for entry in allow_hosts):
            raise RecorderProxyError(
                f"目标主机 {host}:{port} 不在正向代理白名单内（默认仅放行回环主机；"
                f"如确需访问请显式传入 --allow-host {host}）"
            )
    return urlunsplit(("http", parsed.netloc, parsed.path or "/", parsed.query, ""))


def _extract_forward_request_url(request: Request) -> str | None:
    """从 ASGI 请求中还原正向代理绝对请求 URI（兼容绝对 raw_path 与 Host 头重建）。"""
    raw_path = request.scope.get("raw_path")
    if isinstance(raw_path, (bytes, bytearray)):
        raw_text = bytes(raw_path).decode("latin-1")
        if raw_text.lower().startswith(("http://", "https://")):
            if request.url.query and "?" not in raw_text:
                raw_text = f"{raw_text}?{request.url.query}"
            return raw_text
    host_header = (request.headers.get("host") or "").strip()
    if not host_header:
        return None
    path = request.url.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    query = request.url.query
    url = f"http://{host_header}{path}"
    if query:
        url = f"{url}?{query}"
    return url


async def _send_json_raw(send: Send, status_code: int, payload: dict[str, str]) -> None:
    """在纯 ASGI 层直接返回 JSON 响应（用于 CONNECT 等方法拦截）。"""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _read_proxy_request_body_limited(
    request: Request,
    max_bytes: int,
) -> bytes | None:
    """流式读取代理请求体：Content-Length 或累计字节超过上限立即停止并返回 None。"""
    raw_length = request.headers.get("content-length")
    if raw_length is not None:
        try:
            declared = int(raw_length.strip())
        except ValueError:
            declared = -1
        if declared > max_bytes:
            return None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


class _ConnectRejectingProxyApp(Starlette):
    """正向与反向录制代理共用：在 ASGI 层统一拦截 CONNECT 并返回 501。"""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "http" and str(scope.get("method", "")).upper() == "CONNECT":
            await _send_json_raw(
                send,
                501,
                {"detail": _CONNECT_REJECTION_DETAIL, "code": "https_connect_not_supported"},
            )
            return
        await super().__call__(scope, receive, send)


def _create_reverse_proxy_app(
    target_url: str,
    store: TrafficRecorderStore,
    *,
    max_record_body_bytes: int,
    max_passthrough_body_bytes: int,
    request_timeout: float,
    upstream_transport: httpx.AsyncBaseTransport | None,
    on_unique_recorded: Callable[[int], None] | None,
    listen_host: str = "127.0.0.1",
    listen_port: int = 0,
) -> Starlette:
    """构造反向代理 ASGI 应用（保持 Phase 27 行为 100% 向后兼容）。"""
    normalized_target_url = validate_proxy_target_url(
        target_url,
        listen_host=listen_host,
        listen_port=listen_port,
    )
    parsed_target = urlsplit(normalized_target_url)
    base_prefix = parsed_target.path.rstrip("/")
    target_origin = urlunsplit((parsed_target.scheme, parsed_target.netloc, "", "", ""))

    client_holder: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with create_ssrf_safe_async_httpx_client(
            allow_private_networks=True,
            base_url=target_origin,
            follow_redirects=False,
            trust_env=False,
            timeout=request_timeout,
            transport=upstream_transport,
        ) as client:
            client_holder["client"] = client
            try:
                yield
            finally:
                client_holder.pop("client", None)

    async def _proxy_handler(request: Request) -> Response:
        client = client_holder.get("client")
        if client is None:
            return JSONResponse(
                {"detail": "Recorder proxy client is not initialized"},
                status_code=503,
            )

        req_body = await _read_proxy_request_body_limited(
            request,
            max_passthrough_body_bytes,
        )
        if req_body is None:
            return JSONResponse(
                {
                    "detail": (
                        "Request body exceeds recorder proxy passthrough limit "
                        f"({max_passthrough_body_bytes} bytes)"
                    ),
                    "code": "request_body_too_large",
                },
                status_code=413,
            )

        incoming_headers = list(request.headers.items())
        forward_headers = [
            (k, v)
            for k, v in incoming_headers
            if k.lower() not in _HOP_BY_HOP_REQUEST_HEADERS
        ]
        raw_path = request.url.path or "/"
        upstream_path = f"{base_prefix}{raw_path}" if base_prefix else raw_path
        query_str = request.url.query
        upstream_target = f"{upstream_path}?{query_str}" if query_str else upstream_path

        started_iso = datetime.now(UTC).isoformat()
        t0 = time.monotonic()
        try:
            async with client.stream(
                request.method,
                upstream_target,
                headers=forward_headers,
                content=req_body if req_body else None,
            ) as upstream_resp:
                resp_chunks: list[bytes] = []
                total_resp = 0
                truncated_for_record = False
                too_large = False
                async for chunk in upstream_resp.aiter_bytes():
                    total_resp += len(chunk)
                    if total_resp > max_passthrough_body_bytes:
                        too_large = True
                        break
                    resp_chunks.append(chunk)
                    if total_resp > max_record_body_bytes:
                        truncated_for_record = True
                if too_large:
                    return JSONResponse(
                        {
                            "detail": (
                                "Upstream response body exceeds recorder proxy "
                                "passthrough limit "
                                f"({max_passthrough_body_bytes} bytes)"
                            ),
                            "code": "upstream_response_too_large",
                        },
                        status_code=502,
                    )
                resp_body = b"".join(resp_chunks)
                resp_headers_raw = list(upstream_resp.headers.multi_items())
                status_code = upstream_resp.status_code
        except SSRFBlockedError as exc:
            return JSONResponse(
                {"detail": f"Upstream blocked by SSRF policy: {exc}"},
                status_code=403,
            )
        except httpx.TimeoutException:
            return JSONResponse(
                {"detail": f"Upstream target timed out after {request_timeout:.0f}s"},
                status_code=504,
            )
        except httpx.HTTPError as exc:
            return JSONResponse(
                {"detail": f"Upstream target unreachable: {type(exc).__name__}"},
                status_code=502,
            )

        duration_ms = (time.monotonic() - t0) * 1000.0
        # 录制侧仅在体积不超限时记录报文体，超限仍完整透传业务响应
        record_req_body = req_body if len(req_body) <= max_record_body_bytes else b""
        record_resp_body = b"" if truncated_for_record else resp_body
        try:
            changed = store.record(
                method=request.method,
                path=raw_path,
                query_string=query_str,
                request_headers=incoming_headers,
                request_body=record_req_body,
                status_code=status_code,
                response_headers=resp_headers_raw,
                response_body=record_resp_body,
                duration_ms=duration_ms,
                started_datetime_iso=started_iso,
            )
            if changed and on_unique_recorded is not None:
                on_unique_recorded(store.stats().unique_count)
        except Exception as exc:  # 录制异常不得阻断代理正常响应透传
            logger.warning("Recorder proxy failed to record exchange: %s", exc)

        out_headers: list[tuple[str, str]] = [
            (k, v)
            for k, v in resp_headers_raw
            if k.lower() not in _HOP_BY_HOP_RESPONSE_HEADERS
        ]
        response = Response(content=resp_body, status_code=status_code)
        for k, v in out_headers:
            response.headers.append(k, v)
        return response

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return _ConnectRejectingProxyApp(
        routes=[
            Route("/", _proxy_handler, methods=methods),
            Route("/{path:path}", _proxy_handler, methods=methods),
        ],
        lifespan=_lifespan,
    )


def _create_forward_proxy_app(
    store: TrafficRecorderStore,
    *,
    allow_hosts: Sequence[str],
    listen_host: str,
    listen_port: int,
    max_record_body_bytes: int,
    max_passthrough_body_bytes: int,
    request_timeout: float,
    upstream_transport: httpx.AsyncBaseTransport | None,
    on_unique_recorded: Callable[[int], None] | None,
) -> Starlette:
    """构造显式明文 HTTP 正向代理 ASGI 应用（仅回环 + 白名单主机）。"""
    normalized_allow_hosts = tuple(str(h).strip() for h in allow_hosts if str(h).strip())
    ssrf_allowed_hosts = _extract_ssrf_allowed_ips_and_cidrs(normalized_allow_hosts)
    client_holder: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with create_ssrf_safe_async_httpx_client(
            allow_private_networks=False,
            allowed_hosts=ssrf_allowed_hosts,
            follow_redirects=False,
            trust_env=False,
            timeout=request_timeout,
            transport=upstream_transport,
        ) as client:
            client_holder["client"] = client
            try:
                yield
            finally:
                client_holder.pop("client", None)

    async def _forward_handler(request: Request) -> Response:
        client = client_holder.get("client")
        if client is None:
            return JSONResponse(
                {"detail": "Recorder proxy client is not initialized"},
                status_code=503,
            )

        candidate_url = _extract_forward_request_url(request)
        if candidate_url is None:
            return JSONResponse(
                {"detail": "正向代理请求缺少 Host 头或绝对请求 URI"},
                status_code=400,
            )
        request_scheme = str(request.scope.get("scheme") or "http").lower()
        if candidate_url.lower().startswith("https://") or request_scheme == "https":
            return JSONResponse(
                {"detail": _CONNECT_REJECTION_DETAIL, "code": "https_connect_not_supported"},
                status_code=501,
            )
        try:
            upstream_url = validate_forward_target_url(
                candidate_url,
                listen_host=listen_host,
                listen_port=listen_port,
                allow_hosts=normalized_allow_hosts,
            )
        except RecorderProxyError as exc:
            message = str(exc)
            blocked = any(
                token in message for token in ("白名单", "封禁", "自环", "安全策略")
            )
            return JSONResponse({"detail": message}, status_code=403 if blocked else 400)

        req_body = await _read_proxy_request_body_limited(
            request,
            max_passthrough_body_bytes,
        )
        if req_body is None:
            return JSONResponse(
                {
                    "detail": (
                        "Request body exceeds recorder proxy passthrough limit "
                        f"({max_passthrough_body_bytes} bytes)"
                    ),
                    "code": "request_body_too_large",
                },
                status_code=413,
            )

        parsed_target = urlsplit(upstream_url)
        recorded_path = parsed_target.path or "/"
        query_str = parsed_target.query
        incoming_headers = list(request.headers.items())
        forward_headers = [
            (k, v)
            for k, v in incoming_headers
            if k.lower() not in _HOP_BY_HOP_REQUEST_HEADERS
        ]

        started_iso = datetime.now(UTC).isoformat()
        t0 = time.monotonic()
        try:
            async with client.stream(
                request.method,
                upstream_url,
                headers=forward_headers,
                content=req_body if req_body else None,
            ) as upstream_resp:
                resp_chunks: list[bytes] = []
                total_resp = 0
                truncated_for_record = False
                too_large = False
                async for chunk in upstream_resp.aiter_bytes():
                    total_resp += len(chunk)
                    if total_resp > max_passthrough_body_bytes:
                        too_large = True
                        break
                    resp_chunks.append(chunk)
                    if total_resp > max_record_body_bytes:
                        truncated_for_record = True
                if too_large:
                    return JSONResponse(
                        {
                            "detail": (
                                "Upstream response body exceeds recorder proxy "
                                "passthrough limit "
                                f"({max_passthrough_body_bytes} bytes)"
                            ),
                            "code": "upstream_response_too_large",
                        },
                        status_code=502,
                    )
                resp_body = b"".join(resp_chunks)
                resp_headers_raw = list(upstream_resp.headers.multi_items())
                status_code = upstream_resp.status_code
        except SSRFBlockedError as exc:
            return JSONResponse(
                {"detail": f"Upstream blocked by SSRF policy: {exc}"},
                status_code=403,
            )
        except httpx.TimeoutException:
            return JSONResponse(
                {"detail": f"Upstream target timed out after {request_timeout:.0f}s"},
                status_code=504,
            )
        except httpx.HTTPError as exc:
            return JSONResponse(
                {"detail": f"Upstream target unreachable: {type(exc).__name__}"},
                status_code=502,
            )

        duration_ms = (time.monotonic() - t0) * 1000.0
        record_req_body = req_body if len(req_body) <= max_record_body_bytes else b""
        record_resp_body = b"" if truncated_for_record else resp_body
        try:
            changed = store.record(
                method=request.method,
                path=recorded_path,
                query_string=query_str,
                request_headers=incoming_headers,
                request_body=record_req_body,
                status_code=status_code,
                response_headers=resp_headers_raw,
                response_body=record_resp_body,
                duration_ms=duration_ms,
                started_datetime_iso=started_iso,
            )
            if changed and on_unique_recorded is not None:
                on_unique_recorded(store.stats().unique_count)
        except Exception as exc:  # 录制异常不得阻断代理正常响应透传
            logger.warning("Recorder proxy failed to record exchange: %s", exc)

        out_headers: list[tuple[str, str]] = [
            (k, v)
            for k, v in resp_headers_raw
            if k.lower() not in _HOP_BY_HOP_RESPONSE_HEADERS
        ]
        response = Response(content=resp_body, status_code=status_code)
        for k, v in out_headers:
            response.headers.append(k, v)
        return response

    return _ConnectRejectingProxyApp(
        routes=[
            Route("/", _forward_handler, methods=_FORWARD_ALLOWED_METHODS),
            Route("/{path:path}", _forward_handler, methods=_FORWARD_ALLOWED_METHODS),
        ],
        lifespan=_lifespan,
    )


def create_recorder_proxy_app(
    target_url: str | None,
    store: TrafficRecorderStore,
    *,
    mode: str = "reverse",
    allow_hosts: Sequence[str] = (),
    listen_host: str = "127.0.0.1",
    listen_port: int = 0,
    max_record_body_bytes: int = 2 * 1024 * 1024,
    max_passthrough_body_bytes: int = 20 * 1024 * 1024,
    request_timeout: float = 30.0,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    on_unique_recorded: Callable[[int], None] | None = None,
) -> Starlette:
    """创建轻量异步录制代理 ASGI 应用：mode='reverse' 反代 / mode='forward' 显式正向代理。"""
    normalized_mode = (mode or "reverse").strip().lower()
    _validate_proxy_listen_binding(listen_host, listen_port)
    if normalized_mode == "forward":
        return _create_forward_proxy_app(
            store,
            allow_hosts=allow_hosts,
            listen_host=listen_host,
            listen_port=listen_port,
            max_record_body_bytes=max_record_body_bytes,
            max_passthrough_body_bytes=max_passthrough_body_bytes,
            request_timeout=request_timeout,
            upstream_transport=upstream_transport,
            on_unique_recorded=on_unique_recorded,
        )
    if normalized_mode != "reverse":
        raise RecorderProxyError(f"未知的录制代理模式: {mode!r}（仅支持 reverse / forward）")
    if not target_url or not str(target_url).strip():
        raise RecorderProxyError("反向代理模式必须提供 --target 目标基址")
    validated_target = validate_proxy_target_url(
        str(target_url),
        listen_host=listen_host,
        listen_port=listen_port,
    )
    return _create_reverse_proxy_app(
        validated_target,
        store,
        listen_host=listen_host,
        listen_port=listen_port,
        max_record_body_bytes=max_record_body_bytes,
        max_passthrough_body_bytes=max_passthrough_body_bytes,
        request_timeout=request_timeout,
        upstream_transport=upstream_transport,
        on_unique_recorded=on_unique_recorded,
    )


async def run_recorder_proxy(
    *,
    listen_host: str,
    listen_port: int,
    target_url: str | None = None,
    store: TrafficRecorderStore,
    mode: str = "reverse",
    allow_hosts: Sequence[str] = (),
    duration_seconds: float | None = None,
    max_unique: int | None = None,
    max_record_body_bytes: int = 2 * 1024 * 1024,
    request_timeout: float = 30.0,
) -> None:
    """运行本地回环录制代理直至人工 Ctrl+C、达到 --duration 或达到 --max-unique。"""
    _validate_proxy_listen_binding(listen_host, listen_port)
    server_ref: list[uvicorn.Server] = []

    def _check_max_unique(unique_count: int) -> None:
        if max_unique is not None and unique_count >= max_unique and server_ref:
            server_ref[0].should_exit = True

    app = create_recorder_proxy_app(
        target_url,
        store,
        mode=mode,
        allow_hosts=allow_hosts,
        listen_host=listen_host,
        listen_port=listen_port,
        max_record_body_bytes=max_record_body_bytes,
        request_timeout=request_timeout,
        on_unique_recorded=_check_max_unique,
    )
    uv_config = uvicorn.Config(
        app,
        host=listen_host,
        port=listen_port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    server_ref.append(server)

    async def _stop_after_duration() -> None:
        assert duration_seconds is not None
        await asyncio.sleep(duration_seconds)
        server.should_exit = True

    timer_task: asyncio.Task[None] | None = None
    if duration_seconds is not None and duration_seconds > 0:
        timer_task = asyncio.create_task(_stop_after_duration())
    try:
        await server.serve()
    finally:
        if timer_task is not None and not timer_task.done():
            timer_task.cancel()
            try:
                await timer_task
            except asyncio.CancelledError:
                pass
