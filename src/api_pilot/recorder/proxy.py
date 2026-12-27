"""轻量本地回环 HTTP 反向代理录制器（基于 Starlette + Uvicorn + httpx，零新增依赖）。"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from api_pilot.core.sec.ssrf import SSRFBlockedError, validate_static_outbound_url
from api_pilot.mcp_server.config import is_loopback_host
from api_pilot.recorder.normalizer import TrafficRecorderStore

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


class RecorderProxyError(ValueError):
    """本地录制代理监听地址或目标地址不符合安全约束时抛出。"""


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

    if not is_loopback_host(host):
        raise RecorderProxyError(
            f"出于安全基线，录制代理仅允许绑定本机回环地址（127.0.0.1 / localhost / ::1），"
            f"已拒绝监听地址: {host!r}"
        )
    if not port_str.strip().isdigit():
        raise RecorderProxyError(f"监听端口非法: {port_str!r}")
    port = int(port_str.strip())
    if not (1 <= port <= 65535):
        raise RecorderProxyError(f"监听端口必须在 1~65535 之间，收到: {port}")
    return host, port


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

    target_host = (parsed.hostname or "").strip().lower()
    if (
        is_loopback_host(target_host)
        and is_loopback_host(listen_host)
        and target_port == listen_port
    ):
        raise RecorderProxyError(
            f"--target 指向了代理自身监听端口（{listen_host}:{listen_port}），已阻断转发自环"
        )

    normalized_path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, normalized_path, "", ""))


def create_recorder_proxy_app(
    target_url: str,
    store: TrafficRecorderStore,
    *,
    max_record_body_bytes: int = 2 * 1024 * 1024,
    max_passthrough_body_bytes: int = 20 * 1024 * 1024,
    request_timeout: float = 30.0,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    on_unique_recorded: Callable[[int], None] | None = None,
) -> Starlette:
    """创建轻量异步反向代理 ASGI 应用（透传业务原始请求，脱敏仅在录制落库环节执行）。"""
    parsed_target = urlsplit(target_url)
    base_prefix = parsed_target.path.rstrip("/")
    target_origin = urlunsplit((parsed_target.scheme, parsed_target.netloc, "", "", ""))

    client_holder: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with httpx.AsyncClient(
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

        req_body = await request.body()
        if len(req_body) > max_passthrough_body_bytes:
            return JSONResponse(
                {"detail": "Request body exceeds recorder proxy passthrough limit"},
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
                async for chunk in upstream_resp.aiter_bytes():
                    total_resp += len(chunk)
                    if total_resp <= max_passthrough_body_bytes:
                        resp_chunks.append(chunk)
                    if total_resp > max_record_body_bytes:
                        truncated_for_record = True
                resp_body = b"".join(resp_chunks)
                resp_headers_raw = list(upstream_resp.headers.multi_items())
                status_code = upstream_resp.status_code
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
    return Starlette(
        routes=[
            Route("/", _proxy_handler, methods=methods),
            Route("/{path:path}", _proxy_handler, methods=methods),
        ],
        lifespan=_lifespan,
    )


async def run_recorder_proxy(
    *,
    listen_host: str,
    listen_port: int,
    target_url: str,
    store: TrafficRecorderStore,
    duration_seconds: float | None = None,
    max_unique: int | None = None,
    max_record_body_bytes: int = 2 * 1024 * 1024,
    request_timeout: float = 30.0,
) -> None:
    """运行本地回环录制代理直至人工 Ctrl+C、达到 --duration 或达到 --max-unique。"""
    server_ref: list[uvicorn.Server] = []

    def _check_max_unique(unique_count: int) -> None:
        if max_unique is not None and unique_count >= max_unique and server_ref:
            server_ref[0].should_exit = True

    app = create_recorder_proxy_app(
        target_url,
        store,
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
