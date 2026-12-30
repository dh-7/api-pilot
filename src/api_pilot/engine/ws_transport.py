"""原生 WebSocket 安全隔离传输层（SSRF IP Pinning、禁代理、禁重定向与资源上限）。"""

from __future__ import annotations

import json
import socket
import ssl
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import connect as ws_connect
from websockets.typing import Subprotocol

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    resolve_and_pin_host_ips,
    validate_outbound_url,
)
from api_pilot.engine.extraction.templates import (
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)
from api_pilot.engine.http_transport import (
    _build_target_url,
    _sanitize_http_header_name,
    _sanitize_http_header_value,
)

_MAX_WS_TEXT_PREVIEW_CHARS = 16_384
_SCHEME_TO_WS = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}
_WS_TO_HTTP = {"ws": "http", "wss": "https"}


def resolve_ws_target_url(
    base_url: str,
    raw_path: str,
    service_urls: dict[str, Any] | None = None,
) -> str:
    """复用 @service 路由基址规则解析 WebSocket 目标地址并剥离 fragment。"""
    raw_clean = str(raw_path or "").strip().split("#", 1)[0]
    if raw_clean.lower().startswith(("ws://", "wss://")):
        return _normalize_ws_uri(raw_clean)
    target = _build_target_url(base_url, raw_path, service_urls=service_urls)
    target = target.split("#", 1)[0]
    parsed = urlsplit(target)
    mapped_scheme = _SCHEME_TO_WS.get(parsed.scheme.lower())
    if mapped_scheme is None:
        raise ValueError(f"Unsupported WebSocket target scheme: {parsed.scheme!r}")
    if not parsed.netloc:
        raise ValueError(f"Invalid WebSocket target URL: {target!r}")
    return urlunsplit((mapped_scheme, parsed.netloc, parsed.path, parsed.query, ""))


def _normalize_ws_uri(url: str) -> str:
    """规范化直传 URL 为 ws/wss 并剥离 fragment。"""
    cleaned = str(url or "").strip().split("#", 1)[0]
    parsed = urlsplit(cleaned)
    mapped_scheme = _SCHEME_TO_WS.get(parsed.scheme.lower())
    if mapped_scheme is None or not parsed.netloc:
        raise ValueError(f"Invalid WebSocket target URL: {url!r}")
    return urlunsplit((mapped_scheme, parsed.netloc, parsed.path, parsed.query, ""))


def _sanitize_ws_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """清洗握手请求头，过滤非法名称与 CR/LF 控制字符。"""
    cleaned: dict[str, str] = {}
    if not isinstance(headers, dict):
        return cleaned
    for raw_key, raw_val in headers.items():
        if raw_val is None:
            continue
        key = _sanitize_http_header_name(raw_key)
        if key is None:
            continue
        val = _sanitize_http_header_value(raw_val)
        if not val:
            continue
        cleaned[key] = val
    return cleaned


def _headers_to_dict(headers: Any) -> dict[str, str]:
    """将 websockets 响应头结构转换为普通 dict。"""
    result: dict[str, str] = {}
    if headers is None:
        return result
    raw_items = getattr(headers, "raw_items", None)
    if callable(raw_items):
        for key, value in raw_items():
            result[str(key)] = str(value)
        return result
    try:
        for key, value in dict(headers).items():
            result[str(key)] = str(value)
    except (TypeError, ValueError):
        return result
    return result


def _try_parse_json_frame(text: str) -> Any:
    """尝试解析文本帧为 JSON，失败返回 None。"""
    stripped = text.strip()
    if not stripped:
        return None
    try:
        return bounded_json_loads(stripped, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError):
        return None


def _truncate_text_to_utf8_bytes(text: str, max_bytes: int) -> str:
    """按 UTF-8 字节上限裁剪文本，确保重编码后字节数严格不超限。"""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    clipped = raw[:max_bytes].decode("utf-8", errors="replace")
    while clipped and len(clipped.encode("utf-8")) > max_bytes:
        clipped = clipped[:-1]
    return clipped


def _close_code_from_exception(exc: ConnectionClosed, ws: Any) -> int:
    """从 ConnectionClosed 异常或连接对象提取关闭码，缺省 1000。"""
    rcvd = getattr(exc, "rcvd", None)
    code = getattr(rcvd, "code", None)
    if isinstance(code, int):
        return code
    ws_code = getattr(ws, "close_code", None)
    if isinstance(ws_code, int):
        return ws_code
    return 1000


def _normalize_steps(steps: Any) -> list[dict[str, Any]]:
    """兼容步骤列表、整包 WebSocketSpec dict 与 Pydantic 模型步骤定义。"""
    if (
        steps is not None
        and not isinstance(steps, (dict, list, tuple, str, bytes))
        and callable(getattr(steps, "model_dump", None))
    ):
        dumped_spec = steps.model_dump(exclude_none=True)
        if isinstance(dumped_spec, dict):
            steps = dumped_spec
    if isinstance(steps, dict):
        nested_steps = steps.get("steps")
        if isinstance(nested_steps, list):
            steps = nested_steps
    normalized: list[dict[str, Any]] = []
    if isinstance(steps, (str, bytes)) or steps is None:
        return normalized
    if not isinstance(steps, (list, tuple)):
        try:
            steps = list(steps)
        except TypeError:
            return normalized
    for item in steps:
        if isinstance(item, dict):
            normalized.append(item)
        else:
            dump = getattr(item, "model_dump", None)
            if callable(dump):
                data = dump(exclude_none=True)
                if isinstance(data, dict):
                    normalized.append(data)
    return normalized


def _empty_ws_result(
    *,
    ws_url: str,
    status_code: int,
    headers: dict[str, str],
    duration_ms: int,
    close_code: int = 1000,
) -> dict[str, Any]:
    """构造握手失败或无消息会话的结构化结果。"""
    return {
        "status_code": status_code,
        "ttfb_ms": duration_ms,
        "duration_ms": duration_ms,
        "headers": headers,
        "text": "",
        "json": None,
        "websocket": {
            "url": ws_url,
            "subprotocol": None,
            "close_code": close_code,
            "message_count": 0,
            "truncated": False,
            "messages": [],
            "concat_text": "",
            "last_json": None,
        },
    }


def execute_websocket_request(
    url: str,
    steps: Any = None,
    headers: dict[str, Any] | None = None,
    *,
    subprotocols: Sequence[str] | None = None,
    connect_timeout_ms: int = 5000,
    max_messages: int = 100,
    max_message_bytes: int = 262_144,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    verify_tls: bool = True,
    max_response_bytes: int = 10 * 1024 * 1024,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """执行声明式 WebSocket 会话，强制 SSRF IP Pinning、禁代理与资源上限。"""
    started = time.perf_counter()
    ws_url = _normalize_ws_uri(url)
    parsed = urlsplit(ws_url)
    hostname = (parsed.hostname or "").strip()
    if not hostname:
        raise SSRFBlockedError(f"WebSocket URL missing hostname: {url!r}")
    is_secure = parsed.scheme.lower() == "wss"
    default_port = 443 if is_secure else 80
    port = parsed.port or default_port
    mapped_http_scheme = _WS_TO_HTTP[parsed.scheme.lower()]
    mapped_http_url = urlunsplit(
        (mapped_http_scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
    )
    validate_outbound_url(
        mapped_http_url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )
    pinned_ips = resolve_and_pin_host_ips(
        hostname,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
    )

    connect_timeout_s = max(0.1, float(connect_timeout_ms) / 1000.0)
    eff_max_messages = max(1, min(200, int(max_messages)))
    eff_max_message_bytes = max(1024, min(1_048_576, int(max_message_bytes)))
    raw_max_response_bytes = int(max_response_bytes)
    eff_max_response_bytes = (
        raw_max_response_bytes if raw_max_response_bytes > 0 else 1024
    )
    cleaned_headers = _sanitize_ws_headers(headers)
    normalized_steps = _normalize_steps(steps)
    clean_subprotocols: list[Subprotocol] = [
        Subprotocol(str(item).strip())
        for item in (subprotocols or ())
        if str(item).strip()
    ]

    sock: socket.socket | None = None
    last_exc: OSError | None = None
    for idx, pinned_ip in enumerate(pinned_ips):
        try:
            sock = socket.create_connection((pinned_ip, port), timeout=connect_timeout_s)
            if hasattr(sock, "settimeout"):
                sock.settimeout(None)
            break
        except OSError as exc:
            last_exc = exc
            if idx == len(pinned_ips) - 1:
                raise
    if sock is None:
        if last_exc is not None:
            raise last_exc
        raise SSRFBlockedError(f"No pinned IP available for host: {hostname!r}")

    ssl_ctx: ssl.SSLContext | None = None
    if is_secure:
        ssl_ctx = ssl.create_default_context()
        if not verify_tls:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

    messages: list[dict[str, Any]] = []
    concat_parts: list[str] = []
    last_json: Any = None
    message_count = 0
    total_received_bytes = 0
    truncated = False
    close_code: int | None = None
    handshake_ms = 0
    response_headers: dict[str, str] = {}
    negotiated_subprotocol: str | None = None

    try:
        with ws_connect(
            ws_url,
            sock=sock,
            ssl=ssl_ctx,
            server_hostname=hostname if is_secure else None,
            additional_headers=cleaned_headers or None,
            subprotocols=clean_subprotocols or None,
            compression="deflate",
            proxy=None,
            max_size=eff_max_message_bytes,
            open_timeout=connect_timeout_s,
            close_timeout=5,
        ) as ws:
            handshake_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
            handshake_response = getattr(ws, "response", None)
            response_headers = _headers_to_dict(
                getattr(handshake_response, "headers", None)
            )
            negotiated_subprotocol = ws.subprotocol
            if not isinstance(negotiated_subprotocol, str):
                negotiated_subprotocol = None
            for raw_step in normalized_steps:
                action = str(raw_step.get("action") or "").strip()
                step_timeout_ms = raw_step.get("timeout_ms")
                step_timeout_s = (
                    max(0.1, float(step_timeout_ms) / 1000.0)
                    if isinstance(step_timeout_ms, (int, float))
                    and not isinstance(step_timeout_ms, bool)
                    and step_timeout_ms > 0
                    else connect_timeout_s
                )
                if action == "wait_ms":
                    raw_wait = raw_step.get("data")
                    wait_ms = (
                        int(raw_wait)
                        if isinstance(raw_wait, int)
                        and not isinstance(raw_wait, bool)
                        and raw_wait > 0
                        else 0
                    )
                    if wait_ms > 0:
                        time.sleep(min(wait_ms, 60_000) / 1000.0)
                    continue
                if action == "send_text":
                    rendered = render_template(
                        raw_step.get("data"),
                        context_vars=context_vars or {},
                        global_vars=global_vars or {},
                    )
                    text_out = (
                        rendered
                        if isinstance(rendered, str)
                        else ("" if rendered is None else str(rendered))
                    )
                    if len(text_out.encode("utf-8")) > eff_max_message_bytes:
                        raise ValueError(
                            "WebSocket outbound message exceeds max_message_bytes "
                            f"({eff_max_message_bytes})"
                        )
                    try:
                        ws.send(text_out)
                    except ConnectionClosed as exc:
                        close_code = _close_code_from_exception(exc, ws)
                        break
                    continue
                if action == "send_json":
                    payload = render_template(
                        raw_step.get("data"),
                        context_vars=context_vars or {},
                        global_vars=global_vars or {},
                    )
                    try:
                        text_out = json.dumps(payload, ensure_ascii=False, allow_nan=False)
                    except (TypeError, ValueError) as exc:
                        raise ValueError(
                            f"WebSocket send_json payload is not JSON serializable: {exc}"
                        ) from exc
                    if len(text_out.encode("utf-8")) > eff_max_message_bytes:
                        raise ValueError(
                            "WebSocket outbound message exceeds max_message_bytes "
                            f"({eff_max_message_bytes})"
                        )
                    try:
                        ws.send(text_out)
                    except ConnectionClosed as exc:
                        close_code = _close_code_from_exception(exc, ws)
                        break
                    continue
                if action == "recv":
                    if message_count >= eff_max_messages:
                        truncated = True
                        break
                    try:
                        incoming = ws.recv(timeout=step_timeout_s)
                    except TimeoutError as exc:
                        raise TimeoutError(
                            f"WebSocket recv timed out after {int(step_timeout_s * 1000)}ms"
                        ) from exc
                    except ConnectionClosed as exc:
                        close_code = _close_code_from_exception(exc, ws)
                        if close_code == 1009:
                            truncated = True
                        break
                    if isinstance(incoming, bytes):
                        frame_type = "binary"
                        if len(incoming) > eff_max_message_bytes:
                            truncated = True
                            incoming = incoming[:eff_max_message_bytes]
                        data_text = incoming.decode("utf-8", errors="replace")
                    else:
                        frame_type = "text"
                        data_text = str(incoming)
                        encoded = data_text.encode("utf-8")
                        if len(encoded) > eff_max_message_bytes:
                            truncated = True
                            data_text = encoded[:eff_max_message_bytes].decode(
                                "utf-8", errors="replace"
                            )
                    frame_bytes = len(data_text.encode("utf-8"))
                    remaining_bytes = max(
                        0, eff_max_response_bytes - total_received_bytes
                    )
                    if remaining_bytes <= 0:
                        truncated = True
                        break
                    budget_exhausted = False
                    if frame_bytes > remaining_bytes:
                        data_text = _truncate_text_to_utf8_bytes(
                            data_text, remaining_bytes
                        )
                        total_received_bytes = eff_max_response_bytes
                        truncated = True
                        budget_exhausted = True
                    else:
                        total_received_bytes += frame_bytes
                    expect_contains = raw_step.get("expect_contains")
                    if isinstance(expect_contains, str) and expect_contains:
                        rendered_expect = render_template(
                            expect_contains,
                            context_vars=context_vars or {},
                            global_vars=global_vars or {},
                        )
                        expect_text = (
                            rendered_expect
                            if isinstance(rendered_expect, str)
                            else str(rendered_expect)
                        )
                        if expect_text and expect_text not in data_text:
                            raise ValueError(
                                "WebSocket recv message does not contain expected substring "
                                f"{expect_text!r}"
                            )
                    offset_ms = max(
                        0, int(round((time.perf_counter() - started) * 1000))
                    )
                    parsed_frame = _try_parse_json_frame(data_text)
                    last_json = parsed_frame
                    messages.append(
                        {
                            "index": message_count,
                            "type": frame_type,
                            "data": data_text,
                            "json": parsed_frame,
                            "offset_ms": offset_ms,
                        }
                    )
                    concat_parts.append(data_text)
                    message_count += 1
                    if budget_exhausted:
                        break
                    if message_count >= eff_max_messages:
                        truncated = True
                        break
                    continue
                raise ValueError(f"Unsupported WebSocket step action: {action!r}")
            ws_close_code = getattr(ws, "close_code", None)
            if close_code is None and isinstance(ws_close_code, int):
                close_code = ws_close_code
        after_close_code = getattr(ws, "close_code", None)
        if close_code is None and isinstance(after_close_code, int):
            close_code = after_close_code
    except InvalidStatus as exc:
        duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        return _empty_ws_result(
            ws_url=ws_url,
            status_code=int(exc.response.status_code),
            headers=_headers_to_dict(exc.response.headers),
            duration_ms=duration_ms,
            close_code=close_code if close_code is not None else 1000,
        )
    except ValueError as exc:
        redirect_cause = exc.__cause__
        if isinstance(redirect_cause, InvalidStatus):
            duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
            return _empty_ws_result(
                ws_url=ws_url,
                status_code=int(redirect_cause.response.status_code),
                headers=_headers_to_dict(redirect_cause.response.headers),
                duration_ms=duration_ms,
                close_code=close_code if close_code is not None else 1000,
            )
        raise
    finally:
        if sock is not None:
            with suppress(OSError):
                sock.close()

    duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
    concat_text = "".join(concat_parts)
    final_close_code = close_code if close_code is not None else 1000
    return {
        "status_code": 101,
        "ttfb_ms": handshake_ms,
        "duration_ms": duration_ms,
        "headers": response_headers,
        "text": concat_text[:_MAX_WS_TEXT_PREVIEW_CHARS],
        "json": last_json,
        "websocket": {
            "url": ws_url,
            "subprotocol": negotiated_subprotocol,
            "close_code": final_close_code,
            "message_count": message_count,
            "truncated": truncated,
            "messages": messages,
            "concat_text": concat_text,
            "last_json": last_json,
        },
    }


def _prepare_ws_call(
    base_url: str,
    cur_request_kwargs: dict[str, Any],
    cur_rendered_request: dict[str, Any],
    *,
    service_urls: dict[str, Any] | None,
) -> tuple[str, dict[str, str]]:
    """解析 WebSocket 目标地址并合并 query 参数与握手请求头。"""
    ws_target = resolve_ws_target_url(
        base_url,
        str(cur_rendered_request.get("path") or ""),
        service_urls=service_urls,
    )
    raw_params = cur_request_kwargs.get("params")
    if isinstance(raw_params, dict) and raw_params:
        query_pairs: list[tuple[str, str]] = []
        for p_key, p_val in raw_params.items():
            if p_val is None:
                continue
            if isinstance(p_val, (list, tuple)):
                for item in p_val:
                    if item is not None:
                        query_pairs.append((str(p_key), str(item)))
            else:
                query_pairs.append((str(p_key), str(p_val)))
        if query_pairs:
            separator = "&" if "?" in ws_target else "?"
            ws_target = f"{ws_target}{separator}{urlencode(query_pairs)}"
    raw_ws_headers = cur_request_kwargs.get("headers")
    return (
        ws_target,
        dict(raw_ws_headers) if isinstance(raw_ws_headers, dict) else {},
    )


def _invoke_ws_call(
    ws_target: str,
    ws_headers: dict[str, str],
    ws_cfg: dict[str, Any],
    *,
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    verify_tls: bool,
    effective_context: dict[str, Any],
    effective_global_vars: dict[str, Any],
    max_response_bytes: int = 10 * 1024 * 1024,
) -> dict[str, Any]:
    """按声明式配置调用底层 WebSocket 传输执行器。"""
    raw_subpros = ws_cfg.get("subprotocols")
    subprotocols = (
        [str(item) for item in raw_subpros if str(item).strip()]
        if isinstance(raw_subpros, list)
        else []
    )
    raw_steps = ws_cfg.get("steps")
    steps = list(raw_steps) if isinstance(raw_steps, list) else []
    connect_timeout = ws_cfg.get("connect_timeout_ms")
    max_messages = ws_cfg.get("max_messages")
    max_message_bytes = ws_cfg.get("max_message_bytes")
    return execute_websocket_request(
        ws_target,
        steps=steps,
        headers=ws_headers,
        subprotocols=subprotocols,
        connect_timeout_ms=(
            int(connect_timeout)
            if isinstance(connect_timeout, (int, float))
            and not isinstance(connect_timeout, bool)
            else 5000
        ),
        max_messages=(
            int(max_messages)
            if isinstance(max_messages, (int, float))
            and not isinstance(max_messages, bool)
            else 100
        ),
        max_message_bytes=(
            int(max_message_bytes)
            if isinstance(max_message_bytes, (int, float))
            and not isinstance(max_message_bytes, bool)
            else 262_144
        ),
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        verify_tls=verify_tls,
        max_response_bytes=max_response_bytes,
        context_vars=effective_context,
        global_vars=effective_global_vars,
    )


def _run_websocket_case_branch(
    *,
    base_url: str,
    raw_ws_config: dict[str, Any],
    rendered_ws_config: dict[str, Any],
    raw_request: dict[str, Any],
    rendered_request: dict[str, Any],
    request_kwargs: dict[str, Any],
    actual_request: dict[str, Any],
    unresolved_vars: list[str],
    render_errors: list[str],
    service_urls: dict[str, Any] | None,
    default_headers: dict[str, Any] | None,
    effective_context: dict[str, Any],
    effective_global_vars: dict[str, Any],
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    verify_tls: bool,
    is_named_profile: bool,
    auth_manager: Any,
    seen_auth_epoch: int,
    allow_401_refresh: bool,
    effective_coverage_points: list[str],
    rerun_pre_vars: Callable[[], str | None],
    prepare_request_kwargs_fn: Callable[..., tuple[dict[str, Any], dict[str, Any]]],
    build_error_result_fn: Callable[..., dict[str, Any]],
    evaluate_and_pack_response_fn: Callable[..., dict[str, Any]],
    max_response_bytes: int = 10 * 1024 * 1024,
) -> dict[str, Any]:
    """执行 WebSocket 会话分支，统一处理 401 刷新重渲染、脱敏收口与结果打包。"""
    ws_started = time.perf_counter()
    ws_attempts = 0
    ws_result: dict[str, Any] = {}

    ws_url, ws_headers = _prepare_ws_call(
        base_url,
        request_kwargs,
        rendered_request,
        service_urls=service_urls,
    )
    actual_request["websocket"] = rendered_ws_config
    actual_request["url"] = ws_url
    try:
        ws_result = _invoke_ws_call(
            ws_url,
            ws_headers,
            rendered_ws_config,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            verify_tls=verify_tls,
            effective_context=effective_context,
            effective_global_vars=effective_global_vars,
            max_response_bytes=max_response_bytes,
        )
        ws_attempts = 1
    except Exception as ws_exc:
        ws_elapsed = max(0, int(round((time.perf_counter() - ws_started) * 1000)))
        return build_error_result_fn(
            f"WebSocket request failed: {ws_exc}",
            duration_ms=ws_elapsed,
            actual_req=actual_request,
            cov_points=effective_coverage_points,
        )

    ws_status_history: list[int] = [int(ws_result.get("status_code") or 0)]
    if (
        int(ws_result.get("status_code") or 0) == 401
        and allow_401_refresh
        and auth_manager is not None
        and auth_manager.refresh_if_needed(seen_auth_epoch)
    ):
        _, new_tok, refreshed_header = auth_manager.get_auth_snapshot()
        if new_tok is not None:
            effective_context[auth_manager.export_var] = new_tok
        pre_refresh_err = rerun_pre_vars()
        if pre_refresh_err is not None:
            ws_elapsed = max(0, int(round((time.perf_counter() - ws_started) * 1000)))
            return build_error_result_fn(
                pre_refresh_err,
                duration_ms=ws_elapsed,
                actual_req=actual_request,
                attempts=ws_attempts or 1,
                cov_points=effective_coverage_points,
                mask_keys=True,
            )
        rerendered_def_headers: dict[str, str] = {}
        if default_headers:
            raw_def_ws = render_template(
                default_headers,
                context_vars=effective_context,
                global_vars=effective_global_vars,
            )
            if isinstance(raw_def_ws, dict):
                rerendered_def_headers = {
                    str(k): str(v) for k, v in raw_def_ws.items() if v is not None
                }
        rerendered_req = render_request_spec(
            raw_request,
            context_vars=effective_context,
            global_vars=effective_global_vars,
            render_errors=render_errors,
        )
        rerendered_ws_raw = render_template(
            raw_ws_config,
            context_vars=effective_context,
            global_vars=effective_global_vars,
            render_errors=render_errors,
        )
        rerendered_ws = (
            rerendered_ws_raw
            if isinstance(rerendered_ws_raw, dict)
            else dict(raw_ws_config)
        )
        new_unresolved = find_unresolved_placeholders(rerendered_req)
        for token in find_unresolved_placeholders(rerendered_ws):
            if token not in new_unresolved:
                new_unresolved.append(token)
        unresolved_vars = new_unresolved
        if (
            not is_named_profile
            and auth_manager is not None
            and auth_manager.is_auth_endpoint_request(rerendered_req)
        ):
            refreshed_header = None
        try:
            request_kwargs, actual_request = prepare_request_kwargs_fn(
                base_url,
                rerendered_req,
                new_unresolved,
                service_urls=service_urls,
                rendered_default_headers=rerendered_def_headers,
                auth_header=refreshed_header,
            )
        except ValueError as prep_exc:
            ws_elapsed = max(0, int(round((time.perf_counter() - ws_started) * 1000)))
            return build_error_result_fn(
                f"Invalid request specification: {prep_exc}",
                duration_ms=ws_elapsed,
                actual_req=dict(rerendered_req),
                attempts=ws_attempts or 1,
                cov_points=effective_coverage_points,
            )
        rendered_request = rerendered_req
        rendered_ws_config = rerendered_ws
        ws_url, ws_headers = _prepare_ws_call(
            base_url,
            request_kwargs,
            rendered_request,
            service_urls=service_urls,
        )
        actual_request["websocket"] = rendered_ws_config
        actual_request["url"] = ws_url
        try:
            ws_result = _invoke_ws_call(
                ws_url,
                ws_headers,
                rendered_ws_config,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                verify_tls=verify_tls,
                effective_context=effective_context,
                effective_global_vars=effective_global_vars,
                max_response_bytes=max_response_bytes,
            )
            ws_attempts += 1
            ws_status_history.append(int(ws_result.get("status_code") or 0))
        except Exception as ws_exc:
            ws_elapsed = max(0, int(round((time.perf_counter() - ws_started) * 1000)))
            return build_error_result_fn(
                f"WebSocket request failed: {ws_exc}",
                duration_ms=ws_elapsed,
                actual_req=actual_request,
                attempts=ws_attempts,
                cov_points=effective_coverage_points,
            )

    ws_duration = ws_result.get("duration_ms")
    result_duration = (
        int(ws_duration)
        if isinstance(ws_duration, (int, float)) and not isinstance(ws_duration, bool)
        else max(0, int(round((time.perf_counter() - ws_started) * 1000)))
    )
    extra_ws_fields: dict[str, Any] = {}
    if ws_attempts > 1:
        extra_ws_fields["attempts"] = ws_attempts
        extra_ws_fields["attempt_history"] = [
            {"attempt": idx + 1, "status_code": status_code}
            for idx, status_code in enumerate(ws_status_history)
        ]
    return evaluate_and_pack_response_fn(
        resp_obj=None,
        actual_req=actual_request,
        duration_ms=result_duration,
        unresolved=unresolved_vars,
        attempts=ws_attempts or 1,
        cov_points=effective_coverage_points,
        base_errors=list(render_errors),
        extra_resp_fields=extra_ws_fields or None,
        ws_result=ws_result,
    )


__all__ = [
    "_run_websocket_case_branch",
    "execute_websocket_request",
    "resolve_ws_target_url",
]
