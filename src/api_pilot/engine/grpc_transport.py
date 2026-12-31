"""轻量 gRPC Unary 传输适配器（可选依赖、SSRF 目标校验与结构化错误返回）。"""

from __future__ import annotations

import json
import time
from typing import Any

from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    _is_sensitive_key_name,
    bounded_json_loads,
    redact_sensitive_payload,
)
from api_pilot.core.sec.ssrf import SSRFBlockedError, resolve_and_pin_host_ips
from api_pilot.specs import grpc_reflection as _grpc_reflection
from api_pilot.specs.grpc_reflection import (
    GRPC_OPTIONAL_DEPENDENCY_HINT,
    GRPC_OPTIONAL_DEPENDENCY_MISSING,
    GrpcOptionalDependencyError,
)


class GrpcTransportError(ValueError):
    """gRPC 传输配置错误（如 TLS channel 显式关闭证书校验）。"""


def is_grpc_extra_installed() -> bool:
    """检测可选依赖组 ``grpc`` 是否可用（实际检查 grpc 与 google.protobuf）。"""
    return _grpc_reflection.is_grpc_extra_installed()


def _encode_grpc_payload(payload: Any) -> bytes:
    """将 JSON 对象、字符串或字节载荷动态编码为 gRPC 请求字节流。"""
    if payload is None:
        return b""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, bytearray):
        return bytes(payload)
    serialize = getattr(payload, "SerializeToString", None)
    if callable(serialize):
        serialized = serialize()
        if isinstance(serialized, (bytes, bytearray)):
            return bytes(serialized)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    try:
        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        try:
            return str(payload).encode("utf-8")
        except RecursionError:
            return b""


def _decode_grpc_response(raw: bytes) -> tuple[str, Any]:
    """将响应字节流解码为文本与可选 JSON 对象。"""
    text = raw.decode("utf-8", errors="replace")
    parsed: Any = None
    stripped = text.strip()
    if stripped:
        try:
            parsed = bounded_json_loads(stripped, max_depth=64)
        except (JsonDepthLimitError, ValueError, RecursionError):
            parsed = None
    return text, parsed


def _metadata_to_display(raw_metadata: dict[str, Any]) -> dict[str, Any]:
    """将 metadata 转换为可 JSON 序列化并已脱敏的展示字典。"""
    normalized: dict[str, Any] = {}
    for key, value in raw_metadata.items():
        if value is None:
            continue
        if isinstance(value, bytes):
            normalized[str(key)] = value.decode("utf-8", errors="replace")
        else:
            normalized[str(key)] = value
    redacted = redact_sensitive_payload(normalized, mask_sensitive_keys=True)
    return redacted if isinstance(redacted, dict) else {}


def _sensitive_metadata_values(raw_metadata: dict[str, Any]) -> list[str]:
    """提取敏感 metadata 明文值，用于错误消息二次擦除。"""
    values: list[str] = []
    for key, value in raw_metadata.items():
        if value is None or not _is_sensitive_key_name(str(key)):
            continue
        if isinstance(value, bytes):
            text = value.decode("utf-8", errors="replace")
        else:
            text = str(value)
        if text and text not in values:
            values.append(text)
    return values


def _metadata_pairs(raw_metadata: dict[str, Any]) -> list[tuple[str, str | bytes]]:
    """构造 gRPC 调用元数据键值对列表。"""
    pairs: list[tuple[str, str | bytes]] = []
    for key, value in raw_metadata.items():
        if value is None:
            continue
        if isinstance(value, bytes):
            pairs.append((str(key), value))
        else:
            pairs.append((str(key), str(value)))
    return pairs


def _call_metadata_to_dict(call_obj: Any, method_name: str) -> dict[str, str]:
    """从 gRPC Call 对象读取并脱敏指定 metadata 集合。"""
    getter = getattr(call_obj, method_name, None)
    if not callable(getter):
        return {}
    try:
        raw_items = getter()
    except Exception:
        return {}
    result: dict[str, str] = {}
    try:
        for pair in raw_items or []:
            if not isinstance(pair, tuple) or len(pair) < 2:
                continue
            key, value = pair[0], pair[1]
            if isinstance(value, bytes):
                result[str(key)] = value.decode("utf-8", errors="replace")
            else:
                result[str(key)] = str(value)
    except (TypeError, ValueError):
        return {}
    redacted = redact_sensitive_payload(result, mask_sensitive_keys=True)
    return redacted if isinstance(redacted, dict) else {}


def _extract_grpc_status(code_obj: Any) -> tuple[str | None, int | None]:
    """提取 gRPC 状态名与数值码。"""
    if code_obj is None:
        return None, None
    name_attr = getattr(code_obj, "name", None)
    status_name = str(name_attr) if name_attr is not None else str(code_obj)
    raw_value = getattr(code_obj, "value", None)
    status_code: int | None = None
    if isinstance(raw_value, tuple) and raw_value:
        try:
            status_code = int(raw_value[0])
        except (TypeError, ValueError):
            status_code = None
    elif isinstance(raw_value, int) and not isinstance(raw_value, bool):
        status_code = raw_value
    if status_name.startswith("StatusCode."):
        status_name = status_name.split(".", 1)[1]
    return status_name, status_code


def _build_result(
    *,
    ok: bool,
    status: str,
    status_code: int,
    duration_ms: int,
    metadata: dict[str, Any],
    headers: dict[str, Any] | None = None,
    trailers: dict[str, Any] | None = None,
    text: str = "",
    json_data: Any = None,
    error: str | None = None,
    error_code: str | None = None,
    grpc_status: str | None = None,
    grpc_status_code: int | None = None,
) -> dict[str, Any]:
    """构造统一的 gRPC 调用响应结构（兼容 ok/status/error/error_msg 约定）。"""
    return {
        "ok": ok,
        "status": status,
        "status_code": status_code,
        "success": ok,
        "headers": dict(headers or {}),
        "trailers": dict(trailers or {}),
        "metadata": dict(metadata),
        "response_metadata": dict(headers or {}),
        "text": text,
        "json": json_data,
        "data": json_data,
        "response_bytes": len(text.encode("utf-8")),
        "error": error,
        "error_msg": error,
        "error_code": error_code,
        "grpc_status": grpc_status,
        "grpc_status_code": grpc_status_code,
        "duration_ms": duration_ms,
    }


def _resolve_full_method(
    method_path: str,
    *,
    service: str | None,
    method: str | None,
) -> str:
    """拼接标准 gRPC 全限定方法路径 ``/package.Service/Method``。"""
    raw_method = str(method or method_path or "").strip()
    if service:
        svc = str(service).strip().strip("/")
        meth = raw_method.strip("/")
        if svc and meth:
            return f"/{svc}/{meth}"
    if not raw_method:
        return ""
    return raw_method if raw_method.startswith("/") else f"/{raw_method}"


def execute_grpc_unary_call(
    target: str,
    method_path: str = "",
    request_payload: Any = None,
    metadata: dict[str, Any] | None = None,
    timeout_ms: int = 10_000,
    *,
    method: str | None = None,
    service: str | None = None,
    payload: Any = None,
    verify_tls: bool = True,
    use_tls: bool | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    allowed_hosts: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """执行一次 gRPC Unary 调用；缺依赖时返回结构化错误而不抛出崩溃。"""
    started = time.perf_counter()
    raw_metadata = dict(metadata or {})
    safe_metadata = _metadata_to_display(raw_metadata)
    sensitive_values = _sensitive_metadata_values(raw_metadata)
    effective_allowed_hosts = tuple(allowed_target_hosts) + tuple(allowed_hosts or ())
    _channel_target, secure, host, port, _validation_url = (
        _grpc_reflection._parse_grpc_target(target)
    )
    if use_tls:
        secure = True
    if secure and not verify_tls:
        raise GrpcTransportError(
            "verify_tls=False is not supported with gRPC TLS channels; "
            "disable TLS or provide trusted CA"
        )
    pinned_ips = resolve_and_pin_host_ips(
        host,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=effective_allowed_hosts,
    )
    pinned_ip = pinned_ips[0]
    pinned_target = _grpc_reflection._format_pinned_grpc_target(pinned_ip, port)
    channel_options = _grpc_reflection._build_grpc_channel_options(
        host=host,
        port=port,
        pinned_ip=pinned_ip,
        secure=secure,
    )

    if not is_grpc_extra_installed():
        elapsed_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        return _build_result(
            ok=False,
            status="error",
            status_code=0,
            duration_ms=elapsed_ms,
            metadata=safe_metadata,
            error=GRPC_OPTIONAL_DEPENDENCY_HINT,
            error_code=GRPC_OPTIONAL_DEPENDENCY_MISSING,
            grpc_status="UNAVAILABLE",
            grpc_status_code=14,
        )

    full_method = _resolve_full_method(method_path, service=service, method=method)
    body = payload if payload is not None else request_payload
    timeout_s = max(0.1, float(timeout_ms) / 1000.0)
    try:
        import grpc
    except Exception:
        elapsed_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        return _build_result(
            ok=False,
            status="error",
            status_code=0,
            duration_ms=elapsed_ms,
            metadata=safe_metadata,
            error=GRPC_OPTIONAL_DEPENDENCY_HINT,
            error_code=GRPC_OPTIONAL_DEPENDENCY_MISSING,
            grpc_status="UNAVAILABLE",
            grpc_status_code=14,
        )

    channel: Any = None
    try:
        channel = _grpc_reflection._create_grpc_channel(
            grpc,
            channel_target=pinned_target,
            secure=secure,
            options=channel_options,
        )
        unary_rpc = channel.unary_unary(
            full_method,
            request_serializer=lambda raw: raw,
            response_deserializer=lambda raw: raw,
        )
        request_bytes = _encode_grpc_payload(body)
        call_kwargs: dict[str, Any] = {"timeout": timeout_s}
        call_metadata = _metadata_pairs(raw_metadata)
        if call_metadata:
            call_kwargs["metadata"] = call_metadata
        with_call = getattr(unary_rpc, "with_call", None)
        if callable(with_call):
            call_output = with_call(request_bytes, **call_kwargs)
        else:
            call_output = unary_rpc(request_bytes, **call_kwargs)
        call_obj: Any = None
        response_raw = call_output
        if isinstance(call_output, tuple) and len(call_output) == 2:
            response_raw, call_obj = call_output
        if isinstance(response_raw, bytes):
            raw_bytes = response_raw
        elif isinstance(response_raw, bytearray):
            raw_bytes = bytes(response_raw)
        else:
            raw_bytes = _encode_grpc_payload(response_raw)
        text, parsed_json = _decode_grpc_response(raw_bytes)
        headers = _call_metadata_to_dict(call_obj, "initial_metadata")
        trailers = _call_metadata_to_dict(call_obj, "trailing_metadata")
        grpc_status_name = "OK"
        grpc_status_code = 0
        code_getter = getattr(call_obj, "code", None)
        if callable(code_getter):
            try:
                parsed_name, parsed_code = _extract_grpc_status(code_getter())
                if parsed_name is not None:
                    grpc_status_name = parsed_name
                if parsed_code is not None:
                    grpc_status_code = parsed_code
            except Exception:
                pass
        elapsed_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        return _build_result(
            ok=True,
            status="ok",
            status_code=200,
            duration_ms=elapsed_ms,
            metadata=safe_metadata,
            headers=headers,
            trailers=trailers,
            text=text,
            json_data=parsed_json,
            grpc_status=grpc_status_name,
            grpc_status_code=grpc_status_code,
        )
    except Exception as exc:
        elapsed_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        raw_error = str(exc) or type(exc).__name__
        details_getter = getattr(exc, "details", None)
        if callable(details_getter):
            try:
                details_text = str(details_getter() or "").strip()
                if details_text and details_text not in raw_error:
                    raw_error = f"{raw_error}: {details_text}"
            except Exception:
                pass
        safe_error = str(
            redact_sensitive_payload(
                raw_error,
                sensitive_values,
                mask_sensitive_keys=True,
            )
        )
        code_obj: Any = None
        code_getter = getattr(exc, "code", None)
        if callable(code_getter):
            try:
                code_obj = code_getter()
            except Exception:
                code_obj = None
        error_grpc_status, error_grpc_status_code = _extract_grpc_status(code_obj)
        headers = _call_metadata_to_dict(exc, "initial_metadata")
        trailers = _call_metadata_to_dict(exc, "trailing_metadata")
        return _build_result(
            ok=False,
            status="error",
            status_code=502,
            duration_ms=elapsed_ms,
            metadata=safe_metadata,
            headers=headers,
            trailers=trailers,
            error=safe_error,
            error_code=error_grpc_status,
            grpc_status=error_grpc_status,
            grpc_status_code=error_grpc_status_code,
        )
    finally:
        if channel is not None:
            close_fn = getattr(channel, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass


__all__ = [
    "GRPC_OPTIONAL_DEPENDENCY_HINT",
    "GRPC_OPTIONAL_DEPENDENCY_MISSING",
    "GrpcOptionalDependencyError",
    "GrpcTransportError",
    "SSRFBlockedError",
    "execute_grpc_unary_call",
    "is_grpc_extra_installed",
]
