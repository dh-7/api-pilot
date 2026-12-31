"""零重型依赖的 gRPC Proto Descriptor JSON 解析与可选 Server Reflection 客户端。

静态解析支持两类输入：
1. 标准 Protobuf ``FileDescriptorSet`` JSON（``file`` -> ``service``/``method``/``messageType``）；
2. 轻量归一化描述（``services`` -> ``methods``，直接携带 ``input_schema``/``output_schema``）。

仅输出 Unary 方法，明确忽略客户端流/服务端流/双向流方法，避免半双工协议误映射为普通请求。
"""

from __future__ import annotations

import copy
import importlib.util
import inspect
import sys
import time
from typing import Any
from urllib.parse import urlsplit

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.sec.ssrf import SSRFBlockedError, resolve_and_pin_host_ips
from api_pilot.specs.schema_utils import compute_contract_hash

GRPC_OPTIONAL_DEPENDENCY_MISSING = "GRPC_OPTIONAL_DEPENDENCY_MISSING"
GRPC_OPTIONAL_DEPENDENCY_HINT = (
    "GRPC_OPTIONAL_DEPENDENCY_MISSING: 请安装可选依赖 uv pip install -e '.[grpc]'"
)

_MAX_NESTED_MESSAGE_DEPTH = 32
_GRPC_ALLOWED_SCHEMES = frozenset({"grpc", "grpcs", "http", "https"})
_DEFAULT_GRPC_PORTS: dict[str, int] = {
    "grpc": 50051,
    "grpcs": 443,
    "http": 80,
    "https": 443,
}
MAX_REFLECTION_SERVICES = 200
MAX_REFLECTION_FILES = 500
MAX_SINGLE_DESCRIPTOR_BYTES = 2 * 1024 * 1024
MAX_TOTAL_DESCRIPTOR_BYTES = 16 * 1024 * 1024
_GRPC_REQUIRED_MODULES: tuple[str, ...] = (
    "grpc",
    "google.protobuf",
    "grpc_reflection.v1alpha",
)

_PROTO_TYPE_NUMBERS: dict[int, str] = {
    1: "TYPE_DOUBLE",
    2: "TYPE_FLOAT",
    3: "TYPE_INT64",
    4: "TYPE_UINT64",
    5: "TYPE_INT32",
    6: "TYPE_FIXED64",
    7: "TYPE_FIXED32",
    8: "TYPE_BOOL",
    9: "TYPE_STRING",
    10: "TYPE_GROUP",
    11: "TYPE_MESSAGE",
    12: "TYPE_BYTES",
    13: "TYPE_UINT32",
    14: "TYPE_ENUM",
    15: "TYPE_SFIXED32",
    16: "TYPE_SFIXED64",
    17: "TYPE_SINT32",
    18: "TYPE_SINT64",
}

_PROTO_SCALAR_JSON_SCHEMA: dict[str, dict[str, Any]] = {
    "TYPE_DOUBLE": {"type": "number", "format": "double"},
    "TYPE_FLOAT": {"type": "number", "format": "float"},
    "TYPE_INT64": {"type": "integer", "format": "int64"},
    "TYPE_UINT64": {"type": "integer", "format": "uint64"},
    "TYPE_INT32": {"type": "integer", "format": "int32"},
    "TYPE_FIXED64": {"type": "integer", "format": "uint64"},
    "TYPE_FIXED32": {"type": "integer", "format": "uint32"},
    "TYPE_BOOL": {"type": "boolean"},
    "TYPE_STRING": {"type": "string"},
    "TYPE_BYTES": {"type": "string", "format": "byte"},
    "TYPE_UINT32": {"type": "integer", "format": "uint32"},
    "TYPE_ENUM": {"type": "string"},
    "TYPE_SFIXED32": {"type": "integer", "format": "int32"},
    "TYPE_SFIXED64": {"type": "integer", "format": "int64"},
    "TYPE_SINT32": {"type": "integer", "format": "int32"},
    "TYPE_SINT64": {"type": "integer", "format": "int64"},
}

_PROTO_LABEL_NUMBERS: dict[int, str] = {
    1: "LABEL_OPTIONAL",
    2: "LABEL_REQUIRED",
    3: "LABEL_REPEATED",
}


class GrpcDescriptorParseError(ValueError):
    """gRPC Descriptor JSON 结构非法或无法解析为端点契约时抛出。"""


class GrpcOptionalDependencyError(ImportError):
    """未安装 gRPC 可选依赖组 ``api-pilot[grpc]`` 时抛出。"""

    def __init__(self, message: str = GRPC_OPTIONAL_DEPENDENCY_HINT) -> None:
        super().__init__(message)


def _is_module_available(module_name: str) -> bool:
    """检查模块是否可导入；对 sys.modules 中的测试替身保持兼容。"""
    try:
        return importlib.util.find_spec(module_name) is not None
    except Exception:
        return sys.modules.get(module_name) is not None


def is_grpc_extra_installed() -> bool:
    """检测可选依赖 grpc、google.protobuf 与 grpc_reflection.v1alpha 是否均可用。"""
    availability = [_is_module_available(name) for name in _GRPC_REQUIRED_MODULES]
    return all(availability)


def _parse_grpc_target(target: str) -> tuple[str, bool, str, int, str]:
    """解析 gRPC 目标为 ``(channel_target, secure, host, port, validation_url)``。"""
    raw = str(target or "").strip()
    if not raw:
        raise SSRFBlockedError("gRPC target is empty")
    if "://" in raw:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in _GRPC_ALLOWED_SCHEMES:
            raise SSRFBlockedError(f"Unsupported gRPC target scheme: {scheme!r}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise SSRFBlockedError(f"gRPC target missing hostname: {raw!r}")
        try:
            raw_port = parsed.port
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid gRPC target port: {raw!r}") from exc
        secure = scheme in {"grpcs", "https"}
        port = raw_port if raw_port is not None else _DEFAULT_GRPC_PORTS[scheme]
    else:
        parsed = urlsplit(f"//{raw}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise SSRFBlockedError(f"gRPC target missing hostname: {raw!r}")
        try:
            raw_port = parsed.port
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid gRPC target port: {raw!r}") from exc
        if raw_port is None:
            raise SSRFBlockedError(f"gRPC target missing port: {raw!r}")
        secure = False
        port = raw_port
    if port < 1 or port > 65535:
        raise SSRFBlockedError(f"Invalid gRPC target port: {port}")
    host_for_url = f"[{host}]" if ":" in host else host
    channel_target = f"{host_for_url}:{port}"
    validation_url = f"{'https' if secure else 'http'}://{channel_target}"
    return channel_target, secure, host, port, validation_url


def _validate_grpc_target(
    target: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] = (),
) -> tuple[str, bool]:
    """执行 SSRF 目标校验（含元数据/私网拦截与端口合法性）并返回 channel 目标。"""
    channel_target, secure, host, port, _validation_url = _parse_grpc_target(target)
    resolve_and_pin_host_ips(
        host,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    return channel_target, secure


def _format_pinned_grpc_target(pinned_ip: str, port: int) -> str:
    """将固定 IP 格式化为 gRPC C-core 可识别的 ipv4/ipv6 连接目标。"""
    if ":" in pinned_ip:
        return f"ipv6:[{pinned_ip}]:{port}"
    return f"ipv4:{pinned_ip}:{port}"


def _build_grpc_channel_options(
    *,
    host: str,
    port: int,
    pinned_ip: str,
    secure: bool,
) -> list[tuple[str, Any]]:
    """构造禁用环境代理并保持原始 authority/SNI 的 gRPC channel options。"""
    options: list[tuple[str, Any]] = [("grpc.enable_http_proxy", 0)]
    if host and host != pinned_ip:
        options.append(("grpc.default_authority", f"{host}:{port}"))
    if secure:
        options.append(("grpc.ssl_target_name_override", host))
    return options


def _supports_channel_options(factory: Any) -> bool:
    """判断 channel 工厂是否接受 options 关键字（兼容仅接收基础参数的测试替身）。"""
    try:
        signature = inspect.signature(factory)
    except (TypeError, ValueError):
        return True
    return any(
        param.name == "options" or param.kind == inspect.Parameter.VAR_KEYWORD
        for param in signature.parameters.values()
    )


def _create_grpc_channel(
    grpc: Any,
    *,
    channel_target: str,
    secure: bool,
    options: list[tuple[str, Any]],
) -> Any:
    """以固定 IP 目标与安全 options 创建 gRPC channel。"""
    if secure:
        credentials = grpc.ssl_channel_credentials()
        if _supports_channel_options(grpc.secure_channel):
            return grpc.secure_channel(channel_target, credentials, options=options)
        return grpc.secure_channel(channel_target, credentials)
    if _supports_channel_options(grpc.insecure_channel):
        return grpc.insecure_channel(channel_target, options=options)
    return grpc.insecure_channel(channel_target)


def _resolve_pinned_grpc_channel(
    target: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] = (),
) -> tuple[str, bool, list[tuple[str, Any]]]:
    """解析目标并执行 SSRF 全量校验与 IP Pinning，返回固定 IP 目标、TLS 标志与 options。"""
    _channel_target, secure, host, port, _validation_url = _parse_grpc_target(target)
    pinned_ips = resolve_and_pin_host_ips(
        host,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    pinned_ip = pinned_ips[0]
    pinned_target = _format_pinned_grpc_target(pinned_ip, port)
    options = _build_grpc_channel_options(
        host=host,
        port=port,
        pinned_ip=pinned_ip,
        secure=secure,
    )
    return pinned_target, secure, options


def _normalize_proto_type(raw_type: Any) -> str:
    """将整数或字符串形式的 Protobuf 字段类型归一化为 ``TYPE_*``。"""
    if isinstance(raw_type, bool):
        return ""
    if isinstance(raw_type, int):
        return _PROTO_TYPE_NUMBERS.get(raw_type, "")
    text = str(raw_type or "").strip()
    if not text:
        return ""
    if text.isdigit():
        return _PROTO_TYPE_NUMBERS.get(int(text), "")
    upper = text.upper()
    if not upper.startswith("TYPE_"):
        upper = f"TYPE_{upper}"
    return upper


def _normalize_proto_label(raw_label: Any) -> str:
    """将整数或字符串形式的字段标签归一化为 ``LABEL_*``。"""
    if isinstance(raw_label, bool):
        return "LABEL_OPTIONAL"
    if isinstance(raw_label, int):
        return _PROTO_LABEL_NUMBERS.get(raw_label, "LABEL_OPTIONAL")
    text = str(raw_label or "").strip().upper()
    if not text:
        return "LABEL_OPTIONAL"
    if text.isdigit():
        return _PROTO_LABEL_NUMBERS.get(int(text), "LABEL_OPTIONAL")
    if not text.startswith("LABEL_"):
        text = f"LABEL_{text}"
    return text


def _register_message(
    message: dict[str, Any],
    package: str,
    parent_prefix: str,
    registry: dict[str, dict[str, Any]],
    _depth: int = 0,
) -> None:
    """递归登记消息描述符（全名、局部名与短名），供字段类型引用解析。"""
    if _depth > _MAX_NESTED_MESSAGE_DEPTH:
        raise GrpcDescriptorParseError("gRPC descriptor nestedType 嵌套层级超过安全上限")
    name = str(message.get("name") or "").strip()
    if not name:
        return
    local_name = f"{parent_prefix}.{name}" if parent_prefix else name
    full_name = f"{package}.{local_name}" if package else local_name
    registry[full_name] = message
    registry.setdefault(local_name, message)
    registry.setdefault(name, message)
    nested = message.get("nestedType") or message.get("nested_type") or []
    if isinstance(nested, list):
        for sub in nested:
            if isinstance(sub, dict):
                _register_message(sub, package, local_name, registry, _depth + 1)


def _resolve_message(
    registry: dict[str, dict[str, Any]],
    type_name: str,
) -> dict[str, Any] | None:
    """按全名或后缀匹配查找消息描述符。"""
    clean = str(type_name or "").strip().lstrip(".")
    if not clean:
        return None
    direct = registry.get(clean)
    if direct is not None:
        return direct
    suffix = f".{clean}"
    for key, message in registry.items():
        if key.endswith(suffix):
            return message
    return None


def _is_map_entry(message: dict[str, Any]) -> bool:
    """判断消息描述符是否为 Protobuf map 自动生成的 entry 类型。"""
    options = message.get("options")
    if not isinstance(options, dict):
        return False
    return bool(options.get("mapEntry") or options.get("map_entry"))


def _proto_field_to_schema(
    field: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    seen: set[str],
    depth: int,
) -> dict[str, Any]:
    """将单个 Protobuf 字段描述符转换为 JSON Schema 片段。"""
    type_name = _normalize_proto_type(field.get("type"))
    label = _normalize_proto_label(field.get("label"))
    map_value_schema: dict[str, Any] | None = None
    if type_name in {"TYPE_MESSAGE", "TYPE_GROUP"}:
        ref_name = str(field.get("typeName") or field.get("type_name") or "").strip()
        clean_ref = ref_name.lstrip(".")
        if depth > 8 or clean_ref in seen:
            inner: dict[str, Any] = {"type": "object"}
        else:
            target_msg = _resolve_message(registry, clean_ref)
            if target_msg is None:
                inner = {"type": "object"}
            elif _is_map_entry(target_msg):
                inner = {"type": "object"}
                raw_fields = target_msg.get("field") or target_msg.get("fields") or []
                if isinstance(raw_fields, list):
                    for map_field in raw_fields:
                        if not isinstance(map_field, dict):
                            continue
                        if str(map_field.get("name") or "") == "value":
                            map_value_schema = _proto_field_to_schema(
                                map_field,
                                registry,
                                {*seen, clean_ref},
                                depth + 1,
                            )
                            break
            else:
                inner = _message_to_json_schema(
                    target_msg,
                    registry,
                    {*seen, clean_ref},
                    depth + 1,
                )
    else:
        inner = dict(_PROTO_SCALAR_JSON_SCHEMA.get(type_name, {}))
    if map_value_schema is not None:
        return {"type": "object", "additionalProperties": map_value_schema}
    if label == "LABEL_REPEATED":
        return {"type": "array", "items": inner}
    return inner


def _message_to_json_schema(
    message: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    seen: set[str],
    depth: int,
) -> dict[str, Any]:
    """将 Protobuf 消息描述符递归转换为 JSON Schema。"""
    if depth > 8:
        return {"type": "object"}
    raw_fields = message.get("field") or message.get("fields") or []
    properties: dict[str, Any] = {}
    required: list[str] = []
    if isinstance(raw_fields, list):
        for field in raw_fields:
            if not isinstance(field, dict):
                continue
            fname = str(field.get("name") or field.get("json_name") or "").strip()
            if not fname:
                continue
            properties[fname] = _proto_field_to_schema(field, registry, seen, depth)
            if _normalize_proto_label(field.get("label")) == "LABEL_REQUIRED":
                required.append(fname)
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _register_container_messages(
    container: dict[str, Any],
    registry: dict[str, dict[str, Any]],
) -> None:
    """登记文件/根对象中的全部顶层消息描述符。"""
    package = str(container.get("package") or "").strip()
    raw_messages = (
        container.get("messageType")
        or container.get("message_type")
        or container.get("messages")
        or []
    )
    if isinstance(raw_messages, list):
        for message in raw_messages:
            if isinstance(message, dict):
                _register_message(message, package, "", registry)


def _resolve_schema_value(
    value: Any,
    registry: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """将方法定义中的 input_schema/output_schema 或类型引用解析为 JSON Schema。"""
    if isinstance(value, dict):
        schema: dict[str, Any] = copy.deepcopy(dict(value))
        return schema
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return {}
        if stripped.startswith("{"):
            try:
                parsed = bounded_json_loads(stripped, max_depth=64)
            except (JsonDepthLimitError, RecursionError) as exc:
                raise GrpcDescriptorParseError(
                    "gRPC schema JSON 嵌套深度超过安全上限"
                ) from exc
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                return parsed
        message = _resolve_message(registry, stripped)
        if message is not None:
            return _message_to_json_schema(message, registry, set(), 0)
        return {"type": "object"}
    return {}


def _resolve_method_schema(
    method: dict[str, Any],
    keys: tuple[str, ...],
    registry: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """按优先级读取方法定义中的请求/响应 Schema 字段。"""
    for key in keys:
        if key not in method:
            continue
        value = method.get(key)
        if value is None:
            continue
        return _resolve_schema_value(value, registry)
    return {}


def _is_truthy_flag(obj: dict[str, Any], keys: tuple[str, ...]) -> bool:
    """宽容识别布尔流式标记（bool/int/字符串 true）。"""
    for key in keys:
        if key not in obj:
            continue
        value = obj.get(key)
        if isinstance(value, bool):
            if value:
                return True
        elif isinstance(value, (int, float)) and value:
            return True
        elif isinstance(value, str) and value.strip().lower() in {"true", "1", "yes"}:
            return True
    return False


def _build_endpoint(
    *,
    service_name: str,
    method_name: str,
    request_schema: dict[str, Any],
    response_schema: dict[str, Any],
    service_prefix: str,
) -> dict[str, Any]:
    """构造 ApiEndpoint 规范字典（POST + 全限定服务/方法路径 + 双 Schema）。"""
    prefix = str(service_prefix or "").strip()
    if prefix and not prefix.startswith("/"):
        prefix = f"/{prefix}"
    prefix = prefix.rstrip("/")
    path = f"{prefix}/{service_name}/{method_name}" if prefix else f"/{service_name}/{method_name}"
    req_schema = dict(request_schema) if isinstance(request_schema, dict) else {}
    resp_schema = dict(response_schema) if isinstance(response_schema, dict) else {}
    return {
        "method": "POST",
        "path": path,
        "summary": f"{service_name}.{method_name}",
        "description": None,
        "tags": [service_name],
        "request_schema": req_schema,
        "response_schema": resp_schema,
        "is_spec_deprecated": False,
        "contract_version": None,
        "contract_hash": compute_contract_hash(req_schema, resp_schema),
    }


def _extract_service_endpoints(
    service: dict[str, Any],
    *,
    package: str,
    registry: dict[str, dict[str, Any]],
    service_prefix: str,
) -> list[dict[str, Any]]:
    """从单个服务定义中提取全部 Unary 方法端点（忽略流式方法）。"""
    raw_name = str(
        service.get("name") or service.get("full_name") or service.get("fullName") or ""
    ).strip()
    if not raw_name:
        return []
    service_name = raw_name
    if package and "." not in service_name:
        service_name = f"{package}.{service_name}"
    raw_methods = service.get("methods") or service.get("method") or []
    if not isinstance(raw_methods, list):
        return []
    endpoints: list[dict[str, Any]] = []
    for method in raw_methods:
        if not isinstance(method, dict):
            continue
        method_name = str(method.get("name") or "").strip()
        if not method_name:
            continue
        client_streaming = _is_truthy_flag(
            method,
            ("clientStreaming", "client_streaming"),
        )
        server_streaming = _is_truthy_flag(
            method,
            ("serverStreaming", "server_streaming"),
        )
        if client_streaming or server_streaming:
            continue
        request_schema = _resolve_method_schema(
            method,
            (
                "input_schema",
                "inputSchema",
                "input_type",
                "inputType",
                "input",
                "request_schema",
            ),
            registry,
        )
        response_schema = _resolve_method_schema(
            method,
            (
                "output_schema",
                "outputSchema",
                "output_type",
                "outputType",
                "output",
                "response_schema",
            ),
            registry,
        )
        endpoints.append(
            _build_endpoint(
                service_name=service_name,
                method_name=method_name,
                request_schema=request_schema,
                response_schema=response_schema,
                service_prefix=service_prefix,
            )
        )
    return endpoints


def parse_grpc_descriptor_json(
    raw_json: dict[str, Any] | bytes | str,
    *,
    service_prefix: str = "/grpc",
) -> list[dict[str, Any]]:
    """解析 Protobuf Descriptor/JSON 描述为 Unary 方法的 ApiEndpoint 规范字典列表。"""
    if isinstance(raw_json, (bytes, bytearray)):
        try:
            decoded_text = bytes(raw_json).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise GrpcDescriptorParseError("gRPC descriptor bytes 不是合法 UTF-8 JSON") from exc
        data: Any = _load_json_text(decoded_text)
    elif isinstance(raw_json, str):
        data = _load_json_text(raw_json)
    elif isinstance(raw_json, dict):
        data = raw_json
    else:
        raise GrpcDescriptorParseError("gRPC descriptor JSON 必须为 dict、bytes 或 str")
    if isinstance(data, list):
        data = {"file": data}
    if not isinstance(data, dict):
        raise GrpcDescriptorParseError("gRPC descriptor JSON 顶层必须为对象")

    registry: dict[str, dict[str, Any]] = {}
    _register_container_messages(data, registry)
    endpoints: list[dict[str, Any]] = []

    raw_services = data.get("services")
    if isinstance(raw_services, list):
        root_package = str(data.get("package") or "").strip()
        for service in raw_services:
            if not isinstance(service, dict):
                continue
            svc_package = str(service.get("package") or root_package).strip()
            endpoints.extend(
                _extract_service_endpoints(
                    service,
                    package=svc_package,
                    registry=registry,
                    service_prefix=service_prefix,
                )
            )
        return endpoints

    raw_files = data.get("file")
    if raw_files is None and any(
        key in data for key in ("service", "services", "messageType", "message_type")
    ):
        raw_files = [data]
    if raw_files is None:
        if "services" in data:
            return []
        raise GrpcDescriptorParseError("gRPC descriptor JSON 缺少 file 或 services 字段")
    if not isinstance(raw_files, list):
        raise GrpcDescriptorParseError("gRPC descriptor 的 file 字段必须为数组")

    for file_obj in raw_files:
        if isinstance(file_obj, dict):
            _register_container_messages(file_obj, registry)
    for file_obj in raw_files:
        if not isinstance(file_obj, dict):
            continue
        package = str(file_obj.get("package") or "").strip()
        raw_services = file_obj.get("service") or file_obj.get("services") or []
        if not isinstance(raw_services, list):
            continue
        for service in raw_services:
            if not isinstance(service, dict):
                continue
            endpoints.extend(
                _extract_service_endpoints(
                    service,
                    package=package,
                    registry=registry,
                    service_prefix=service_prefix,
                )
            )
    return endpoints


def _load_json_text(text: str) -> Any:
    """解析 UTF-8 JSON 文本并保持结构化错误信息。"""
    try:
        return bounded_json_loads(text, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise GrpcDescriptorParseError(f"gRPC descriptor JSON 解析失败: {exc}") from exc


def _load_reflection_runtime() -> tuple[Any, Any, Any, Any, Any]:
    """延迟导入 gRPC 反射可选依赖，缺失时统一转换为可选依赖错误。"""
    try:
        import grpc
        from google.protobuf import descriptor_pb2, json_format
        from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc
    except Exception as exc:
        raise GrpcOptionalDependencyError() from exc
    return grpc, descriptor_pb2, json_format, reflection_pb2, reflection_pb2_grpc


def _remaining_reflection_timeout(deadline: float) -> float:
    """返回反射总超时预算的剩余秒数，预算耗尽时抛出领域解析错误。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GrpcDescriptorParseError("gRPC 反射拉取超时（超过总超时预算）")
    return remaining


def _ensure_reflection_budget(deadline: float) -> None:
    """在每个反射响应到达后复核总超时预算，防止逐服务超时累计绕过。"""
    if time.monotonic() > deadline:
        raise GrpcDescriptorParseError("gRPC 反射拉取超时（超过总超时预算）")


def _coerce_descriptor_bytes(raw_proto: Any) -> bytes:
    """将反射返回的原始描述符字节统一为 bytes，非法类型直接拒绝。"""
    if isinstance(raw_proto, bytes):
        return raw_proto
    if isinstance(raw_proto, (bytearray, memoryview)):
        return bytes(raw_proto)
    raise GrpcDescriptorParseError("gRPC 反射描述符数据必须为 bytes")


def _convert_reflection_exception(
    exc: Exception,
    *,
    timeout_s: float,
) -> GrpcDescriptorParseError:
    """将 gRPC/protobuf 底层异常统一转换为领域解析错误。"""
    is_timeout = isinstance(exc, TimeoutError)
    code_getter = getattr(exc, "code", None)
    if not is_timeout and callable(code_getter):
        try:
            code_obj = code_getter()
        except Exception:
            code_obj = None
        code_name = str(getattr(code_obj, "name", code_obj) or "").upper()
        is_timeout = "DEADLINE_EXCEEDED" in code_name
    if is_timeout:
        return GrpcDescriptorParseError(
            f"gRPC 反射拉取超时（总超时预算 {timeout_s:g}s）"
        )
    return GrpcDescriptorParseError(
        f"gRPC 反射调用或描述符解析失败: {type(exc).__name__}"
    )


def fetch_grpc_reflection_descriptors(
    target: str,
    *,
    service_prefix: str = "/grpc",
    timeout_seconds: float = 10.0,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] = (),
    allowed_target_hosts: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """通过 gRPC Server Reflection 拉取描述符并解析为 Unary ApiEndpoint 列表。"""
    channel_target, secure, channel_options = _resolve_pinned_grpc_channel(
        target,
        allow_private_networks=allow_private_networks,
        allowed_hosts=tuple(allowed_hosts) + tuple(allowed_target_hosts),
    )
    if not is_grpc_extra_installed():
        raise GrpcOptionalDependencyError()
    (
        grpc,
        descriptor_pb2,
        json_format,
        reflection_pb2,
        reflection_pb2_grpc,
    ) = _load_reflection_runtime()

    timeout_s = max(0.1, float(timeout_seconds))
    deadline = time.monotonic() + timeout_s
    channel: Any = None
    descriptor_dict: Any = {}
    try:
        channel = _create_grpc_channel(
            grpc,
            channel_target=channel_target,
            secure=secure,
            options=channel_options,
        )
        stub = reflection_pb2_grpc.ServerReflectionStub(channel)
        list_request = reflection_pb2.ServerReflectionRequest(list_services="*")
        service_names: list[str] = []
        seen_services: set[str] = set()
        for response in stub.ServerReflectionInfo(
            iter([list_request]),
            timeout=_remaining_reflection_timeout(deadline),
        ):
            _ensure_reflection_budget(deadline)
            list_resp = getattr(response, "list_services_response", None)
            if list_resp is None:
                continue
            for svc in getattr(list_resp, "service", []):
                name = str(getattr(svc, "name", "") or "")
                if not name or "ServerReflection" in name or name in seen_services:
                    continue
                if len(service_names) >= MAX_REFLECTION_SERVICES:
                    raise GrpcDescriptorParseError(
                        f"gRPC 反射服务数量超过安全上限（{MAX_REFLECTION_SERVICES}）"
                    )
                seen_services.add(name)
                service_names.append(name)

        file_protos: dict[str, Any] = {}
        total_descriptor_bytes = 0
        for service_name in service_names:
            request = reflection_pb2.ServerReflectionRequest(
                file_containing_symbol=service_name
            )
            for response in stub.ServerReflectionInfo(
                iter([request]),
                timeout=_remaining_reflection_timeout(deadline),
            ):
                _ensure_reflection_budget(deadline)
                fd_resp = getattr(response, "file_descriptor_response", None)
                if fd_resp is None:
                    continue
                for raw_proto in getattr(fd_resp, "file_descriptor_proto", []):
                    raw_bytes = _coerce_descriptor_bytes(raw_proto)
                    if len(raw_bytes) > MAX_SINGLE_DESCRIPTOR_BYTES:
                        raise GrpcDescriptorParseError(
                            "gRPC 反射单个文件描述符字节数超过安全上限"
                        )
                    total_descriptor_bytes += len(raw_bytes)
                    if total_descriptor_bytes > MAX_TOTAL_DESCRIPTOR_BYTES:
                        raise GrpcDescriptorParseError(
                            "gRPC 反射累计文件描述符字节数超过安全上限"
                        )
                    proto = descriptor_pb2.FileDescriptorProto()
                    try:
                        proto.ParseFromString(raw_bytes)
                    except Exception as exc:
                        raise GrpcDescriptorParseError(
                            "gRPC 反射返回非法 Protobuf 描述符字节"
                        ) from exc
                    proto_name = str(proto.name or "")
                    if (
                        proto_name not in file_protos
                        and len(file_protos) >= MAX_REFLECTION_FILES
                    ):
                        raise GrpcDescriptorParseError(
                            f"gRPC 反射文件数超过安全上限（{MAX_REFLECTION_FILES}）"
                        )
                    file_protos[proto_name] = proto
        descriptor_set = descriptor_pb2.FileDescriptorSet()
        for name in sorted(file_protos):
            if name:
                descriptor_set.file.append(file_protos[name])
        descriptor_dict = json_format.MessageToDict(
            descriptor_set,
            preserving_proto_field_name=True,
        )
    except GrpcDescriptorParseError:
        raise
    except Exception as exc:
        raise _convert_reflection_exception(exc, timeout_s=timeout_s) from exc
    finally:
        if channel is not None:
            close_fn = getattr(channel, "close", None)
            if callable(close_fn):
                close_fn()
    if not isinstance(descriptor_dict, dict):
        return []
    return parse_grpc_descriptor_json(descriptor_dict, service_prefix=service_prefix)


__all__ = [
    "GRPC_OPTIONAL_DEPENDENCY_HINT",
    "GRPC_OPTIONAL_DEPENDENCY_MISSING",
    "GrpcDescriptorParseError",
    "GrpcOptionalDependencyError",
    "MAX_REFLECTION_FILES",
    "MAX_REFLECTION_SERVICES",
    "MAX_SINGLE_DESCRIPTOR_BYTES",
    "MAX_TOTAL_DESCRIPTOR_BYTES",
    "fetch_grpc_reflection_descriptors",
    "is_grpc_extra_installed",
    "parse_grpc_descriptor_json",
]
