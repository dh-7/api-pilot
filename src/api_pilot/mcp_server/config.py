"""MCP Server 配置加载、基址合法性校验与凭据安全封装。"""

from __future__ import annotations

import ipaddress
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit, urlunsplit

from api_pilot.core.sec.redact import is_pure_placeholder
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    parse_csv_list,
    validate_static_outbound_url,
)

McpTransport = Literal["stdio", "streamable-http"]

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BIND_HOSTS = frozenset({"0.0.0.0", "::", "[::]", "*"})
_MAX_PG_INT4 = 2_147_483_647
_ENV_SECRET_KEYS: tuple[str, ...] = (
    "APIPILOT_API_TOKEN",
    "APIPILOT_SECRET_KEY",
    "APIPILOT_ENCRYPTION_KEY",
    "LLM_API_KEY",
    "WEBHOOK_SECRET",
    "METRICS_AUTH_TOKEN",
    "OIDC_CLIENT_SECRET",
    "INITIAL_ADMIN_PASSWORD",
    "DATABASE_URL",
    "REDIS_URL",
    "HELPER_AUTH_TOKEN",
)


class McpConfigError(ValueError):
    """MCP Server 配置缺失或不符合安全边界时抛出。"""


class SecretToken:
    """不可变敏感 Token 包装对象，避免日志或异常回溯意外打印明文。"""

    __slots__ = ("_value",)

    def __init__(self, raw_value: str) -> None:
        cleaned = raw_value.strip()
        if not cleaned:
            raise McpConfigError("API Token 不能为空")
        if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
            raise McpConfigError("API Token 包含非法控制字符")
        self._value = cleaned

    def get_secret_value(self) -> str:
        """显式读取明文 Token（仅限构造出站 Authorization 请求头时调用）。"""
        return self._value

    @property
    def is_project_live_token(self) -> bool:
        """判断是否采用平台推荐的 `ap_live_` 项目级 API Token 格式。"""
        return self._value.startswith("ap_live_")

    def __repr__(self) -> str:
        return "SecretToken(<redacted>)"

    def __str__(self) -> str:
        return "<redacted>"


def _is_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """判断 IP 本身或其内嵌 IPv4（mapped/6to4/Teredo）是否为回环地址。"""
    if ip.is_loopback:
        return True
    if not isinstance(ip, ipaddress.IPv6Address):
        return False
    embedded = [sub for sub in (ip.ipv4_mapped, ip.sixtofour) if sub is not None]
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    return any(sub.is_loopback for sub in embedded)


def is_loopback_host(host: str) -> bool:
    """判断监听主机名是否为本机回环地址（兼容尾点与 IPv4-mapped 回环）。"""
    cleaned = (host or "").strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned in _LOOPBACK_HOSTS:
        return True
    try:
        return _is_loopback_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return False


def is_wildcard_bind_host(host: str) -> bool:
    """判断监听主机是否为通配地址（0.0.0.0 / :: / [::] / *）。"""
    return (host or "").strip().lower() in _WILDCARD_BIND_HOSTS


def _validate_allowed_hosts(entries: tuple[str, ...]) -> tuple[str, ...]:
    """校验 Streamable HTTP Host 白名单项，拒绝通配符与空白/控制字符。"""
    cleaned_entries: list[str] = []
    for entry in entries:
        cleaned = entry.strip()
        if not cleaned:
            continue
        if cleaned == "*":
            raise McpConfigError(
                "allowed_hosts 禁止使用纯通配符 '*'，请显式列出允许访问的 Host 白名单"
            )
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise McpConfigError(
                f"allowed_hosts 包含非法空白或控制字符: {cleaned!r}"
            )
        if cleaned not in cleaned_entries:
            cleaned_entries.append(cleaned)
    return tuple(cleaned_entries)


def validate_http_bind_host(host: str, *, allow_remote_bind: bool = False) -> str:
    """校验 Streamable HTTP 监听主机，默认强制绑定回环地址防局域网/公网未授权暴露。"""
    cleaned = (host or "").strip()
    if not cleaned:
        raise McpConfigError("Streamable HTTP 监听主机不能为空")
    if not is_loopback_host(cleaned) and not allow_remote_bind:
        raise McpConfigError(
            f"出于安全基线，Streamable HTTP 默认仅允许绑定回环地址（127.0.0.1/localhost/::1），"
            f"收到 {cleaned!r}；若确需非回环监听且已前置鉴权反代，请显式传入 --allow-remote-bind"
        )
    return cleaned


def validate_apipilot_server_url(
    raw_url: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] = (),
) -> str:
    """校验 ApiPilot 服务基址：仅允许无 userinfo/query/fragment 的 http(s) 安全地址。"""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise McpConfigError(
            "缺少 ApiPilot 服务地址，请传入 --server 或设置环境变量 APIPILOT_SERVER_URL"
        )
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise McpConfigError(
            f"ApiPilot 服务地址必须为合法 http:// 或 https:// URL，收到: {cleaned!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise McpConfigError("禁止在 --server URL 中嵌入用户名或密码（userinfo）")
    if parsed.query or parsed.fragment:
        raise McpConfigError("ApiPilot 服务基址不得包含 query 参数或 #fragment")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise McpConfigError(f"ApiPilot 服务地址端口非法: {cleaned!r}") from exc

    # 始终永久拦截云元数据与链路本地/未指定/组播地址
    try:
        validate_static_outbound_url(
            cleaned,
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_hosts,
        )
    except SSRFBlockedError as exc:
        raise McpConfigError(f"ApiPilot 服务基址被安全策略拦截: {exc}") from exc

    normalized_path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, normalized_path, "", ""))


def _extract_dsn_secret_values(raw_value: str) -> tuple[str, ...]:
    """从 URL/DSN 中拆出密码（或裸用户名）片段，防止仅回显凭据片段时绕过整串擦除。"""
    if "://" not in raw_value:
        return ()
    try:
        parsed = urlsplit(raw_value)
        password = parsed.password
        username = parsed.username
    except ValueError:
        return ()
    candidates: list[str] = []
    if password:
        candidates.append(password)
    elif username:
        candidates.append(username)
    values: list[str] = []
    for candidate in candidates:
        for variant in (candidate, unquote(candidate)):
            cleaned = variant.strip()
            if len(cleaned) < 4 or is_pure_placeholder(cleaned):
                continue
            if cleaned not in values:
                values.append(cleaned)
    return tuple(values)


def collect_process_secret_values(
    api_token: SecretToken | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """收集当前配置与进程环境中的高敏凭据值，用于出站脱敏擦除兜底。"""
    env_map = environ if environ is not None else os.environ
    secrets: list[str] = []
    if api_token is not None:
        secrets.append(api_token.get_secret_value())
    for key in _ENV_SECRET_KEYS:
        val = str(env_map.get(key) or "").strip()
        if len(val) >= 4 and not is_pure_placeholder(val):
            secrets.append(val)
        secrets.extend(_extract_dsn_secret_values(val))
    return tuple(dict.fromkeys(secrets))


@dataclass(frozen=True, slots=True)
class McpServerConfig:
    """ApiPilot MCP Server 运行配置。"""

    server_url: str
    api_token: SecretToken | None = None
    default_project_id: int | None = None
    timeout_seconds: float = 60.0
    long_timeout_seconds: float = 180.0
    max_response_bytes: int = 10 * 1024 * 1024
    allow_private_server: bool = True
    allow_anonymous: bool = False
    transport: McpTransport = "stdio"
    host: str = "127.0.0.1"
    port: int = 8090
    allow_remote_bind: bool = False
    allowed_origins: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    extra_redacted_values: tuple[str, ...] = ()


def _parse_bool_env(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_optional_project_id(raw: int | str | None) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, int):
        val = raw
    else:
        cleaned = raw.strip()
        if not cleaned:
            return None
        if not cleaned.isdigit():
            raise McpConfigError(f"project_id 必须为正整数，收到: {raw!r}")
        val = int(cleaned)
    if val < 1 or val > _MAX_PG_INT4:
        raise McpConfigError(f"project_id 超出合法正整数范围: {val}")
    return val


def build_mcp_config(
    *,
    server: str | None = None,
    api_token: str | None = None,
    project_id: int | None = None,
    transport: str | None = None,
    host: str | None = None,
    port: int | None = None,
    timeout_seconds: float | None = None,
    allow_private_server: bool | None = None,
    allow_anonymous: bool = False,
    allow_remote_bind: bool = False,
    allowed_origins: str | None = None,
    allowed_hosts: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> McpServerConfig:
    """从 CLI 参数与环境变量构建并严格校验 MCP Server 配置。"""
    env_map = environ if environ is not None else os.environ

    effective_allow_private = (
        allow_private_server
        if allow_private_server is not None
        else _parse_bool_env(env_map.get("APIPILOT_MCP_ALLOW_PRIVATE_SERVER"), default=True)
    )
    outbound_allowed_hosts = parse_csv_list(env_map.get("ALLOWED_TARGET_HOSTS"))

    raw_server = server if server is not None else env_map.get("APIPILOT_SERVER_URL", "")
    normalized_server = validate_apipilot_server_url(
        raw_server,
        allow_private_networks=effective_allow_private,
        allowed_hosts=outbound_allowed_hosts,
    )

    raw_token = api_token if api_token is not None else env_map.get("APIPILOT_API_TOKEN", "")
    token_obj: SecretToken | None = None
    if raw_token and raw_token.strip():
        token_obj = SecretToken(raw_token)
        if not token_obj.is_project_live_token:
            print(
                "[api-pilot mcp] 提示：建议使用项目级 ap_live_ API Token 以获得最小权限隔离。",
                file=sys.stderr,
            )
    elif not allow_anonymous:
        raise McpConfigError(
            "缺少项目级 API Token：请设置环境变量 APIPILOT_API_TOKEN（推荐）或传入 --api-token；"
            "仅本地 AUTH_ENABLED=false 调试时可显式传入 --allow-anonymous"
        )

    raw_pid: int | str | None = (
        project_id if project_id is not None else env_map.get("APIPILOT_PROJECT_ID")
    )
    resolved_pid = _parse_optional_project_id(raw_pid)

    raw_transport = (
        transport if transport is not None else env_map.get("APIPILOT_MCP_TRANSPORT", "stdio")
    ).strip().lower()
    if raw_transport not in {"stdio", "streamable-http"}:
        raise McpConfigError(
            f"不支持的 MCP 传输模式: {raw_transport!r}（仅支持 stdio 或 streamable-http）"
        )
    typed_transport: McpTransport = (
        "streamable-http" if raw_transport == "streamable-http" else "stdio"
    )

    raw_host = host if host is not None else env_map.get("APIPILOT_MCP_HOST", "127.0.0.1")
    resolved_host = (
        validate_http_bind_host(raw_host, allow_remote_bind=allow_remote_bind)
        if typed_transport == "streamable-http"
        else raw_host.strip() or "127.0.0.1"
    )

    raw_allowed_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else env_map.get("APIPILOT_MCP_ALLOWED_HOSTS", "")
    )
    parsed_allowed_hosts = _validate_allowed_hosts(parse_csv_list(raw_allowed_hosts))
    if (
        typed_transport == "streamable-http"
        and is_wildcard_bind_host(resolved_host)
        and not parsed_allowed_hosts
    ):
        raise McpConfigError(
            "使用通配监听地址（0.0.0.0 / ::）启动 Streamable HTTP 时，必须通过 "
            "--allowed-hosts 或 APIPILOT_MCP_ALLOWED_HOSTS 显式声明允许访问的 Host 白名单"
        )

    raw_port_val = port if port is not None else env_map.get("APIPILOT_MCP_PORT", "8090")
    try:
        resolved_port = int(raw_port_val)
    except (TypeError, ValueError) as exc:
        raise McpConfigError(f"MCP 端口必须为整数: {raw_port_val!r}") from exc
    if not (1 <= resolved_port <= 65535):
        raise McpConfigError(f"MCP 端口必须在 1~65535 之间，收到: {resolved_port}")

    raw_timeout_val = (
        timeout_seconds
        if timeout_seconds is not None
        else env_map.get("APIPILOT_MCP_TIMEOUT", "60")
    )
    try:
        resolved_timeout = float(raw_timeout_val)
    except (TypeError, ValueError) as exc:
        raise McpConfigError(f"超时时间必须为数值: {raw_timeout_val!r}") from exc
    if not (1.0 <= resolved_timeout <= 300.0):
        raise McpConfigError(f"超时时间必须在 1~300 秒之间，收到: {resolved_timeout}")

    raw_origins = (
        allowed_origins
        if allowed_origins is not None
        else env_map.get("APIPILOT_MCP_ALLOWED_ORIGINS", "")
    )
    parsed_origins = parse_csv_list(raw_origins)

    return McpServerConfig(
        server_url=normalized_server,
        api_token=token_obj,
        default_project_id=resolved_pid,
        timeout_seconds=resolved_timeout,
        long_timeout_seconds=max(resolved_timeout, 180.0),
        allow_private_server=effective_allow_private,
        allow_anonymous=allow_anonymous,
        transport=typed_transport,
        host=resolved_host,
        port=resolved_port,
        allow_remote_bind=allow_remote_bind,
        allowed_origins=parsed_origins,
        allowed_hosts=parsed_allowed_hosts,
        extra_redacted_values=collect_process_secret_values(token_obj, environ=env_map),
    )
