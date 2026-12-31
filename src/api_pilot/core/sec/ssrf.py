"""SSRF 防护、DNS IP Pinning、安全重定向 HTTP 客户端与同源校验。"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import sys
from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import anyio
import httpcore
import httpx

from api_pilot.core.sec.redact import UploadSizeExceededError, is_sensitive_key_name

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.azure.internal",
        "instance-data",
    }
)
_CROSS_ORIGIN_STRIP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-webhook-token",
        "x-apipilot-mock-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-secret-key",
        "x-api-secret",
        "x-session-token",
        "x-token",
        "x-auth",
        "x-pass",
        "x-pwd",
        "x-credential",
        "x-session",
        "x-client-secret",
        "x-refresh-token",
    }
)
_ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_IPV4_TRANSLATED_NETWORK = ipaddress.ip_network("::ffff:0:0:0/96")


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL points to a blocked or unsafe network target."""


def parse_csv_list(raw: str | None) -> tuple[str, ...]:
    """将逗号分隔配置字符串解析为去空白后的非空元组。"""
    if not raw:
        return ()
    return tuple(item.strip() for item in str(raw).split(",") if item.strip())


def _is_host_allowlisted(
    hostname: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    allowed_hosts: Sequence[str],
    *,
    allow_domain_match: bool = True,
) -> bool:
    """判断主机名或 IP 是否命中精确放行白名单（回环 IP 禁止普通域名与泛域名豁免）。"""
    if not allowed_hosts:
        return False
    clean_host = hostname.strip().lower().rstrip(".")
    for raw_entry in allowed_hosts:
        entry = str(raw_entry).strip().lower().rstrip(".")
        if not entry:
            continue
        # 优先尝试 IP / CIDR 匹配
        try:
            network = ipaddress.ip_network(entry, strict=False)
            if ip_obj is not None:
                target_ip = (
                    ip_obj.ipv4_mapped
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
                    else ip_obj
                )
                if target_ip in network:
                    return True
            continue
        except ValueError:
            pass
        # 回环目标仅允许显式 IP/CIDR 或显式 "localhost" 条目放行，杜绝域名/泛域名 DNS 劫持绕过
        if not allow_domain_match:
            if entry == "localhost" and clean_host == "localhost":
                return True
            continue
        # 域名精确或通配符匹配
        if entry.startswith("*."):
            suffix = entry[1:]  # 包含前导点 ".domain.com"
            if clean_host.endswith(suffix) and clean_host != suffix.lstrip("."):
                return True
        elif clean_host == entry:
            return True
    return False


def _extract_embedded_ipv4s(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address]:
    """提取 IPv6 中内嵌的 IPv4 地址（4-mapped、6to4、Teredo、NAT64）。"""
    if not isinstance(ip, ipaddress.IPv6Address):
        return []
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    if ip in _NAT64_NETWORK or ip in _NAT64_LOCAL_NETWORK or ip in _SIIT_IPV4_TRANSLATED_NETWORK:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return embedded


def _is_always_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """始终禁止的云元数据/链路本地/未指定/组播地址（不可被白名单豁免）。"""
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return f"blocked link-local/metadata/multicast IP {ip}"
    for net in _ALWAYS_BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return f"blocked metadata/reserved IP {ip}"
    for sub_ip in _extract_embedded_ipv4s(ip):
        reason = _is_always_blocked_ip(sub_ip)
        if reason is not None:
            return f"blocked embedded IP {sub_ip} ({reason})"
    return None


def _is_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """判断 IP 本身或其内嵌 IPv4 地址（如 ::ffff:127.0.0.1）是否为回环地址。"""
    if ip.is_loopback:
        return True
    return any(sub_ip.is_loopback for sub_ip in _extract_embedded_ipv4s(ip))


def _is_blocked_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_networks: bool,
    hostname: str = "",
    allowed_hosts: Sequence[str] = (),
) -> str | None:
    """Return block reason if IP is link-local/metadata or (when disallowed) non-global/private."""
    always_reason = _is_always_blocked_ip(ip)
    if always_reason is not None:
        return always_reason
    for sub_ip in _extract_embedded_ipv4s(ip):
        mapped_reason = _is_blocked_ip(
            sub_ip,
            allow_private_networks=allow_private_networks,
            hostname=hostname,
            allowed_hosts=allowed_hosts,
        )
        if mapped_reason is not None:
            return mapped_reason
    if not allow_private_networks and not ip.is_global:
        if _is_host_allowlisted(
            hostname,
            ip,
            allowed_hosts,
            allow_domain_match=not _is_loopback_ip(ip),
        ):
            return None
        return f"blocked non-global/private IP {ip}"
    return None


def _parse_ip_literal(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = (raw_host or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def resolve_and_pin_host_ips(
    hostname: str,
    port: int,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> tuple[str, ...]:
    """解析并全量校验目标主机 IP，返回有序去重的安全固定 IP 元组（防 DNS Rebinding 与双栈回退）。"""
    clean_host = (hostname or "").strip().lower().rstrip(".")
    if not clean_host:
        raise SSRFBlockedError("Outbound host is empty")
    if clean_host in _BLOCKED_METADATA_HOSTS:
        raise SSRFBlockedError(f"Blocked metadata host: {clean_host!r}")

    ip_literal = _parse_ip_literal(clean_host)
    if ip_literal is not None:
        reason = _is_blocked_ip(
            ip_literal,
            allow_private_networks=allow_private_networks,
            hostname=clean_host,
            allowed_hosts=allowed_hosts,
        )
        if reason:
            raise SSRFBlockedError(f"Outbound IP rejected ({reason}): {clean_host!r}")
        return (str(ip_literal),)

    if not allow_private_networks and (
        clean_host == "localhost"
        or clean_host.endswith(".localhost")
        or clean_host.endswith(".internal")
    ):
        if not _is_host_allowlisted(clean_host, None, allowed_hosts):
            raise SSRFBlockedError(f"Blocked private/local host: {clean_host!r}")

    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(
            f"Outbound URL DNS resolution failed for {clean_host!r}"
        ) from exc

    pinned_ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        raw_ip = str(info[4][0])
        resolved_ip = _parse_ip_literal(raw_ip)
        if resolved_ip is None:
            continue
        reason = _is_blocked_ip(
            resolved_ip,
            allow_private_networks=allow_private_networks,
            hostname=clean_host,
            allowed_hosts=allowed_hosts,
        )
        if reason:
            raise SSRFBlockedError(
                f"Outbound URL '{clean_host}' resolved to {reason}"
            )
        ip_str = str(resolved_ip)
        if ip_str not in seen:
            seen.add(ip_str)
            pinned_ips.append(ip_str)

    if not pinned_ips:
        raise SSRFBlockedError(f"No valid IP addresses resolved for host: {clean_host!r}")
    return tuple(pinned_ips)


def resolve_and_pin_host(
    hostname: str,
    port: int,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """解析并全量校验目标主机 IP，返回首个安全可连接的固定 IP（消除 DNS Rebinding）。"""
    return resolve_and_pin_host_ips(
        hostname,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )[0]


def validate_static_outbound_url(
    url: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """无网络 I/O 的静态 URL 安全预检（防元数据/保留 IP 与非法协议，不阻塞内网域名）。"""
    cleaned = (url or "").strip()
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid outbound URL: {url!r}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise SSRFBlockedError(f"Invalid outbound URL (expected http/https): {url!r}")
    try:
        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid outbound URL: {url!r}") from exc
    if not hostname:
        raise SSRFBlockedError(f"Outbound URL missing hostname: {url!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in outbound URL: {url!r}") from exc
    if hostname in _BLOCKED_METADATA_HOSTS:
        raise SSRFBlockedError(f"Blocked metadata host: {hostname!r}")

    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is not None:
        reason = _is_blocked_ip(
            ip_literal,
            allow_private_networks=allow_private_networks,
            hostname=hostname,
            allowed_hosts=allowed_hosts,
        )
        if reason:
            raise SSRFBlockedError(f"Outbound IP rejected ({reason}): {hostname!r}")
    elif not allow_private_networks and (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".internal")
    ):
        if not _is_host_allowlisted(hostname, None, allowed_hosts):
            raise SSRFBlockedError(f"Blocked private/local host: {hostname!r}")

    return cleaned


def validate_outbound_url(
    url: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """Validate an outbound HTTP(S) URL against SSRF and cloud metadata targets (Fail-Closed)."""
    cleaned = (url or "").strip()
    try:
        parsed = urlsplit(cleaned)
        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid outbound URL: {url!r}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise SSRFBlockedError(f"Invalid outbound URL (expected http/https): {url!r}")
    if not hostname:
        raise SSRFBlockedError(f"Outbound URL missing hostname: {url!r}")
    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in outbound URL: {url!r}") from exc
    port = raw_port or (443 if parsed.scheme.lower() == "https" else 80)
    resolve_and_pin_host(
        hostname,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    return cleaned


async def validate_outbound_url_async(
    url: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """在工作线程中执行出站 URL SSRF 与 DNS 校验，避免阻塞 asyncio 事件循环。"""
    return await asyncio.to_thread(
        validate_outbound_url,
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )


class SSRFSafeSyncBackend(httpcore.SyncBackend):
    """建连期强制执行 SSRF DNS 解析校验与 IP Pinning 的同步网络后端。"""

    def __init__(
        self,
        *,
        allow_private_networks: bool = True,
        allowed_hosts: Sequence[str] = (),
    ) -> None:
        super().__init__()
        self.allow_private_networks = allow_private_networks
        self.allowed_hosts = tuple(allowed_hosts)

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        pinned_ips = resolve_and_pin_host_ips(
            host,
            port,
            allow_private_networks=self.allow_private_networks,
            allowed_hosts=self.allowed_hosts,
        )
        last_exc: Exception | None = None
        for idx, pinned_ip in enumerate(pinned_ips):
            try:
                return super().connect_tcp(
                    pinned_ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
                if idx == len(pinned_ips) - 1:
                    raise
        assert last_exc is not None
        raise last_exc


class SSRFSafeAsyncBackend(httpcore.AnyIOBackend):
    """建连期强制执行 SSRF DNS 解析校验与 IP Pinning 的异步网络后端。"""

    def __init__(
        self,
        *,
        allow_private_networks: bool = True,
        allowed_hosts: Sequence[str] = (),
    ) -> None:
        super().__init__()
        self.allow_private_networks = allow_private_networks
        self.allowed_hosts = tuple(allowed_hosts)

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        def _pin() -> tuple[str, ...]:
            return resolve_and_pin_host_ips(
                host,
                port,
                allow_private_networks=self.allow_private_networks,
                allowed_hosts=self.allowed_hosts,
            )

        pinned_ips = await anyio.to_thread.run_sync(_pin)
        last_exc: Exception | None = None
        for idx, pinned_ip in enumerate(pinned_ips):
            try:
                return await super().connect_tcp(
                    pinned_ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
                if idx == len(pinned_ips) - 1:
                    raise
        assert last_exc is not None
        raise last_exc


def create_ssrf_safe_httpx_client(
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
    limits: httpx.Limits | None = None,
    verify: bool = True,
    transport: httpx.BaseTransport | None = None,
    **client_kwargs: Any,
) -> httpx.Client:
    """创建具备建连期 IP Pinning 与 SSRF 防护的同步 httpx.Client（Fail-Closed）。"""
    # 默认禁用环境代理，杜绝 HTTP_PROXY/HTTPS_PROXY 绕过 IP Pinning
    client_kwargs.setdefault("trust_env", False)
    if transport is not None:
        return httpx.Client(transport=transport, **client_kwargs)
    safe_transport = (
        httpx.HTTPTransport(limits=limits, verify=verify)
        if limits is not None
        else httpx.HTTPTransport(verify=verify)
    )
    pool = getattr(safe_transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise RuntimeError("Failed to attach SSRF IP-pinning network backend")
    pool._network_backend = SSRFSafeSyncBackend(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    return httpx.Client(transport=safe_transport, verify=verify, **client_kwargs)


def create_ssrf_safe_async_httpx_client(
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
    limits: httpx.Limits | None = None,
    verify: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
    **client_kwargs: Any,
) -> httpx.AsyncClient:
    """创建具备建连期 IP Pinning 与 SSRF 防护的异步 httpx.AsyncClient（Fail-Closed）。"""
    client_kwargs.setdefault("trust_env", False)
    if transport is not None:
        return httpx.AsyncClient(transport=transport, **client_kwargs)
    safe_transport = (
        httpx.AsyncHTTPTransport(limits=limits, verify=verify)
        if limits is not None
        else httpx.AsyncHTTPTransport(verify=verify)
    )
    pool = getattr(safe_transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise RuntimeError("Failed to attach SSRF IP-pinning async network backend")
    pool._network_backend = SSRFSafeAsyncBackend(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    return httpx.AsyncClient(transport=safe_transport, verify=verify, **client_kwargs)


def is_same_origin(url_a: str, url_b: str) -> bool:
    """判断两个 URL 是否属于同一 Origin（scheme/host/port 全一致，畸形 URL 返回 False）。"""
    try:
        pa = urlsplit((url_a or "").strip())
        pb = urlsplit((url_b or "").strip())
        sa = pa.scheme.lower()
        sb = pb.scheme.lower()
        ha = (pa.hostname or "").strip().lower().rstrip(".")
        hb = (pb.hostname or "").strip().lower().rstrip(".")
        porta = pa.port or (443 if sa == "https" else 80)
        portb = pb.port or (443 if sb == "https" else 80)
    except ValueError:
        return False
    return bool(sa and sb and sa == sb and ha == hb and porta == portb)


def strip_cross_origin_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    """跨源重定向时剥离认证头与任意敏感键名头（保留普通业务头）。"""
    if not isinstance(headers, dict):
        return {}
    return {
        k: v
        for k, v in headers.items()
        if (
            str(k).strip().lower() not in _CROSS_ORIGIN_STRIP_HEADERS
            and not is_sensitive_key_name(str(k))
        )
    }


async def fetch_bytes_with_safe_redirects(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
    max_redirects: int = 5,
    max_response_bytes: int = 20 * 1024 * 1024,
) -> tuple[int, bytes]:
    """Perform HTTP GET with per-hop SSRF validation, origin header stripping & size cap."""
    current_url = await validate_outbound_url_async(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    current_headers: dict[str, str] | None = dict(headers) if headers else None
    _sec_mod = sys.modules.get("api_pilot.core.security")
    _client_factory = (
        getattr(
            _sec_mod,
            "create_ssrf_safe_async_httpx_client",
            create_ssrf_safe_async_httpx_client,
        )
        if _sec_mod is not None
        else create_ssrf_safe_async_httpx_client
    )
    async with _client_factory(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        follow_redirects=False,
        timeout=timeout_seconds,
    ) as client:
        for _hop in range(max_redirects + 1):
            async with client.stream("GET", current_url, headers=current_headers) as response:
                if response.status_code in _REDIRECT_STATUSES:
                    location = response.headers.get("location")
                    if not location:
                        break
                    next_url = await validate_outbound_url_async(
                        urljoin(current_url, location.strip()),
                        allow_private_networks=allow_private_networks,
                        allowed_hosts=allowed_hosts,
                    )
                    if current_headers and not is_same_origin(current_url, next_url):
                        current_headers = strip_cross_origin_headers(current_headers)
                    current_url = next_url
                    continue
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > max_response_bytes:
                        raise UploadSizeExceededError(
                            f"Remote response exceeded maximum allowed size of "
                            f"{max_response_bytes} bytes"
                        )
                    chunks.append(chunk)
                return response.status_code, b"".join(chunks)
    raise SSRFBlockedError(f"Too many redirects (>{max_redirects}) while fetching {url!r}")


async def post_json_with_safe_redirects(
    url: str,
    *,
    payload: dict[str, Any],
    timeout_seconds: float = 10.0,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
    max_redirects: int = 3,
    max_response_bytes: int = 64 * 1024,
) -> httpx.Response:
    """POST JSON payload with per-hop SSRF validation and bounded streaming response body."""
    current_url = await validate_outbound_url_async(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    cap = max(1024, int(max_response_bytes))
    _sec_mod = sys.modules.get("api_pilot.core.security")
    _client_factory = (
        getattr(
            _sec_mod,
            "create_ssrf_safe_async_httpx_client",
            create_ssrf_safe_async_httpx_client,
        )
        if _sec_mod is not None
        else create_ssrf_safe_async_httpx_client
    )
    async with _client_factory(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        follow_redirects=False,
        timeout=timeout_seconds,
    ) as client:
        for _hop in range(max_redirects + 1):
            async with client.stream("POST", current_url, json=payload) as response:
                if response.status_code in {307, 308} and _hop < max_redirects:
                    location = response.headers.get("location")
                    if location:
                        next_url = urljoin(current_url, location.strip())
                        current_url = await validate_outbound_url_async(
                            next_url,
                            allow_private_networks=allow_private_networks,
                            allowed_hosts=allowed_hosts,
                        )
                        continue
                chunks: list[bytes] = []
                total = 0
                truncated = False
                async for chunk in response.aiter_bytes():
                    remaining = cap - total
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                safe_headers = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower() not in {
                        "content-length",
                        "content-encoding",
                        "transfer-encoding",
                        "x-apipilot-truncated",
                    }
                }
                extensions: dict[str, Any] = {}
                if truncated:
                    extensions["apipilot_truncated"] = True
                    safe_headers["X-ApiPilot-Truncated"] = "1"
                return httpx.Response(
                    status_code=response.status_code,
                    headers=safe_headers,
                    content=b"".join(chunks),
                    request=response.request,
                    extensions=extensions,
                )
    raise SSRFBlockedError(f"Too many redirects (>{max_redirects}) while posting to {url!r}")
