"""Security guards: SSRF URL validation, bounded uploads, and sensitive snapshot masking."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import quote, quote_plus, urljoin, urlsplit, urlunsplit

import anyio
import httpcore
import httpx
import yaml
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, UploadFile, status

from api_pilot.core.config import get_settings

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.azure.internal",
        "instance-data",
    }
)
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-webhook-token",
    }
)
_CROSS_ORIGIN_STRIP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
    }
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "authorization",
    "cookie",
    "password",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "private_key",
    "client_secret",
    "token",
)
_ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey)\s+(.+)$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{[^{}]+\}\}")


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL points to a blocked or unsafe network target."""


class UploadSizeExceededError(ValueError):
    """Raised when an uploaded file exceeds the configured maximum byte size."""


class SecretDecryptionError(ValueError):
    """Raised when an enc:v1 ciphertext fails MAC verification or decoding."""


_ENC_V1_PREFIX = "enc:v1:"
_ENC_V2_PREFIX = "enc:v2:"
_PAT_PREFIX = "ap_live_"


def _resolve_encryption_master_key(secret_key: str | None = None) -> bytes:
    """解析静态加密主密钥：显式传参 > APIPILOT_ENCRYPTION_KEY > APIPILOT_SECRET_KEY。"""
    if secret_key is not None and secret_key != "":
        return secret_key.encode("utf-8")
    settings = get_settings()
    explicit_enc_key = (settings.apipilot_encryption_key or "").strip()
    master = explicit_enc_key or settings.apipilot_secret_key
    return master.encode("utf-8")


def _derive_aead_subkeys(secret_key: str | None = None) -> tuple[bytes, bytes]:
    """Derive independent encryption and MAC subkeys from the application master secret."""
    master = _resolve_encryption_master_key(secret_key)
    enc_key = hmac.new(master, b"apipilot-enc-subkey-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"apipilot-mac-subkey-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _derive_aesgcm_key(secret_key: str | None = None) -> bytes:
    """从静态加密主密钥派生 256-bit AES-GCM 密钥。"""
    master = _resolve_encryption_master_key(secret_key)
    return hmac.new(master, b"apipilot-aesgcm-key-v2", hashlib.sha256).digest()


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """XOR data with an HMAC-SHA256 counter-mode keystream."""
    out = bytearray(len(data))
    block_size = 32
    for block_idx in range((len(data) + block_size - 1) // block_size):
        counter_bytes = block_idx.to_bytes(4, "big")
        stream_block = hmac.new(enc_key, nonce + counter_bytes, hashlib.sha256).digest()
        start = block_idx * block_size
        end = min(start + block_size, len(data))
        for offset in range(end - start):
            out[start + offset] = data[start + offset] ^ stream_block[offset]
    return bytes(out)


def is_encrypted_secret(value: str | None) -> bool:
    """Return True if the string is stored in enc:v1 or enc:v2 envelope format."""
    return isinstance(value, str) and (
        value.startswith(_ENC_V2_PREFIX) or value.startswith(_ENC_V1_PREFIX)
    )


def encrypt_secret_value_v1(plaintext: str, *, secret_key: str | None = None) -> str:
    """Legacy Encrypt-then-MAC (enc:v1:<b64>) helper retained for compatibility testing."""
    if plaintext == "" or is_encrypted_secret(plaintext):
        return plaintext
    enc_key, mac_key = _derive_aead_subkeys(secret_key)
    nonce = secrets.token_bytes(16)
    raw_bytes = plaintext.encode("utf-8")
    ciphertext = _xor_keystream(raw_bytes, enc_key, nonce)
    tag = hmac.new(
        mac_key,
        _ENC_V1_PREFIX.encode("ascii") + nonce + ciphertext,
        hashlib.sha256,
    ).digest()[:16]
    token = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii")
    return f"{_ENC_V1_PREFIX}{token}"


def encrypt_secret_value(plaintext: str, *, secret_key: str | None = None) -> str:
    """使用标准 AES-256-GCM 对敏感字符串进行静态认证加密（enc:v2:<b64>）。"""
    if plaintext == "" or is_encrypted_secret(plaintext):
        return plaintext
    aes_key = _derive_aesgcm_key(secret_key)
    nonce = secrets.token_bytes(12)
    raw_bytes = plaintext.encode("utf-8")
    ct_with_tag = AESGCM(aes_key).encrypt(nonce, raw_bytes, _ENC_V2_PREFIX.encode("ascii"))
    token = base64.urlsafe_b64encode(nonce + ct_with_tag).decode("ascii")
    return f"{_ENC_V2_PREFIX}{token}"


def decrypt_secret_value(
    value: str,
    *,
    secret_key: str | None = None,
    strict: bool = False,
) -> str:
    """解密 enc:v2 (AES-256-GCM) 或兼容历史 enc:v1 密文；非密文原样返回。"""
    if not isinstance(value, str):
        return value
    if value.startswith(_ENC_V2_PREFIX):
        b64_part = value[len(_ENC_V2_PREFIX) :]
        try:
            blob = base64.urlsafe_b64decode(b64_part.encode("ascii"))
        except Exception as exc:
            if strict:
                raise SecretDecryptionError("Malformed enc:v2 base64 payload") from exc
            return value
        if len(blob) < 28:
            if strict:
                raise SecretDecryptionError("Truncated enc:v2 ciphertext payload")
            return value
        nonce = blob[:12]
        ct_with_tag = blob[12:]
        aes_key = _derive_aesgcm_key(secret_key)
        try:
            plaintext_bytes = AESGCM(aes_key).decrypt(
                nonce,
                ct_with_tag,
                _ENC_V2_PREFIX.encode("ascii"),
            )
        except Exception as exc:
            raise SecretDecryptionError(
                "Secret decryption failed: AES-GCM authentication mismatch"
            ) from exc
        return plaintext_bytes.decode("utf-8")

    if not value.startswith(_ENC_V1_PREFIX):
        return value
    b64_part = value[len(_ENC_V1_PREFIX) :]
    try:
        blob = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except Exception as exc:
        if strict:
            raise SecretDecryptionError("Malformed enc:v1 base64 payload") from exc
        return value
    if len(blob) < 32:
        if strict:
            raise SecretDecryptionError("Truncated enc:v1 ciphertext payload")
        return value
    nonce = blob[:16]
    tag = blob[-16:]
    ciphertext = blob[16:-16]
    enc_key, mac_key = _derive_aead_subkeys(secret_key)
    expected_tag = hmac.new(
        mac_key,
        _ENC_V1_PREFIX.encode("ascii") + nonce + ciphertext,
        hashlib.sha256,
    ).digest()[:16]
    if not hmac.compare_digest(tag, expected_tag):
        raise SecretDecryptionError("Secret decryption failed: MAC authentication mismatch")
    plaintext_bytes = _xor_keystream(ciphertext, enc_key, nonce)
    return plaintext_bytes.decode("utf-8")


def encrypt_secret_dict(
    mapping: dict[str, Any] | None,
    *,
    secret_key: str | None = None,
) -> dict[str, str]:
    """Encrypt all key-value pairs of a secret dictionary for database persistence."""
    if not isinstance(mapping, dict):
        return {}
    encrypted: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        str_val = str(val)
        encrypted[str(key)] = encrypt_secret_value(str_val, secret_key=secret_key)
    return encrypted


def decrypt_secret_dict(
    mapping: dict[str, Any] | None,
    *,
    secret_key: str | None = None,
) -> dict[str, str]:
    """Decrypt all enc:v1 values in a secret dictionary into memory."""
    if not isinstance(mapping, dict):
        return {}
    decrypted: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        decrypted[str(key)] = decrypt_secret_value(str(val), secret_key=secret_key)
    return decrypted


def mask_secret_dict(mapping: dict[str, Any] | None) -> dict[str, str]:
    """Return a masked view of a secret dictionary (never exposing plaintext or raw ciphertext)."""
    if not isinstance(mapping, dict):
        return {}
    masked: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        try:
            plain = decrypt_secret_value(str(val))
        except SecretDecryptionError:
            plain = "****"
        masked[str(key)] = mask_sensitive_value(plain) if plain else "****"
    return masked


def hash_password(password: str) -> str:
    """Hash a user password using random-salted scrypt."""
    salt = secrets.token_bytes(16)
    n_cost, r_cost, p_cost = 16384, 8, 1
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_cost,
        r=r_cost,
        p=p_cost,
        dklen=32,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"scrypt${n_cost}${r_cost}${p_cost}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not stored_hash or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_cost = int(parts[1])
        r_cost = int(parts[2])
        p_cost = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected_dk = base64.urlsafe_b64decode(parts[5].encode("ascii"))
        candidate_dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_cost,
            r=r_cost,
            p=p_cost,
            dklen=len(expected_dk),
        )
    except Exception:
        return False
    return hmac.compare_digest(candidate_dk, expected_dk)


def generate_api_token() -> tuple[str, str, str]:
    """Generate a new Personal/CI API Token and return (raw_token, token_prefix, token_hash)."""
    random_part = secrets.token_urlsafe(24)
    raw_token = f"{_PAT_PREFIX}{random_part}"
    token_prefix = raw_token[:14]
    token_hash = hash_api_token(raw_token)
    return raw_token, token_prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a raw API token."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


class SlidingWindowRateLimiter:
    """Thread-safe in-process sliding-window rate limiter with bounded memory eviction."""

    def __init__(self, *, max_keys: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_seen: dict[tuple[str, str], float] = {}
        self._max_keys = max(100, int(max_keys))
        self._ops = 0

    def _evict_stale(self, now: float, cutoff: float) -> None:
        stale_keys = [
            k for k, q in self._windows.items() if not q or q[-1] <= cutoff
        ]
        for k in stale_keys:
            self._windows.pop(k, None)
            self._last_seen.pop(k, None)
        while len(self._windows) >= self._max_keys and self._last_seen:
            oldest_key = min(self._last_seen, key=lambda item: self._last_seen[item])
            self._windows.pop(oldest_key, None)
            self._last_seen.pop(oldest_key, None)

    def check(
        self,
        bucket: str,
        key: str,
        *,
        limit_per_minute: int,
        window_seconds: float = 60.0,
    ) -> None:
        """Raise HTTP 429 if (bucket, key) exceeds limit_per_minute within window_seconds."""
        if limit_per_minute <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        composite = (bucket, key or "anonymous")
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0 or (
                composite not in self._windows and len(self._windows) >= self._max_keys
            ):
                self._evict_stale(now, cutoff)
            q = self._windows[composite]
            while q and q[0] <= cutoff:
                q.popleft()
            self._last_seen[composite] = now
            if len(q) >= limit_per_minute:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Rate limit exceeded for {bucket} (limit={limit_per_minute}/min)",
                )
            q.append(now)

    def reset(self) -> None:
        """Clear all recorded rate-limit windows (used by unit tests)."""
        with self._lock:
            self._windows.clear()
            self._last_seen.clear()
            self._ops = 0
        from api_pilot.core.redis_coord import reset_coordinator

        reset_coordinator()


rate_limiter = SlidingWindowRateLimiter()
def parse_csv_list(raw: str | None) -> tuple[str, ...]:
    """将逗号分隔配置字符串解析为去空白后的非空元组。"""
    if not raw:
        return ()
    return tuple(item.strip() for item in str(raw).split(",") if item.strip())


def _is_host_allowlisted(
    hostname: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    allowed_hosts: Sequence[str],
) -> bool:
    """判断主机名或 IP 是否命中精确放行白名单（支持域名、*.通配符、IP 与 CIDR）。"""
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
    if ip in _NAT64_NETWORK:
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
        if _is_host_allowlisted(hostname, ip, allowed_hosts):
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
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise SSRFBlockedError(f"Invalid outbound URL (expected http/https): {url!r}")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(f"Outbound URL missing hostname: {url!r}")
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
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise SSRFBlockedError(f"Invalid outbound URL (expected http/https): {url!r}")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(f"Outbound URL missing hostname: {url!r}")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    resolve_and_pin_host(
        hostname,
        port,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    return cleaned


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
    """判断两个 URL 是否属于同一 Origin（scheme/host/port 全一致）。"""
    pa = urlsplit((url_a or "").strip())
    pb = urlsplit((url_b or "").strip())
    sa = pa.scheme.lower()
    sb = pb.scheme.lower()
    ha = (pa.hostname or "").strip().lower().rstrip(".")
    hb = (pb.hostname or "").strip().lower().rstrip(".")
    porta = pa.port or (443 if sa == "https" else 80)
    portb = pb.port or (443 if sb == "https" else 80)
    return bool(sa and sb and sa == sb and ha == hb and porta == portb)


def strip_cross_origin_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    """跨源重定向时剥离 Authorization、Cookie、Proxy-Authorization 等敏感认证头。"""
    if not isinstance(headers, dict):
        return {}
    return {
        k: v
        for k, v in headers.items()
        if str(k).strip().lower() not in _CROSS_ORIGIN_STRIP_HEADERS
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
    current_url = validate_outbound_url(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    current_headers: dict[str, str] | None = dict(headers) if headers else None
    async with create_ssrf_safe_async_httpx_client(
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
                    next_url = validate_outbound_url(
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
    current_url = validate_outbound_url(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    cap = max(1024, int(max_response_bytes))
    async with create_ssrf_safe_async_httpx_client(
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
                        current_url = validate_outbound_url(
                            next_url,
                            allow_private_networks=allow_private_networks,
                            allowed_hosts=allowed_hosts,
                        )
                        continue
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    remaining = cap - total
                    if remaining <= 0:
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total += remaining
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                safe_headers = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower() not in {"content-length", "content-encoding", "transfer-encoding"}
                }
                return httpx.Response(
                    status_code=response.status_code,
                    headers=safe_headers,
                    content=b"".join(chunks),
                    request=response.request,
                )
    raise SSRFBlockedError(f"Too many redirects (>{max_redirects}) while posting to {url!r}")


_WEBHOOK_SECRET_QUERY_KEYS = frozenset(
    {"access_token", "token", "key", "sign", "signature", "secret", "api_key", "apikey"}
)


def mask_webhook_url(raw_url: str | None) -> str | None:
    """脱敏 Webhook URL 中的凭证（userinfo / query token / hook 尾段），保留 #format/#on 标签。"""
    if not raw_url or not isinstance(raw_url, str):
        return raw_url
    cleaned = raw_url.strip()
    if not cleaned:
        return cleaned
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return "***"
    if not parts.scheme or not parts.netloc:
        return "***"

    # 剥离潜在 userinfo
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_suffix = f":{parts.port}" if parts.port is not None else ""
    safe_netloc = f"{host}{port_suffix}"

    # 脱敏 /hook/<token> 或最后一段长随机路径凭证
    segments = parts.path.split("/")
    masked_segments: list[str] = []
    for idx, seg in enumerate(segments):
        if not seg:
            masked_segments.append(seg)
            continue
        prev = segments[idx - 1].lower() if idx > 0 else ""
        is_last = idx == len(segments) - 1
        is_long_secret_seg = (
            is_last
            and len(seg) >= 16
            and any(ch.isdigit() for ch in seg)
            and any(ch.isalpha() for ch in seg)
        )
        if prev in {"hook", "hooks", "webhook"} and len(seg) >= 8:
            masked_segments.append("***")
        elif is_long_secret_seg:
            masked_segments.append("***")
        else:
            masked_segments.append(seg)
    safe_path = "/".join(masked_segments)

    # 脱敏 query 中的敏感键值
    safe_query = ""
    if parts.query:
        query_items: list[str] = []
        for pair in parts.query.split("&"):
            if not pair:
                continue
            if "=" in pair:
                k, _v = pair.split("=", 1)
                lk = k.strip().lower()
                if lk in _WEBHOOK_SECRET_QUERY_KEYS or "token" in lk or "secret" in lk:
                    query_items.append(f"{k}=***")
                else:
                    query_items.append(pair)
            else:
                query_items.append(pair)
        safe_query = "&".join(query_items)

    return urlunsplit((parts.scheme, safe_netloc, safe_path, safe_query, parts.fragment))


def read_upload_bytes_limited(
    upload_file: UploadFile,
    *,
    max_bytes: int,
    chunk_size: int = 65_536,
) -> bytes:
    """Synchronously read an UploadFile enforcing a strict maximum byte limit."""
    chunks: list[bytes] = []
    total = 0
    stream = upload_file.file
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def mask_sensitive_value(value: str) -> str:
    """Mask a secret credential while preserving unresolved {{placeholder}} tokens verbatim."""
    raw = str(value)
    if _PLACEHOLDER_RE.search(raw):
        return raw

    scheme_match = _AUTH_SCHEME_RE.match(raw.strip())
    if scheme_match:
        scheme = scheme_match.group(1)
        secret = scheme_match.group(2).strip()
        if _PLACEHOLDER_RE.search(secret):
            return raw
        masked_secret = (
            f"{secret[:3]}****{secret[-4:]}" if len(secret) >= 8 else "****"
        )
        return f"{scheme} {masked_secret}"

    stripped = raw.strip()
    if len(stripped) >= 8:
        return f"{stripped[:3]}****{stripped[-4:]}"
    return "****"


def sanitize_headers_snapshot(
    headers: dict[str, Any] | None,
    *,
    mask_headers: bool = True,
) -> dict[str, Any]:
    """Return a copy of HTTP headers with sensitive credentials masked."""
    if not isinstance(headers, dict):
        return {}
    if not mask_headers:
        return dict(headers)
    sanitized: dict[str, Any] = {}
    for key, val in headers.items():
        key_str = str(key)
        if key_str.lower() in _SENSITIVE_HEADER_NAMES and val is not None:
            sanitized[key_str] = mask_sensitive_value(str(val))
        else:
            sanitized[key_str] = val
    return sanitized


def _build_snapshot_mask_pairs(sensitive_values: Sequence[str]) -> list[tuple[str, str]]:
    """构造过滤短串后的脱敏替换对（含原文、quote 与 quote_plus 编码变体，按长度降序）。"""
    pairs: dict[str, str] = {}
    for raw in sensitive_values:
        val = str(raw) if raw is not None else ""
        if len(val) < 4 or _PLACEHOLDER_RE.search(val):
            continue
        pairs.setdefault(val, mask_sensitive_value(val))
        for encoded in (quote(val, safe=""), quote_plus(val)):
            if encoded != val and len(encoded) >= 4:
                pairs.setdefault(encoded, "***")
    return sorted(pairs.items(), key=lambda item: len(item[0]), reverse=True)


def _mask_values_in_obj(obj: Any, mask_pairs: Sequence[tuple[str, str]]) -> Any:
    if not mask_pairs:
        return obj
    if isinstance(obj, str):
        masked = obj
        for secret, replacement in mask_pairs:
            if secret in masked:
                masked = masked.replace(secret, replacement)
        return masked
    if isinstance(obj, list):
        return [_mask_values_in_obj(item, mask_pairs) for item in obj]
    if isinstance(obj, dict):
        return {k: _mask_values_in_obj(v, mask_pairs) for k, v in obj.items()}
    return obj


def sanitize_request_snapshot(
    actual_request: dict[str, Any],
    *,
    mask_headers: bool = True,
    sensitive_values: Sequence[str] = (),
) -> dict[str, Any]:
    """Sanitize actual_request snapshot after unresolved placeholder detection."""
    snapshot = copy.deepcopy(actual_request)
    if mask_headers:
        if isinstance(snapshot.get("headers"), dict):
            snapshot["headers"] = sanitize_headers_snapshot(
                snapshot["headers"],
                mask_headers=True,
            )
        if isinstance(snapshot.get("cookies"), dict):
            snapshot["cookies"] = {
                str(k): (mask_sensitive_value(str(v)) if v is not None else v)
                for k, v in snapshot["cookies"].items()
            }
    mask_pairs = _build_snapshot_mask_pairs(sensitive_values)
    if mask_pairs:
        # Preserve unresolved_vars metadata untouched
        saved_unresolved = snapshot.pop("unresolved_vars", None)
        snapshot = _mask_values_in_obj(snapshot, mask_pairs)
        if saved_unresolved is not None:
            snapshot["unresolved_vars"] = saved_unresolved
    return snapshot


def sanitize_response_headers_snapshot(
    response_headers: dict[str, Any] | None,
    *,
    mask_headers: bool = True,
) -> dict[str, Any]:
    """Sanitize sensitive response headers (e.g. Set-Cookie) without touching response JSON."""
    return sanitize_headers_snapshot(response_headers, mask_headers=mask_headers)


def _is_sensitive_key_name(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_HEADER_NAMES:
        return True
    return any(part in lowered for part in _SENSITIVE_KEY_SUBSTRINGS)


_INLINE_BEARER_OR_BASIC_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+(?!\{\{)([A-Za-z0-9._~+/=-]{8,})"
)
_INLINE_SK_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b(authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"password|passwd|secret|token)\b(\s*[:=]\s*)([\"']?)(?!\{\{)([^\s,'\";}\]]{4,})\3"
)


def _redact_inline_secret_text(text: str) -> str:
    if not text or _PLACEHOLDER_RE.fullmatch(text.strip()):
        return text
    out = _INLINE_BEARER_OR_BASIC_RE.sub(r"\1 ***", text)
    out = _INLINE_SK_KEY_RE.sub("***", out)
    out = _INLINE_KV_SECRET_RE.sub(r"\1\2\3***\3", out)
    return out


def _mask_sensitive_field_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return val if _PLACEHOLDER_RE.search(val) else "***"
    if isinstance(val, (int, float)):
        return "***"
    if isinstance(val, list):
        return [_mask_sensitive_field_value(item) for item in val]
    if isinstance(val, dict):
        return {k: _mask_sensitive_field_value(v) for k, v in val.items()}
    return val


def redact_sensitive_payload(
    data: Any,
    sensitive_values: Sequence[str] = (),
    *,
    mask_sensitive_keys: bool = False,
) -> Any:
    """递归擦除响应、断言、报错与外部 LLM 上下文中的明文凭据（含 URL 编码与内联形式）。"""
    cleaned_secrets: list[str] = []
    for raw in sensitive_values:
        val = str(raw) if raw is not None else ""
        if len(val) >= 4 and not _PLACEHOLDER_RE.search(val):
            cleaned_secrets.append(val)
            encoded = quote(val, safe="")
            if encoded != val and len(encoded) >= 4:
                cleaned_secrets.append(encoded)
    cleaned_secrets.sort(key=len, reverse=True)

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            out = obj
            for secret in cleaned_secrets:
                if secret in out:
                    out = out.replace(secret, "***")
            if mask_sensitive_keys:
                out = _redact_inline_secret_text(out)
            return out
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, dict):
            result: dict[Any, Any] = {}
            for k, v in obj.items():
                key_str = str(k)
                if mask_sensitive_keys and _is_sensitive_key_name(key_str) and v is not None:
                    result[k] = _mask_sensitive_field_value(v)
                    continue
                result[k] = _walk(v)
            return result
        return obj

    if not cleaned_secrets and not mask_sensitive_keys:
        return data
    return _walk(data)


class _BoundedSafeLoader(yaml.SafeLoader):
    """限制 YAML 别名数与展开节点估算总量的安全加载器，拦截 Billion Laughs 指数炸弹。"""

    def __init__(
        self,
        stream: Any,
        *,
        max_aliases: int = 200,
        max_nodes: int = 50_000,
    ) -> None:
        super().__init__(stream)
        self._max_aliases = max(1, int(max_aliases))
        self._max_nodes = max(1, int(max_nodes))
        self._alias_count = 0
        self._expanded_nodes = 0
        self._node_weights: dict[int, int] = {}

    def compose_node(self, parent: yaml.nodes.Node | None, index: Any) -> yaml.nodes.Node:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            anchor = getattr(event, "anchor", None)
            self._alias_count += 1
            if self._alias_count > self._max_aliases:
                raise ValueError("YAML alias/node expansion limit exceeded")
            target = self.anchors.get(anchor)
            weight = self._node_weights.get(id(target), 1) if target is not None else 1
            self._expanded_nodes += weight
            if self._expanded_nodes > self._max_nodes:
                raise ValueError("YAML alias/node expansion limit exceeded")
            return super().compose_node(parent, index)

        self._expanded_nodes += 1
        if self._expanded_nodes > self._max_nodes:
            raise ValueError("YAML alias/node expansion limit exceeded")
        before = self._expanded_nodes
        node = super().compose_node(parent, index)
        self._node_weights[id(node)] = max(1, self._expanded_nodes - before + 1)
        return node


def safe_load_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
) -> Any:
    """带别名数量与节点展开上限的 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
    )
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def safe_load_all_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
) -> list[Any]:
    """带别名数量与节点展开上限的多文档 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
    )
    try:
        docs: list[Any] = []
        while loader.check_data():
            docs.append(loader.get_data())
        return docs
    finally:
        loader.dispose()
