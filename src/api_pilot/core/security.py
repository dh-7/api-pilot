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
from collections.abc import Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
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


def _is_always_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """始终禁止的云元数据/链路本地/未指定/组播地址（不可被白名单豁免）。"""
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return f"blocked link-local/metadata/multicast IP {ip}"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_always_blocked_ip(ip.ipv4_mapped)
    return None


def _is_blocked_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_networks: bool,
    hostname: str = "",
    allowed_hosts: Sequence[str] = (),
) -> str | None:
    """Return block reason if IP is link-local/metadata or (when disallowed) private/loopback."""
    always_reason = _is_always_blocked_ip(ip)
    if always_reason is not None:
        return always_reason
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped_reason = _is_blocked_ip(
            ip.ipv4_mapped,
            allow_private_networks=allow_private_networks,
            hostname=hostname,
            allowed_hosts=allowed_hosts,
        )
        if mapped_reason is not None:
            return mapped_reason
    if not allow_private_networks and (ip.is_private or ip.is_loopback or ip.is_reserved):
        if _is_host_allowlisted(hostname, ip, allowed_hosts):
            return None
        return f"blocked private/loopback IP {ip}"
    return None


def validate_outbound_url(
    url: str,
    *,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """Validate an outbound HTTP(S) URL against SSRF and cloud metadata targets."""
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise SSRFBlockedError(f"Invalid outbound URL (expected http/https): {url!r}")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(f"Outbound URL missing hostname: {url!r}")
    if hostname in _BLOCKED_METADATA_HOSTS:
        raise SSRFBlockedError(f"Blocked metadata host: {hostname!r}")

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        reason = _is_blocked_ip(
            ip_literal,
            allow_private_networks=allow_private_networks,
            hostname=hostname,
            allowed_hosts=allowed_hosts,
        )
        if reason:
            raise SSRFBlockedError(f"Outbound URL rejected ({reason}): {cleaned!r}")
        return cleaned

    if not allow_private_networks and (
        hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".internal")
    ):
        if not _is_host_allowlisted(hostname, None, allowed_hosts):
            raise SSRFBlockedError(f"Blocked private/local host: {hostname!r}")

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = socket.getaddrinfo(hostname, port)
    except socket.gaierror:
        # Leave unresolvable hostnames to fail naturally during HTTP transport.
        return cleaned

    for info in infos:
        raw_ip = info[4][0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        reason = _is_blocked_ip(
            resolved_ip,
            allow_private_networks=allow_private_networks,
            hostname=hostname,
            allowed_hosts=allowed_hosts,
        )
        if reason:
            raise SSRFBlockedError(
                f"Outbound URL '{hostname}' resolved to {reason}"
            )
    return cleaned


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
    """Perform an HTTP GET with manual per-hop SSRF validation on every redirect."""
    current_url = validate_outbound_url(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout_seconds,
    ) as client:
        for _hop in range(max_redirects + 1):
            response = await client.get(current_url, headers=headers or None)
            if response.status_code in _REDIRECT_STATUSES:
                location = response.headers.get("location")
                if not location:
                    break
                next_url = urljoin(current_url, location.strip())
                current_url = validate_outbound_url(
                    next_url,
                    allow_private_networks=allow_private_networks,
                    allowed_hosts=allowed_hosts,
                )
                continue
            content = bytes(response.content)
            if len(content) > max_response_bytes:
                raise UploadSizeExceededError(
                    f"Remote response exceeded maximum allowed size of {max_response_bytes} bytes"
                )
            return response.status_code, content
    raise SSRFBlockedError(f"Too many redirects (>{max_redirects}) while fetching {url!r}")


async def post_json_with_safe_redirects(
    url: str,
    *,
    payload: dict[str, Any],
    timeout_seconds: float = 10.0,
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
    max_redirects: int = 3,
) -> httpx.Response:
    """POST JSON payload with manual per-hop SSRF validation on redirects."""
    current_url = validate_outbound_url(
        url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout_seconds,
    ) as client:
        for _hop in range(max_redirects + 1):
            response = await client.post(current_url, json=payload)
            if response.status_code in {307, 308}:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = urljoin(current_url, location.strip())
                current_url = validate_outbound_url(
                    next_url,
                    allow_private_networks=allow_private_networks,
                    allowed_hosts=allowed_hosts,
                )
                continue
            return response
    raise SSRFBlockedError(f"Too many redirects (>{max_redirects}) while posting to {url!r}")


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


def _mask_values_in_obj(obj: Any, secrets: Sequence[str]) -> Any:
    if not secrets:
        return obj
    if isinstance(obj, str):
        masked = obj
        for secret in secrets:
            if secret and secret in masked and not _PLACEHOLDER_RE.search(secret):
                masked = masked.replace(secret, mask_sensitive_value(secret))
        return masked
    if isinstance(obj, list):
        return [_mask_values_in_obj(item, secrets) for item in obj]
    if isinstance(obj, dict):
        return {k: _mask_values_in_obj(v, secrets) for k, v in obj.items()}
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
    if sensitive_values:
        # Preserve unresolved_vars metadata untouched
        saved_unresolved = snapshot.pop("unresolved_vars", None)
        snapshot = _mask_values_in_obj(snapshot, sensitive_values)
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
