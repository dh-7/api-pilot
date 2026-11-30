"""Security guards: SSRF URL validation, bounded uploads, and sensitive snapshot masking."""

from __future__ import annotations

import copy
import ipaddress
import re
import socket
from collections.abc import Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from fastapi import HTTPException, UploadFile, status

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


def _is_blocked_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_networks: bool,
) -> str | None:
    """Return block reason if IP is link-local/metadata or (when disallowed) private/loopback."""
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return f"blocked link-local/metadata/multicast IP {ip}"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped_reason = _is_blocked_ip(
            ip.ipv4_mapped,
            allow_private_networks=allow_private_networks,
        )
        if mapped_reason is not None:
            return mapped_reason
    if not allow_private_networks and (ip.is_private or ip.is_loopback or ip.is_reserved):
        return f"blocked private/loopback IP {ip}"
    return None


def validate_outbound_url(
    url: str,
    *,
    allow_private_networks: bool = True,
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
    if not allow_private_networks and (
        hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".internal")
    ):
        raise SSRFBlockedError(f"Blocked private/local host: {hostname!r}")

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        reason = _is_blocked_ip(ip_literal, allow_private_networks=allow_private_networks)
        if reason:
            raise SSRFBlockedError(f"Outbound URL rejected ({reason}): {cleaned!r}")
        return cleaned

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
        reason = _is_blocked_ip(resolved_ip, allow_private_networks=allow_private_networks)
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
    max_redirects: int = 5,
    max_response_bytes: int = 20 * 1024 * 1024,
) -> tuple[int, bytes]:
    """Perform an HTTP GET with manual per-hop SSRF validation on every redirect."""
    current_url = validate_outbound_url(url, allow_private_networks=allow_private_networks)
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
    max_redirects: int = 3,
) -> httpx.Response:
    """POST JSON payload with manual per-hop SSRF validation on redirects."""
    current_url = validate_outbound_url(url, allow_private_networks=allow_private_networks)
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
