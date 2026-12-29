"""请求/响应/日志敏感字段脱敏与上传字节限流读取。"""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlsplit, urlunsplit

from fastapi import HTTPException, UploadFile, status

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
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey)\s+(.+)$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{[^{}]+\}\}")


class UploadSizeExceededError(ValueError):
    """Raised when an uploaded file exceeds the configured maximum byte size."""



_WEBHOOK_SECRET_QUERY_KEYS = frozenset(
    {"access_token", "token", "key", "sign", "signature", "secret", "api_key", "apikey"}
)


def _parse_host_port_entry(entry: str) -> tuple[str, int | None] | None:
    """解析单条 host[:port] 或 [ipv6][:port] 节点，端口非法时返回 None。"""
    token = entry.strip()
    if not token:
        return None
    if token.startswith("["):
        end_bracket = token.find("]")
        if end_bracket == -1:
            return None
        host = token[1:end_bracket].strip()
        if not host:
            return None
        rest = token[end_bracket + 1 :]
        if not rest:
            return f"[{host}]", None
        if not rest.startswith(":"):
            return None
        port_raw = rest[1:]
        if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
            return None
        return f"[{host}]", int(port_raw)
    if token.count(":") > 1:
        # 裸 IPv6 地址（无方括号且无端口）
        return f"[{token}]", None
    if ":" in token:
        host, port_raw = token.rsplit(":", 1)
        host = host.strip()
        if not host:
            return None
        if not port_raw:
            return host, None
        if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
            return None
        return host, int(port_raw)
    return token, None


def strip_dsn_credentials(
    raw_url: str | None,
    *,
    resolve_sqlite_path: bool = False,
) -> str | None:
    """剥离 PG/Redis DSN 中的用户名、密码与敏感查询参数，兼容 libpq 多主机与 Redis ?db=N。"""
    if not raw_url or not raw_url.strip():
        return raw_url
    cleaned = raw_url.strip()
    if resolve_sqlite_path and ":///" in cleaned:
        sqlite_scheme, sqlite_rest = cleaned.split(":///", 1)
        sqlite_scheme_l = sqlite_scheme.lower()
        if sqlite_scheme_l == "sqlite" or sqlite_scheme_l.startswith("sqlite+"):
            raw_sqlite = unquote(sqlite_rest.split("#", 1)[0].split("?", 1)[0]).strip()
            if raw_sqlite and not raw_sqlite.startswith(":memory:"):
                return f"sqlite:///{Path(raw_sqlite).resolve().as_posix()}"
            return f"sqlite:///{raw_sqlite}" if raw_sqlite else cleaned
    if "://" not in cleaned:
        return cleaned
    scheme_raw, remainder = cleaned.split("://", 1)
    scheme = scheme_raw.lower()
    is_redis = scheme in {"redis", "rediss"}
    is_pg = scheme == "postgres" or scheme.startswith("postgresql")
    if not (is_redis or is_pg):
        return cleaned

    # 按路径/查询/片段起始分隔符拆分 authority，并按最后一个 @ 剥离 userinfo
    sep_idx = len(remainder)
    for sep in ("/", "?", "#"):
        idx = remainder.find(sep)
        if idx != -1 and idx < sep_idx:
            sep_idx = idx
    authority = remainder[:sep_idx]
    suffix = remainder[sep_idx:]
    host_spec = authority.rsplit("@", 1)[-1].strip()
    if not host_spec:
        return ""

    raw_hosts = host_spec.split(",") if is_pg else [host_spec]
    safe_hosts: list[str] = []
    for item in raw_hosts:
        parsed_hp = _parse_host_port_entry(item)
        if parsed_hp is None:
            return ""
        host_part, port_val = parsed_hp
        safe_hosts.append(f"{host_part}:{port_val}" if port_val is not None else host_part)

    try:
        parsed_suffix = urlsplit(f"http://placeholder{suffix}")
    except ValueError:
        return ""
    path_part = parsed_suffix.path or ""
    if is_redis and (not path_part or path_part == "/"):
        for qk, qv in parse_qsl(parsed_suffix.query, keep_blank_values=False):
            if qk.lower() == "db" and qv.isdigit():
                path_part = f"/{int(qv)}"
                break
    return f"{scheme_raw}://{','.join(safe_hosts)}{path_part}"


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


def _is_pure_placeholder(value: str) -> bool:
    """仅当整串为单一 {{placeholder}} 占位符时返回 True，拦截 real_secret{{x}} 子串绕过。"""
    return bool(_PLACEHOLDER_RE.fullmatch(value.strip()))


def _is_placeholder_auth_or_token(value: str) -> bool:
    """仅放行整串纯 {{...}} 或 '<Scheme> {{...}}' 占位符表达式。"""
    stripped = value.strip()
    if _is_pure_placeholder(stripped):
        return True
    scheme_match = _AUTH_SCHEME_RE.match(stripped)
    if scheme_match and _is_pure_placeholder(scheme_match.group(2)):
        return True
    return False


def mask_sensitive_value(value: str, *, allow_placeholder: bool = True) -> str:
    """Mask a secret credential while preserving only pure unresolved {{placeholder}} tokens."""
    raw = str(value)
    if allow_placeholder and _is_pure_placeholder(raw):
        return raw

    scheme_match = _AUTH_SCHEME_RE.match(raw.strip())
    if scheme_match:
        scheme = scheme_match.group(1)
        secret = scheme_match.group(2).strip()
        if allow_placeholder and _is_pure_placeholder(secret):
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
        if len(val) < 4 or _is_pure_placeholder(val):
            continue
        pairs.setdefault(val, mask_sensitive_value(val, allow_placeholder=False))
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
        # 强制对全量快照（含 unresolved_vars）执行密钥擦除，杜绝嵌套函数失败将密文明文带入诊断字段
        snapshot = _mask_values_in_obj(snapshot, mask_pairs)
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
_INLINE_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?)-----END [A-Z ]*PRIVATE KEY-----"
)


def _redact_inline_secret_text(text: str) -> str:
    if not text or _PLACEHOLDER_RE.fullmatch(text.strip()):
        return text
    out = _INLINE_PEM_PRIVATE_KEY_RE.sub("***", text)
    out = _INLINE_BEARER_OR_BASIC_RE.sub(r"\1 ***", out)
    out = _INLINE_SK_KEY_RE.sub("***", out)
    out = _INLINE_KV_SECRET_RE.sub(r"\1\2\3***\3", out)
    return out


def _mask_sensitive_field_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return val if _is_placeholder_auth_or_token(val) else "***"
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
        if len(val) >= 4 and not _is_pure_placeholder(val):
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
