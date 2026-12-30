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
        "x-pass",
        "x-pwd",
        "x-secret-key",
        "x-api-secret",
        "x-apipilot-mock-token",
        "x-token",
    }
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "private_key",
    "client_secret",
    "token",
    "passphrase",
    "credential",
    "authentication",
    "session",
    # 覆盖 phpsessid 等不含完整 session 字样的会话标识
    "sessid",
)
_NON_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "passed",
        "total_tokens",
        "prompt_tokens",
        "completion_tokens",
        "max_tokens",
        "token_version",
        "token_count",
        "x-token-type",
        "x_token_type",
        "token_type",
        "session_timeout",
    }
)
_SHORT_SENSITIVE_TOKEN_ROOTS = frozenset({"pass", "pwd", "auth", "jwt", "sid"})
_SENSITIVE_TOKEN_PAIRS = frozenset(
    {
        ("api", "key"),
        ("private", "key"),
        ("access", "key"),
        ("secret", "key"),
        ("signing", "key"),
        ("session", "id"),
        ("session", "key"),
        ("auth", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("client", "key"),
    }
)
_SENSITIVE_CONTAINER_KEYS = frozenset(
    {"auth", "authentication", "credential", "credentials"}
)
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey)\s+(.+)$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{[^{}]+\}\}")


class UploadSizeExceededError(ValueError):
    """Raised when an uploaded file exceeds the configured maximum byte size."""



_WEBHOOK_SECRET_QUERY_KEYS = frozenset(
    {
        "access_token",
        "token",
        "key",
        "sign",
        "signature",
        "secret",
        "api_key",
        "apikey",
        "credential",
        "credentials",
    }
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
                if (
                    (lk in _WEBHOOK_SECRET_QUERY_KEYS or is_sensitive_key_name(lk))
                    and _v
                    and not is_pure_placeholder(_v)
                    and not is_pure_placeholder(unquote(_v))
                ):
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


def is_pure_placeholder(value: str) -> bool:
    """仅当整串为单一 {{placeholder}} 占位符时返回 True，拦截 real_secret{{x}} 子串绕过。"""
    return bool(_PLACEHOLDER_RE.fullmatch(value.strip()))


_is_pure_placeholder = is_pure_placeholder


def is_placeholder_auth_or_token(value: str) -> bool:
    """仅放行整串纯 {{...}} 或 '<Scheme> {{...}}' 占位符表达式。"""
    stripped = value.strip()
    if is_pure_placeholder(stripped):
        return True
    scheme_match = _AUTH_SCHEME_RE.match(stripped)
    if scheme_match and is_pure_placeholder(scheme_match.group(2)):
        return True
    return False


_is_placeholder_auth_or_token = is_placeholder_auth_or_token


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
        is_sensitive_header = (
            key_str.lower() in _SENSITIVE_HEADER_NAMES
            or is_sensitive_key_name(key_str)
        )
        if is_sensitive_header and val is not None:
            sanitized[key_str] = mask_sensitive_value(str(val))
        else:
            sanitized[key_str] = (
                redact_inline_secret_text(val) if isinstance(val, str) else val
            )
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


def _split_key_tokens(key: str) -> list[str]:
    """将键名按驼峰与非字母数字分隔符切分为小写词元，支撑分段敏感词根匹配。"""
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    separated = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", separated)
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower())
    return [token for token in normalized.split("_") if token]


def is_sensitive_key_name(key: str) -> bool:
    """判定键名是否携带敏感词根，同时豁免 passed/token_type 等统计元数据键。"""
    lowered = key.strip().lower()
    tokens = _split_key_tokens(key)
    norm = "_".join(tokens)
    if lowered in _NON_SENSITIVE_EXACT_KEYS or norm in _NON_SENSITIVE_EXACT_KEYS:
        return False
    if lowered in _SENSITIVE_HEADER_NAMES or norm in _SENSITIVE_HEADER_NAMES:
        return True
    if any(token in _SHORT_SENSITIVE_TOKEN_ROOTS for token in tokens):
        return True
    if any(part in lowered for part in _SENSITIVE_KEY_SUBSTRINGS):
        return True
    for first, second in zip(tokens, tokens[1:], strict=False):
        if (first, second) in _SENSITIVE_TOKEN_PAIRS:
            return True
    return False


_is_sensitive_key_name = is_sensitive_key_name


def mask_url_userinfo(raw_url: str | None) -> str | None:
    """脱敏 URL userinfo 密码与敏感 query 参数，保留占位符、host/port/path 与 fragment。"""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return raw_url
    cleaned = raw_url.strip()
    if "://" not in cleaned:
        return raw_url
    scheme_raw = cleaned.split("://", 1)[0]
    try:
        parts = urlsplit(cleaned)
        username = parts.username
        password = parts.password
        _ = parts.port
    except ValueError:
        return "***"
    host_port = parts.netloc.rsplit("@", 1)[-1]
    new_netloc = parts.netloc
    if password and not (
        is_pure_placeholder(password) or is_pure_placeholder(unquote(password))
    ):
        userinfo = f"{username}:***" if username else ":***"
        new_netloc = f"{userinfo}@{host_port}"
    safe_query = parts.query
    if parts.query:
        query_items: list[str] = []
        for pair in parts.query.split("&"):
            if not pair or "=" not in pair:
                query_items.append(pair)
                continue
            raw_key, raw_val = pair.split("=", 1)
            key_name = unquote(raw_key)
            if (
                is_sensitive_key_name(key_name)
                and raw_val
                and not is_pure_placeholder(raw_val)
                and not is_pure_placeholder(unquote(raw_val))
            ):
                query_items.append(f"{raw_key}=***")
            else:
                query_items.append(pair)
        safe_query = "&".join(query_items)
    result = f"{scheme_raw}://{new_netloc}{parts.path}"
    if safe_query:
        result = f"{result}?{safe_query}"
    if parts.fragment:
        result = f"{result}#{parts.fragment}"
    return result


_INLINE_BEARER_OR_BASIC_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+((?:\{\{[^{}]*\}\}|[^\s,'\";()\[\]{}])+)"
)
_INLINE_SK_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")
_INLINE_URL_USERINFO_RE = re.compile(r"(://[^:/?#\s]*:)([^@/?#\s]+)(@)")
_INLINE_AUTH_SCHEME_PREFIXES = frozenset({"bearer", "basic", "token", "apikey"})
_INLINE_SAFE_AFTER_SCHEME_RE = re.compile(r"^\s+(?:\{\{[^{}]+\}\}(?:$|[\s,'\";}\]&])|\*{3,})")
_INLINE_KV_SECRET_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.@/-])
    (?P<key_q>["']?)
    (?P<key>
        [A-Za-z0-9_-]*
        (?:pass|pwd|secret|token|cookie|credential|auth|jwt|sid|key|session)
        [A-Za-z0-9_-]*
    )
    (?P=key_q)
    (?P<sep>\s*[:=]\s*)
    (?:
        "(?P<dq>[^"\r\n]+)"
        |'(?P<sq>[^'\r\n]+)'
        |(?P<uq>(?:\{\{[^{}]*\}\}|[^\s,'";&}\]])+)
    )
    """
)
_INLINE_AUTH_HEADER_MIXED_RE = re.compile(
    r"""(?i)\b(?P<prefix>Authorization\s*[:=]\s*["']?)(?P<scheme>Bearer|Basic)"""
    r"""\s+\{\{[^{}]+\}\}\s+(?P<extra>[^\s,'";}\]]+)"""
)
_INLINE_WHOLE_BEARER_MIXED_RE = re.compile(
    r"""(?i)^\s*(?P<scheme>Bearer|Basic)\s+\{\{[^{}]+\}\}\s+"""
    r"""[^\s,'";}\]]+\s*$"""
)
_INLINE_QUOTED_BEARER_MIXED_RE = re.compile(
    r"""(?i)(?P<quote>["'])(?P<scheme>Bearer|Basic)\s+\{\{[^{}]+\}\}\s+"""
    r"""[^"'\r\n]+(?P=quote)"""
)
_INLINE_MIXED_KV_SECRET_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.@/-])
    (?P<key>
        [A-Za-z0-9_-]*
        (?:pass|pwd|secret|token|cookie|credential|auth|jwt|sid|key|session)
        [A-Za-z0-9_-]*
    )
    (?P<sep>\s*[:=]\s*)
    \{\{[^{}]+\}\}[ \t]+
    (?P<extra>[^\s,'";&}\]]+)
    (?=(?:\s*$|\s*[&;,}\])"']))
    """
)
_INLINE_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?)-----END [A-Z ]*PRIVATE KEY-----"
)


def _replace_inline_url_userinfo(match: re.Match[str]) -> str:
    password = match.group(2)
    if (
        is_pure_placeholder(password)
        or is_pure_placeholder(unquote(password))
        or password in {"***", "****"}
    ):
        return match.group(0)
    return f"{match.group(1)}***{match.group(3)}"


def _replace_inline_bearer_or_basic(match: re.Match[str]) -> str:
    scheme = match.group(1)
    token = match.group(2)
    if is_pure_placeholder(token) or token in {"***", "****"} or len(token) < 3:
        return match.group(0)
    return f"{scheme} ***"


def _replace_inline_auth_header_mixed(match: re.Match[str]) -> str:
    return f"{match.group('prefix')}{match.group('scheme')} ***"


def _replace_inline_whole_bearer_mixed(match: re.Match[str]) -> str:
    return f"{match.group('scheme')} ***"


def _replace_inline_quoted_bearer_mixed(match: re.Match[str]) -> str:
    quote = match.group("quote")
    return f"{quote}{match.group('scheme')} ***{quote}"


def _replace_inline_mixed_kv_secret(match: re.Match[str]) -> str:
    key = match.group("key")
    if not is_sensitive_key_name(key):
        return match.group(0)
    extra = match.group("extra")
    if "=" in extra or ":" in extra:
        return match.group(0)
    return f"{key}{match.group('sep')}***"


def _replace_inline_kv_secret(match: re.Match[str]) -> str:
    key = match.group("key")
    if not is_sensitive_key_name(key):
        return match.group(0)
    dq = match.group("dq")
    sq = match.group("sq")
    val_q = '"' if dq is not None else ("'" if sq is not None else "")
    val = dq if dq is not None else (sq if sq is not None else match.group("uq"))
    if not val or is_pure_placeholder(val) or is_placeholder_auth_or_token(val):
        return match.group(0)
    if val.strip() in {"***", "****", "<redacted>", "<secret>"}:
        return match.group(0)
    # 保留 'Authorization: Bearer {{tok}}' / 'Authorization: Bearer ***' 的方案前缀
    if (
        val.lower() in _INLINE_AUTH_SCHEME_PREFIXES
        and _INLINE_SAFE_AFTER_SCHEME_RE.match(match.string[match.end() :])
    ):
        return match.group(0)
    key_q = match.group("key_q")
    return f"{key_q}{key}{key_q}{match.group('sep')}{val_q}***{val_q}"


def redact_inline_secret_text(text: str) -> str:
    if not text or is_placeholder_auth_or_token(text):
        return text
    out = _INLINE_PEM_PRIVATE_KEY_RE.sub("***", text)
    out = _INLINE_URL_USERINFO_RE.sub(_replace_inline_url_userinfo, out)
    out = _INLINE_AUTH_HEADER_MIXED_RE.sub(_replace_inline_auth_header_mixed, out)
    out = _INLINE_WHOLE_BEARER_MIXED_RE.sub(_replace_inline_whole_bearer_mixed, out)
    out = _INLINE_QUOTED_BEARER_MIXED_RE.sub(_replace_inline_quoted_bearer_mixed, out)
    out = _INLINE_MIXED_KV_SECRET_RE.sub(_replace_inline_mixed_kv_secret, out)
    out = _INLINE_BEARER_OR_BASIC_RE.sub(_replace_inline_bearer_or_basic, out)
    out = _INLINE_SK_KEY_RE.sub("***", out)
    out = _INLINE_KV_SECRET_RE.sub(_replace_inline_kv_secret, out)
    return out


_redact_inline_secret_text = redact_inline_secret_text


def _mask_sensitive_field_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return val if is_placeholder_auth_or_token(val) else "***"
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
    exempt_keys: frozenset[str] = frozenset(),
) -> Any:
    """递归擦除响应、断言、报错与外部 LLM 上下文中的明文凭据（含 URL 编码与内联形式）。"""
    cleaned_secrets: list[str] = []
    seen_secrets: set[str] = set()
    for raw in sensitive_values:
        val = str(raw) if raw is not None else ""
        if len(val) < 4 or is_pure_placeholder(val):
            continue
        for variant in (val, quote(val, safe=""), quote_plus(val)):
            if len(variant) >= 4 and variant not in seen_secrets:
                seen_secrets.add(variant)
                cleaned_secrets.append(variant)
    cleaned_secrets.sort(key=len, reverse=True)
    exempt_lower = {str(key).strip().lower() for key in exempt_keys}

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            out = obj
            for secret in cleaned_secrets:
                if secret in out:
                    out = out.replace(secret, "***")
            if mask_sensitive_keys:
                out = redact_inline_secret_text(out)
            return out
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, dict):
            result: dict[Any, Any] = {}
            for k, v in obj.items():
                key_str = str(k)
                normalized_key = key_str.strip().lower()
                if (
                    mask_sensitive_keys
                    and normalized_key not in exempt_lower
                    and is_sensitive_key_name(key_str)
                    and v is not None
                ):
                    if normalized_key in _SENSITIVE_CONTAINER_KEYS and isinstance(v, dict):
                        result[k] = _walk(v)
                    else:
                        result[k] = _mask_sensitive_field_value(v)
                    continue
                result[k] = _walk(v)
            return result
        return obj

    if not cleaned_secrets and not mask_sensitive_keys:
        return data
    return _walk(data)


def redact_prompt_context(
    data: Any,
    *,
    sensitive_values: Sequence[str] = (),
    exempt_keys: frozenset[str] = frozenset(),
) -> Any:
    """为外部 Prompt 上下文统一执行敏感键递归脱敏与敏感值擦除。"""
    return redact_sensitive_payload(
        data,
        sensitive_values=sensitive_values,
        mask_sensitive_keys=True,
        exempt_keys=exempt_keys,
    )


_OPENAPI_EXAMPLE_VALUE_KEYS = frozenset(
    {"example", "examples", "x-example", "default", "const", "enum"}
)
_OPENAPI_TEXT_KEYS = frozenset({"description", "summary", "title"})
_OPENAPI_NAMED_ENTRY_MAPS = frozenset(
    {"properties", "header_params", "query_params", "path_params", "cookie_params"}
)


def _mask_openapi_sensitive_value(value: Any) -> Any:
    """对敏感上下文中的 OpenAPI 示例/默认值递归脱敏，保留纯 {{placeholder}}。"""
    if isinstance(value, str):
        return value if is_pure_placeholder(value) else "***"
    if isinstance(value, list):
        return [_mask_openapi_sensitive_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _mask_openapi_sensitive_value(v) for k, v in value.items()}
    if value is None:
        return None
    return "***"


def _redact_openapi_schema_node(node: Any, *, parent_sensitive: bool) -> Any:
    if isinstance(node, list):
        return [
            _redact_openapi_schema_node(item, parent_sensitive=parent_sensitive)
            for item in node
        ]
    if not isinstance(node, dict):
        return node

    node_sensitive = parent_sensitive
    name_val = node.get("name")
    if isinstance(name_val, str) and is_sensitive_key_name(name_val):
        node_sensitive = True

    result: dict[Any, Any] = {}
    for key, val in node.items():
        key_str = str(key)
        if key_str in _OPENAPI_NAMED_ENTRY_MAPS and isinstance(val, dict):
            entries: dict[Any, Any] = {}
            for entry_name, entry_val in val.items():
                entry_sensitive = parent_sensitive or is_sensitive_key_name(str(entry_name))
                entries[entry_name] = _redact_openapi_schema_node(
                    entry_val,
                    parent_sensitive=entry_sensitive,
                )
            result[key] = entries
            continue
        if key_str in _OPENAPI_EXAMPLE_VALUE_KEYS:
            result[key] = (
                _mask_openapi_sensitive_value(val)
                if node_sensitive
                else redact_prompt_context(val)
            )
            continue
        if key_str in _OPENAPI_TEXT_KEYS and isinstance(val, str):
            result[key] = redact_inline_secret_text(val)
            continue
        result[key] = _redact_openapi_schema_node(val, parent_sensitive=node_sensitive)
    return result


def redact_openapi_schema_for_prompt(schema: Any) -> Any:
    """Schema 感知脱敏 OpenAPI/JSON Schema：保留结构键，仅脱敏示例值与说明文本。"""
    if not isinstance(schema, (dict, list)):
        if isinstance(schema, str):
            return redact_inline_secret_text(schema)
        return schema
    return _redact_openapi_schema_node(schema, parent_sensitive=False)
