"""流量录制静态资源过滤、路径归一化、双端脱敏与 (method, normalized_path) 择优去重器。"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode

from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    bounded_json_loads,
    is_sensitive_key_name,
    redact_inline_secret_text,
    redact_sensitive_payload,
)
from api_pilot.specs.har_parser import (
    _ALLOWED_METHODS,
    _STRIPPED_HEADERS,
    _is_static_asset,
    _sanitize_har_header_value,
    _sanitize_har_payload_secrets,
    is_sensitive_har_header,
    redact_short_auth_tokens,
)

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_SEGMENT_RE = re.compile(r"^\d+$")
_HEX_ID_SEGMENT_RE = re.compile(r"^[0-9a-fA-F]{24,64}$")

_RESPONSE_STRIPPED_HEADERS: frozenset[str] = frozenset(
    {
        "set-cookie",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "proxy-authenticate",
        "proxy-connection",
        "content-encoding",
        "content-length",
        "upgrade",
    }
)
_TEXT_MIME_TOKENS: tuple[str, ...] = (
    "application/json",
    "+json",
    "application/x-www-form-urlencoded",
    "application/xml",
    "+xml",
    "text/plain",
)


def normalize_api_path(path: str, *, normalize_params: bool = True) -> str:
    """将动态路径段（整数 ID / UUID / 长十六进制 ID）归一化为参数模板，用于去重。"""
    raw = (path or "/").strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    parts = [seg for seg in raw.split("/") if seg != ""]
    if not parts:
        return "/"
    if not normalize_params:
        return "/" + "/".join(parts)

    normalized: list[str] = []
    for seg in parts:
        if _UUID_SEGMENT_RE.match(seg):
            normalized.append("{uuid}")
        elif _INT_SEGMENT_RE.match(seg):
            normalized.append("{id}")
        elif _HEX_ID_SEGMENT_RE.match(seg):
            normalized.append("{id}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def _is_text_or_json_mime(content_type: str) -> bool:
    lowered = content_type.split(";", 1)[0].strip().lower()
    if not lowered:
        return True
    return any(tok in lowered for tok in _TEXT_MIME_TOKENS)


def _sanitize_inline_har_text(text: str) -> str:
    """对普通头/文本值叠加短认证令牌兜底与内联凭据清洗。"""
    return redact_inline_secret_text(redact_short_auth_tokens(text))


def _apply_inline_har_to_obj(obj: Any) -> Any:
    """递归清洗脱敏后 JSON 结构的字符串叶子，保护纯占位符不被改写。"""
    if isinstance(obj, str):
        return _sanitize_inline_har_text(obj)
    if isinstance(obj, list):
        return [_apply_inline_har_to_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {key: _apply_inline_har_to_obj(value) for key, value in obj.items()}
    return obj


def sanitize_request_headers_for_har(
    headers: Sequence[tuple[str, str]],
) -> tuple[list[dict[str, str]], dict[str, str]]:
    """剥离危险与逐跳请求头，对敏感认证头占位符化并清洗普通头内联凭据。"""
    har_headers: list[dict[str, str]] = []
    raw_lowered: dict[str, str] = {}
    for name, value in headers:
        hname = name.strip()
        if not hname:
            continue
        lowered = hname.lower()
        raw_lowered[lowered] = "***" if is_sensitive_key_name(lowered) else value
        if hname.startswith(":") or lowered in _STRIPPED_HEADERS:
            continue
        if is_sensitive_har_header(lowered):
            safe_val = _sanitize_har_header_value(lowered, value)
        else:
            safe_val = _sanitize_inline_har_text(value)
        har_headers.append({"name": hname, "value": safe_val})
    return har_headers, raw_lowered


def sanitize_response_headers_for_har(
    headers: Sequence[tuple[str, str]],
) -> list[dict[str, str]]:
    """剥离 Set-Cookie 与逐跳响应头，脱敏回显敏感头并清洗其余内联凭据。"""
    har_headers: list[dict[str, str]] = []
    for name, value in headers:
        hname = name.strip()
        if not hname:
            continue
        lowered = hname.lower()
        if hname.startswith(":") or lowered in _RESPONSE_STRIPPED_HEADERS:
            continue
        if is_sensitive_har_header(lowered):
            safe_val = "***"
        else:
            safe_val = _sanitize_inline_har_text(value)
        har_headers.append({"name": hname, "value": safe_val})
    return har_headers


def sanitize_query_string_for_har(query_string: str) -> tuple[str, list[dict[str, str]]]:
    """解析并脱敏 Query 参数中的敏感凭据键值，返回 (安全查询串, HAR queryString 列表)。"""
    if not query_string:
        return "", []
    pairs = parse_qsl(query_string, keep_blank_values=True)
    safe_pairs: list[tuple[str, str]] = []
    har_query: list[dict[str, str]] = []
    for key, val in pairs:
        sanitized_val = _sanitize_har_payload_secrets(val, key_hint=key)
        val_str = str(sanitized_val)
        safe_pairs.append((key, val_str))
        har_query.append({"name": key, "value": val_str})
    return urlencode(safe_pairs, doseq=True), har_query


def sanitize_request_body_for_har(
    body_bytes: bytes,
    content_type: str,
    *,
    max_bytes: int,
) -> tuple[str | None, str]:
    """对录制请求体执行体积上限检查与敏感字段占位符脱敏。"""
    clean_mime = content_type.split(";", 1)[0].strip() or "application/octet-stream"
    if not body_bytes or len(body_bytes) > max_bytes:
        return None, clean_mime
    if not _is_text_or_json_mime(clean_mime):
        return None, clean_mime

    text = body_bytes.decode("utf-8", errors="replace")
    lowered = clean_mime.lower()
    if "json" in lowered or text.lstrip().startswith(("{", "[")):
        try:
            parsed = bounded_json_loads(text, max_depth=64)
            sanitized = _sanitize_har_payload_secrets(parsed)
            return json.dumps(sanitized, ensure_ascii=False), "application/json"
        except (JsonDepthLimitError, ValueError, RecursionError):
            pass
    if "application/x-www-form-urlencoded" in lowered:
        safe_qs, _ = sanitize_query_string_for_har(text)
        return safe_qs, "application/x-www-form-urlencoded"

    redacted = redact_sensitive_payload(
        _sanitize_inline_har_text(text), mask_sensitive_keys=True
    )
    return str(redacted), clean_mime


def sanitize_response_body_for_har(
    body_bytes: bytes,
    content_type: str,
    *,
    max_bytes: int,
) -> tuple[str | None, str, bool]:
    """脱敏响应体中的明文令牌/密码，同时保留 JSON 键名结构供 har_parser 推演响应契约。"""
    clean_mime = content_type.split(";", 1)[0].strip() or "application/octet-stream"
    if not body_bytes or len(body_bytes) > max_bytes:
        return None, clean_mime, False
    if not _is_text_or_json_mime(clean_mime):
        return None, clean_mime, False

    text = body_bytes.decode("utf-8", errors="replace")
    lowered = clean_mime.lower()
    if "json" in lowered or text.lstrip().startswith(("{", "[")):
        try:
            parsed = bounded_json_loads(text, max_depth=64)
            redacted = redact_sensitive_payload(parsed, mask_sensitive_keys=True)
            cleaned = _apply_inline_har_to_obj(redacted)
            return json.dumps(cleaned, ensure_ascii=False), "application/json", True
        except (JsonDepthLimitError, ValueError, RecursionError):
            pass

    redacted_text = str(redact_sensitive_payload(text, mask_sensitive_keys=True))
    redacted_text = _sanitize_inline_har_text(redacted_text)
    return redacted_text, clean_mime, False


def _quality_rank(status_code: int, has_json_response: bool) -> int:
    """同一归一化端点多次命中时的样本保留优先级：2xx JSON > 2xx > 非 5xx > 5xx。"""
    if 200 <= status_code < 300 and has_json_response:
        return 3
    if 200 <= status_code < 300:
        return 2
    if status_code < 500:
        return 1
    return 0


@dataclass(slots=True)
class RecordedExchange:
    """经静态过滤与双端脱敏清洗后的单条 API 录制记录。"""

    method: str
    raw_path: str
    normalized_path: str
    url: str
    query_items: list[dict[str, str]] = field(default_factory=list)
    request_headers: list[dict[str, str]] = field(default_factory=list)
    request_mime: str = ""
    request_body_text: str | None = None
    status_code: int = 200
    response_headers: list[dict[str, str]] = field(default_factory=list)
    response_mime: str = "application/json"
    response_body_text: str | None = None
    has_json_response: bool = False
    duration_ms: float = 0.0
    started_datetime_iso: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def quality_rank(self) -> int:
        return _quality_rank(self.status_code, self.has_json_response)


@dataclass(slots=True)
class RecorderStats:
    """录制代理实时与终态统计汇总。"""

    total_seen: int = 0
    filtered_static: int = 0
    filtered_scope: int = 0
    dedup_replaced: int = 0
    dedup_skipped: int = 0
    dropped_over_limit: int = 0
    unique_count: int = 0


class TrafficRecorderStore:
    """并发安全的内存去重存储：按 (method, normalized_path) 择优保留 API 样本。"""

    def __init__(
        self,
        *,
        origin_base_url: str,
        path_prefix: str | None = None,
        exclude_prefixes: Sequence[str] = (),
        normalize_paths: bool = True,
        use_normalized_path: bool = False,
        max_entries: int = 500,
        max_body_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self._origin = origin_base_url.rstrip("/")
        self._path_prefix = (
            "/" + path_prefix.strip().lstrip("/")
            if path_prefix and path_prefix.strip()
            else None
        )
        self._exclude_prefixes = tuple(
            "/" + p.strip().lstrip("/") for p in exclude_prefixes if p and p.strip()
        )
        self._normalize_paths = normalize_paths
        self._use_normalized_path = use_normalized_path
        self._max_entries = max(1, min(int(max_entries), 5000))
        self._max_body_bytes = max(1024, int(max_body_bytes))

        self._lock = threading.Lock()
        self._by_key: dict[tuple[str, str], RecordedExchange] = {}
        self._stats = RecorderStats()

    def record(
        self,
        *,
        method: str,
        path: str,
        query_string: str = "",
        request_headers: Sequence[tuple[str, str]] = (),
        request_body: bytes = b"",
        status_code: int = 200,
        response_headers: Sequence[tuple[str, str]] = (),
        response_body: bytes = b"",
        duration_ms: float = 0.0,
        started_datetime_iso: str | None = None,
    ) -> bool:
        """处理并按需入库一条 HTTP 交换；返回 True 表示新增或升级了去重样本。"""
        upper_method = (method or "GET").strip().upper()
        raw_path = path if path.startswith("/") else "/" + (path or "")
        safe_req_headers, lowered_req_headers = sanitize_request_headers_for_har(request_headers)
        resp_mime_raw = ""
        for hname, hval in response_headers:
            if hname.strip().lower() == "content-type":
                resp_mime_raw = hval
                break

        with self._lock:
            self._stats.total_seen += 1

            if upper_method not in _ALLOWED_METHODS:
                self._stats.filtered_scope += 1
                return False
            if self._path_prefix and not raw_path.startswith(self._path_prefix):
                self._stats.filtered_scope += 1
                return False
            if any(raw_path.startswith(ex) for ex in self._exclude_prefixes):
                self._stats.filtered_scope += 1
                return False
            if _is_static_asset(raw_path, resp_mime_raw, lowered_req_headers, status_code):
                self._stats.filtered_static += 1
                return False

            norm_path = normalize_api_path(raw_path, normalize_params=self._normalize_paths)
            dedup_key = (upper_method, norm_path)
            existing = self._by_key.get(dedup_key)
            if existing is None and len(self._by_key) >= self._max_entries:
                self._stats.dropped_over_limit += 1
                return False

            safe_qs, har_query = sanitize_query_string_for_har(query_string)
            req_mime_raw = lowered_req_headers.get("content-type", "")
            req_body_text, req_mime = sanitize_request_body_for_har(
                request_body,
                req_mime_raw,
                max_bytes=self._max_body_bytes,
            )
            resp_body_text, resp_mime, has_json_resp = sanitize_response_body_for_har(
                response_body,
                resp_mime_raw,
                max_bytes=self._max_body_bytes,
            )
            safe_resp_headers = sanitize_response_headers_for_har(response_headers)
            effective_path = norm_path if self._use_normalized_path else raw_path
            full_url = f"{self._origin}{effective_path}"
            if safe_qs:
                full_url = f"{full_url}?{safe_qs}"

            candidate = RecordedExchange(
                method=upper_method,
                raw_path=raw_path,
                normalized_path=norm_path,
                url=full_url,
                query_items=har_query,
                request_headers=safe_req_headers,
                request_mime=req_mime,
                request_body_text=req_body_text,
                status_code=int(status_code),
                response_headers=safe_resp_headers,
                response_mime=resp_mime,
                response_body_text=resp_body_text,
                has_json_response=has_json_resp,
                duration_ms=max(0.0, float(duration_ms)),
                started_datetime_iso=started_datetime_iso or datetime.now(UTC).isoformat(),
            )

            if existing is not None:
                if candidate.quality_rank > existing.quality_rank:
                    self._by_key[dedup_key] = candidate
                    self._stats.dedup_replaced += 1
                    return True
                self._stats.dedup_skipped += 1
                return False

            self._by_key[dedup_key] = candidate
            self._stats.unique_count = len(self._by_key)
            return True

    def list_exchanges(self) -> list[RecordedExchange]:
        with self._lock:
            return list(self._by_key.values())

    def stats(self) -> RecorderStats:
        with self._lock:
            return RecorderStats(
                total_seen=self._stats.total_seen,
                filtered_static=self._stats.filtered_static,
                filtered_scope=self._stats.filtered_scope,
                dedup_replaced=self._stats.dedup_replaced,
                dedup_skipped=self._stats.dedup_skipped,
                dropped_over_limit=self._stats.dropped_over_limit,
                unique_count=len(self._by_key),
            )
