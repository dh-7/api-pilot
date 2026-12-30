"""离线 HTTP 访问日志解析器：支持 Nginx Combined 与 JSON Lines 日志转去重脱敏 HAR 1.2。"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.recorder.normalizer import TrafficRecorderStore

AccessLogFormat = Literal["auto", "nginx", "json"]

_MAX_LOG_FILE_BYTES = 50 * 1024 * 1024
_MAX_LINE_CHARS = 32_768

# 线性非回溯正则解析标准 Nginx/Apache Combined 访问日志请求行与状态码
_NGINX_COMBINED_RE = re.compile(
    r'^[^\s]+\s+[^\s]+\s+[^\s]+\s+\[([^\]]+)\]\s+'
    r'"([A-Z]{3,10})\s+([^\s"]+)\s+HTTP/[0-9.]+"\s+(\d{3})\s+'
)


class AccessLogParseError(ValueError):
    """访问日志文件不存在、超限或无有效 API 请求时抛出。"""


@dataclass(slots=True)
class AccessLogParseStats:
    """访问日志解析统计。"""

    lines_read: int = 0
    lines_parsed: int = 0
    lines_skipped: int = 0
    unique_recorded: int = 0


def _split_target_uri(raw_target: str) -> tuple[str, str]:
    cleaned = raw_target.strip()
    if cleaned.startswith(("http://", "https://")):
        parts = urlsplit(cleaned)
        return parts.path or "/", parts.query
    parts = urlsplit(cleaned)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path, parts.query


def _parse_json_line(line: str) -> tuple[str, str, str, int, list[tuple[str, str]], float] | None:
    try:
        obj = bounded_json_loads(line, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None

    method = str(obj.get("method") or obj.get("request_method") or "").strip().upper()
    raw_uri = (
        obj.get("request_uri")
        or obj.get("uri")
        or obj.get("path")
        or obj.get("url")
        or ""
    )
    if not method and isinstance(obj.get("request"), str):
        req_parts = obj["request"].strip().split()
        if len(req_parts) >= 2:
            method = req_parts[0].upper()
            raw_uri = req_parts[1]
    if not method or not raw_uri:
        return None

    path, query = _split_target_uri(str(raw_uri))
    if not query and isinstance(obj.get("args") or obj.get("query"), str):
        query = str(obj.get("args") or obj.get("query") or "").lstrip("?")

    raw_status = obj.get("status") or obj.get("status_code") or 200
    try:
        status_code = int(raw_status)
    except (TypeError, ValueError):
        status_code = 200

    resp_headers: list[tuple[str, str]] = []
    content_type = str(
        obj.get("content_type") or obj.get("upstream_http_content_type") or "application/json"
    ).strip()
    if content_type:
        resp_headers.append(("Content-Type", content_type))

    duration_ms = 0.0
    for key, factor in (("duration_ms", 1.0), ("request_time", 1000.0), ("latency_ms", 1.0)):
        if key in obj and obj[key] is not None:
            try:
                duration_ms = max(0.0, float(obj[key]) * factor)
                break
            except (TypeError, ValueError):
                pass
    return method, path, query, status_code, resp_headers, duration_ms


def _parse_nginx_line(line: str) -> tuple[str, str, str, int, list[tuple[str, str]], float] | None:
    match = _NGINX_COMBINED_RE.match(line)
    if match is None:
        return None
    method = match.group(2).upper()
    path, query = _split_target_uri(match.group(3))
    status_code = int(match.group(4))
    return method, path, query, status_code, [("Content-Type", "application/json")], 0.0


def parse_access_log_lines(
    lines: Iterable[str],
    store: TrafficRecorderStore,
    *,
    log_format: AccessLogFormat = "auto",
) -> AccessLogParseStats:
    """逐行解析访问日志并写入 TrafficRecorderStore（自动过滤静态资源、脱敏并去重）。"""
    stats = AccessLogParseStats()
    for raw_line in lines:
        stats.lines_read += 1
        if len(raw_line) > _MAX_LINE_CHARS:
            stats.lines_skipped += 1
            continue
        line = raw_line.strip()
        if not line:
            continue

        parsed = None
        if log_format == "json":
            parsed = _parse_json_line(line)
        elif log_format == "nginx":
            parsed = _parse_nginx_line(line)
        else:
            parsed = _parse_json_line(line) if line.startswith("{") else _parse_nginx_line(line)

        if parsed is None:
            stats.lines_skipped += 1
            continue

        stats.lines_parsed += 1
        method, path, query, status_code, resp_headers, duration_ms = parsed
        store.record(
            method=method,
            path=path,
            query_string=query,
            request_headers=[],
            request_body=b"",
            status_code=status_code,
            response_headers=resp_headers,
            response_body=b"",
            duration_ms=duration_ms,
        )

    stats.unique_recorded = store.stats().unique_count
    return stats


def parse_access_log_file(
    log_path: Path,
    store: TrafficRecorderStore,
    *,
    log_format: AccessLogFormat = "auto",
    max_file_bytes: int = _MAX_LOG_FILE_BYTES,
) -> AccessLogParseStats:
    """安全读取并解析本地 Nginx/JSON 访问日志文件。"""
    resolved = Path(log_path)
    if not resolved.is_file():
        raise AccessLogParseError(f"访问日志文件不存在: {resolved}")
    size = resolved.stat().st_size
    if size > max_file_bytes:
        raise AccessLogParseError(
            f"访问日志文件体积 ({size} bytes) 超出安全上限 ({max_file_bytes} bytes)"
        )
    with resolved.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_access_log_lines(handle, store, log_format=log_format)
