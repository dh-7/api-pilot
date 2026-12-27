"""标准 HAR 1.2 归档构建器与原子安全落盘工具（100% 兼容 specs/har_parser.py）。"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from api_pilot.recorder.normalizer import RecordedExchange


def build_har_document(
    exchanges: Sequence[RecordedExchange],
    *,
    title: str = "ApiPilot Recorded Traffic",
    creator_version: str = "1.0.0",
) -> dict[str, Any]:
    """将脱敏去重后的 API 交换序列序列化为标准 HAR 1.2 字典。"""
    now_iso = datetime.now(UTC).isoformat()
    entries: list[dict[str, Any]] = []
    for item in exchanges:
        req_entry: dict[str, Any] = {
            "method": item.method,
            "url": item.url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": list(item.request_headers),
            "queryString": list(item.query_items),
            "headersSize": -1,
            "bodySize": (
                len(item.request_body_text.encode("utf-8"))
                if item.request_body_text is not None
                else 0
            ),
        }
        if item.request_body_text is not None:
            req_entry["postData"] = {
                "mimeType": item.request_mime or "application/json",
                "text": item.request_body_text,
            }

        resp_text = item.response_body_text if item.response_body_text is not None else ""
        resp_entry: dict[str, Any] = {
            "status": int(item.status_code),
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": list(item.response_headers),
            "content": {
                "size": len(resp_text.encode("utf-8")),
                "mimeType": item.response_mime or "application/json",
                "text": resp_text,
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(resp_text.encode("utf-8")),
        }

        entries.append(
            {
                "startedDateTime": item.started_datetime_iso,
                "time": round(item.duration_ms, 2),
                "request": req_entry,
                "response": resp_entry,
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": round(item.duration_ms, 2),
                    "receive": 0,
                },
            }
        )

    return {
        "log": {
            "version": "1.2",
            "creator": {
                "name": "ApiPilot Recorder",
                "version": creator_version,
            },
            "pages": [
                {
                    "startedDateTime": now_iso,
                    "id": "page_1",
                    "title": title[:120],
                    "pageTimings": {},
                }
            ],
            "entries": entries,
        }
    }


def serialize_har_bytes(
    exchanges: Sequence[RecordedExchange],
    *,
    title: str = "ApiPilot Recorded Traffic",
) -> bytes:
    """序列化标准 HAR 1.2 UTF-8 JSON 字节流。"""
    doc = build_har_document(exchanges, title=title)
    return json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")


def write_har_file_atomic(
    har_doc: dict[str, Any],
    output_path: Path,
) -> Path:
    """采用同目录临时文件 + os.replace 原子写入 HAR 文件，POSIX 下收紧 0o600 权限。"""
    resolved = Path(output_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(har_doc, ensure_ascii=False, indent=2).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(
        prefix=".apipilot_har_",
        suffix=".tmp",
        dir=str(resolved.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, resolved)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return resolved
