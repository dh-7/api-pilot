"""零新依赖轻量 ASGI 录制中间件：旁路捕获请求/响应并原子导出脱敏 HAR 1.2。"""

from __future__ import annotations

import asyncio
import random
import threading
import time
from collections.abc import Sequence
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api_pilot.recorder.har_builder import build_har_document, write_har_file_atomic
from api_pilot.recorder.normalizer import TrafficRecorderStore


def _decode_headers(raw_headers: Any) -> list[tuple[str, str]]:
    """将 ASGI 原始头字节序列解码为 (name, value) 列表。"""
    headers: list[tuple[str, str]] = []
    if not isinstance(raw_headers, (list, tuple)):
        return headers
    for item in raw_headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        raw_name, raw_value = item[0], item[1]
        name = (
            bytes(raw_name).decode("latin-1")
            if isinstance(raw_name, (bytes, bytearray))
            else str(raw_name)
        )
        value = (
            bytes(raw_value).decode("latin-1")
            if isinstance(raw_value, (bytes, bytearray))
            else str(raw_value)
        )
        headers.append((name, value))
    return headers


class ApiPilotRecorderMiddleware:
    """可直接挂载到 FastAPI/Starlette 的轻量 ASGI 录制中间件（零新依赖）。"""

    def __init__(
        self,
        app: ASGIApp,
        *,
        har_out: str | Path | None = None,
        sample_rate: float = 1.0,
        exclude_paths: Sequence[str] | None = (),
        max_body_bytes: int = 2 * 1024 * 1024,
        title: str = "ApiPilot Middleware Recording",
        origin_base_url: str = "http://recorded.local",
        max_entries: int = 500,
        path_prefix: str | None = None,
        store: TrafficRecorderStore | None = None,
    ) -> None:
        self.app = app
        self._har_out = Path(har_out) if har_out is not None else None
        rate = float(sample_rate)
        self._sample_rate = 0.0 if rate <= 0.0 else min(1.0, rate)
        raw_excludes: Sequence[str]
        if isinstance(exclude_paths, str):
            raw_excludes = (exclude_paths,)
        elif exclude_paths is None:
            raw_excludes = ()
        else:
            raw_excludes = exclude_paths
        normalized_excludes: list[str] = []
        for raw_prefix in raw_excludes:
            prefix = str(raw_prefix).strip()
            if not prefix:
                continue
            normalized_excludes.append(prefix if prefix.startswith("/") else "/" + prefix)
        self._exclude_paths = tuple(normalized_excludes)
        self._max_body_bytes = max(0, int(max_body_bytes))
        self._title = title
        self.store = store or TrafficRecorderStore(
            origin_base_url=origin_base_url,
            path_prefix=path_prefix,
            max_entries=max_entries,
            max_body_bytes=max(1024, self._max_body_bytes),
        )
        self._flush_lock = threading.Lock()

    def _is_excluded(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self._exclude_paths)

    def _should_sample(self) -> bool:
        if self._sample_rate <= 0.0:
            return False
        if self._sample_rate >= 1.0:
            return True
        return random.random() < self._sample_rate

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "/")
        if self._is_excluded(path) or not self._should_sample():
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        raw_query = scope.get("query_string") or b""
        query_string = (
            bytes(raw_query).decode("latin-1")
            if isinstance(raw_query, (bytes, bytearray))
            else str(raw_query)
        )
        request_headers = _decode_headers(scope.get("headers"))

        captured_request = bytearray()
        request_remaining = self._max_body_bytes
        captured_response = bytearray()
        response_remaining = self._max_body_bytes
        response_headers: list[tuple[str, str]] = []
        status_code = 500
        response_started = False
        started_iso = datetime.now(UTC).isoformat()
        t0 = time.monotonic()

        async def receive_wrapper() -> Message:
            nonlocal request_remaining
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body") or b""
                if request_remaining > 0 and body:
                    take = body[:request_remaining]
                    captured_request.extend(take)
                    request_remaining -= len(take)
            return message

        async def send_wrapper(message: Message) -> None:
            nonlocal response_remaining, status_code, response_started
            message_type = message.get("type")
            if message_type == "http.response.start":
                status_code = int(message.get("status", 500))
                response_started = True
                response_headers.extend(_decode_headers(message.get("headers")))
            elif message_type == "http.response.body":
                body = message.get("body") or b""
                if response_remaining > 0 and body:
                    take = body[:response_remaining]
                    captured_response.extend(take)
                    response_remaining -= len(take)
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        finally:
            duration_ms = (time.monotonic() - t0) * 1000.0
            if response_started:
                await self._record_safely_async(
                    method=method,
                    path=path,
                    query_string=query_string,
                    request_headers=request_headers,
                    request_body=bytes(captured_request),
                    status_code=status_code,
                    response_headers=response_headers,
                    response_body=bytes(captured_response),
                    duration_ms=duration_ms,
                    started_datetime_iso=started_iso,
                )

    def _record_exchange(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        status_code: int,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        duration_ms: float,
        started_datetime_iso: str,
    ) -> bool:
        return self.store.record(
            method=method,
            path=path,
            query_string=query_string,
            request_headers=request_headers,
            request_body=request_body,
            status_code=status_code,
            response_headers=response_headers,
            response_body=response_body,
            duration_ms=duration_ms,
            started_datetime_iso=started_datetime_iso,
        )

    def _record_safely(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        status_code: int,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        duration_ms: float,
        started_datetime_iso: str,
    ) -> None:
        """同步兼容路径：录制与自动落盘异常全部吞掉，绝不破坏被测业务请求。"""
        with suppress(Exception):
            changed = self._record_exchange(
                method=method,
                path=path,
                query_string=query_string,
                request_headers=request_headers,
                request_body=request_body,
                status_code=status_code,
                response_headers=response_headers,
                response_body=response_body,
                duration_ms=duration_ms,
                started_datetime_iso=started_datetime_iso,
            )
            if changed and self._har_out is not None:
                self.flush_har()

    async def _record_safely_async(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        status_code: int,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        duration_ms: float,
        started_datetime_iso: str,
    ) -> None:
        """异步请求路径：通过线程承载原子落盘，避免 JSON 序列化与 fsync 阻塞事件循环。"""
        with suppress(Exception):
            changed = self._record_exchange(
                method=method,
                path=path,
                query_string=query_string,
                request_headers=request_headers,
                request_body=request_body,
                status_code=status_code,
                response_headers=response_headers,
                response_body=response_body,
                duration_ms=duration_ms,
                started_datetime_iso=started_datetime_iso,
            )
            if changed and self._har_out is not None:
                await asyncio.to_thread(self.flush_har)

    def export_har_dict(self, *, title: str | None = None) -> dict[str, Any]:
        """按当前存储导出标准 HAR 1.2 字典（已去重、已脱敏）。"""
        return build_har_document(
            self.store.list_exchanges(),
            title=title or self._title,
        )

    def flush_har(
        self,
        path: str | Path | None = None,
        *,
        title: str | None = None,
    ) -> Path | None:
        """原子写入 HAR 1.2 文件（POSIX 0o600 权限）；未配置输出路径时安全返回 None。"""
        target = Path(path) if path is not None else self._har_out
        if target is None:
            return None
        with self._flush_lock:
            # 快照导出与原子替换必须同处锁内，杜绝旧快照在并发下覆盖新快照
            har_doc = self.export_har_dict(title=title)
            return write_har_file_atomic(har_doc, target)
