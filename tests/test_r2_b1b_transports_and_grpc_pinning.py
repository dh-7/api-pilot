"""R2-B1b 回归测试：WS/SSE JSON 预算、SSE 非 2xx 超时与 gRPC IP Pinning。"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Iterator
from types import ModuleType, SimpleNamespace
from typing import Any

import httpx
import pytest

from api_pilot.engine import grpc_transport
from api_pilot.engine.case_helpers import _bound_ws_snapshot
from api_pilot.engine.http_transport import _bound_persisted_json, _send_sse_bounded_request
from api_pilot.specs import grpc_reflection


def _json_bytes(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def _large_event_json(seq: int) -> dict[str, Any]:
    return {"seq": seq, "blob": "x" * (20 * 1024)}


def test_p2_022_ws_snapshot_json_budget_and_small_frame_preservation() -> None:
    """50 帧 20 KiB JSON 受单帧 4 KiB 与总量 32 KiB 预算约束，小 JSON 原样保留。"""
    raw_messages = [
        {
            "index": idx,
            "type": "text",
            "data": json.dumps(_large_event_json(idx), ensure_ascii=False),
            "json": _large_event_json(idx),
            "offset_ms": idx,
        }
        for idx in range(50)
    ]
    snapshot = _bound_ws_snapshot(
        {
            "messages": raw_messages,
            "last_json": _large_event_json(49),
        },
        fallback_text="",
    )
    assert snapshot is not None
    assert len(snapshot["messages"]) == 50
    assert snapshot["truncated"] is True
    total_json_bytes = 0
    for msg in snapshot["messages"]:
        assert msg["json_truncated"] is True
        if msg["json"] is not None:
            total_json_bytes += _json_bytes(msg["json"])
            assert _json_bytes(msg["json"]) <= 4096
    assert total_json_bytes <= 32_768
    assert snapshot["last_json"] is not None
    assert _json_bytes(snapshot["last_json"]) <= 16_384

    small = _bound_ws_snapshot(
        {
            "messages": [
                {
                    "index": 0,
                    "type": "text",
                    "data": '{"seq": 1}',
                    "json": {"seq": 1},
                    "offset_ms": 0,
                }
            ],
            "last_json": {"seq": 1},
        },
        fallback_text="",
    )
    assert small is not None
    assert small["truncated"] is False
    assert small["messages"][0]["json"] == {"seq": 1}
    assert "json_truncated" not in small["messages"][0]
    assert small["last_json"] == {"seq": 1}


def test_p2_022_bound_persisted_json_custom_max_bytes() -> None:
    """_bound_persisted_json 支持自定义字节预算并保持默认 512 KiB 兼容。"""
    huge = {"blob": "z" * 20_000}
    bounded = _bound_persisted_json(huge, json.dumps(huge), max_bytes=1024)
    assert isinstance(bounded, dict) and bounded.get("_truncated") is True
    assert _json_bytes(bounded) <= 1024

    small = {"ok": True, "n": 1}
    assert _bound_persisted_json(small, '{"ok": true, "n": 1}') is small


class _ChunkStream(httpx.SyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    def __iter__(self) -> Iterator[bytes]:
        yield from self._chunks


def _sse_client(chunks: list[bytes], status_code: int = 200) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            status_code,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkStream(chunks),
        )

    return httpx.Client(transport=httpx.MockTransport(_handler))


def test_p2_022_sse_snapshot_json_budget_and_small_event_preservation() -> None:
    """50 条 20 KiB SSE 事件受单条 4 KiB 与总量 32 KiB JSON 预算约束，小事件保留。"""
    chunks: list[bytes] = []
    for idx in range(50):
        payload = json.dumps(_large_event_json(idx), ensure_ascii=False)
        chunks.append(
            f"event: message\nid: {idx}\ndata: {payload}\n\n".encode()
        )
    with _sse_client(chunks) as client:
        resp, runtime = _send_sse_bounded_request(
            client,
            {"method": "GET", "url": "http://127.0.0.1:8080/events", "timeout": 5.0},
            max_events=100,
            stream_timeout_ms=5000,
        )
    assert resp.status_code == 200
    snap = runtime["snapshot"]
    assert snap["event_count"] == 50
    assert snap["events_stored"] == 50
    assert snap["truncated"] is True
    total_json_bytes = 0
    for ev in snap["events"]:
        assert ev["json_truncated"] is True
        if ev["json"] is not None:
            total_json_bytes += _json_bytes(ev["json"])
            assert _json_bytes(ev["json"]) <= 4096
    assert total_json_bytes <= 32_768
    assert snap["last_event_json"] is not None
    assert _json_bytes(snap["last_event_json"]) <= 16_384

    small_chunks = [
        b'event: message\ndata: {"seq": 1}\n\n',
        b'event: message\ndata: {"seq": 2}\n\n',
    ]
    with _sse_client(small_chunks) as client:
        _resp, small_runtime = _send_sse_bounded_request(
            client,
            {"method": "GET", "url": "http://127.0.0.1:8080/events", "timeout": 5.0},
            max_events=100,
            stream_timeout_ms=5000,
        )
    small_snap = small_runtime["snapshot"]
    assert small_snap["truncated"] is False
    assert small_snap["events"][0]["json"] == {"seq": 1}
    assert "json_truncated" not in small_snap["events"][0]
    assert small_snap["last_event_json"] == {"seq": 2}


class _SlowErrorStream(httpx.SyncByteStream):
    def __init__(self, total_chunks: int, delay_s: float) -> None:
        self.total_chunks = total_chunks
        self.delay_s = delay_s
        self.yielded = 0

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self.total_chunks):
            time.sleep(self.delay_s)
            self.yielded += 1
            yield b"x" * 1024


def test_p2_023_sse_error_status_slow_drip_respects_deadline() -> None:
    """SSE 非 2xx 响应慢速滴流读取受整体 deadline 约束，不会突破 stream_timeout_ms。"""
    stream = _SlowErrorStream(total_chunks=30, delay_s=0.1)

    def _handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            500,
            headers={"content-type": "text/event-stream"},
            stream=stream,
        )

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    started = time.monotonic()
    try:
        resp, runtime = _send_sse_bounded_request(
            client,
            {"method": "GET", "url": "http://127.0.0.1:8080/events", "timeout": 5.0},
            stream_timeout_ms=150,
        )
    finally:
        client.close()
    elapsed = time.monotonic() - started
    assert resp.status_code == 500
    assert elapsed < 1.5
    assert stream.yielded < 30
    snap = runtime["snapshot"]
    assert snap["truncated"] is True
    assert snap["truncated_reason"] == "timeout"
    assert snap["bytes_read"] < 30 * 1024


class _FakeCall:
    def code(self) -> object:
        return SimpleNamespace(name="OK", value=(0, "OK"))


class _FakeUnaryRpc:
    def __init__(self, response: bytes) -> None:
        self._response = response

    def with_call(
        self,
        payload: bytes,
        timeout: float | None = None,
        metadata: list[tuple[str, Any]] | None = None,
    ) -> tuple[bytes, _FakeCall]:
        _ = (payload, timeout, metadata)
        return self._response, _FakeCall()

    def __call__(
        self,
        payload: bytes,
        timeout: float | None = None,
        metadata: list[tuple[str, Any]] | None = None,
    ) -> bytes:
        _ = (payload, timeout, metadata)
        return self._response


class _FakeChannel:
    def __init__(
        self,
        target: str,
        options: list[tuple[str, Any]] | None,
        *,
        secure: bool,
    ) -> None:
        self.target = target
        self.options = options
        self.secure = secure
        self.closed = False

    def unary_unary(self, method: str, **kwargs: Any) -> _FakeUnaryRpc:
        _ = (method, kwargs)
        return _FakeUnaryRpc(b'{"ok": true}')

    def close(self) -> None:
        self.closed = True


class _FakeGrpcModule(ModuleType):
    def __init__(self) -> None:
        super().__init__("grpc", "fake grpc module")
        self.channels: list[_FakeChannel] = []

    def ssl_channel_credentials(self) -> object:
        return object()

    def secure_channel(
        self,
        target: str,
        credentials: object,
        options: list[tuple[str, Any]] | None = None,
    ) -> _FakeChannel:
        _ = credentials
        channel = _FakeChannel(target, options, secure=True)
        self.channels.append(channel)
        return channel

    def insecure_channel(
        self,
        target: str,
        options: list[tuple[str, Any]] | None = None,
    ) -> _FakeChannel:
        channel = _FakeChannel(target, options, secure=False)
        self.channels.append(channel)
        return channel


def test_p2_139_grpc_transport_pins_ip_and_blocks_tls_verify_disable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """gRPC Unary 固定 IP 建连、禁代理、保留 authority/SNI 并拒绝关闭 TLS 校验。"""
    resolve_calls: list[tuple[str, int]] = []

    def _fake_resolve(
        host: str,
        port: int,
        **kwargs: Any,
    ) -> tuple[str, ...]:
        _ = kwargs
        resolve_calls.append((host, port))
        if host.startswith("v6."):
            return ("2001:db8::10",)
        return ("203.0.113.10",)

    fake_grpc = _FakeGrpcModule()
    monkeypatch.setitem(sys.modules, "grpc", fake_grpc)
    monkeypatch.setattr(grpc_transport, "resolve_and_pin_host_ips", _fake_resolve)
    monkeypatch.setattr(grpc_transport, "is_grpc_extra_installed", lambda: True)

    result = grpc_transport.execute_grpc_unary_call(
        "grpcs://greeter.example.com:443",
        "/demo.v1.Greeter/SayHello",
        {"name": "pilot"},
    )
    assert result["ok"] is True
    assert resolve_calls[0] == ("greeter.example.com", 443)
    channel = fake_grpc.channels[0]
    assert channel.target == "ipv4:203.0.113.10:443"
    assert channel.secure is True
    assert channel.closed is True
    options = dict(channel.options or [])
    assert options["grpc.enable_http_proxy"] == 0
    assert options["grpc.default_authority"] == "greeter.example.com:443"
    assert options["grpc.ssl_target_name_override"] == "greeter.example.com"

    insecure_result = grpc_transport.execute_grpc_unary_call(
        "grpc://plain.example.com:50051",
        "/demo.v1.Greeter/SayHello",
        {"name": "pilot"},
        verify_tls=False,
    )
    assert insecure_result["ok"] is True
    insecure_channel = fake_grpc.channels[1]
    assert insecure_channel.target == "ipv4:203.0.113.10:50051"
    assert insecure_channel.secure is False
    insecure_options = dict(insecure_channel.options or [])
    assert insecure_options["grpc.enable_http_proxy"] == 0
    assert insecure_options["grpc.default_authority"] == "plain.example.com:50051"
    assert "grpc.ssl_target_name_override" not in insecure_options

    v6_result = grpc_transport.execute_grpc_unary_call(
        "grpc://v6.example.com:50051",
        "/demo.v1.Greeter/SayHello",
        {"name": "pilot"},
    )
    assert v6_result["ok"] is True
    assert fake_grpc.channels[2].target == "ipv6:[2001:db8::10]:50051"

    with pytest.raises(
        grpc_transport.GrpcTransportError,
        match="verify_tls=False is not supported",
    ):
        grpc_transport.execute_grpc_unary_call(
            "grpcs://greeter.example.com:443",
            "/demo.v1.Greeter/SayHello",
            {"name": "pilot"},
            verify_tls=False,
        )
    with pytest.raises(
        grpc_transport.GrpcTransportError,
        match="verify_tls=False is not supported",
    ):
        grpc_transport.execute_grpc_unary_call(
            "greeter.example.com:443",
            "/demo.v1.Greeter/SayHello",
            {"name": "pilot"},
            verify_tls=False,
            use_tls=True,
        )
    assert len(fake_grpc.channels) == 3


class _FakeFileDescriptorSet:
    def __init__(self) -> None:
        self.file: list[object] = []


class _FakeDescriptorPb2:
    @staticmethod
    def FileDescriptorSet() -> _FakeFileDescriptorSet:
        return _FakeFileDescriptorSet()


class _FakeReflectionStub:
    def __init__(self, channel: Any) -> None:
        self.channel = channel

    def ServerReflectionInfo(
        self,
        requests: Any,
        timeout: float | None = None,
    ) -> Any:
        _ = timeout
        for _req in requests:
            yield SimpleNamespace(list_services_response=SimpleNamespace(service=[]))


def test_p2_139_grpc_reflection_pins_ip_and_passes_proxy_and_sni_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """gRPC 反射同样以固定 IP 建连，注入禁代理、authority 与 TLS SNI 覆盖项。"""
    resolve_calls: list[tuple[str, int]] = []

    def _fake_resolve(
        host: str,
        port: int,
        **kwargs: Any,
    ) -> tuple[str, ...]:
        _ = kwargs
        resolve_calls.append((host, port))
        return ("203.0.113.30",)

    fake_grpc = _FakeGrpcModule()
    fake_json_format = SimpleNamespace(
        MessageToDict=lambda *_args, **_kwargs: {"file": []}
    )
    runtime = (
        fake_grpc,
        _FakeDescriptorPb2,
        fake_json_format,
        SimpleNamespace(ServerReflectionRequest=SimpleNamespace),
        SimpleNamespace(ServerReflectionStub=_FakeReflectionStub),
    )
    monkeypatch.setattr(grpc_reflection, "resolve_and_pin_host_ips", _fake_resolve)
    monkeypatch.setattr(grpc_reflection, "is_grpc_extra_installed", lambda: True)
    monkeypatch.setattr(
        grpc_reflection,
        "_load_reflection_runtime",
        lambda: runtime,
    )

    endpoints = grpc_reflection.fetch_grpc_reflection_descriptors(
        "grpcs://reflect.example.com:443"
    )
    assert endpoints == []
    assert resolve_calls == [("reflect.example.com", 443)]
    assert len(fake_grpc.channels) == 1
    channel = fake_grpc.channels[0]
    assert channel.target == "ipv4:203.0.113.30:443"
    assert channel.secure is True
    assert channel.closed is True
    options = dict(channel.options or [])
    assert options["grpc.enable_http_proxy"] == 0
    assert options["grpc.default_authority"] == "reflect.example.com:443"
    assert options["grpc.ssl_target_name_override"] == "reflect.example.com"
