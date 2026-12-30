"""R0-WP06 回归：MCP/录制代理/上传器/sync-context 建连期 SSRF IP Pinning 与零 Token 泄露。"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpcore
import httpx
import pytest
from httpx import ASGITransport

from api_pilot.cli.context_cmd import sync_context_to_server
from api_pilot.mcp_server import (
    ApiPilotApiError,
    ApiPilotHttpClient,
    McpServerConfig,
    SecretToken,
)
from api_pilot.recorder import (
    HarUploadError,
    TrafficRecorderStore,
    create_recorder_proxy_app,
    push_har_to_apipilot,
    upload_har_as_mocks,
)

_SECRET_TOKEN = "ap_live_r0_wp06_super_secret_token_1234567890"
_MINIMAL_HAR_BYTES = b'{"log":{"version":"1.2","entries":[]}}'
_METADATA_HOST = "rebind-meta.example.test"
_PRIVATE_HOST = "rebind-private.example.test"


def _patch_dns(monkeypatch: pytest.MonkeyPatch, mapping: dict[str, str]) -> None:
    """将测试域名解析到固定 IP，未知主机一律 fail-closed（零真实 DNS 查询）。"""

    def _fake_getaddrinfo(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        key = str(host).strip().lower().rstrip(".")
        ip = mapping.get(key)
        if ip is None:
            raise socket.gaierror(f"unexpected DNS lookup in offline test: {host!r}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


def _install_connect_spy(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    """拦截底层 httpcore 建连：记录入参并直接报错，确保零真实建连/发包。"""
    calls: list[tuple[str, int]] = []

    async def _async_connect_tcp(
        self: Any,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        calls.append((host, port))
        raise httpcore.ConnectError("offline test blocks real connection")

    def _sync_connect_tcp(
        self: Any,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        calls.append((host, port))
        raise httpcore.ConnectError("offline test blocks real connection")

    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", _async_connect_tcp)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", _sync_connect_tcp)
    return calls


def _minimal_scan_result() -> dict[str, Any]:
    return {
        "project_context": {"business_rules": ["规则：订单必须已支付"]},
        "endpoint_contexts": {},
    }


async def test_default_mode_blocks_cloud_metadata_for_all_outbound_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """默认模式下 4 处出站客户端均在建连期拦截解析至云元数据的域名且零建连/零 Token 泄露。"""
    _patch_dns(monkeypatch, {_METADATA_HOST: "169.254.169.254"})
    connect_calls = _install_connect_spy(monkeypatch)
    server_url = f"http://{_METADATA_HOST}"

    # 1) MCP ApiPilotHttpClient（默认 allow_private_server=True，元数据仍永久封禁）
    cfg = McpServerConfig(
        server_url=server_url,
        api_token=SecretToken(_SECRET_TOKEN),
        allow_private_server=True,
    )
    api_client = ApiPilotHttpClient(cfg)
    try:
        with pytest.raises(ApiPilotApiError) as exc_info:
            await api_client.list_environments(1)
    finally:
        await api_client.aclose()
    assert exc_info.value.error_code == "SSRF_BLOCKED"
    assert "请求目标被安全策略拦截" in exc_info.value.message
    assert _SECRET_TOKEN not in str(exc_info.value)
    assert _SECRET_TOKEN not in json.dumps(exc_info.value.to_payload(), ensure_ascii=False)
    assert connect_calls == []

    # 2) 录制反向代理（默认 allow_private_networks=True，元数据仍永久封禁）
    store = TrafficRecorderStore(origin_base_url=server_url)
    reverse_app = create_recorder_proxy_app(
        server_url,
        store,
        mode="reverse",
        listen_host="127.0.0.1",
        listen_port=8888,
    )
    async with reverse_app.router.lifespan_context(reverse_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=reverse_app),
            base_url="http://127.0.0.1:8888",
        ) as proxy_client:
            resp = await proxy_client.get(
                "/latest/meta-data/",
                headers={"Authorization": f"Bearer {_SECRET_TOKEN}"},
            )
    assert resp.status_code == 403
    assert "SSRF" in resp.json()["detail"]
    assert _SECRET_TOKEN not in resp.text
    assert connect_calls == []

    # 3) 录制上传器 push_har_to_apipilot / upload_har_as_mocks（默认 allow_private_networks=True）
    with pytest.raises(HarUploadError) as push_exc:
        push_har_to_apipilot(
            _MINIMAL_HAR_BYTES,
            server_url=server_url,
            project_id=1,
            api_token=_SECRET_TOKEN,
        )
    assert "SSRF" in str(push_exc.value)
    assert _SECRET_TOKEN not in str(push_exc.value)
    assert connect_calls == []

    with pytest.raises(HarUploadError) as mock_exc:
        upload_har_as_mocks(
            server_url,
            1,
            _MINIMAL_HAR_BYTES,
            api_token=_SECRET_TOKEN,
        )
    assert "SSRF" in str(mock_exc.value)
    assert _SECRET_TOKEN not in str(mock_exc.value)
    assert connect_calls == []

    # 4) sync-context CLI 同步（默认 allow_private_networks=True）
    with pytest.raises(RuntimeError) as sync_exc:
        sync_context_to_server(
            _minimal_scan_result(),
            server=server_url,
            project_id=1,
            api_token=_SECRET_TOKEN,
        )
    assert "SSRF" in str(sync_exc.value)
    assert _SECRET_TOKEN not in str(sync_exc.value)
    assert connect_calls == []


async def test_strict_mode_blocks_private_ip_rebinding_for_client_uploader_and_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """严格模式下域名解析至私网 IP 时，MCP 客户端、上传器与 sync-context 均在建连前拦截。"""
    _patch_dns(monkeypatch, {_PRIVATE_HOST: "10.0.0.1"})
    connect_calls = _install_connect_spy(monkeypatch)
    server_url = f"http://{_PRIVATE_HOST}"

    cfg = McpServerConfig(
        server_url=server_url,
        api_token=SecretToken(_SECRET_TOKEN),
        allow_private_server=False,
    )
    api_client = ApiPilotHttpClient(cfg)
    try:
        with pytest.raises(ApiPilotApiError) as client_exc:
            await api_client.list_environments(1)
    finally:
        await api_client.aclose()
    assert client_exc.value.error_code == "SSRF_BLOCKED"
    assert _SECRET_TOKEN not in str(client_exc.value)
    assert connect_calls == []

    with pytest.raises(HarUploadError) as upload_exc:
        push_har_to_apipilot(
            _MINIMAL_HAR_BYTES,
            server_url=server_url,
            project_id=1,
            api_token=_SECRET_TOKEN,
            allow_private_networks=False,
        )
    assert _SECRET_TOKEN not in str(upload_exc.value)
    assert connect_calls == []

    with pytest.raises(RuntimeError) as sync_exc:
        sync_context_to_server(
            _minimal_scan_result(),
            server=server_url,
            project_id=1,
            api_token=_SECRET_TOKEN,
            allow_private_networks=False,
        )
    assert _SECRET_TOKEN not in str(sync_exc.value)
    assert connect_calls == []


async def test_forward_proxy_dns_rebinding_blocked_and_public_ip_pinned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """正向代理白名单域名解析至私网 IP 返回 403 且零建连；公网 IP 则按固定 IP 建连。"""
    connect_calls = _install_connect_spy(monkeypatch)
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8888")
    proxy_app = create_recorder_proxy_app(
        None,
        store,
        mode="forward",
        allow_hosts=("allowed.example.test:8080",),
        listen_host="127.0.0.1",
        listen_port=8888,
    )

    _patch_dns(monkeypatch, {"allowed.example.test": "10.0.0.1"})
    async with proxy_app.router.lifespan_context(proxy_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy_app),
            timeout=5.0,
        ) as client:
            rebound = await client.get("http://allowed.example.test:8080/api/ping")
    assert rebound.status_code == 403
    assert "SSRF" in rebound.json()["detail"]
    assert connect_calls == []

    _patch_dns(monkeypatch, {"allowed.example.test": "93.184.216.34"})
    async with proxy_app.router.lifespan_context(proxy_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy_app),
            timeout=5.0,
        ) as client:
            pinned = await client.get("http://allowed.example.test:8080/api/ping")
    assert pinned.status_code == 502
    assert connect_calls == [("93.184.216.34", 8080)]


async def test_forward_proxy_without_injected_transport_reaches_loopback_server() -> None:
    """正向代理未注入 upstream_transport 时经 SSRF 安全后端仍可录制本地回环明文 HTTP。"""

    class _PingHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PingHandler)
    port = int(server.server_address[1])
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8888")
        proxy_app = create_recorder_proxy_app(
            None,
            store,
            mode="forward",
            listen_host="127.0.0.1",
            listen_port=0,
        )
        async with proxy_app.router.lifespan_context(proxy_app):
            async with httpx.AsyncClient(
                transport=ASGITransport(app=proxy_app),
                timeout=5.0,
            ) as client:
                response = await client.get(f"http://127.0.0.1:{port}/ping")
        assert response.status_code == 200
        assert response.json() == {"ok": True, "path": "/ping"}
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5.0)

    stats = store.stats()
    assert stats.unique_count == 1
    exchanges = store.list_exchanges()
    assert len(exchanges) == 1
    assert exchanges[0].method == "GET"
    assert exchanges[0].raw_path == "/ping"
