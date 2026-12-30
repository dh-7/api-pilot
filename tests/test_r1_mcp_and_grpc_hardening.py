"""R1-WP08a 回归测试：MCP 远程 Host 白名单/fail-closed Origin 与深层 JSON 防护。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport
from pydantic import ValidationError
from test_mcp_server import assert_mcp_directory_boundaries

from api_pilot.cli import build_parser
from api_pilot.mcp_server import (
    McpConfigError,
    McpServerConfig,
    build_mcp_config,
    build_transport_security_settings,
    create_mcp_server,
    validate_http_bind_host,
)
from api_pilot.mcp_server.config import is_wildcard_bind_host
from api_pilot.mcp_server.schemas import ImportRecordedHarInput
from api_pilot.specs.grpc_reflection import (
    GrpcDescriptorParseError,
    parse_grpc_descriptor_json,
)


def test_mcp_config_wildcard_bind_requires_allowed_hosts() -> None:
    """通配监听必须显式声明 Host 白名单，且拒绝纯通配符与空白/控制字符。"""
    assert validate_http_bind_host("0.0.0.0", allow_remote_bind=True) == "0.0.0.0"
    assert is_wildcard_bind_host("0.0.0.0") is True
    assert is_wildcard_bind_host("::") is True
    assert is_wildcard_bind_host("[::]") is True
    assert is_wildcard_bind_host("*") is True

    with pytest.raises(McpConfigError, match="allowed-hosts"):
        build_mcp_config(
            server="http://127.0.0.1:8000",
            allow_anonymous=True,
            transport="streamable-http",
            host="0.0.0.0",
            allow_remote_bind=True,
            environ={},
        )

    cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        allow_anonymous=True,
        transport="streamable-http",
        host="0.0.0.0",
        allow_remote_bind=True,
        allowed_hosts="192.168.1.10:8090, mcp.internal.test",
        environ={},
    )
    assert cfg.allowed_hosts == ("192.168.1.10:8090", "mcp.internal.test")

    env_cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        allow_anonymous=True,
        transport="streamable-http",
        host="::",
        allow_remote_bind=True,
        environ={"APIPILOT_MCP_ALLOWED_HOSTS": " 10.0.0.8:8090, mcp.internal.test "},
    )
    assert env_cfg.allowed_hosts == ("10.0.0.8:8090", "mcp.internal.test")

    for bad_hosts in ("*", "evil.test\nx"):
        with pytest.raises(McpConfigError):
            build_mcp_config(
                server="http://127.0.0.1:8000",
                allow_anonymous=True,
                transport="streamable-http",
                host="0.0.0.0",
                allow_remote_bind=True,
                allowed_hosts=bad_hosts,
                environ={},
            )

    with pytest.raises(McpConfigError):
        build_transport_security_settings(
            McpServerConfig(
                server_url="http://127.0.0.1:8000",
                transport="streamable-http",
                host="0.0.0.0",
                port=8095,
                allow_remote_bind=True,
            )
        )

    loopback_sec = build_transport_security_settings(
        McpServerConfig(
            server_url="http://127.0.0.1:8000",
            transport="streamable-http",
            host="127.0.0.1",
            port=8091,
        )
    )
    assert loopback_sec.validate_origin is True
    assert "127.0.0.1:8091" in loopback_sec.allowed_hosts
    assert "http://127.0.0.1:8091" in loopback_sec.allowed_origins


def _wildcard_http_config(*, allowed_origins: tuple[str, ...] = ()) -> McpServerConfig:
    return McpServerConfig(
        server_url="http://127.0.0.1:8000",
        transport="streamable-http",
        host="0.0.0.0",
        port=8095,
        allow_remote_bind=True,
        allowed_hosts=("192.168.1.10:8095", "mcp.internal.test"),
        allowed_origins=allowed_origins,
    )


def _initialize_payload() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1.0"},
        },
    }


async def _post_mcp(
    client: httpx.AsyncClient,
    *,
    host: str,
    origin: str | None = None,
) -> httpx.Response:
    headers = {
        "Host": host,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if origin is not None:
        headers["Origin"] = origin
    return await client.post("/mcp", headers=headers, json=_initialize_payload())


async def test_mcp_wildcard_bind_asgi_fail_closed_host_and_origin() -> None:
    """真实 ASGI 验证通配绑定下 Host 白名单与 fail-closed Origin 拦截。"""
    cfg_no_origin = _wildcard_http_config()
    sec_no_origin = build_transport_security_settings(cfg_no_origin)
    assert sec_no_origin.validate_origin is True
    assert sec_no_origin.allowed_origins == []
    assert all(
        not entry.startswith(("0.0.0.0", "::"))
        for entry in sec_no_origin.allowed_hosts
    )

    server, http_client = create_mcp_server(cfg_no_origin)
    try:
        http_app = server.streamable_http_app(
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=sec_no_origin,
            host=cfg_no_origin.host,
        )
        async with http_app.router.lifespan_context(http_app):
            async with httpx.AsyncClient(
                transport=ASGITransport(app=http_app),
                base_url="http://192.168.1.10:8095",
            ) as client:
                ok_resp = await _post_mcp(client, host="192.168.1.10:8095")
                assert ok_resp.status_code == 200
                ok_body = ok_resp.json()
                assert ok_body["result"]["serverInfo"]["name"] == "apipilot_mcp"

                second_host_resp = await _post_mcp(client, host="mcp.internal.test")
                assert second_host_resp.status_code == 200

                evil_origin_resp = await _post_mcp(
                    client,
                    host="192.168.1.10:8095",
                    origin="https://evil.attacker.com",
                )
                assert evil_origin_resp.status_code in {403, 421}

                evil_host_resp = await _post_mcp(client, host="evil.attacker.com")
                assert evil_host_resp.status_code in {403, 421}
    finally:
        await http_client.aclose()

    cfg_with_origin = _wildcard_http_config(
        allowed_origins=("https://console.internal.test",)
    )
    sec_with_origin = build_transport_security_settings(cfg_with_origin)
    assert sec_with_origin.validate_origin is True

    server_origin, http_client_origin = create_mcp_server(cfg_with_origin)
    try:
        http_app_origin = server_origin.streamable_http_app(
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=sec_with_origin,
            host=cfg_with_origin.host,
        )
        async with http_app_origin.router.lifespan_context(http_app_origin):
            async with httpx.AsyncClient(
                transport=ASGITransport(app=http_app_origin),
                base_url="http://192.168.1.10:8095",
            ) as client:
                legal_origin_resp = await _post_mcp(
                    client,
                    host="192.168.1.10:8095",
                    origin="https://console.internal.test",
                )
                assert legal_origin_resp.status_code == 200

                denied_origin_resp = await _post_mcp(
                    client,
                    host="192.168.1.10:8095",
                    origin="https://evil.attacker.com",
                )
                assert denied_origin_resp.status_code in {403, 421}
    finally:
        await http_client_origin.aclose()


def test_mcp_cli_registers_allowed_hosts_option(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI `mcp` 子命令支持 --allowed-hosts 参数解析与 --help 展示。"""
    parser = build_parser()
    args = parser.parse_args(
        ["mcp", "--allowed-hosts", "192.168.1.10:8090,mcp.internal.test"]
    )
    assert args.allowed_hosts == "192.168.1.10:8090,mcp.internal.test"

    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["mcp", "--help"])
    assert exc_info.value.code == 0
    assert "--allowed-hosts" in capsys.readouterr().out


def test_mcp_har_input_rejects_deep_json_with_validation_error() -> None:
    """MCP HAR 内联 JSON 深层嵌套必须转为 Pydantic ValidationError。"""
    deep_json = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(ValidationError):
        ImportRecordedHarInput.model_validate({"har_json": deep_json})

    valid_har = json.dumps({"log": {"version": "1.2", "entries": []}})
    parsed = ImportRecordedHarInput.model_validate({"har_json": valid_har})
    assert parsed.har_json == valid_har


def test_grpc_descriptor_deep_json_schema_and_nested_type_limits() -> None:
    """gRPC 描述符 JSON、Schema 字符串与 nestedType 递归深度均受安全上限约束。"""
    deep_json = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(GrpcDescriptorParseError):
        parse_grpc_descriptor_json(deep_json)

    deep_schema_descriptor = {
        "services": [
            {
                "name": "DeepSchemaService",
                "methods": [
                    {
                        "name": "Echo",
                        "input_schema": deep_json,
                        "output_schema": {"type": "object"},
                    }
                ],
            }
        ]
    }
    with pytest.raises(GrpcDescriptorParseError, match="嵌套深度"):
        parse_grpc_descriptor_json(deep_schema_descriptor)

    nested_message: dict[str, Any] = {"name": "Level39"}
    for depth in range(39, -1, -1):
        nested_message = {
            "name": f"Level{depth}",
            "nestedType": [nested_message],
        }
    nested_descriptor = {
        "file": [
            {
                "name": "deep.proto",
                "package": "demo.v1",
                "messageType": [nested_message],
                "service": [
                    {
                        "name": "DeepService",
                        "method": [
                            {
                                "name": "Echo",
                                "inputType": ".demo.v1.Level0",
                                "outputType": ".demo.v1.Level0",
                            }
                        ],
                    }
                ],
            }
        ]
    }
    with pytest.raises(GrpcDescriptorParseError, match="nestedType"):
        parse_grpc_descriptor_json(nested_descriptor)


def test_mcp_server_package_boundary_no_forbidden_imports() -> None:
    """静态架构守卫：mcp_server 包严禁导入 DB/ORM/SQLAlchemy/Service 层。"""
    mcp_dir = Path(__file__).resolve().parents[1] / "src" / "api_pilot" / "mcp_server"
    assert_mcp_directory_boundaries(mcp_dir)
