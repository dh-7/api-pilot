"""R2-A6b 回归测试：MCP 源校验/边界脱敏、Recorder 上传脱敏与 Secret 覆盖脱敏。"""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from api_pilot.mcp_server.client import ApiPilotApiError, ApiPilotHttpClient
from api_pilot.mcp_server.config import (
    McpServerConfig,
    SecretToken,
    collect_process_secret_values,
    is_loopback_host,
)
from api_pilot.mcp_server.schemas import ImportOrDiffOpenApiInput
from api_pilot.mcp_server.tools import tool_import_or_diff_openapi
from api_pilot.recorder.uploader import (
    HarUploadError,
    push_har_to_apipilot,
    upload_har_as_mocks,
)

_API_TOKEN = "ap_live_r2_a6b_boundary_probe_secret_0123456789"
_CUSTOM_SECRET = "CUSTOM_R2A6B_BOUNDARY_SECRET_abcdef0123456789"


def test_p2_033_blank_spec_fields_normalized_to_none() -> None:
    """纯空白 spec_content/spec_url 归一为 None，避免与真实来源判定冲突。"""
    params = ImportOrDiffOpenApiInput(
        project_id=1,
        spec_content="   ",
        spec_url="https://example.com/openapi.json",
    )
    assert params.spec_content is None
    assert params.spec_url == "https://example.com/openapi.json"

    url_blank = ImportOrDiffOpenApiInput(
        project_id=1,
        spec_content="openapi: 3.0.3",
        spec_url="   ",
    )
    assert url_blank.spec_url is None
    assert url_blank.spec_content == "openapi: 3.0.3"

    with pytest.raises(ValidationError):
        ImportOrDiffOpenApiInput(
            project_id=1,
            spec_content="openapi: 3.0.3",
            spec_url="https://example.com/openapi.json",
        )
    with pytest.raises(ValidationError):
        ImportOrDiffOpenApiInput(project_id=1, spec_content="   ", spec_url="  ")


@pytest.mark.parametrize(
    ("mode", "expected_path"),
    [
        ("diff", "/api/v1/projects/7/openapi/diff-url"),
        ("import", "/api/v1/projects/7/openapi/import-url"),
    ],
)
async def test_p2_033_tools_route_blank_content_to_url_branch(
    mode: str,
    expected_path: str,
) -> None:
    """spec_content 纯空白时 diff/import 工具均必须走 *_url 分支。"""
    called_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        called_paths.append(request.url.path)
        if mode == "diff":
            return httpx.Response(200, json={"total_incoming": 0, "unchanged_count": 0})
        return httpx.Response(200, json={"total": 0, "created": 0})

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken(_API_TOKEN),
    )
    http_client = ApiPilotHttpClient(cfg, transport=httpx.MockTransport(_handler))
    try:
        params = ImportOrDiffOpenApiInput(
            project_id=7,
            mode=mode,
            spec_content="   ",
            spec_url="https://example.com/openapi.json",
        )
        result = await tool_import_or_diff_openapi(http_client, params)
    finally:
        await http_client.aclose()
    assert result.is_error is False
    assert called_paths == [expected_path]


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost.", True),
        ("LOCALHOST.", True),
        ("::ffff:127.0.0.1", True),
        ("[::ffff:127.0.0.1]", True),
        ("2002:7f00:1::", True),
        ("127.0.0.1.", True),
        ("::1", True),
        ("::ffff:10.0.0.1", False),
        ("10.0.0.1", False),
        ("evil.example.", False),
        ("", False),
    ],
)
def test_p1_19_is_loopback_host_handles_trailing_dot_and_mapped_ipv4(
    host: str,
    expected: bool,
) -> None:
    """回环主机判定需兼容尾点域名与 IPv4-mapped/6to4 内嵌回环地址。"""
    assert is_loopback_host(host) is expected


async def test_p2_040_mcp_client_redacts_before_truncating_error_body() -> None:
    """非 JSON 错误体跨 800 截断边界前必须先脱敏，零凭据前缀残留。"""

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/projects/1/endpoints":
            return httpx.Response(500, text="." * 790 + _API_TOKEN + " tail")
        if request.url.path == "/api/v1/projects/2/endpoints":
            return httpx.Response(500, text="." * 790 + _CUSTOM_SECRET + " tail")
        if request.url.path == "/api/v1/projects/3/endpoints":
            return httpx.Response(
                500,
                text="." * 790 + "ap_live_SECRETMARKER_0123456789" + " tail",
            )
        return httpx.Response(500, text="unexpected")

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken(_API_TOKEN),
        extra_redacted_values=(_CUSTOM_SECRET,),
    )
    http_client = ApiPilotHttpClient(cfg, transport=httpx.MockTransport(_handler))
    try:
        expected_leaks = {
            1: _API_TOKEN[:10],
            2: _CUSTOM_SECRET[:10],
            3: "ap_live_SECRETMARKER",
        }
        for project_id, leaked_prefix in expected_leaks.items():
            with pytest.raises(ApiPilotApiError) as exc_info:
                await http_client.list_endpoints(project_id)
            message = exc_info.value.message
            assert leaked_prefix not in message
            assert "SECRETMARKER" not in message
            assert _API_TOKEN not in message
            assert _CUSTOM_SECRET not in message
    finally:
        await http_client.aclose()


@pytest.mark.parametrize(
    "token",
    [
        "ap_live_recorder_boundary_token_abcdef123456",
        _CUSTOM_SECRET,
    ],
)
def test_p2_040_push_har_redacts_full_body_before_600_truncation(token: str) -> None:
    """HAR 上传错误响应跨 600 截断边界前必须先全量脱敏再截断。"""

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="." * 590 + token + " tail")

    with pytest.raises(HarUploadError) as exc_info:
        push_har_to_apipilot(
            b"{}",
            server_url="http://127.0.0.1:8000",
            project_id=5,
            api_token=token,
            transport=httpx.MockTransport(_handler),
        )
    message = str(exc_info.value)
    assert token[:10] not in message
    assert token not in message


@pytest.mark.parametrize(
    "token",
    [
        "ap_live_recorder_boundary_token_abcdef123456",
        _CUSTOM_SECRET,
    ],
)
def test_p2_040_upload_mocks_redacts_full_body_before_600_truncation(token: str) -> None:
    """Mock 桩上传错误响应跨 600 截断边界前必须先全量脱敏再截断。"""

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="." * 590 + token + " tail")

    with pytest.raises(HarUploadError) as exc_info:
        upload_har_as_mocks(
            "http://127.0.0.1:8000",
            5,
            b"{}",
            api_token=token,
            transport=httpx.MockTransport(_handler),
        )
    message = str(exc_info.value)
    assert token[:10] not in message
    assert token not in message


def test_p2_040_collect_process_secret_values_covers_dsn_and_admin_secrets() -> None:
    """敏感环境变量清单覆盖管理员密码、Helper Token 与 DSN 密码片段。"""
    pg_pass = "DbPass" + "w0rd!"
    redis_pass = "Redis" + "Secret99"
    llm_key = "sk" + "-env-llm-key-12345678"
    pg_scheme = "postgresql"
    redis_scheme = "redis"
    secrets = collect_process_secret_values(
        SecretToken("ap_live_collect_probe_token_1234"),
        environ={
            "INITIAL_ADMIN_PASSWORD": "AdminPass!2345",
            "HELPER_AUTH_TOKEN": "helper-token-abc-123",
            "DATABASE_URL": f"{pg_scheme}://apiuser:{pg_pass}@db.example:5432/apipilot",
            "REDIS_URL": f"{redis_scheme}://:{redis_pass}@redis.example:6379/0",
            "LLM_API_KEY": llm_key,
        },
    )
    assert "ap_live_collect_probe_token_1234" in secrets
    assert "AdminPass!2345" in secrets
    assert "helper-token-abc-123" in secrets
    assert pg_pass in secrets
    assert redis_pass in secrets
    assert llm_key in secrets


def test_p2_040_collect_process_secret_values_filters_short_and_placeholder() -> None:
    """DSN 凭据提取需过滤过短串与占位符，并支持裸用户名与 URL 编码密码。"""
    encoded_pass = "p%40" + "ssw0rd"
    pg_scheme = "postgresql"
    secrets = collect_process_secret_values(
        environ={
            "INITIAL_ADMIN_PASSWORD": "abc",
            "HELPER_AUTH_TOKEN": "{{helper_auth_token}}",
            "DATABASE_URL": f"{pg_scheme}://bareuser@db.example/apipilot",
            "REDIS_URL": "redis://:{{redis_password}}@redis.example:6379/0",
        },
    )
    assert "abc" not in secrets
    assert "{{helper_auth_token}}" not in secrets
    assert "bareuser" in secrets
    assert "{{redis_password}}" not in secrets
    assert f"{pg_scheme}://bareuser@db.example/apipilot" in secrets
    assert "redis://:{{redis_password}}@redis.example:6379/0" in secrets

    encoded = collect_process_secret_values(
        environ={"DATABASE_URL": f"{pg_scheme}://user:{encoded_pass}@db.example/app"},
    )
    assert encoded_pass in encoded
    assert "p@ssw0rd" in encoded
