"""ApiPilot 薄层原生 MCP Server 包（严格 Thin HTTP Wrapper，禁止直连数据库）。"""

from api_pilot.mcp_server.client import ApiPilotApiError, ApiPilotHttpClient
from api_pilot.mcp_server.config import (
    McpConfigError,
    McpServerConfig,
    SecretToken,
    build_mcp_config,
    validate_apipilot_server_url,
    validate_http_bind_host,
)
from api_pilot.mcp_server.server import (
    MCP_SERVER_NAME,
    build_transport_security_settings,
    configure_mcp_stderr_logging,
    create_mcp_server,
    run_mcp_server,
)

__all__ = [
    "MCP_SERVER_NAME",
    "ApiPilotApiError",
    "ApiPilotHttpClient",
    "McpConfigError",
    "McpServerConfig",
    "SecretToken",
    "build_mcp_config",
    "build_transport_security_settings",
    "configure_mcp_stderr_logging",
    "create_mcp_server",
    "run_mcp_server",
    "validate_apipilot_server_url",
    "validate_http_bind_host",
]
