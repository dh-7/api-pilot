"""`api-pilot mcp` CLI 子命令：启动薄层原生 MCP Server（stdio / 可选 Streamable HTTP）。"""

from __future__ import annotations

import argparse
import sys

from api_pilot.cli.common import EXIT_CONFIG_ERROR, EXIT_SUCCESS
from api_pilot.mcp_server.config import McpConfigError, build_mcp_config
from api_pilot.mcp_server.server import run_mcp_server


def register_mcp_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向顶层 CLI 解析器注册 `mcp` 子命令。"""
    mcp_p = sub.add_parser(
        "mcp",
        help="Start ApiPilot thin-wrapper MCP server (stdio default, optional streamable-http)",
    )
    mcp_p.add_argument(
        "--server",
        type=str,
        default=None,
        help="ApiPilot REST API base URL (or APIPILOT_SERVER_URL env)",
    )
    mcp_p.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="Project-scoped ap_live_ API token (prefer APIPILOT_API_TOKEN env)",
    )
    mcp_p.add_argument(
        "--project-id",
        type=int,
        default=None,
        help="Optional default project ID (or APIPILOT_PROJECT_ID env)",
    )
    mcp_p.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=None,
        help="MCP transport mode (default: stdio)",
    )
    mcp_p.add_argument(
        "--host",
        type=str,
        default=None,
        help="Bind host for streamable-http transport (default: 127.0.0.1)",
    )
    mcp_p.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port for streamable-http transport (default: 8090)",
    )
    mcp_p.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Default HTTP request timeout in seconds (1~300, default: 60)",
    )
    mcp_p.add_argument(
        "--allow-anonymous",
        action="store_true",
        help="Allow starting without API token (local AUTH_ENABLED=false dev only)",
    )
    mcp_p.add_argument(
        "--allow-remote-bind",
        action="store_true",
        help="Allow non-loopback bind host in streamable-http mode (must sit behind auth proxy)",
    )
    mcp_p.add_argument(
        "--allowed-origins",
        type=str,
        default=None,
        help="Comma-separated allowed Origin headers for streamable-http DNS rebinding protection",
    )
    mcp_p.add_argument(
        "--allowed-hosts",
        type=str,
        default=None,
        help=(
            "Comma-separated allowed Host headers for streamable-http "
            "(required when binding wildcard host 0.0.0.0/::)"
        ),
    )


def _cmd_mcp(args: argparse.Namespace) -> int:
    """校验配置并运行 MCP Server。"""
    try:
        config = build_mcp_config(
            server=getattr(args, "server", None),
            api_token=getattr(args, "api_token", None),
            project_id=getattr(args, "project_id", None),
            transport=getattr(args, "transport", None),
            host=getattr(args, "host", None),
            port=getattr(args, "port", None),
            timeout_seconds=getattr(args, "timeout", None),
            allow_anonymous=bool(getattr(args, "allow_anonymous", False)),
            allow_remote_bind=bool(getattr(args, "allow_remote_bind", False)),
            allowed_origins=getattr(args, "allowed_origins", None),
            allowed_hosts=getattr(args, "allowed_hosts", None),
        )
    except McpConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    try:
        run_mcp_server(config)
    except KeyboardInterrupt:
        return EXIT_SUCCESS
    except McpConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    return EXIT_SUCCESS
