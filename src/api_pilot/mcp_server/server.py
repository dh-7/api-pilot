"""ApiPilot 原生 MCPServer 组装、stderr 日志隔离与双传输启动器。"""

from __future__ import annotations

import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, ToolAnnotations

from api_pilot.mcp_server.client import ApiPilotHttpClient
from api_pilot.mcp_server.config import (
    McpConfigError,
    McpServerConfig,
    is_loopback_host,
    is_wildcard_bind_host,
)
from api_pilot.mcp_server.schemas import (
    DebugCaseInput,
    DiagnoseCaseResultInput,
    GetRunSummaryInput,
    ImportOrDiffOpenApiInput,
    ImportRecordedHarInput,
    ListProjectEndpointsInput,
    ListProjectResourcesInput,
    ProposeAndVerifyRepairInput,
    RunSuiteInput,
    SyncDomainContextInput,
)
from api_pilot.mcp_server.tools import (
    tool_debug_case,
    tool_diagnose_case_result,
    tool_get_run_summary,
    tool_import_or_diff_openapi,
    tool_import_recorded_har,
    tool_list_project_endpoints,
    tool_list_project_resources,
    tool_propose_and_verify_repair,
    tool_run_suite,
    tool_sync_domain_context,
)

MCP_SERVER_NAME = "apipilot_mcp"

_SERVER_INSTRUCTIONS = (
    "ApiPilot MCP Server（Thin HTTP Wrapper）提供只读资产发现、OpenAPI 变更影响预览、"
    "HAR 录制流量导入、领域业务上下文同步、单用例/草稿隔离试跑、测试集执行汇总、"
    "7 类 AI 根因诊断与受控沙箱补丁预览。"
    "安全边界：严禁自动应用修复补丁；遇 real_bug 归因请修复被测业务代码而非放宽断言。"
)


def configure_mcp_stderr_logging(level: str = "WARNING") -> None:
    """强制将所有日志定向到 stderr，杜绝 stdio 模式下污染 JSON-RPC stdout 流。"""
    numeric_level = getattr(logging, level.upper(), logging.WARNING)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    root_logger = logging.getLogger()
    root_logger.handlers = [handler]
    root_logger.setLevel(numeric_level)
    for noisy in ("httpx", "httpcore", "uvicorn", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def build_transport_security_settings(config: McpServerConfig) -> TransportSecuritySettings:
    """为可选 Streamable HTTP 传输构建 DNS Rebinding 与 fail-closed Origin 防护配置。"""
    host = config.host
    port = config.port
    allowed_origins: list[str] = list(config.allowed_origins)
    extra_allowed_hosts = list(config.allowed_hosts)

    if is_loopback_host(host):
        allowed_hosts = [
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
            "127.0.0.1",
            "localhost",
            "[::1]",
            *extra_allowed_hosts,
        ]
        if not allowed_origins:
            allowed_origins = [
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
                f"http://[::1]:{port}",
            ]
    elif is_wildcard_bind_host(host):
        if not extra_allowed_hosts:
            raise McpConfigError(
                "使用通配监听地址（0.0.0.0 / ::）启动 Streamable HTTP 时，必须通过 "
                "--allowed-hosts 或 APIPILOT_MCP_ALLOWED_HOSTS 显式声明允许访问的 Host 白名单"
            )
        allowed_hosts = extra_allowed_hosts
    else:
        allowed_hosts = [f"{host}:{port}", host, *extra_allowed_hosts]

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(allowed_hosts)),
        allowed_origins=allowed_origins,
        validate_host=True,
        validate_origin=True,
    )


def create_mcp_server(
    config: McpServerConfig,
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[MCPServer[ApiPilotHttpClient], ApiPilotHttpClient]:
    """创建注册好 10 个核心工具的 ApiPilot MCPServer 与共享 Thin HTTP Client。"""
    client = ApiPilotHttpClient(config, transport=http_transport)

    @asynccontextmanager
    async def _lifespan(
        _server: MCPServer[ApiPilotHttpClient],
    ) -> AsyncIterator[ApiPilotHttpClient]:
        try:
            yield client
        finally:
            await client.aclose()

    server: MCPServer[ApiPilotHttpClient] = MCPServer(
        name=MCP_SERVER_NAME,
        title="ApiPilot MCP Server",
        description=(
            "AI-assisted API testing, isolated debugging, diagnosis & controlled repair MCP"
        ),
        instructions=_SERVER_INSTRUCTIONS,
        log_level="WARNING",
        lifespan=_lifespan,
    )

    @server.tool(
        name="list_project_resources",
        title="列出项目环境与测试集",
        annotations=ToolAnnotations(
            title="列出项目环境与测试集",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    async def list_project_resources(params: ListProjectResourcesInput) -> CallToolResult:
        """查询项目内可用测试环境（脱敏摘要，零密钥值）与测试集，用于发现 env_id/suite_id。"""
        return await tool_list_project_resources(client, params)

    @server.tool(
        name="list_project_endpoints",
        title="检索项目接口资产",
        annotations=ToolAnnotations(
            title="检索项目接口资产",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    async def list_project_endpoints(params: ListProjectEndpointsInput) -> CallToolResult:
        """分页检索项目内已导入的 OpenAPI 接口资产，支持按 method/tag/keyword 过滤。"""
        return await tool_list_project_endpoints(client, params)

    @server.tool(
        name="import_or_diff_openapi",
        title="OpenAPI 契约 Diff 预览或增量导入",
        annotations=ToolAnnotations(
            title="OpenAPI 契约 Diff 预览或增量导入",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )
    async def import_or_diff_openapi(params: ImportOrDiffOpenApiInput) -> CallToolResult:
        """预览 OpenAPI 字段级变更及受影响用例（默认 diff）或增量导入接口契约（绝不硬删除）。"""
        return await tool_import_or_diff_openapi(client, params)

    @server.tool(
        name="import_recorded_har",
        title="导入 HAR 录制流量为用例或 Mock 桩",
        annotations=ToolAnnotations(
            title="导入 HAR 录制流量为用例或 Mock 桩",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )
    async def import_recorded_har(params: ImportRecordedHarInput) -> CallToolResult:
        """导入内联 HAR 1.2 文本为测试用例（保护权威 OpenAPI）或项目契约 Mock 桩。"""
        return await tool_import_recorded_har(client, params)

    @server.tool(
        name="debug_case",
        title="单用例或草稿即时隔离试跑",
        annotations=ToolAnnotations(
            title="单用例或草稿即时隔离试跑",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
    )
    async def debug_case(params: DebugCaseInput) -> CallToolResult:
        """调用 ApiPilot 隔离子进程试跑单条用例或草稿，返回脱敏报文、断言与变量提取。"""
        return await tool_debug_case(client, params)

    @server.tool(
        name="run_suite",
        title="执行测试集回归",
        annotations=ToolAnnotations(
            title="执行测试集回归",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
    )
    async def run_suite(params: RunSuiteInput) -> CallToolResult:
        """触发测试集异步回归执行；wait=true 时自动轮询至终态并返回失败用例精简摘要。"""
        return await tool_run_suite(client, params)

    @server.tool(
        name="get_run_summary",
        title="查询运行批次汇总与失败摘要",
        annotations=ToolAnnotations(
            title="查询运行批次汇总与失败摘要",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    async def get_run_summary(params: GetRunSummaryInput) -> CallToolResult:
        """查询测试批次四态汇总统计与分页失败/异常用例精简摘要（含失败断言明细）。"""
        return await tool_get_run_summary(client, params)

    @server.tool(
        name="diagnose_case_result",
        title="读取或触发 7 类 AI 根因诊断",
        annotations=ToolAnnotations(
            title="读取或触发 7 类 AI 根因诊断",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )
    async def diagnose_case_result(params: DiagnoseCaseResultInput) -> CallToolResult:
        """读取或触发失败用例的 7 类归因诊断，明确区分 real_bug 与可自修用例缺陷。"""
        return await tool_diagnose_case_result(client, params)

    @server.tool(
        name="propose_and_verify_repair",
        title="生成受控修复提案并沙箱验证（不自动应用）",
        annotations=ToolAnnotations(
            title="生成受控修复提案并沙箱验证（不自动应用）",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
    )
    async def propose_and_verify_repair(params: ProposeAndVerifyRepairInput) -> CallToolResult:
        """仅对可自修归因生成 Unified Diff 并可选沙箱验证；硬锁 real_bug 且禁自动 apply。"""
        return await tool_propose_and_verify_repair(client, params)

    @server.tool(
        name="sync_domain_context",
        title="同步代码仓库领域业务上下文",
        annotations=ToolAnnotations(
            title="同步代码仓库领域业务上下文",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    async def sync_domain_context(params: SyncDomainContextInput) -> CallToolResult:
        """幂等提交符合 DomainContextSpec 的结构化领域上下文至项目级或端点级。"""
        return await tool_sync_domain_context(client, params)

    return server, client


def run_mcp_server(config: McpServerConfig) -> None:
    """按配置启动 stdio 或可选 Streamable HTTP MCP Server。"""
    configure_mcp_stderr_logging()
    server, _ = create_mcp_server(config)
    if config.transport == "streamable-http":
        security = build_transport_security_settings(config)
        print(
            f"[api-pilot mcp] 启动 Streamable HTTP MCP Server: "
            f"http://{config.host}:{config.port}/mcp (upstream={config.server_url})",
            file=sys.stderr,
        )
        server.run(
            transport="streamable-http",
            host=config.host,
            port=config.port,
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=security,
        )
        return

    server.run(transport="stdio")
