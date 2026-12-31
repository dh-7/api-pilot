"""ApiPilot Thin HTTP Wrapper 客户端：统一鉴权、出站校验、防重定向泄露与全量脱敏。"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from api_pilot.core.sec.redact import redact_sensitive_payload
from api_pilot.core.sec.ssrf import SSRFBlockedError, create_ssrf_safe_async_httpx_client
from api_pilot.mcp_server.config import McpServerConfig

_SAFE_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SAFE_BOOL_META_KEYS = frozenset({"persist_cookies"})

_HTTP_ERROR_HINTS: dict[int, tuple[str, str]] = {
    400: ("BAD_REQUEST", "请求参数或业务状态不满足要求，请检查传入字段与前置条件。"),
    401: (
        "UNAUTHORIZED",
        "认证失败或 API Token 已过期/吊销，请检查 APIPILOT_API_TOKEN 环境变量。",
    ),
    403: (
        "FORBIDDEN",
        "权限不足或跨项目越权：请确认项目级 API Token 的角色（viewer/maintainer）及绑定项目 ID。",
    ),
    404: (
        "NOT_FOUND",
        "目标资源不存在或不在当前 Token 可访问项目内，可先调用 list_project_resources 核对 ID。",
    ),
    409: (
        "CONFLICT",
        "资源状态冲突或命中安全护栏（如高危用例需人工确认 / 异步任务重复），请按提示处理。",
    ),
    413: ("PAYLOAD_TOO_LARGE", "上传文档体积超出服务端限制，请精简后再试。"),
    422: ("VALIDATION_ERROR", "请求体 Schema 校验失败，请对照字段约束修正参数。"),
    429: ("RATE_OR_QUOTA_LIMITED", "触发速率限制或每日 LLM Token 配额上限，请稍后重试。"),
    502: ("UPSTREAM_BAD_GATEWAY", "上游服务或模型网关返回异常，请稍后重试或检查服务端配置。"),
    503: ("SERVICE_UNAVAILABLE", "服务端或 LLM 断路器暂时不可用，请检查 /health/ready 状态。"),
    504: ("GATEWAY_TIMEOUT", "上游执行或模型推理超时，请缩小范围或提高超时设置。"),
}


class ApiPilotApiError(Exception):
    """经全量脱敏与结构化映射后的 ApiPilot REST API 异常。"""

    def __init__(
        self,
        *,
        error_code: str,
        message: str,
        hint: str,
        http_status: int | None = None,
        detail: Any = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.hint = hint
        self.http_status = http_status
        self.detail = detail

    def to_payload(self) -> dict[str, Any]:
        """转换为标准化 MCP 错误响应字典（保证零密钥泄露）。"""
        data: dict[str, Any] = {
            "ok": False,
            "error_code": self.error_code,
            "message": self.message,
            "hint": self.hint,
        }
        if self.http_status is not None:
            data["http_status"] = self.http_status
        if self.detail is not None:
            data["detail"] = self.detail
        return data


class ApiPilotHttpClient:
    """仅通过 REST API 调用 ApiPilot 的异步薄封装客户端（刻意不实现 DELETE 与 repair/apply）。"""

    def __init__(
        self,
        config: McpServerConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        sensitive_values = list(config.extra_redacted_values)
        if config.api_token is not None:
            token_value = config.api_token.get_secret_value()
            if token_value and token_value not in sensitive_values:
                sensitive_values.append(token_value)
        self._sensitive_values: tuple[str, ...] = tuple(sensitive_values)

    @property
    def config(self) -> McpServerConfig:
        return self._config

    def sanitize(self, value: Any) -> Any:
        """对任意输出或错误文本执行全量脱敏，严禁回显 Token 或进程环境密钥。"""
        redacted = redact_sensitive_payload(
            value,
            sensitive_values=self._sensitive_values,
            mask_sensitive_keys=True,
        )
        return self._restore_safe_metadata(value, redacted)

    def _restore_safe_metadata(self, raw: Any, redacted: Any) -> Any:
        """仅还原无密钥风险的元数据（布尔开关 persist_cookies 与合法变量键名 secret_keys）。"""
        if isinstance(raw, dict) and isinstance(redacted, dict):
            out = dict(redacted)
            for key, raw_val in raw.items():
                key_str = str(key)
                if key_str in _SAFE_BOOL_META_KEYS and isinstance(raw_val, bool):
                    out[key] = raw_val
                elif key_str == "secret_keys" and isinstance(raw_val, list):
                    safe_names: list[str] = []
                    for item in raw_val:
                        if (
                            isinstance(item, str)
                            and _SAFE_VAR_NAME_RE.fullmatch(item)
                            and item not in self._sensitive_values
                            and not item.startswith(("ap_live_", "sk-"))
                        ):
                            safe_names.append(item)
                        else:
                            safe_names.append("***")
                    out[key] = safe_names
                elif key in out:
                    out[key] = self._restore_safe_metadata(raw_val, out[key])
            return out
        if isinstance(raw, list) and isinstance(redacted, list) and len(raw) == len(redacted):
            return [
                self._restore_safe_metadata(r_item, d_item)
                for r_item, d_item in zip(raw, redacted, strict=True)
            ]
        return redacted

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers: dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": "ApiPilot-MCP/1.0",
            }
            if self._config.api_token is not None:
                headers["Authorization"] = f"Bearer {self._config.api_token.get_secret_value()}"
            # 强制禁用自动重定向与系统代理，并在建连期执行 SSRF DNS Pinning 防 Token 泄露
            self._client = create_ssrf_safe_async_httpx_client(
                allow_private_networks=self._config.allow_private_server,
                base_url=self._config.server_url,
                headers=headers,
                follow_redirects=False,
                trust_env=False,
                timeout=self._config.timeout_seconds,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def _extract_error_detail(self, raw_bytes: bytes) -> tuple[str, Any]:
        if not raw_bytes:
            return "", None
        text = raw_bytes.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            # 先对完整错误文本脱敏再截断，杜绝跨 800 截断边界的凭据前缀残留
            sanitized_text = str(self.sanitize(text))[:800]
            return sanitized_text, None

        sanitized_obj = self.sanitize(parsed)
        if isinstance(sanitized_obj, dict) and "detail" in sanitized_obj:
            detail_val = sanitized_obj["detail"]
            if isinstance(detail_val, str):
                return detail_val[:800], None
            return json.dumps(detail_val, ensure_ascii=False)[:800], detail_val
        return json.dumps(sanitized_obj, ensure_ascii=False)[:800], sanitized_obj

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        timeout: float | None = None,
    ) -> tuple[Any, dict[str, str]]:
        """发送受控出站 HTTP 请求，返回 (脱敏 JSON, 响应头字典)。"""
        client = self._get_client()
        req_timeout = timeout if timeout is not None else self._config.timeout_seconds
        clean_params = (
            {k: v for k, v in params.items() if v is not None}
            if params is not None
            else None
        )
        try:
            async with client.stream(
                method,
                path,
                params=clean_params,
                json=json_body,
                files=files,
                timeout=req_timeout,
            ) as response:
                status_code = response.status_code
                if status_code in {301, 302, 303, 307, 308}:
                    raise ApiPilotApiError(
                        error_code="REDIRECT_BLOCKED",
                        http_status=status_code,
                        message=(
                            f"ApiPilot 服务端返回重定向 HTTP {status_code}，"
                            "为防止 API Token 泄露已阻断自动跳转。"
                        ),
                        hint="请直接配置最终可达的 HTTPS/HTTP 服务基址作为 --server。",
                    )

                chunks: list[bytes] = []
                total = 0
                cap = self._config.max_response_bytes
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > cap:
                        raise ApiPilotApiError(
                            error_code="RESPONSE_TOO_LARGE",
                            http_status=status_code,
                            message=f"服务端响应体积超出安全上限（{cap} bytes）。",
                            hint="请减小 limit 分页大小或筛选更精确的查询条件。",
                        )
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
                resp_headers = {k.lower(): v for k, v in response.headers.items()}
        except ApiPilotApiError:
            raise
        except SSRFBlockedError as exc:
            safe_err = str(self.sanitize(f"{type(exc).__name__}: {exc}"))[:400]
            raise ApiPilotApiError(
                error_code="SSRF_BLOCKED",
                message=f"请求目标被安全策略拦截: {safe_err}",
                hint="请确认 --server 地址未解析至云元数据或受禁网段。",
            ) from exc
        except httpx.TimeoutException as exc:
            raise ApiPilotApiError(
                error_code="REQUEST_TIMEOUT",
                message=f"请求 ApiPilot 服务端超时（>{req_timeout:.0f}s）。",
                hint="请确认 ApiPilot 服务运行正常，或适当调大超时参数。",
            ) from exc
        except httpx.HTTPError as exc:
            safe_err = str(self.sanitize(f"{type(exc).__name__}: {exc}"))[:400]
            raise ApiPilotApiError(
                error_code="NETWORK_ERROR",
                message=f"连接 ApiPilot 服务端失败: {safe_err}",
                hint="请检查 --server / APIPILOT_SERVER_URL 地址与网络连通性。",
            ) from exc

        if status_code >= 400:
            err_code, hint = _HTTP_ERROR_HINTS.get(
                status_code,
                ("API_ERROR", "服务端返回异常状态码，请检查请求参数与服务端状态。"),
            )
            detail_msg, detail_obj = self._extract_error_detail(raw_bytes)
            msg = f"HTTP {status_code}: {detail_msg}" if detail_msg else f"HTTP {status_code}"
            raise ApiPilotApiError(
                error_code=err_code,
                http_status=status_code,
                message=msg,
                hint=hint,
                detail=detail_obj,
            )

        if not raw_bytes:
            return {}, resp_headers
        try:
            parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ApiPilotApiError(
                error_code="INVALID_RESPONSE_JSON",
                http_status=status_code,
                message="服务端返回非 JSON 响应。",
                hint="请确认 --server 指向的是 ApiPilot 后端服务而非静态页面。",
            ) from exc
        return self.sanitize(parsed), resp_headers

    # ── 8 个 MCP Tool 对应的受控 REST API 封装（刻意不暴露 apply 与 delete） ──

    async def list_environments(self, project_id: int) -> list[dict[str, Any]]:
        data, _ = await self._request_json("GET", f"/api/v1/projects/{project_id}/environments")
        return list(data) if isinstance(data, list) else []

    async def list_suites(
        self,
        project_id: int,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        data, headers = await self._request_json(
            "GET",
            f"/api/v1/projects/{project_id}/suites",
            params={"limit": limit, "offset": offset},
        )
        items = list(data) if isinstance(data, list) else []
        total = _parse_total_header(headers, fallback=len(items))
        return items, total

    async def list_endpoints(
        self,
        project_id: int,
        *,
        method: str | None = None,
        tag: str | None = None,
        keyword: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        data, headers = await self._request_json(
            "GET",
            f"/api/v1/projects/{project_id}/endpoints",
            params={
                "method": method,
                "tag": tag,
                "keyword": keyword,
                "limit": limit,
                "offset": offset,
            },
        )
        items = list(data) if isinstance(data, list) else []
        total = _parse_total_header(headers, fallback=len(items))
        return items, total

    async def diff_openapi_content(
        self,
        project_id: int,
        spec_content: str,
        *,
        filename: str = "openapi.yaml",
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/openapi/diff",
            files={"file": (filename, spec_content.encode("utf-8"), "application/octet-stream")},
        )
        return dict(data) if isinstance(data, dict) else {}

    async def diff_openapi_url(
        self,
        project_id: int,
        spec_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 15.0,
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/openapi/diff-url",
            json_body={
                "url": spec_url,
                "headers": dict(headers or {}),
                "timeout_seconds": timeout_seconds,
            },
        )
        return dict(data) if isinstance(data, dict) else {}

    async def import_openapi_content(
        self,
        project_id: int,
        spec_content: str,
        *,
        filename: str = "openapi.yaml",
        sync_deprecated: bool = False,
    ) -> dict[str, Any]:
        # 刻意不暴露 remove_deprecated=True，防止 Coding Agent 误删存量接口资产
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/openapi/import",
            params={"sync_deprecated": sync_deprecated, "remove_deprecated": False},
            files={"file": (filename, spec_content.encode("utf-8"), "application/octet-stream")},
        )
        return dict(data) if isinstance(data, dict) else {}

    async def import_openapi_url(
        self,
        project_id: int,
        spec_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 15.0,
        sync_deprecated: bool = False,
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/openapi/import-url",
            json_body={
                "url": spec_url,
                "headers": dict(headers or {}),
                "timeout_seconds": timeout_seconds,
                "sync_deprecated": sync_deprecated,
                "remove_deprecated": False,
            },
        )
        return dict(data) if isinstance(data, dict) else {}

    async def import_har_cases(
        self,
        project_id: int,
        har_json: str,
        *,
        preserve_existing_metadata: bool = True,
    ) -> dict[str, Any]:
        """将内联 HAR 文本导入为测试用例（强制 preserve_existing_metadata=True）。"""
        del preserve_existing_metadata  # 安全不变量：始终强制保护权威 OpenAPI 元数据
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/import/har",
            params={
                "create_endpoints": True,
                "create_suite": True,
                "preserve_existing_metadata": True,
            },
            files={
                "file": (
                    "recorded.har",
                    har_json.encode("utf-8"),
                    "application/json",
                )
            },
        )
        return dict(data) if isinstance(data, dict) else {}

    async def import_har_mocks(
        self,
        project_id: int,
        har_json: str,
        *,
        preserve_existing_metadata: bool = True,
    ) -> dict[str, Any]:
        """将内联 HAR 文本导入为项目契约 Mock 桩。"""
        del preserve_existing_metadata
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/import/har-to-mocks",
            json_body={
                "har_text": har_json,
                "preserve_existing_metadata": True,
            },
        )
        return dict(data) if isinstance(data, dict) else {}

    async def put_project_domain_context(
        self,
        project_id: int,
        domain_context: dict[str, Any],
    ) -> dict[str, Any]:
        """幂等更新项目级持久化领域业务上下文（走服务端 RBAC/脱敏/预算校验）。"""
        data, _ = await self._request_json(
            "PUT",
            f"/api/v1/projects/{project_id}/domain-context",
            json_body=domain_context,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def put_endpoint_domain_context(
        self,
        endpoint_id: int,
        domain_context: dict[str, Any],
    ) -> dict[str, Any]:
        """幂等更新端点级持久化领域业务上下文（不修改 contract_hash）。"""
        data, _ = await self._request_json(
            "PUT",
            f"/api/v1/endpoints/{endpoint_id}/domain-context",
            json_body=domain_context,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def debug_case(
        self,
        project_id: int,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/projects/{project_id}/cases/debug",
            json_body=payload,
            timeout=self._config.long_timeout_seconds,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def run_suite(
        self,
        suite_id: int,
        *,
        env_id: int,
        include_draft: bool = False,
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/suites/{suite_id}/run",
            json_body={"env_id": env_id, "include_draft": include_draft},
        )
        return dict(data) if isinstance(data, dict) else {}

    async def get_run(
        self,
        run_id: int,
        *,
        include_results: bool = False,
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "GET",
            f"/api/v1/runs/{run_id}",
            params={"include_results": include_results},
        )
        return dict(data) if isinstance(data, dict) else {}

    async def list_run_case_results(
        self,
        run_id: int,
        *,
        status: str | None = None,
        keyword: str | None = None,
        include_payload: bool = False,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        data, headers = await self._request_json(
            "GET",
            f"/api/v1/runs/{run_id}/case-results",
            params={
                "status": status,
                "keyword": keyword,
                "include_payload": include_payload,
                "limit": limit,
                "offset": offset,
            },
        )
        items = list(data) if isinstance(data, list) else []
        total = _parse_total_header(headers, fallback=len(items))
        return items, total

    async def get_case_result(self, case_result_id: int) -> dict[str, Any]:
        data, _ = await self._request_json("GET", f"/api/v1/case-results/{case_result_id}")
        return dict(data) if isinstance(data, dict) else {}

    async def get_case(self, case_id: int) -> dict[str, Any]:
        data, _ = await self._request_json("GET", f"/api/v1/cases/{case_id}")
        return dict(data) if isinstance(data, dict) else {}

    async def diagnose_case_result(
        self,
        case_result_id: int,
        *,
        llm_config_id: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if llm_config_id is not None:
            body["llm_config_id"] = llm_config_id
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/case-results/{case_result_id}/diagnose",
            json_body=body,
            timeout=self._config.long_timeout_seconds,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def create_repair_proposal(
        self,
        case_result_id: int,
        *,
        llm_config_id: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if llm_config_id is not None:
            body["llm_config_id"] = llm_config_id
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/case-results/{case_result_id}/repair-proposals",
            json_body=body,
            timeout=self._config.long_timeout_seconds,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def verify_repair_proposal(
        self,
        proposal_id: int,
        *,
        env_id: int,
        override_vars: dict[str, Any] | None = None,
        replay_prerequisites: bool = True,
    ) -> dict[str, Any]:
        data, _ = await self._request_json(
            "POST",
            f"/api/v1/repair-proposals/{proposal_id}/verify",
            json_body={
                "env_id": env_id,
                "override_vars": dict(override_vars or {}),
                "replay_prerequisites": replay_prerequisites,
            },
            timeout=self._config.long_timeout_seconds,
        )
        return dict(data) if isinstance(data, dict) else {}


def _parse_total_header(headers: dict[str, str], *, fallback: int) -> int:
    raw = headers.get("x-total-count")
    if raw is not None and raw.strip().isdigit():
        return int(raw.strip())
    return fallback
