"""将录制 HAR 1.2 安全推送至 ApiPilot（复用 preserve_existing_metadata=True 保护契约）。"""

from __future__ import annotations

import json
from typing import Any

import httpx

from api_pilot.core.sec.redact import redact_sensitive_payload
from api_pilot.core.sec.ssrf import SSRFBlockedError, create_ssrf_safe_httpx_client
from api_pilot.mcp_server.config import (
    McpConfigError,
    SecretToken,
    collect_process_secret_values,
    validate_apipilot_server_url,
)


class HarUploadError(RuntimeError):
    """推送 HAR 归档到 ApiPilot 服务端失败时抛出（消息已全量脱敏）。"""


def push_har_to_apipilot(
    har_bytes: bytes,
    *,
    server_url: str,
    project_id: int,
    api_token: str | None = None,
    allow_anonymous: bool = False,
    filename: str = "recorded.har",
    host_filter: str | None = None,
    path_prefix: str | None = None,
    create_endpoints: bool = True,
    create_suite: bool = True,
    suite_name: str | None = None,
    max_entries: int = 500,
    timeout_seconds: float = 60.0,
    transport: httpx.BaseTransport | None = None,
    allow_private_networks: bool = True,
) -> dict[str, Any]:
    """通过 POST /api/v1/projects/{pid}/import/har 推送录制流量，绝不绕过 RBAC 与元数据保护。"""
    if project_id < 1 or project_id > 2_147_483_647:
        raise HarUploadError(f"非法 project_id: {project_id}")

    try:
        clean_server = validate_apipilot_server_url(
            server_url,
            allow_private_networks=allow_private_networks,
        )
        token_obj = SecretToken(api_token) if (api_token and api_token.strip()) else None
        if token_obj is None and not allow_anonymous:
            raise McpConfigError(
                "推送至 ApiPilot 必须提供 API Token（APIPILOT_API_TOKEN 或 --api-token）；"
                "本地无鉴权调试请显式传入 --allow-anonymous"
            )
    except McpConfigError as exc:
        raise HarUploadError(str(exc)) from exc

    secrets = collect_process_secret_values(token_obj)
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "ApiPilot-Recorder/1.0",
    }
    if token_obj is not None:
        headers["Authorization"] = f"Bearer {token_obj.get_secret_value()}"

    params: dict[str, Any] = {
        "create_endpoints": create_endpoints,
        "create_suite": create_suite,
        "max_entries": max(1, min(int(max_entries), 1000)),
    }
    if host_filter:
        params["host_filter"] = host_filter
    if path_prefix:
        params["path_prefix"] = path_prefix
    if suite_name:
        params["suite_name"] = suite_name

    try:
        with create_ssrf_safe_httpx_client(
            allow_private_networks=allow_private_networks,
            base_url=clean_server,
            headers=headers,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout_seconds,
            transport=transport,
        ) as client:
            resp = client.post(
                f"/api/v1/projects/{project_id}/import/har",
                params=params,
                files={"file": (filename, har_bytes, "application/json")},
            )
    except SSRFBlockedError as exc:
        safe_msg = str(
            redact_sensitive_payload(
                f"{type(exc).__name__}: {exc}",
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:400]
        raise HarUploadError(f"推送 HAR 被 SSRF 安全策略拦截: {safe_msg}") from exc
    except httpx.HTTPError as exc:
        safe_msg = str(
            redact_sensitive_payload(
                f"{type(exc).__name__}: {exc}",
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:400]
        raise HarUploadError(f"推送 HAR 到 ApiPilot 失败: {safe_msg}") from exc

    if resp.status_code in {301, 302, 303, 307, 308}:
        raise HarUploadError(
            f"ApiPilot 返回重定向 HTTP {resp.status_code}，为防止 Token 泄露已阻断跳转"
        )
    if resp.status_code >= 400:
        # 先对完整响应体脱敏再截断，杜绝跨 600 截断边界的凭据前缀残留
        safe_body = str(
            redact_sensitive_payload(
                resp.text,
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:600]
        raise HarUploadError(f"ApiPilot 拒绝导入 HAR（HTTP {resp.status_code}）: {safe_body}")

    try:
        parsed = json.loads(resp.text)
    except json.JSONDecodeError as exc:
        raise HarUploadError("ApiPilot 返回非 JSON 响应") from exc
    sanitized = redact_sensitive_payload(
        parsed,
        sensitive_values=secrets,
        mask_sensitive_keys=True,
    )
    return dict(sanitized) if isinstance(sanitized, dict) else {"result": sanitized}


def _coerce_har_payload_bytes(har_payload: bytes | str | dict[str, Any]) -> bytes:
    """将 HAR 字节流、JSON 文本或字典统一规范化为 UTF-8 字节流。"""
    if isinstance(har_payload, bytes):
        return har_payload
    if isinstance(har_payload, str):
        return har_payload.encode("utf-8")
    if isinstance(har_payload, dict):
        return json.dumps(har_payload, ensure_ascii=False).encode("utf-8")
    raise HarUploadError("har_payload 必须为 bytes、str 或 dict")


def upload_har_as_mocks(
    server_url: str,
    project_id: int,
    har_payload: bytes | str | dict[str, Any],
    *,
    api_token: str | None = None,
    allow_anonymous: bool = False,
    filename: str = "recorded.har",
    timeout_seconds: float = 60.0,
    transport: httpx.BaseTransport | None = None,
    allow_private_networks: bool = True,
) -> dict[str, Any]:
    """将录制 HAR 推送并转换为项目契约 Mock 桩（通过 har-to-mocks 导入接口）。"""
    if project_id < 1 or project_id > 2_147_483_647:
        raise HarUploadError(f"非法 project_id: {project_id}")
    har_bytes = _coerce_har_payload_bytes(har_payload)

    try:
        clean_server = validate_apipilot_server_url(
            server_url,
            allow_private_networks=allow_private_networks,
        )
        token_obj = SecretToken(api_token) if (api_token and api_token.strip()) else None
        if token_obj is None and not allow_anonymous:
            raise McpConfigError(
                "推送至 ApiPilot 必须提供 API Token（APIPILOT_API_TOKEN 或 --api-token）；"
                "本地无鉴权调试请显式传入 --allow-anonymous"
            )
    except McpConfigError as exc:
        raise HarUploadError(str(exc)) from exc

    secrets = collect_process_secret_values(token_obj)
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "ApiPilot-Recorder/1.0",
    }
    if token_obj is not None:
        headers["Authorization"] = f"Bearer {token_obj.get_secret_value()}"

    try:
        with create_ssrf_safe_httpx_client(
            allow_private_networks=allow_private_networks,
            base_url=clean_server,
            headers=headers,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout_seconds,
            transport=transport,
        ) as client:
            resp = client.post(
                f"/api/v1/projects/{project_id}/import/har-to-mocks",
                files={"file": (filename, har_bytes, "application/json")},
            )
    except SSRFBlockedError as exc:
        safe_msg = str(
            redact_sensitive_payload(
                f"{type(exc).__name__}: {exc}",
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:400]
        raise HarUploadError(f"推送 HAR 契约 Mock 桩被 SSRF 安全策略拦截: {safe_msg}") from exc
    except httpx.HTTPError as exc:
        safe_msg = str(
            redact_sensitive_payload(
                f"{type(exc).__name__}: {exc}",
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:400]
        raise HarUploadError(f"推送 HAR 契约 Mock 桩到 ApiPilot 失败: {safe_msg}") from exc

    if resp.status_code in {301, 302, 303, 307, 308}:
        raise HarUploadError(
            f"ApiPilot 返回重定向 HTTP {resp.status_code}，为防止 Token 泄露已阻断跳转"
        )
    if resp.status_code >= 400:
        # 先对完整响应体脱敏再截断，杜绝跨 600 截断边界的凭据前缀残留
        safe_body = str(
            redact_sensitive_payload(
                resp.text,
                sensitive_values=secrets,
                mask_sensitive_keys=True,
            )
        )[:600]
        raise HarUploadError(
            f"ApiPilot 拒绝导入 HAR Mock 桩（HTTP {resp.status_code}）: {safe_body}"
        )

    try:
        parsed = json.loads(resp.text)
    except json.JSONDecodeError as exc:
        raise HarUploadError("ApiPilot 返回非 JSON 响应") from exc
    sanitized = redact_sensitive_payload(
        parsed,
        sensitive_values=secrets,
        mask_sensitive_keys=True,
    )
    return dict(sanitized) if isinstance(sanitized, dict) else {"result": sanitized}
