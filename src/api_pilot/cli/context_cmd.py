"""`api-pilot sync-context` 子命令：只读扫描本地代码仓库并同步领域业务上下文至 ApiPilot。"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import httpx

from api_pilot.cli.common import EXIT_CONFIG_ERROR, EXIT_SUCCESS
from api_pilot.context_sync.builder import scan_repo_domain_context
from api_pilot.context_sync.python_ast_scanner import normalize_route_path
from api_pilot.core.sec.redact import (
    _redact_inline_secret_text,
    bounded_json_loads,
    redact_sensitive_payload,
)
from api_pilot.core.sec.ssrf import SSRFBlockedError, create_ssrf_safe_httpx_client
from api_pilot.mcp_server.config import McpConfigError, validate_apipilot_server_url

_PATH_PARAM_RE = re.compile(r"\{[^}/]+\}")
_INLINE_API_TOKEN_RE = re.compile(r"\bap_live_[A-Za-z0-9_-]{4,}\b")


def _redact_inline_for_display(value: str) -> str:
    """脱敏内联凭据与斜杠分段中的 `key=value` 凭据，避免路径键或错误摘要泄露。"""

    def _mask(text: str) -> str:
        return _INLINE_API_TOKEN_RE.sub("***", _redact_inline_secret_text(text))

    redacted = _mask(value)
    if "/" not in redacted:
        return redacted
    return "/".join(_mask(part) for part in redacted.split("/"))


def _sanitize_string(value: str, *, secret_values: tuple[str, ...]) -> str:
    redacted = redact_sensitive_payload(
        value,
        sensitive_values=secret_values,
        mask_sensitive_keys=False,
    )
    return _redact_inline_for_display(str(redacted))


def register_context_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向顶层 CLI 解析器注册 `sync-context` 子命令。"""
    ctx_p = sub.add_parser(
        "sync-context",
        help="Statically scan a repository and sync domain context to ApiPilot (read-only)",
    )
    ctx_p.add_argument(
        "--repo",
        type=str,
        required=True,
        help="待扫描的本地代码仓库目录（只读静态解析，绝不执行仓库代码）",
    )
    ctx_p.add_argument(
        "--dry-run",
        action="store_true",
        help="仅打印/导出提取结果，不向 ApiPilot 服务端发送请求",
    )
    ctx_p.add_argument(
        "--out",
        type=str,
        default=None,
        help="可选：将提取结果 JSON 导出至指定文件",
    )
    ctx_p.add_argument(
        "--server",
        type=str,
        default=None,
        help="ApiPilot 服务基址（默认读取 APIPILOT_SERVER_URL）",
    )
    ctx_p.add_argument(
        "--project-id",
        type=int,
        default=None,
        help="目标项目 ID（默认读取 APIPILOT_PROJECT_ID）",
    )
    ctx_p.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="项目级 API Token（默认读取 APIPILOT_API_TOKEN）",
    )


def _sanitize_output(
    value: Any,
    *,
    secret_values: tuple[str, ...],
    _depth: int = 0,
    max_depth: int = 64,
) -> Any:
    """对内存输出/落盘/打印结果统一执行脱敏，绝不回显 Token 或内联凭据。

    对字典键与值均执行内联凭据模式脱敏（不做敏感键名掩码），避免形如 `GET /auth/token`
    的普通路由键被误判，同时擦除键内嵌的明文凭据。
    """

    if _depth > max_depth:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, str):
        return _sanitize_string(value, secret_values=secret_values)
    if isinstance(value, list):
        return [
            _sanitize_output(
                item,
                secret_values=secret_values,
                _depth=_depth + 1,
                max_depth=max_depth,
            )
            for item in value
        ]
    if isinstance(value, dict):
        return {
            (
                _sanitize_string(key, secret_values=secret_values)
                if isinstance(key, str)
                else key
            ): _sanitize_output(
                item,
                secret_values=secret_values,
                _depth=_depth + 1,
                max_depth=max_depth,
            )
            for key, item in value.items()
        }
    return value


def _write_json_file(path_str: str, payload: Any) -> None:
    target = Path(path_str)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _path_signature(path: str) -> str:
    normalized = normalize_route_path("", path)
    return _PATH_PARAM_RE.sub("{}", _redact_inline_for_display(normalized))


def _lookup_endpoint_context(
    method: str,
    path: str,
    contexts: dict[str, Any],
) -> tuple[str | None, dict[str, Any] | None]:
    method_u = str(method or "").strip().upper()
    raw_path = str(path or "")
    normalized = normalize_route_path("", raw_path)
    display_raw = _redact_inline_for_display(raw_path)
    display_normalized = _redact_inline_for_display(normalized)
    direct_candidates = [
        f"{method_u} {raw_path}",
        f"{method_u} {normalized}",
        f"{method_u} {display_raw}",
        f"{method_u} {display_normalized}",
    ]
    for candidate in direct_candidates:
        if candidate in contexts and isinstance(contexts[candidate], dict):
            return candidate, contexts[candidate]
    signature = _path_signature(raw_path)
    for key, value in contexts.items():
        if not isinstance(value, dict) or " " not in key:
            continue
        key_method, _, key_path = key.partition(" ")
        if key_method.upper() == method_u and _path_signature(key_path) == signature:
            return key, value
    return None, None


def _parse_endpoints_response(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("endpoints", "items"):
            raw = data.get(key)
            if isinstance(raw, list):
                return [item for item in raw if isinstance(item, dict)]
    return []


def _check_response(
    resp: httpx.Response,
    *,
    action: str,
    secret_values: tuple[str, ...] = (),
) -> Any:
    if resp.status_code in {301, 302, 303, 307, 308}:
        raise RuntimeError(
            f"{action} 返回重定向 HTTP {resp.status_code}，为防止 Token 泄露已阻断跳转"
        )
    if resp.status_code >= 400:
        # 必须先在完整响应文本上脱敏，再截断展示，杜绝跨 400 字符边界的 Token 前缀泄露
        redacted_full = _sanitize_string(resp.text, secret_values=secret_values)
        snippet = redacted_full[:400]
        raise RuntimeError(f"{action} 失败（HTTP {resp.status_code}）: {snippet}")
    text = resp.text
    if not text or not text.strip():
        return {}
    try:
        return bounded_json_loads(text)
    except (ValueError, RecursionError) as exc:
        raise RuntimeError(f"{action} 返回非 JSON 或超深嵌套响应") from exc


def sync_context_to_server(
    scan_result: dict[str, Any],
    *,
    server: str,
    project_id: int,
    api_token: str | None = None,
    timeout_seconds: float = 30.0,
    transport: httpx.BaseTransport | None = None,
    allow_private_networks: bool = True,
) -> dict[str, Any]:
    """向 ApiPilot 同步项目级与端点级领域上下文（PUT 幂等更新，禁用系统代理）。"""
    if project_id < 1 or project_id > 2_147_483_647:
        raise ValueError(f"非法 project_id: {project_id}")
    clean_server = validate_apipilot_server_url(
        server,
        allow_private_networks=allow_private_networks,
    )
    token = (api_token or "").strip()
    if token and any(ch in token for ch in ("\r", "\n", "\x00")):
        raise ValueError("API Token 包含非法控制字符")
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "ApiPilot-ContextSync/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    project_context = scan_result.get("project_context") or {}
    endpoint_contexts = scan_result.get("endpoint_contexts") or {}
    if not isinstance(project_context, dict) or not isinstance(endpoint_contexts, dict):
        raise ValueError("扫描结果格式非法：缺少 project_context 或 endpoint_contexts")

    secret_values: tuple[str, ...] = (token,) if token else ()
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
            project_resp = client.put(
                f"/api/v1/projects/{project_id}/domain-context",
                json=project_context,
            )
            _check_response(
                project_resp,
                action="同步项目级领域上下文",
                secret_values=secret_values,
            )
            endpoints_resp = client.get(f"/api/v1/projects/{project_id}/endpoints")
            endpoints = _parse_endpoints_response(
                _check_response(
                    endpoints_resp,
                    action="查询项目端点列表",
                    secret_values=secret_values,
                )
            )
            updated_endpoint_ids: list[int] = []
            matched_keys: set[str] = set()
            for endpoint in endpoints:
                endpoint_id = endpoint.get("id")
                if not isinstance(endpoint_id, int) or isinstance(endpoint_id, bool):
                    continue
                method = str(endpoint.get("method") or "").strip().upper()
                path = str(endpoint.get("path") or "").strip()
                if not method or not path:
                    continue
                key, context = _lookup_endpoint_context(method, path, endpoint_contexts)
                if key is None or context is None:
                    continue
                matched_keys.add(key)
                ep_resp = client.put(
                    f"/api/v1/endpoints/{endpoint_id}/domain-context",
                    json=context,
                )
                _check_response(
                    ep_resp,
                    action=f"同步端点 #{endpoint_id} 领域上下文",
                    secret_values=secret_values,
                )
                if endpoint_id not in updated_endpoint_ids:
                    updated_endpoint_ids.append(endpoint_id)
    except SSRFBlockedError as exc:
        safe_error = _sanitize_output(str(exc), secret_values=secret_values)
        raise RuntimeError(f"同步领域上下文被 SSRF 安全策略拦截: {safe_error}") from exc

    unmatched_keys = sorted(
        {
            _sanitize_string(str(key), secret_values=secret_values)
            for key in set(endpoint_contexts) - matched_keys
        }
    )
    return {
        "project_id": project_id,
        "project_context_updated": True,
        "endpoints_total": len(endpoints),
        "endpoints_matched": len(matched_keys),
        "endpoints_updated": len(updated_endpoint_ids),
        "updated_endpoint_ids": updated_endpoint_ids,
        "unmatched_endpoint_contexts": unmatched_keys,
    }


def _resolve_project_id(args: argparse.Namespace) -> int | None:
    raw = getattr(args, "project_id", None)
    if raw is None:
        env_val = os.environ.get("APIPILOT_PROJECT_ID", "").strip()
        if env_val:
            try:
                raw = int(env_val)
            except ValueError:
                return None
    if raw is None:
        return None
    return int(raw)


def _cmd_sync_context(args: argparse.Namespace) -> int:
    """执行只读仓库扫描、输出导出及可选远程同步。"""
    repo_dir = Path(str(getattr(args, "repo", "") or ""))
    api_token = (
        getattr(args, "api_token", None) or os.environ.get("APIPILOT_API_TOKEN") or ""
    ).strip()
    secret_values: tuple[str, ...] = (api_token,) if api_token else ()
    try:
        scan_result = scan_repo_domain_context(repo_dir)
    except (FileNotFoundError, NotADirectoryError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    sanitized_result = _sanitize_output(scan_result, secret_values=secret_values)
    if not isinstance(sanitized_result, dict):
        sanitized_result = {"result": sanitized_result}

    out_path = getattr(args, "out", None)
    if out_path:
        try:
            _write_json_file(str(out_path), sanitized_result)
        except OSError as exc:
            print(f"Error: 写入导出文件失败: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR

    if bool(getattr(args, "dry_run", False)):
        print(json.dumps(sanitized_result, ensure_ascii=False, indent=2))
        return EXIT_SUCCESS

    server = getattr(args, "server", None) or os.environ.get("APIPILOT_SERVER_URL")
    project_id = _resolve_project_id(args)
    if not server:
        print(
            "Error: 同步模式必须提供 --server 或设置 APIPILOT_SERVER_URL（或使用 --dry-run）",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR
    if project_id is None:
        print(
            "Error: 同步模式必须提供 --project-id 或设置 APIPILOT_PROJECT_ID",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    try:
        summary = sync_context_to_server(
            sanitized_result,
            server=str(server),
            project_id=project_id,
            api_token=api_token or None,
        )
    except (McpConfigError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        safe_error = _sanitize_output(str(exc), secret_values=secret_values)
        print(f"Error: {safe_error}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    safe_summary = _sanitize_output(summary, secret_values=secret_values)
    print(json.dumps(safe_summary, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


__all__ = [
    "_cmd_sync_context",
    "register_context_subparser",
    "sync_context_to_server",
]
