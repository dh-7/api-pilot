"""接口鉴权姿态三态分类与项目级安全声明探测（叶子模块，防循环导入）。"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint

if TYPE_CHECKING:
    from api_pilot.models import Environment

AuthPosture = Literal["protected", "public", "unknown"]

_AUTH_HEADER_RE = re.compile(
    r"^(authorization|x-api-key|api[-_]?key|x-auth-token|x-access-token)$",
    re.IGNORECASE,
)
_AUTH_STATUS_CODES = frozenset({"401", "403"})
_DEFAULT_AUTH_PLACEHOLDER_RE = re.compile(
    r"^\s*(?:Bearer\s+)?\{\{\s*(auth_token|api_key)\s*\}\}\s*$",
    re.IGNORECASE,
)
_AUTH_PLACEHOLDER_TOKEN_RE = re.compile(
    r"\{\{\s*(auth_token|api_key)\s*\}\}",
    re.IGNORECASE,
)


def project_declares_security(db: Session, project_id: int) -> bool:
    """判定项目内是否存在至少一个声明了 OpenAPI security 的活跃接口。

    使用 `.as_string().is_not(None)` 以兼容 SQLite 与 PostgreSQL：
    裸 `request_schema["security"].is_not(None)` 在 SQLite 下会编译为
    `JSON_QUOTE(JSON_EXTRACT(...)) IS NOT NULL`，键缺失时返回 `'null'` 字符串导致误判为真。
    """
    stmt = (
        select(ApiEndpoint.id)
        .where(
            ApiEndpoint.project_id == project_id,
            ApiEndpoint.is_deprecated.is_(False),
            ApiEndpoint.is_spec_deprecated.is_(False),
            ApiEndpoint.request_schema["security"].as_string().is_not(None),
        )
        .limit(1)
    )
    return db.scalar(stmt) is not None


def classify_auth_posture(
    endpoint: ApiEndpoint,
    *,
    project_declares_security: bool,
) -> AuthPosture:
    """基于接口 OpenAPI 契约与项目级声明上下文分类鉴权姿态。

    返回三态：
    - `protected`: 契约明确声明 security、401/403 响应或常见鉴权请求头参数；
    - `unknown`: 项目内无任何接口声明 security（无法区分公开与隐式鉴权，不做改写）；
    - `public`: 项目存在安全声明，但该接口无任何鉴权信号。
    """
    req = endpoint.request_schema or {}
    resp = endpoint.response_schema or {}

    if req.get("security"):
        return "protected"

    declared_statuses: set[str] = set()
    responses = resp.get("responses")
    if isinstance(responses, dict):
        declared_statuses.update(str(k).strip() for k in responses.keys())
    error_responses = resp.get("error_responses")
    if isinstance(error_responses, dict):
        declared_statuses.update(str(k).strip() for k in error_responses.keys())
    error_codes = resp.get("error_codes")
    if isinstance(error_codes, list):
        declared_statuses.update(str(c).strip() for c in error_codes)
    if declared_statuses & _AUTH_STATUS_CODES:
        return "protected"

    header_params = req.get("header_params")
    if isinstance(header_params, dict):
        for hname in header_params.keys():
            if _AUTH_HEADER_RE.match(str(hname).strip()):
                return "protected"

    if not project_declares_security:
        return "unknown"
    return "public"


def _extract_apikey_header_names(endpoint: ApiEndpoint | None) -> list[str]:
    """从接口 OpenAPI security 中提取所有 header apiKey 认证头名（去重保序）。"""
    if endpoint is None:
        return []
    req = endpoint.request_schema or {}
    names: list[str] = []
    seen_lower: set[str] = set()
    for sec in req.get("security") or []:
        if not isinstance(sec, dict):
            continue
        if (
            str(sec.get("type", "")).lower() == "apikey"
            and str(sec.get("in", "")).lower() == "header"
        ):
            raw_name = str(sec.get("name") or "").strip()
            low = raw_name.lower()
            if raw_name and low not in seen_lower:
                seen_lower.add(low)
                names.append(raw_name)
    return names


def resolve_env_managed_auth_headers(env: Environment | None) -> frozenset[str]:
    """收集环境默认自动注入的请求头名小写集合（仅 auth_config 与非空 default_headers）。

    不包含命名 auth_profiles，因为默认执行不会自动激活命名角色槽位。
    """
    if env is None:
        return frozenset()
    managed: set[str] = set()
    raw_auth = getattr(env, "auth_config", None)
    if isinstance(raw_auth, dict) and str(raw_auth.get("type") or "").strip():
        inject_header = (
            str(raw_auth.get("inject_header") or "Authorization").strip() or "Authorization"
        )
        managed.add(inject_header.lower())
    raw_defaults = getattr(env, "default_headers", None)
    if isinstance(raw_defaults, dict):
        for raw_k, raw_v in raw_defaults.items():
            key = str(raw_k or "").strip()
            if key and raw_v is not None and str(raw_v).strip() != "":
                managed.add(key.lower())
    return frozenset(managed)


def resolve_primary_auth_header(
    env: Environment | None,
    endpoint: ApiEndpoint | None = None,
) -> str:
    """确定未授权用例（H5/H9）需显式置空的主认证头名（兼容 auth_config 与 default_headers）。"""
    if env is not None:
        raw_auth = getattr(env, "auth_config", None)
        if isinstance(raw_auth, dict) and str(raw_auth.get("type") or "").strip():
            return (
                str(raw_auth.get("inject_header") or "Authorization").strip() or "Authorization"
            )

    ep_apikey_headers = _extract_apikey_header_names(endpoint)

    if env is not None:
        raw_defaults = getattr(env, "default_headers", None)
        if isinstance(raw_defaults, dict):
            def_map: dict[str, str] = {}
            for raw_k, raw_v in raw_defaults.items():
                key = str(raw_k or "").strip()
                if key and raw_v is not None and str(raw_v).strip() != "":
                    def_map.setdefault(key.lower(), key)
            for hname in ep_apikey_headers:
                if hname.lower() in def_map:
                    return def_map[hname.lower()]
            if "authorization" in def_map:
                return def_map["authorization"]
            for low, orig in def_map.items():
                if _AUTH_HEADER_RE.match(low):
                    return orig

    if ep_apikey_headers:
        return ep_apikey_headers[0]
    return "Authorization"


def strip_managed_auth_placeholders(
    headers: dict[str, Any] | None,
    managed_headers: Collection[str] | None,
) -> dict[str, Any]:
    """移除已被环境自动注入接管的默认 {{auth_token}}/{{api_key}} 占位符头。

    保留非鉴权头、静态伪造 Token、显式置空头 ""、Basic Auth 与自定义变量头。
    """
    if not headers or not managed_headers:
        return dict(headers or {})
    managed_lower = {str(h).strip().lower() for h in managed_headers if str(h).strip()}
    if not managed_lower:
        return dict(headers)
    cleaned: dict[str, Any] = {}
    for hk, hv in headers.items():
        if (
            str(hk).strip().lower() in managed_lower
            and isinstance(hv, str)
            and _DEFAULT_AUTH_PLACEHOLDER_RE.match(hv)
        ):
            continue
        cleaned[hk] = hv
    return cleaned


__all__ = [
    "AuthPosture",
    "_AUTH_PLACEHOLDER_TOKEN_RE",
    "_DEFAULT_AUTH_PLACEHOLDER_RE",
    "classify_auth_posture",
    "project_declares_security",
    "resolve_env_managed_auth_headers",
    "resolve_primary_auth_header",
    "strip_managed_auth_placeholders",
]
