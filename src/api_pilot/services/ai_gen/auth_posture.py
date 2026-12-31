"""接口鉴权姿态三态分类与项目级安全声明探测（叶子模块，防循环导入）。"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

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
_AUTH_ENDPOINT_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|logout|register|signup|sign-up|token|refresh|oauth)(?:/|$)",
    re.IGNORECASE,
)
_PATH_PARAM_SEGMENT_RE = re.compile(r"^\{[^}]+\}$")
_STATIC_SEGMENT_STOPWORDS = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "rest",
        "public",
        "internal",
        "auth",
        "oauth",
        "health",
        "metrics",
    }
)
_EXCLUSIVE_ROLE_PATTERNS = (
    re.compile(
        r"\b(?:only\s+(?:for\s+)?|restricted\s+to\s+|exclusively\s+(?:for\s+)?|"
        r"requires?\s+role\s*[:=]\s*|role\s*[:=]\s*)([a-z0-9_-]+)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b([a-z0-9_-]+)\s+only\b", re.IGNORECASE),
    re.compile(r"(?:仅限|仅允许|仅对|专属|仅)\s*([a-z0-9_-]+|管理员)", re.IGNORECASE),
    re.compile(r"([a-z0-9_-]+|管理员)\s*(?:专属|专用|独享)", re.IGNORECASE),
)
_JOINT_ROLE_RE = re.compile(
    r"\b(?:owner|user|member|author|self|creator|moderator)\s+or\s+([a-z0-9_-]+)\b"
    r"|\b([a-z0-9_-]+)\s+or\s+(?:owner|user|member|author|self|creator|moderator)\b"
    r"|和/或|或管理员|或普通用户",
    re.IGNORECASE,
)
_NEGATED_ROLE_RE = re.compile(
    r"\b(?:non|not|except|exclude|without)[-_\s]+([a-z0-9_-]+)\b",
    re.IGNORECASE,
)
_ROLE_MATRIX_DENY_RE = re.compile(
    r"\b(?:deny|forbid|forbidden|reject|403)\b|禁止|不可|无权|拒绝",
    re.IGNORECASE,
)
_PATH_PREFIX_RE = re.compile(r"(/[a-zA-Z0-9_{}./-]+)")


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


def resolve_profile_inject_header(
    env: Environment | None,
    profile_name: str | None,
) -> str | None:
    """解析命名 auth_profiles 槽位的 inject_header；'none' 或空返回 None。"""
    if env is None or not profile_name:
        return None
    cleaned = str(profile_name).strip()
    if not cleaned or cleaned.lower() == "none":
        return None
    raw_profiles = getattr(env, "auth_profiles", None)
    if not isinstance(raw_profiles, dict):
        return None
    cfg = raw_profiles.get(cleaned)
    if not isinstance(cfg, dict):
        return None
    if "inject_header" not in cfg:
        return "Authorization"
    header = str(cfg.get("inject_header") or "").strip()
    return header or None


def resolve_profile_managed_auth_headers(
    env: Environment | None,
    profile_name: str | None,
) -> frozenset[str]:
    """按目标身份槽位计算由环境托管注入的请求头小写集合。

    - profile_name 为 None：沿用默认环境 resolve_env_managed_auth_headers(env)；
    - profile_name 为 "none"：仅包含非空 default_headers；
    - 命名槽位：非空 default_headers ∪ 该槽位 inject_header（若非空）。
    """
    if env is None:
        return frozenset()
    if profile_name is None:
        return resolve_env_managed_auth_headers(env)
    managed: set[str] = set()
    raw_defaults = getattr(env, "default_headers", None)
    if isinstance(raw_defaults, dict):
        for raw_k, raw_v in raw_defaults.items():
            key = str(raw_k or "").strip()
            if key and raw_v is not None and str(raw_v).strip() != "":
                managed.add(key.lower())
    cleaned = str(profile_name).strip()
    if cleaned and cleaned.lower() != "none":
        inj = resolve_profile_inject_header(env, cleaned)
        if inj:
            managed.add(inj.lower())
    return frozenset(managed)


def _normalize_auth_path_for_compare(raw_path: str | None) -> str | None:
    text = str(raw_path or "").strip()
    if not text:
        return None
    if "://" in text:
        parsed = urlsplit(text)
        text = parsed.path or "/"
    elif "?" in text:
        text = text.split("?", 1)[0]
    cleaned = text.strip().lower()
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    cleaned = cleaned.rstrip("/") or "/"
    return cleaned


def _is_auth_lifecycle_endpoint(endpoint: ApiEndpoint, env: Environment | None) -> bool:
    """硬排除登录/注册/登出/令牌刷新端点，以及命中环境自身 auth_config/auth_profiles URL 的端点。"""
    ep_method = str(getattr(endpoint, "method", "") or "").upper()
    ep_path = _normalize_auth_path_for_compare(getattr(endpoint, "path", None))
    if not ep_path:
        return False
    if _AUTH_ENDPOINT_PATH_RE.search(ep_path):
        return True
    if env is None:
        return False

    configs: list[dict[str, Any]] = []
    raw_auth = getattr(env, "auth_config", None)
    if isinstance(raw_auth, dict) and raw_auth.get("type"):
        configs.append(raw_auth)
    raw_profiles = getattr(env, "auth_profiles", None)
    if isinstance(raw_profiles, dict):
        for cfg in raw_profiles.values():
            if isinstance(cfg, dict) and cfg.get("type"):
                configs.append(cfg)

    for cfg in configs:
        auth_type = str(cfg.get("type") or "").strip()
        if auth_type == "oauth2_client_credentials":
            cfg_path = _normalize_auth_path_for_compare(cfg.get("token_url"))
            cfg_method = "POST"
        else:
            cfg_path = _normalize_auth_path_for_compare(
                cfg.get("path_or_url") or cfg.get("token_url")
            )
            cfg_method = str(cfg.get("method") or "POST").upper()
        if cfg_path and cfg_path == ep_path and (not cfg_method or cfg_method == ep_method):
            return True
    return False


def _match_profile_token(token: str, profile_index: dict[str, str]) -> str | None:
    norm = token.strip().lower().replace("_", "-")
    if not norm:
        return None
    if norm in profile_index:
        return profile_index[norm]
    raw_low = token.strip().lower()
    if raw_low in profile_index:
        return profile_index[raw_low]
    if token.strip() == "管理员" and "admin" in profile_index:
        return profile_index["admin"]
    return None


def _build_profile_index(env: Environment) -> dict[str, str]:
    raw_profiles = getattr(env, "auth_profiles", None)
    if not isinstance(raw_profiles, dict):
        return {}
    index: dict[str, str] = {}
    for raw_name in raw_profiles.keys():
        name = str(raw_name).strip()
        if not name or name.lower() == "none":
            continue
        index.setdefault(name.lower(), name)
        index.setdefault(name.lower().replace("_", "-"), name)
    return index


def infer_endpoint_auth_profile(
    endpoint: ApiEndpoint,
    env: Environment | None,
    *,
    auth_posture: AuthPosture = "unknown",
    role_matrix: Sequence[str] | None = None,
    explicit_profile: str | None = None,
) -> str | None:
    """高置信度推断接口应绑定的环境命名 auth_profile（单层歧义一律返回 None）。"""
    if explicit_profile is not None:
        cleaned_explicit = str(explicit_profile).strip()
        if cleaned_explicit:
            return cleaned_explicit

    if env is None or auth_posture == "public":
        return None
    profile_index = _build_profile_index(env)
    if not profile_index:
        return None
    if _is_auth_lifecycle_endpoint(endpoint, env):
        return None

    ep_path = _normalize_auth_path_for_compare(getattr(endpoint, "path", None)) or "/"
    segments = [seg for seg in ep_path.split("/") if seg]

    # L1：静态路径段精确匹配（跳过路径参数与通用停用词）
    l1_hits: set[str] = set()
    for seg in segments:
        if _PATH_PARAM_SEGMENT_RE.match(seg) or seg in _STATIC_SEGMENT_STOPWORDS:
            continue
        hit = _match_profile_token(seg, profile_index)
        if hit is not None:
            l1_hits.add(hit)
    if l1_hits:
        return next(iter(l1_hits)) if len(l1_hits) == 1 else None

    # L2：OpenAPI tags 精确匹配
    l2_hits: set[str] = set()
    for tag in getattr(endpoint, "tags", None) or []:
        hit = _match_profile_token(str(tag), profile_index)
        if hit is not None:
            l2_hits.add(hit)
    if l2_hits:
        return next(iter(l2_hits)) if len(l2_hits) == 1 else None

    # L3：role_matrix 正向允许规则与排他性角色描述匹配（排除联合放行与否定/禁止语境）
    rm_hits: set[str] = set()
    for rule in role_matrix or ():
        rule_text = str(rule or "").strip()
        if not rule_text or _ROLE_MATRIX_DENY_RE.search(rule_text):
            continue
        prefixes = _PATH_PREFIX_RE.findall(rule_text)
        if prefixes and not any(
            ep_path == _normalize_auth_path_for_compare(p)
            or ep_path.startswith((_normalize_auth_path_for_compare(p) or "/") + "/")
            for p in prefixes
            if _normalize_auth_path_for_compare(p) not in {None, "/"}
        ):
            continue
        for tok in re.findall(r"[a-zA-Z0-9_-]+|管理员", rule_text):
            hit = _match_profile_token(tok, profile_index)
            if hit is not None:
                rm_hits.add(hit)
    if rm_hits:
        return next(iter(rm_hits)) if len(rm_hits) == 1 else None

    text_parts = [
        str(getattr(endpoint, "summary", None) or "").strip(),
        str(getattr(endpoint, "description", None) or "").strip(),
    ]
    combined = " ".join(p for p in text_parts if p)
    if not combined:
        return None
    if _JOINT_ROLE_RE.search(combined) or "403" in combined:
        return None
    if re.search(r"禁止|无权", combined):
        return None

    negated_profiles: set[str] = set()
    for nm in _NEGATED_ROLE_RE.finditer(combined):
        hit = _match_profile_token(nm.group(1), profile_index)
        if hit is not None:
            negated_profiles.add(hit)

    l3_hits: set[str] = set()
    for pattern in _EXCLUSIVE_ROLE_PATTERNS:
        for match in pattern.finditer(combined):
            hit = _match_profile_token(match.group(1), profile_index)
            if hit is not None and hit not in negated_profiles:
                l3_hits.add(hit)
    if len(l3_hits) == 1:
        return next(iter(l3_hits))
    return None


def validate_explicit_auth_profile(
    env: Environment | None,
    profile_name: str | None,
) -> str | None:
    """校验调用方显式传入的 default_auth_profile，合法返回归一化值，非法抛 ValueError。"""
    if profile_name is None:
        return None
    cleaned = str(profile_name).strip()
    if not cleaned:
        return None
    if cleaned.lower() == "none":
        return "none"
    if env is None:
        raise ValueError(
            f"default_auth_profile '{cleaned}' requires env_id to be specified"
        )
    raw_profiles = getattr(env, "auth_profiles", None)
    if not isinstance(raw_profiles, dict) or cleaned not in raw_profiles:
        raise ValueError(
            f"Unknown default_auth_profile '{cleaned}' in environment {env.id}"
        )
    return cleaned


def resolve_baseline_strip_auth_headers(
    env: Environment | None,
    endpoint: ApiEndpoint | None = None,
    profile_name: str | None = None,
) -> frozenset[str]:
    """计算基线/探测请求需剥离的环境托管鉴权占位符头名小写集合。

    仅覆盖环境实际托管注入的头（默认 `auth_config`、命名 `auth_profiles` 的
    `inject_header` 与非空 `default_headers`），并在环境注入端点声明的某个 apiKey
    头时同步剥离同组多备选 security 合成占位符；绝不无条件剥离环境未托管的
    `X-API-Key`。对 `profile_name='none'` 或无托管鉴权环境不做额外剥离。
    """
    if env is None:
        return frozenset()
    managed = set(resolve_profile_managed_auth_headers(env, profile_name))
    cleaned_profile = str(profile_name).strip() if profile_name is not None else ""
    if cleaned_profile.lower() == "none":
        return frozenset(managed)

    # 若当前环境或激活的命名槽位配置了动态认证方案（auth_managed），它已接管端点
    # 的默认 Bearer/Basic 鉴权，需剥离基线合成的 Authorization 占位符；但绝不无条件
    # 剥离环境未托管的端点 apiKey 头（仅当托管头命中该端点 apiKey 头组时才扩展）。
    auth_managed = False
    if cleaned_profile:
        raw_profiles = getattr(env, "auth_profiles", None)
        if isinstance(raw_profiles, dict):
            prof_cfg = raw_profiles.get(cleaned_profile)
            auth_managed = bool(
                isinstance(prof_cfg, dict) and str(prof_cfg.get("type") or "").strip()
            )
    else:
        raw_auth = getattr(env, "auth_config", None)
        auth_managed = bool(
            isinstance(raw_auth, dict) and str(raw_auth.get("type") or "").strip()
        )
    if auth_managed:
        managed.add("authorization")

    ep_apikey_lower = {h.lower() for h in _extract_apikey_header_names(endpoint)}
    if ep_apikey_lower and managed & ep_apikey_lower:
        managed.update(ep_apikey_lower)
    return frozenset(managed)


__all__ = [
    "AuthPosture",
    "_AUTH_PLACEHOLDER_TOKEN_RE",
    "_DEFAULT_AUTH_PLACEHOLDER_RE",
    "classify_auth_posture",
    "infer_endpoint_auth_profile",
    "project_declares_security",
    "resolve_baseline_strip_auth_headers",
    "resolve_env_managed_auth_headers",
    "resolve_primary_auth_header",
    "resolve_profile_inject_header",
    "resolve_profile_managed_auth_headers",
    "strip_managed_auth_placeholders",
    "validate_explicit_auth_profile",
]
