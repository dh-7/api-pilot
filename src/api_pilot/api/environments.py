"""REST API endpoints for managing project test environments and encrypted secret_vars."""

from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_debug_rate_limit_async,
    get_current_principal,
    map_domain_errors,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.sec.crypto import encrypt_secret_dict, encrypt_secret_value
from api_pilot.core.sec.redact import (
    mask_url_userinfo,
    mask_webhook_url,
    redact_sensitive_payload,
    sanitize_headers_snapshot,
)
from api_pilot.core.security import (
    SSRFBlockedError,
    read_upload_bytes_limited,
    validate_static_outbound_url,
)
from api_pilot.models import Environment
from api_pilot.schemas import (
    DeleteResponse,
    EnvironmentAuthTestRequest,
    EnvironmentAuthTestResponse,
    EnvironmentCreate,
    EnvironmentHelperTestRequest,
    EnvironmentHelperTestResponse,
    EnvironmentRead,
    EnvironmentUpdate,
    EnvironmentYamlImportResult,
    dump_pre_var_preset_config,
)
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services import (
    DebugResourceNotFoundError,
    DebugValidationError,
    PortableYamlError,
    export_environments_yaml,
    import_environments_yaml,
    resolve_cases_dir,
    sync_project_environments_yaml,
    test_environment_auth,
    test_environment_helper,
)
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    get_effective_project_role,
    record_audit_log,
)

router = APIRouter(prefix="/projects/{pid}/environments", tags=["environments"])


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _validate_payload_env_id(env_id: int | None) -> None:
    """请求体携带环境 ID 时前置校验范围，越界直接 404 不触达数据库。"""
    if env_id is not None:
        _ensure_valid_db_id(env_id)


def _get_environment_or_404(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
    env_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> Environment:
    """Fetch an environment ensuring project RBAC access and ownership."""
    _ensure_valid_db_id(project_id)
    _ensure_valid_db_id(env_id)
    require_project_access(db, principal, project_id, min_role=min_role)
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    return env


_VIEWER_AUTH_META_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "method",
        "path_or_url",
        "token_url",
        "client_id",
        "client_secret_key",
        "scope",
        "audience",
        "inject_header",
        "token_prefix",
        "export_var",
        "extract_source",
        "extract_expr",
        "refresh_on_401",
    }
)


def _mask_viewer_auth_config(auth_config: dict[str, Any] | None) -> dict[str, Any] | None:
    """对 viewer 角色二次脱敏历史 auth_config 明文并剥离 URL 凭据。"""
    if not isinstance(auth_config, dict) or not auth_config:
        return None
    redacted = redact_sensitive_payload(
        auth_config,
        mask_sensitive_keys=True,
        exempt_keys=_VIEWER_AUTH_META_KEYS,
    )
    if not isinstance(redacted, dict):
        return None
    out: dict[str, Any] = {str(k): v for k, v in redacted.items()}
    for url_key in ("token_url", "path_or_url"):
        raw_url = out.get(url_key)
        if isinstance(raw_url, str):
            out[url_key] = mask_url_userinfo(raw_url)
    return out


def _mask_viewer_auth_profiles(profiles: dict[str, Any] | None) -> dict[str, Any]:
    """逐项脱敏 auth_profiles 中的历史明文凭据。"""
    if not isinstance(profiles, dict):
        return {}
    out: dict[str, Any] = {}
    for name, cfg in profiles.items():
        if not isinstance(cfg, dict):
            continue
        masked = _mask_viewer_auth_config(cfg)
        out[str(name)] = masked if masked is not None else {}
    return out


def _mask_viewer_data_sources(sources: dict[str, Any] | None) -> dict[str, Any]:
    """对 viewer 数据源非 DSN 字段递归脱敏，并显式剥离 DSN userinfo/敏感查询参数。"""
    if not isinstance(sources, dict):
        return {}
    out: dict[str, Any] = {}
    for name, cfg in sources.items():
        if not isinstance(cfg, dict):
            continue
        has_dsn = "dsn" in cfg
        dsn = cfg.get("dsn")
        rest = {k: v for k, v in cfg.items() if k != "dsn"}
        redacted = redact_sensitive_payload(rest, mask_sensitive_keys=True)
        item = redacted if isinstance(redacted, dict) else {}
        if has_dsn:
            item["dsn"] = mask_url_userinfo(dsn) if isinstance(dsn, str) else dsn
        out[str(name)] = item
    return out


def _mask_viewer_service_urls(urls: dict[str, Any] | None) -> dict[str, str]:
    """对 viewer 服务映射 URL 剥离 userinfo 与敏感 query 参数。"""
    if not isinstance(urls, dict):
        return {}
    out: dict[str, str] = {}
    for alias, raw_url in urls.items():
        if not isinstance(raw_url, str):
            continue
        masked = mask_url_userinfo(raw_url)
        out[str(alias)] = masked if isinstance(masked, str) else raw_url
    return out


def _mask_viewer_global_vars(global_vars: dict[str, Any] | None) -> dict[str, Any]:
    """对 viewer 角色递归脱敏 global_vars（含嵌套对象、列表与内联凭据），防止明文外泄。"""
    if not isinstance(global_vars, dict):
        return {}
    redacted = redact_sensitive_payload(global_vars, mask_sensitive_keys=True)
    return redacted if isinstance(redacted, dict) else {}


def _mask_viewer_helper_hooks(helper_hooks: dict[str, Any] | None) -> dict[str, Any]:
    """对 viewer 角色额外脱敏 helper_hooks 的 URL 凭证与普通头中的敏感值。"""
    if not isinstance(helper_hooks, dict):
        return {}
    out: dict[str, Any] = {}
    for name, cfg in helper_hooks.items():
        if not isinstance(cfg, dict):
            continue
        item = dict(cfg)
        if isinstance(item.get("url"), str):
            item["url"] = mask_webhook_url(item["url"])
        item["headers"] = sanitize_headers_snapshot(item.get("headers"), mask_headers=True)
        out[str(name)] = item
    return out


def _mask_viewer_pre_var_presets(presets: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(presets, dict):
        return {}
    redacted = redact_sensitive_payload(presets, mask_sensitive_keys=True)
    return redacted if isinstance(redacted, dict) else {}


@router.get("", response_model=list[EnvironmentRead])
def list_environments(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[EnvironmentRead]:
    """List all environments belonging to a project (viewer+; masks sensitive global_vars)."""
    require_project_access(db, principal, pid, min_role="viewer")
    effective_role = get_effective_project_role(db, principal, pid)
    is_viewer_only = not principal.is_superadmin and (
        effective_role is None or ROLE_LEVELS.get(effective_role, 0) < ROLE_LEVELS["maintainer"]
    )
    stmt = (
        select(Environment)
        .where(Environment.project_id == pid)
        .order_by(Environment.id)
    )
    rows = list(db.scalars(stmt).all())
    if not is_viewer_only:
        return [EnvironmentRead.model_validate(item) for item in rows]
    return [
        EnvironmentRead.model_validate(item).model_copy(
            update={
                "base_url": mask_url_userinfo(item.base_url) or item.base_url,
                "service_urls": _mask_viewer_service_urls(item.service_urls),
                "auth_config": _mask_viewer_auth_config(item.auth_config),
                "auth_profiles": _mask_viewer_auth_profiles(item.auth_profiles),
                "data_sources": _mask_viewer_data_sources(item.data_sources),
                "global_vars": _mask_viewer_global_vars(item.global_vars),
                "default_headers": sanitize_headers_snapshot(
                    item.default_headers, mask_headers=True
                ),
                "pre_var_presets": _mask_viewer_pre_var_presets(item.pre_var_presets),
                "helper_hooks": _mask_viewer_helper_hooks(item.helper_hooks_masked),
            }
        )
        for item in rows
    ]


def _validate_single_auth_urls(auth_config: dict[str, Any] | None) -> None:
    if not isinstance(auth_config, dict):
        return
    if auth_config.get("type") == "oauth2_client_credentials":
        raw_tok = str(auth_config.get("token_url") or "").strip()
        if raw_tok.startswith(("http://", "https://")):
            validate_static_outbound_url(raw_tok, allow_private_networks=True)
    elif auth_config.get("type") == "http_login":
        raw_login = str(auth_config.get("path_or_url") or "").strip()
        if raw_login.startswith(("http://", "https://")):
            validate_static_outbound_url(raw_login, allow_private_networks=True)


def _validate_env_urls_payload(
    *,
    base_url: str | None = None,
    service_urls: dict[str, str] | None = None,
    auth_config: dict[str, Any] | None = None,
    auth_profiles: dict[str, dict[str, Any]] | None = None,
    helper_hooks: dict[str, dict[str, Any]] | None = None,
) -> tuple[str | None, dict[str, str] | None]:
    """校验环境、多服务映射与外部 Helper Hook URL（防云元数据 SSRF，运行期强拦私网）。"""
    clean_base: str | None = None
    clean_services: dict[str, str] | None = None
    with map_domain_errors({SSRFBlockedError: status.HTTP_400_BAD_REQUEST}):
        if base_url is not None:
            clean_base = validate_static_outbound_url(base_url, allow_private_networks=True)
        if service_urls is not None:
            clean_services = {
                alias: validate_static_outbound_url(str(raw_url), allow_private_networks=True)
                for alias, raw_url in service_urls.items()
            }
        _validate_single_auth_urls(auth_config)
        if isinstance(auth_profiles, dict):
            for prof_cfg in auth_profiles.values():
                _validate_single_auth_urls(prof_cfg)
        if isinstance(helper_hooks, dict):
            for hook_cfg in helper_hooks.values():
                if isinstance(hook_cfg, dict) and hook_cfg.get("url"):
                    hook_cfg["url"] = validate_static_outbound_url(
                        str(hook_cfg["url"]),
                        allow_private_networks=True,
                    )
    return clean_base, clean_services


def _encrypt_helper_hooks_for_storage(
    incoming_hooks: dict[str, dict[str, Any]],
    *,
    existing_hooks: dict[str, Any] | None = None,
    existing_hooks_masked: dict[str, Any] | None = None,
    incoming_fields_set: dict[str, set[str]] | None = None,
) -> dict[str, dict[str, Any]]:
    """对 helper_hooks.*.secret_headers 强制 AES-GCM 加密，更新时按基线合并保留既有密文。"""
    existing_map = existing_hooks if isinstance(existing_hooks, dict) else {}
    masked_map = existing_hooks_masked if isinstance(existing_hooks_masked, dict) else {}
    result: dict[str, dict[str, Any]] = {}
    for hook_name, raw_cfg in incoming_hooks.items():
        cfg_copy = dict(raw_cfg)
        incoming_sec = cfg_copy.get("secret_headers")
        prev_cfg = existing_map.get(hook_name)
        prev_sec = (
            dict(prev_cfg.get("secret_headers") or {})
            if isinstance(prev_cfg, dict) and isinstance(prev_cfg.get("secret_headers"), dict)
            else {}
        )
        prev_masked_cfg = masked_map.get(hook_name)
        prev_masked = (
            dict(prev_masked_cfg.get("secret_headers_masked") or {})
            if isinstance(prev_masked_cfg, dict)
            and isinstance(prev_masked_cfg.get("secret_headers_masked"), dict)
            else {}
        )
        next_sec: dict[str, str] = dict(prev_sec)
        fields_set = (
            incoming_fields_set.get(str(hook_name))
            if isinstance(incoming_fields_set, dict)
            else None
        )
        secret_headers_omitted = fields_set is not None and "secret_headers" not in fields_set
        if not secret_headers_omitted and isinstance(incoming_sec, dict):
            for hk, hv in incoming_sec.items():
                hk_s = str(hk).strip()
                if not hk_s or hv is None:
                    continue
                hv_s = str(hv)
                if hv_s in {"", "***", "****"} or (
                    hk_s in prev_masked and hv_s == prev_masked[hk_s]
                ):
                    if hk_s in prev_sec:
                        next_sec[hk_s] = prev_sec[hk_s]
                else:
                    next_sec[hk_s] = encrypt_secret_value(hv_s, force=True)
        cfg_copy["secret_headers"] = next_sec
        result[str(hook_name)] = cfg_copy
    return result


@router.post("", response_model=EnvironmentRead, status_code=status.HTTP_201_CREATED)
def create_environment(
    pid: int,
    payload: EnvironmentCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Environment:
    """Create a new test environment with optional encrypted secret_vars (maintainer+)."""
    require_project_access(db, principal, pid, min_role="maintainer")
    auth_dict = payload.auth_config.model_dump() if payload.auth_config is not None else None
    auth_profiles_dict = {
        k: v.model_dump() for k, v in (payload.auth_profiles or {}).items()
    }
    data_sources_dict = {
        k: v.model_dump() for k, v in (payload.data_sources or {}).items()
    }
    pre_var_presets_dict = {
        k: dump_pre_var_preset_config(v)
        for k, v in (payload.pre_var_presets or {}).items()
    }
    raw_helper_hooks_dict = {
        k: v.model_dump() for k, v in (payload.helper_hooks or {}).items()
    }
    clean_base, clean_services = _validate_env_urls_payload(
        base_url=payload.base_url,
        service_urls=payload.service_urls,
        auth_config=auth_dict,
        auth_profiles=auth_profiles_dict,
        helper_hooks=raw_helper_hooks_dict,
    )
    encrypted_helper_hooks = _encrypt_helper_hooks_for_storage(raw_helper_hooks_dict)
    cleaned_secrets = encrypt_secret_dict(
        {
            str(k): str(v)
            for k, v in (payload.secret_vars or {}).items()
            if str(k).strip() and str(v) != ""
        },
        force=True,
    )
    env = Environment(
        project_id=pid,
        name=payload.name,
        base_url=clean_base or payload.base_url,
        global_vars=payload.global_vars,
        secret_vars=cleaned_secrets,
        default_headers=dict(payload.default_headers or {}),
        verify_tls=bool(payload.verify_tls),
        service_urls=clean_services or {},
        auth_config=auth_dict,
        auth_profiles=auth_profiles_dict,
        data_sources=data_sources_dict,
        pre_var_presets=pre_var_presets_dict,
        helper_hooks=encrypted_helper_hooks,
    )
    db.add(env)
    db.commit()
    db.refresh(env)
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="environment.create",
        resource_type="environment",
        resource_id=env.id,
        project_id=pid,
        principal=principal,
        detail={"name": env.name, "secret_keys": env.secret_keys},
        request=request,
    )
    return env


@router.get("/export-yaml")
def export_project_environments_yaml(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    mask_secrets: Annotated[
        bool,
        Query(description="Mask sensitive global_vars keys such as token/secret/password/key"),
    ] = True,
) -> Response:
    """Export all environments of a project as portable UTF-8 YAML (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    effective_role = get_effective_project_role(db, principal, pid)
    effective_mask = mask_secrets
    if not principal.is_superadmin and (
        effective_role is None or ROLE_LEVELS.get(effective_role, 0) < ROLE_LEVELS["maintainer"]
    ):
        effective_mask = True
    return Response(
        content=export_environments_yaml(db, pid, mask_secrets=effective_mask),
        media_type="text/yaml; charset=utf-8",
    )


@router.post(
    "/import-yaml",
    response_model=EnvironmentYamlImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_project_environments_yaml(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EnvironmentYamlImportResult:
    """Import environments from an uploaded YAML file (maintainer+)."""
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    with map_domain_errors({PortableYamlError: status.HTTP_400_BAD_REQUEST}):
        created, updated, envs = import_environments_yaml(
            db, pid, raw_bytes, cases_dir=resolve_cases_dir(settings)
        )

    return EnvironmentYamlImportResult(
        project_id=pid,
        created=created,
        updated=updated,
        total=len(envs),
        environments=[EnvironmentRead.model_validate(item) for item in envs],
    )


@router.post("/test-auth", response_model=EnvironmentAuthTestResponse)
async def test_project_environment_auth(
    pid: int,
    payload: EnvironmentAuthTestRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EnvironmentAuthTestResponse:
    """在受控隔离子进程中测试环境自动鉴权配置连通性（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    _validate_payload_env_id(payload.env_id)
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    response.headers["Cache-Control"] = "no-store"
    with map_domain_errors(
        {DebugResourceNotFoundError: status.HTTP_404_NOT_FOUND},
        dynamic_status_types=(DebugValidationError,),
        default_status=status.HTTP_400_BAD_REQUEST,
    ):
        return await test_environment_auth(db, pid, payload, settings=settings)


@router.post("/test-helper", response_model=EnvironmentHelperTestResponse)
async def test_project_environment_helper(
    pid: int,
    payload: EnvironmentHelperTestRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EnvironmentHelperTestResponse:
    """在受控隔离子进程中测试外部 HTTP Helper Hook 连通性（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    _validate_payload_env_id(payload.env_id)
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    response.headers["Cache-Control"] = "no-store"
    with map_domain_errors(
        {DebugResourceNotFoundError: status.HTTP_404_NOT_FOUND},
        dynamic_status_types=(DebugValidationError,),
        default_status=status.HTTP_400_BAD_REQUEST,
    ):
        return await test_environment_helper(db, pid, payload, settings=settings)


@router.get("/{eid}", response_model=EnvironmentRead)
def get_environment(
    pid: int,
    eid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EnvironmentRead:
    """获取单个环境详情（viewer+；只读成员脱敏凭据）。"""
    env = _get_environment_or_404(db, principal, pid, eid, min_role="viewer")
    item = EnvironmentRead.model_validate(env)
    effective_role = get_effective_project_role(db, principal, pid)
    is_viewer_only = not principal.is_superadmin and (
        effective_role is None or ROLE_LEVELS.get(effective_role, 0) < ROLE_LEVELS["maintainer"]
    )
    if not is_viewer_only:
        return item
    return item.model_copy(
        update={
            "base_url": mask_url_userinfo(item.base_url) or item.base_url,
            "service_urls": _mask_viewer_service_urls(item.service_urls),
            "auth_config": _mask_viewer_auth_config(item.auth_config),
            "auth_profiles": _mask_viewer_auth_profiles(item.auth_profiles),
            "data_sources": _mask_viewer_data_sources(item.data_sources),
            "global_vars": _mask_viewer_global_vars(item.global_vars),
            "default_headers": sanitize_headers_snapshot(
                item.default_headers, mask_headers=True
            ),
            "pre_var_presets": _mask_viewer_pre_var_presets(item.pre_var_presets),
            "helper_hooks": _mask_viewer_helper_hooks(item.helper_hooks),
        }
    )


@router.put("/{eid}", response_model=EnvironmentRead)
def update_environment(
    pid: int,
    eid: int,
    payload: EnvironmentUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Environment:
    """Update an existing test environment and sync environments.yaml (maintainer+)."""
    env = _get_environment_or_404(db, principal, pid, eid, min_role="maintainer")
    updates = payload.model_dump(exclude_unset=True)
    if "auth_config" in updates and payload.auth_config is not None:
        updates["auth_config"] = payload.auth_config.model_dump()
    if "auth_profiles" in updates and payload.auth_profiles is not None:
        updates["auth_profiles"] = {
            k: v.model_dump() for k, v in payload.auth_profiles.items()
        }
    if "data_sources" in updates and payload.data_sources is not None:
        updates["data_sources"] = {
            k: v.model_dump() for k, v in payload.data_sources.items()
        }
    if "pre_var_presets" in updates and payload.pre_var_presets is not None:
        updates["pre_var_presets"] = {
            k: dump_pre_var_preset_config(v) for k, v in payload.pre_var_presets.items()
        }
    raw_update_hooks: dict[str, dict[str, Any]] | None = None
    hook_fields_set: dict[str, set[str]] | None = None
    if "helper_hooks" in updates and payload.helper_hooks is not None:
        raw_update_hooks = {k: v.model_dump() for k, v in payload.helper_hooks.items()}
        hook_fields_set = {
            str(k): set(v.model_fields_set) for k, v in payload.helper_hooks.items()
        }
    clean_base, clean_services = _validate_env_urls_payload(
        base_url=str(updates["base_url"]) if updates.get("base_url") is not None else None,
        service_urls=(
            dict(updates["service_urls"])
            if isinstance(updates.get("service_urls"), dict)
            else None
        ),
        auth_config=(
            dict(updates["auth_config"])
            if isinstance(updates.get("auth_config"), dict)
            else None
        ),
        auth_profiles=(
            dict(updates["auth_profiles"])
            if isinstance(updates.get("auth_profiles"), dict)
            else None
        ),
        helper_hooks=raw_update_hooks,
    )
    if raw_update_hooks is not None:
        updates["helper_hooks"] = _encrypt_helper_hooks_for_storage(
            raw_update_hooks,
            existing_hooks=env.helper_hooks,
            existing_hooks_masked=env.helper_hooks_masked,
            incoming_fields_set=hook_fields_set,
        )
    if clean_base is not None:
        updates["base_url"] = clean_base
    if clean_services is not None:
        updates["service_urls"] = clean_services
    if "secret_vars" in updates:
        incoming_secrets_raw = updates.pop("secret_vars")
        # 路由层纵深兜底：显式 None 绝不静默清空既有密文（Schema 已先行拒 422）
        if incoming_secrets_raw is not None:
            incoming_secrets = (
                incoming_secrets_raw if isinstance(incoming_secrets_raw, dict) else {}
            )
            existing_secrets = dict(env.secret_vars or {})
            existing_masked = env.secret_vars_masked
            next_secrets: dict[str, str] = {}
            for k, v in incoming_secrets.items():
                key_str = str(k).strip()
                if not key_str:
                    continue
                val_str = str(v)
                # Preserve existing encrypted value when client echoes blank or masked placeholder
                if val_str in {"", "***", "****"} or (
                    key_str in existing_masked and val_str == existing_masked[key_str]
                ):
                    if key_str in existing_secrets:
                        next_secrets[key_str] = existing_secrets[key_str]
                else:
                    # 外部明文写入强制加密，防止伪造 enc:v1:/enc:v2: 前缀绕过加密破坏全平台密钥轮转
                    next_secrets[key_str] = encrypt_secret_value(val_str, force=True)
            env.secret_vars = next_secrets

    for field, value in updates.items():
        setattr(env, field, value)
    db.commit()
    db.refresh(env)
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="environment.update",
        resource_type="environment",
        resource_id=env.id,
        project_id=pid,
        principal=principal,
        detail={"name": env.name, "secret_keys": env.secret_keys},
        request=request,
    )
    return env


@router.delete("/{eid}", response_model=DeleteResponse)
def delete_environment(
    pid: int,
    eid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Delete an environment by ID and resync environments.yaml (maintainer+)."""
    env = _get_environment_or_404(db, principal, pid, eid, min_role="maintainer")
    env_name = env.name
    db.delete(env)
    db.commit()
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="environment.delete",
        resource_type="environment",
        resource_id=eid,
        project_id=pid,
        principal=principal,
        detail={"name": env_name},
        request=request,
    )
    return DeleteResponse(id=eid)