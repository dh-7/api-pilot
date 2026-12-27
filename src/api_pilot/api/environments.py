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
    EnvironmentRead,
    EnvironmentUpdate,
    EnvironmentYamlImportResult,
)
from api_pilot.schemas.auth import ProjectRole
from api_pilot.services import (
    DebugResourceNotFoundError,
    DebugValidationError,
    PortableYamlError,
    export_environments_yaml,
    import_environments_yaml,
    resolve_cases_dir,
    sync_project_environments_yaml,
    test_environment_auth,
)
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    get_effective_project_role,
    record_audit_log,
)

router = APIRouter(prefix="/projects/{pid}/environments", tags=["environments"])


def _get_environment_or_404(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
    env_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> Environment:
    """Fetch an environment ensuring project RBAC access and ownership."""
    require_project_access(db, principal, project_id, min_role=min_role)
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Environment {env_id} not found in project {project_id}",
        )
    return env


def _mask_viewer_global_vars(global_vars: dict[str, Any] | None) -> dict[str, Any]:
    """对 viewer 角色递归脱敏 global_vars（含嵌套对象、列表与内联凭据），防止明文外泄。"""
    if not isinstance(global_vars, dict):
        return {}
    redacted = redact_sensitive_payload(global_vars, mask_sensitive_keys=True)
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
                "global_vars": _mask_viewer_global_vars(item.global_vars),
                "default_headers": sanitize_headers_snapshot(
                    item.default_headers, mask_headers=True
                ),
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
) -> tuple[str | None, dict[str, str] | None]:
    """校验环境及多服务映射 URL（防云元数据 SSRF，允许私网配置在执行器阶段强拦截）。"""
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
    return clean_base, clean_services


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
    clean_base, clean_services = _validate_env_urls_payload(
        base_url=payload.base_url,
        service_urls=payload.service_urls,
        auth_config=auth_dict,
        auth_profiles=auth_profiles_dict,
    )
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
    await enforce_debug_rate_limit_async(request, principal, settings)
    response.headers["Cache-Control"] = "no-store"
    with map_domain_errors(
        {DebugResourceNotFoundError: status.HTTP_404_NOT_FOUND},
        dynamic_status_types=(DebugValidationError,),
        default_status=status.HTTP_400_BAD_REQUEST,
    ):
        return await test_environment_auth(db, pid, payload, settings=settings)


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
    )
    if clean_base is not None:
        updates["base_url"] = clean_base
    if clean_services is not None:
        updates["service_urls"] = clean_services
    if "secret_vars" in updates:
        incoming_secrets = updates.pop("secret_vars") or {}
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