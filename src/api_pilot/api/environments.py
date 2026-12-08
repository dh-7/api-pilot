"""REST API endpoints for managing project test environments and encrypted secret_vars."""

from typing import Annotated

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

from api_pilot.api.deps import get_current_principal, require_project_access
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import (
    SSRFBlockedError,
    read_upload_bytes_limited,
    validate_outbound_url,
)
from api_pilot.models import Environment
from api_pilot.schemas import (
    DeleteResponse,
    EnvironmentCreate,
    EnvironmentRead,
    EnvironmentUpdate,
    EnvironmentYamlImportResult,
)
from api_pilot.schemas.auth import ProjectRole
from api_pilot.services import (
    PortableYamlError,
    export_environments_yaml,
    import_environments_yaml,
    resolve_cases_dir,
    sync_project_environments_yaml,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log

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


@router.get("", response_model=list[EnvironmentRead])
def list_environments(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[Environment]:
    """List all environments belonging to a project (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    stmt = (
        select(Environment)
        .where(Environment.project_id == pid)
        .order_by(Environment.id)
    )
    return list(db.scalars(stmt).all())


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
    try:
        # 保存环境时校验合法 HTTP(S) 与云元数据硬红线；私网白名单策略在执行器发包时强制拦截
        validated_base_url = validate_outbound_url(
            payload.base_url,
            allow_private_networks=True,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    cleaned_secrets = {
        str(k): str(v)
        for k, v in (payload.secret_vars or {}).items()
        if str(k).strip() and str(v) != ""
    }
    env = Environment(
        project_id=pid,
        name=payload.name,
        base_url=validated_base_url,
        global_vars=payload.global_vars,
        secret_vars=cleaned_secrets,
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
    ] = False,
) -> Response:
    """Export all environments of a project as portable UTF-8 YAML (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    return Response(
        content=export_environments_yaml(db, pid, mask_secrets=mask_secrets),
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
    try:
        created, updated, envs = import_environments_yaml(
            db,
            pid,
            raw_bytes,
            cases_dir=resolve_cases_dir(settings),
        )
    except PortableYamlError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return EnvironmentYamlImportResult(
        project_id=pid,
        created=created,
        updated=updated,
        total=len(envs),
        environments=[EnvironmentRead.model_validate(item) for item in envs],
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
    if "base_url" in updates and updates["base_url"] is not None:
        try:
            updates["base_url"] = validate_outbound_url(
                str(updates["base_url"]),
                allow_private_networks=True,
            )
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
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
                next_secrets[key_str] = val_str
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