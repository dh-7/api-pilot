"""REST API endpoints for managing projects, bundles, and project LLM usage."""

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

from api_pilot.api.deps import get_current_principal, map_domain_errors, require_project_access
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import Project
from api_pilot.schemas import (
    DeleteResponse,
    DomainContextSpec,
    ProjectBundleImportResult,
    ProjectCreate,
    ProjectDomainContextRead,
    ProjectLLMUsageSummary,
    ProjectRead,
    ProjectUpdate,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services import (
    PortableYamlError,
    delete_project_cases_dir,
    export_project_bundle_yaml,
    import_project_bundle_yaml,
    resolve_cases_dir,
)
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    forbid_api_token,
    get_effective_project_role,
    grant_project_creator_admin,
    list_accessible_project_ids,
    record_audit_log,
)
from api_pilot.services.domain_context import (
    compute_domain_context_stats,
    dump_domain_context_for_storage,
    parse_domain_context,
)
from api_pilot.services.llm_usage_service import get_llm_usage_summary

router = APIRouter(prefix="/projects", tags=["projects"])


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _assert_can_create_project(principal: AuthPrincipal) -> None:
    if principal.is_superadmin:
        return
    if principal.auth_method == "api_token":
        if principal.token_project_id is not None or principal.token_role == "viewer":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: API token is not permitted to create projects",
            )


@router.get("", response_model=list[ProjectRead])
def list_projects(
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[Project]:
    """List projects accessible to the current principal ordered by ID."""
    accessible = list_accessible_project_ids(db, principal)
    stmt = select(Project).order_by(Project.id)
    if accessible is not None:
        if not accessible:
            return []
        stmt = stmt.where(Project.id.in_(accessible))
    return list(db.scalars(stmt).all())


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Project:
    """Create a new project and grant creator project-admin role."""
    _assert_can_create_project(principal)
    project = Project(
        name=payload.name,
        description=payload.description,
        auto_approve_on_trial_pass=payload.auto_approve_on_trial_pass,
        domain_context=dump_domain_context_for_storage(payload.domain_context),
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    grant_project_creator_admin(db, project_id=project.id, principal=principal)
    record_audit_log(
        db,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
        principal=principal,
        detail={"name": project.name},
        request=request,
    )
    return project


@router.post(
    "/import-bundle",
    response_model=ProjectBundleImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_bundle(
    file: Annotated[UploadFile, File(...)],
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ProjectBundleImportResult:
    """Import a complete portable project YAML bundle into a new project."""
    _assert_can_create_project(principal)
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    with map_domain_errors({PortableYamlError: status.HTTP_400_BAD_REQUEST}):
        summary = import_project_bundle_yaml(
            db, raw_bytes, cases_dir=resolve_cases_dir(settings)
        )
    result = ProjectBundleImportResult.model_validate(summary)
    grant_project_creator_admin(db, project_id=result.project_id, principal=principal)
    record_audit_log(
        db,
        action="project.import_bundle",
        resource_type="project",
        resource_id=result.project_id,
        project_id=result.project_id,
        principal=principal,
        detail={"project_name": result.project_name},
        request=request,
    )
    return result


@router.get("/{pid}", response_model=ProjectRead)
def get_project(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Project:
    """Get a single project by ID (viewer+)."""
    _ensure_valid_db_id(pid)
    return require_project_access(db, principal, pid, min_role="viewer")


@router.put("/{pid}", response_model=ProjectRead)
def update_project(
    pid: int,
    payload: ProjectUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Project:
    """Update an existing project's name or description (project admin)."""
    forbid_api_token(principal, "project configuration update")
    _ensure_valid_db_id(pid)
    project = require_project_access(db, principal, pid, min_role="admin")
    updates = payload.model_dump(exclude_unset=True)
    if "name" in updates and payload.name is not None:
        project.name = payload.name
    if "description" in updates:
        project.description = payload.description
    if "auto_approve_on_trial_pass" in updates and payload.auto_approve_on_trial_pass is not None:
        project.auto_approve_on_trial_pass = payload.auto_approve_on_trial_pass
    if "domain_context" in updates:
        project.domain_context = dump_domain_context_for_storage(payload.domain_context)
    db.commit()
    db.refresh(project)
    record_audit_log(
        db,
        action="project.update",
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
        principal=principal,
        detail={"fields": sorted(updates.keys())},
        request=request,
    )
    return project


@router.get("/{pid}/domain-context", response_model=ProjectDomainContextRead)
def get_project_domain_context(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ProjectDomainContextRead:
    """获取项目级持久化结构化领域业务上下文（viewer+）。"""
    _ensure_valid_db_id(pid)
    project = require_project_access(db, principal, pid, min_role="viewer")
    spec = parse_domain_context(getattr(project, "domain_context", None))
    return ProjectDomainContextRead(
        project_id=project.id,
        domain_context=spec,
        stats=compute_domain_context_stats(spec),
    )


@router.put("/{pid}/domain-context", response_model=ProjectDomainContextRead)
def update_project_domain_context(
    pid: int,
    payload: DomainContextSpec,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ProjectDomainContextRead:
    """更新项目级持久化结构化领域业务上下文（maintainer+，写入审计日志）。"""
    _ensure_valid_db_id(pid)
    project = require_project_access(db, principal, pid, min_role="maintainer")
    project.domain_context = dump_domain_context_for_storage(payload)
    db.commit()
    db.refresh(project)
    stats = compute_domain_context_stats(payload)
    record_audit_log(
        db,
        action="project.update_domain_context",
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
        principal=principal,
        detail={
            "business_rules_count": stats.business_rules_count,
            "state_machines_count": stats.state_machines_count,
            "error_codes_count": stats.error_codes_count,
            "role_matrix_count": stats.role_matrix_count,
            "total_chars": stats.total_chars,
        },
        request=request,
    )
    return ProjectDomainContextRead(
        project_id=project.id,
        domain_context=payload,
        stats=stats,
    )


@router.get("/{pid}/export-bundle")
def export_bundle(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    mask_secrets: Annotated[
        bool,
        Query(description="Mask sensitive global_vars keys in exported environments"),
    ] = True,
) -> Response:
    """Export an entire project (environments, data files, cases, suites) as YAML (viewer+)."""
    _ensure_valid_db_id(pid)
    project = require_project_access(db, principal, pid, min_role="viewer")
    effective_role = get_effective_project_role(db, principal, pid)
    effective_mask = mask_secrets
    if not principal.is_superadmin and (
        effective_role is None or ROLE_LEVELS.get(effective_role, 0) < ROLE_LEVELS["maintainer"]
    ):
        effective_mask = True
    content = export_project_bundle_yaml(
        db,
        project,
        cases_dir=resolve_cases_dir(settings),
        mask_secrets=effective_mask,
    )
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
    )


@router.get("/{pid}/llm-usage", response_model=ProjectLLMUsageSummary)
def get_project_llm_usage(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProjectLLMUsageSummary:
    """Return project-level LLM token usage ledger and daily quota summary (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    return get_llm_usage_summary(db, project_id=pid, days=days, limit=limit, settings=settings)


@router.delete("/{pid}", response_model=DeleteResponse)
def delete_project(
    pid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Delete a project, its cascade-owned resources, and its YAML cases directory (admin)."""
    forbid_api_token(principal, "project deletion")
    _ensure_valid_db_id(pid)
    project = require_project_access(db, principal, pid, min_role="admin")
    project_name = project.name
    db.delete(project)
    db.commit()
    delete_project_cases_dir(pid, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="project.delete",
        resource_type="project",
        resource_id=pid,
        project_id=None,
        principal=principal,
        detail={"deleted_project_id": pid, "name": project_name},
        request=request,
    )
    return DeleteResponse(id=pid)