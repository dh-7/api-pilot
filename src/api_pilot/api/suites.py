"""REST API endpoints for managing test suites and triggering async Pytest runs."""

import os
from collections.abc import Callable
from pathlib import Path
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
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    get_current_principal,
    get_current_principal_detached,
    get_opaque_or_404,
    map_domain_errors,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import Environment, TestCase, TestSuite
from api_pilot.schemas import (
    DeleteResponse,
    TestSuiteCreate,
    TestSuiteRead,
    TestSuiteRunRequest,
    TestSuiteRunResponse,
    TestSuiteUpdate,
    TestSuiteYamlImportResult,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services import (
    PortableYamlError,
    SuiteRunValidationError,
    export_suites_yaml,
    import_suites_yaml,
    resolve_cases_dir,
    sync_project_suites_yaml,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.case_storage import validate_suite_setup_chain
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip

router = APIRouter(tags=["suites"])


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _get_suite_or_404(db: Session, suite_id: int) -> TestSuite:
    """Fetch a test suite by ID or raise a uniform anti-enumeration 404."""
    return get_opaque_or_404(db, TestSuite, suite_id)


def _get_env_in_project_or_404(db: Session, project_id: int, env_id: int) -> Environment:
    _ensure_valid_db_id(project_id)
    _ensure_valid_db_id(env_id)
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Environment {env_id} not found in project {project_id}",
        )
    return env


def _validate_suite_case_ids(db: Session, project_id: int, case_ids: list[int]) -> None:
    """Ensure every referenced case ID exists and belongs to the target project."""
    if not case_ids:
        return
    for cid in case_ids:
        if cid < 0 or cid > MAX_DB_INT32_ID:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test case {cid} not found",
            )
    rows = list(db.scalars(select(TestCase).where(TestCase.id.in_(set(case_ids)))).all())
    cases_by_id = {case.id: case for case in rows}

    for cid in case_ids:
        case = cases_by_id.get(cid)
        if case is None or case.project_id != project_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test case {cid} not found",
            )


def _resolve_runs_dir(settings: Settings) -> Path:
    """Resolve runs directory while honoring runtime env overrides in tests."""
    if settings.runs_dir != "./runs":
        return Path(settings.runs_dir)
    return Path(os.environ.get("RUNS_DIR") or settings.runs_dir)


@router.get("/projects/{pid}/suites", response_model=list[TestSuiteRead])
def list_suites(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
) -> list[TestSuite]:
    """List all test suites belonging to a project with optional pagination (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    total_count = int(
        db.scalar(select(func.count(TestSuite.id)).where(TestSuite.project_id == pid)) or 0
    )
    response.headers["X-Total-Count"] = str(total_count)

    stmt = select(TestSuite).where(TestSuite.project_id == pid).order_by(TestSuite.id)
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt).all())


@router.post(
    "/projects/{pid}/suites",
    response_model=TestSuiteRead,
    status_code=status.HTTP_201_CREATED,
)
def create_suite(
    pid: int,
    payload: TestSuiteCreate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuite:
    """Create a new ordered test suite and sync suites.yaml (maintainer+)."""
    require_project_access(db, principal, pid, min_role="maintainer")
    _validate_suite_case_ids(db, pid, payload.case_ids)
    with map_domain_errors({ValueError: status.HTTP_400_BAD_REQUEST}):
        validate_suite_setup_chain(
            db, project_id=pid, suite_id=None, setup_suite_id=payload.setup_suite_id
        )

    suite = TestSuite(
        project_id=pid,
        name=payload.name,
        case_ids=payload.case_ids,
        parallelism=payload.parallelism,
        timeout_seconds=payload.timeout_seconds,
        setup_suite_id=payload.setup_suite_id,
        persist_cookies=bool(payload.persist_cookies),
        setup_failure_policy=payload.setup_failure_policy,
    )
    db.add(suite)
    db.commit()
    db.refresh(suite)
    sync_project_suites_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    return suite


@router.get("/projects/{pid}/suites/export-yaml")
def export_project_suites_yaml(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Response:
    """Export all test suites of a project using portable case_code references (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    return Response(
        content=export_suites_yaml(db, pid),
        media_type="text/yaml; charset=utf-8",
    )


@router.post(
    "/projects/{pid}/suites/import-yaml",
    response_model=TestSuiteYamlImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_project_suites_yaml(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuiteYamlImportResult:
    """Import test suites from YAML (maintainer+)."""
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    with map_domain_errors({PortableYamlError: status.HTTP_400_BAD_REQUEST}):
        created, updated, suites = import_suites_yaml(
            db, pid, raw_bytes, cases_dir=resolve_cases_dir(settings)
        )

    return TestSuiteYamlImportResult(
        project_id=pid,
        created=created,
        updated=updated,
        total=len(suites),
        suites=[TestSuiteRead.model_validate(item) for item in suites],
    )


@router.get("/suites/{sid}", response_model=TestSuiteRead)
def get_suite(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuite:
    """Get a single test suite by ID (viewer+)."""
    suite = _get_suite_or_404(db, sid)
    require_project_access(db, principal, suite.project_id, min_role="viewer")
    return suite


@router.put("/suites/{sid}", response_model=TestSuiteRead)
def update_suite(
    sid: int,
    payload: TestSuiteUpdate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuite:
    """Update an existing test suite and sync suites.yaml (maintainer+)."""
    suite = _get_suite_or_404(db, sid)
    require_project_access(db, principal, suite.project_id, min_role="maintainer")
    updates = payload.model_dump(exclude_unset=True)

    if "case_ids" in updates and payload.case_ids is not None:
        _validate_suite_case_ids(db, suite.project_id, payload.case_ids)
        suite.case_ids = payload.case_ids

    if "name" in updates and payload.name is not None:
        suite.name = payload.name
    if "parallelism" in updates and payload.parallelism is not None:
        suite.parallelism = payload.parallelism
    if "timeout_seconds" in updates:
        suite.timeout_seconds = payload.timeout_seconds
    if "setup_suite_id" in updates:
        with map_domain_errors({ValueError: status.HTTP_400_BAD_REQUEST}):
            validate_suite_setup_chain(
                db,
                project_id=suite.project_id,
                suite_id=suite.id,
                setup_suite_id=payload.setup_suite_id,
            )
        suite.setup_suite_id = payload.setup_suite_id
    if "persist_cookies" in updates and payload.persist_cookies is not None:
        suite.persist_cookies = bool(payload.persist_cookies)
    if "setup_failure_policy" in updates and payload.setup_failure_policy is not None:
        suite.setup_failure_policy = payload.setup_failure_policy

    db.commit()
    db.refresh(suite)
    sync_project_suites_yaml(db, suite.project_id, cases_dir=resolve_cases_dir(settings))
    return suite


@router.delete("/suites/{sid}", response_model=DeleteResponse)
def delete_suite(
    sid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Delete a test suite by ID and sync suites.yaml (maintainer+)."""
    suite = _get_suite_or_404(db, sid)
    require_project_access(db, principal, suite.project_id, min_role="maintainer")
    project_id = suite.project_id
    suite_name = suite.name
    db.delete(suite)
    db.commit()
    sync_project_suites_yaml(db, project_id, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="suite.delete",
        resource_type="test_suite",
        resource_id=sid,
        project_id=project_id,
        principal=principal,
        detail={"name": suite_name},
        request=request,
    )
    return DeleteResponse(id=sid)


@router.post(
    "/suites/{sid}/run",
    response_model=TestSuiteRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_suite(
    sid: int,
    payload: TestSuiteRunRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> TestSuiteRunResponse:
    """Schedule asynchronous Pytest execution of a test suite against an env (maintainer+)."""
    from api_pilot.services.runner_service import prepare_suite_run_for_dispatch

    def _prepare(db: Session) -> tuple[TestSuiteRunResponse, Callable[[], None] | None]:
        suite = _get_suite_or_404(db, sid)
        require_project_access(db, principal, suite.project_id, min_role="maintainer")
        env = _get_env_in_project_or_404(db, suite.project_id, payload.env_id)

        runs_dir = _resolve_runs_dir(settings)
        cases_dir = resolve_cases_dir(settings)
        with map_domain_errors({SuiteRunValidationError: status.HTTP_400_BAD_REQUEST}):
            test_run, schedule_fn = prepare_suite_run_for_dispatch(
                db,
                suite,
                env,
                runs_dir=runs_dir,
                cases_dir=cases_dir,
                max_concurrent_runs=settings.max_concurrent_runs,
                mask_request_headers=settings.mask_request_headers,
                allow_private_network_urls=settings.allow_private_network_urls,
                allow_draft=payload.include_draft,
                settings=settings,
            )

        record_audit_log(
            db,
            action="suite.run",
            resource_type="test_run",
            resource_id=test_run.id,
            project_id=suite.project_id,
            principal=principal,
            detail={"suite_id": suite.id, "env_id": env.id},
            request=request,
        )
        return (
            TestSuiteRunResponse(
                run_id=test_run.id,
                suite_id=test_run.suite_id,
                env_id=payload.env_id,
                status="pending",
            ),
            schedule_fn,
        )

    resp, schedule_fn = await run_in_db_thread(request, _prepare)
    if schedule_fn is not None:
        schedule_fn()
    return resp


@router.get("/suites/{sid}/export-pytest")
def export_suite_pytest(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    env_id: Annotated[
        int | None,
        Query(ge=1, le=MAX_DB_INT32_ID, description="可选环境 ID（不导明文密钥）"),
    ] = None,
) -> Response:
    """按 setup_suite 拓扑展开套件并导出独立可执行 pytest + httpx ZIP 包（viewer+）。"""
    suite = _get_suite_or_404(db, sid)
    require_project_access(db, principal, suite.project_id, min_role="viewer")
    env_obj = (
        _get_env_in_project_or_404(db, suite.project_id, env_id) if env_id is not None else None
    )
    zip_bytes, filename = export_suite_as_pytest_zip(
        db,
        suite,
        env=env_obj,
        cases_dir=resolve_cases_dir(settings),
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )