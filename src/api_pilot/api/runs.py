"""REST API endpoints for querying test execution runs and diagnosing case results."""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from api_pilot.api.deps import (
    enforce_llm_rate_limit_async,
    escape_like as _escape_like,
    get_current_principal,
    get_current_principal_detached,
    get_llm_client,
    get_opaque_or_404,
    map_domain_errors,
    paginate_scalars,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.llm_client import (
    LLMClient,
    LLMClientError,
    LLMConfigNotFoundError,
    LLMQuotaExceededError,
)
from api_pilot.models import CaseResult, Environment, Project, TestRun, TestSuite
from api_pilot.schemas import (
    CaseResultRead,
    DiagnoseFailedRequest,
    DiagnoseRequest,
    RunBatchDiagnoseResponse,
    RunComparisonRead,
    TestRunDetailRead,
    TestRunRead,
    TestRunStatus,
    TestSuiteRunResponse,
)
from api_pilot.schemas.ai_job import AiGenerationJobRead
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.schedule import ProjectFlakyReport, ProjectTrendsReport
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services import (
    CaseResultNotFoundError,
    InvalidCaseDiagnosisStateError,
    InvalidRunCancelStateError,
    RunNotDiagnosableStateError,
    SuiteRunValidationError,
    TestRunNotFoundError,
    build_report_payload_from_run,
    cancel_suite_run,
    create_and_schedule_suite_run_async,
    diagnose_case_result,
    diagnose_run_failed_cases,
    evaluate_project_coverage,
    export_run_html_report,
    export_run_junit_xml,
    resolve_cases_dir,
)
from api_pilot.services.ai_job_service import (
    AiJobActiveLimitError,
    AiJobConflictError,
    AiJobResourceNotFoundError,
    AiJobValidationError,
    submit_diagnose_run_job,
)
from api_pilot.services.ai_jobs.submitters import build_embedded_ai_job_scheduler
from api_pilot.services.analytics_service import get_project_flaky_cases, get_project_trends
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.report_exporter import build_run_comparison
from api_pilot.services.runner_service import prepare_suite_run_for_dispatch

router = APIRouter(tags=["runs"])
_DEFAULT_SCHEDULE_SUITE_RUN_ASYNC = create_and_schedule_suite_run_async
_ALLOWED_CASE_RESULT_STATUSES = frozenset(
    {"passed", "failed", "error", "skipped", "pending", "running"}
)
_MAX_STATUS_FILTER_SEGMENTS = 10


_RUN_ERRORS: dict[type[BaseException], int] = {
    LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobActiveLimitError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobConflictError: status.HTTP_409_CONFLICT,
    TestRunNotFoundError: status.HTTP_404_NOT_FOUND,
    CaseResultNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobResourceNotFoundError: status.HTTP_404_NOT_FOUND,
    LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
    InvalidRunCancelStateError: status.HTTP_400_BAD_REQUEST,
    SuiteRunValidationError: status.HTTP_400_BAD_REQUEST,
    RunNotDiagnosableStateError: status.HTTP_400_BAD_REQUEST,
    InvalidCaseDiagnosisStateError: status.HTTP_400_BAD_REQUEST,
    AiJobValidationError: status.HTTP_400_BAD_REQUEST,
}


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _assert_run_project_access(
    db: Session,
    principal: AuthPrincipal,
    run: TestRun,
    *,
    min_role: ProjectRole = "viewer",
) -> None:
    suite = db.get(TestSuite, run.suite_id)
    if suite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    require_project_access(db, principal, suite.project_id, min_role=min_role)


@router.get("/runs/{rid}", response_model=TestRunDetailRead)
def get_run_detail(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    include_results: Annotated[
        bool,
        Query(description="Whether to include full case_results list (default true)"),
    ] = True,
) -> TestRun | TestRunDetailRead:
    """Fetch a test run summary and optionally its per-case execution results (viewer+)."""
    _ensure_valid_db_id(rid)
    if include_results:
        stmt = (
            select(TestRun)
            .options(selectinload(TestRun.case_results))
            .where(TestRun.id == rid)
        )
        test_run = db.scalar(stmt)
    else:
        test_run = db.get(TestRun, rid)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="viewer")
    if include_results:
        test_run.case_results.sort(key=lambda item: item.id)
        return test_run
    return TestRunDetailRead(
        id=test_run.id,
        suite_id=test_run.suite_id,
        env_id=test_run.env_id,
        status=test_run.status,  # type: ignore[arg-type]
        total=test_run.total,
        passed=test_run.passed,
        failed=test_run.failed,
        skipped=test_run.skipped,
        duration_ms=test_run.duration_ms,
        trigger_source=test_run.trigger_source,
        schedule_id=test_run.schedule_id,
        worker_id=test_run.worker_id,
        timeout_seconds=test_run.timeout_seconds,
        allow_draft=test_run.allow_draft,
        parent_run_id=test_run.parent_run_id,
        started_at=test_run.started_at,
        finished_at=test_run.finished_at,
        case_results=[],
    )


@router.get("/runs/{rid}/case-results", response_model=list[CaseResultRead])
def list_run_case_results(
    rid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    result_status: Annotated[
        str | None,
        Query(
            alias="status",
            max_length=200,
            description="Filter by status (supports comma-separated values)",
        ),
    ] = None,
    diagnosis_category: Annotated[
        str | None,
        Query(max_length=200, description="Filter by AI diagnosis category"),
    ] = None,
    keyword: Annotated[
        str | None,
        Query(max_length=200, description="Substring filter on case_name or error_msg"),
    ] = None,
    include_payload: Annotated[
        bool,
        Query(description="Include full actual_request and actual_response JSON"),
    ] = False,
    limit: Annotated[int, Query(ge=1, le=200, description="Page size")] = 50,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
) -> list[CaseResultRead]:
    """Paginated case results query for a run with optional lazy payload loading (viewer+)."""
    _ensure_valid_db_id(rid)
    test_run = db.get(TestRun, rid)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="viewer")

    filters: list[Any] = [CaseResult.run_id == rid]
    if result_status:
        raw_segments = result_status.split(",")
        if len(raw_segments) > _MAX_STATUS_FILTER_SEGMENTS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="status filter accepts at most 10 comma-separated values",
            )
        parts = [p.strip() for p in raw_segments if p.strip()]
        invalid = [p for p in parts if p not in _ALLOWED_CASE_RESULT_STATUSES]
        if invalid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "Invalid status filter; allowed: "
                    + ", ".join(sorted(_ALLOWED_CASE_RESULT_STATUSES))
                ),
            )
        if len(parts) == 1:
            filters.append(CaseResult.status == parts[0])
        elif len(parts) > 1:
            filters.append(CaseResult.status.in_(parts))
    if diagnosis_category:
        filters.append(CaseResult.diagnosis_category == diagnosis_category.strip())
    if keyword and keyword.strip():
        escaped = f"%{_escape_like(keyword.strip())}%"
        filters.append(
            CaseResult.case_name.ilike(escaped, escape="\\")
            | CaseResult.error_msg.ilike(escaped, escape="\\")
        )

    total = int(
        db.scalar(select(func.count(CaseResult.id)).where(*filters)) or 0
    )
    response.headers["X-Total-Count"] = str(total)

    if include_payload:
        rows = db.scalars(
            select(CaseResult)
            .where(*filters)
            .order_by(CaseResult.id.asc())
            .limit(limit)
            .offset(offset)
        ).all()
        return [CaseResultRead.model_validate(row) for row in rows]

    # 列投影跳过大 JSON 列 actual_request / actual_response，避免大套件轮询与列表 I/O 放大
    projected = db.execute(
        select(
            CaseResult.id,
            CaseResult.run_id,
            CaseResult.case_id,
            CaseResult.case_name,
            CaseResult.status,
            CaseResult.duration_ms,
            CaseResult.assertion_results,
            CaseResult.coverage_points,
            CaseResult.attempts,
            CaseResult.dataset_row_index,
            CaseResult.error_msg,
            CaseResult.ai_diagnosis,
            CaseResult.diagnosis_category,
        )
        .where(*filters)
        .order_by(CaseResult.id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        CaseResultRead(
            id=int(row.id),
            run_id=int(row.run_id),
            case_id=row.case_id,
            case_name=str(row.case_name),
            status=row.status,
            duration_ms=int(row.duration_ms),
            actual_request={},
            actual_response={},
            assertion_results=list(row.assertion_results or []),
            coverage_points=list(row.coverage_points or []),
            attempts=int(row.attempts or 1),
            dataset_row_index=row.dataset_row_index,
            error_msg=row.error_msg,
            ai_diagnosis=row.ai_diagnosis,
            diagnosis_category=row.diagnosis_category,
            has_payload=True,
        )
        for row in projected
    ]


@router.get("/case-results/{crid}", response_model=CaseResultRead)
def get_case_result_detail(
    crid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseResult:
    """Fetch full request/response snapshot and diagnosis for one CaseResult (viewer+)."""
    cr = get_opaque_or_404(db, CaseResult, crid)
    run_row = get_opaque_or_404(db, TestRun, cr.run_id)
    _assert_run_project_access(db, principal, run_row, min_role="viewer")
    return cr


@router.get("/projects/{pid}/runs", response_model=list[TestRunRead])
def list_project_runs(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
) -> list[TestRun]:
    """List historical test runs for a project ordered by run ID descending (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    stmt = (
        select(TestRun)
        .join(TestSuite, TestRun.suite_id == TestSuite.id)
        .where(TestSuite.project_id == pid)
        .order_by(TestRun.id.desc())
    )
    return paginate_scalars(db, stmt, response, limit=limit or 500, offset=offset)


@router.get("/projects/{pid}/analytics/trends", response_model=ProjectTrendsReport)
def get_project_analytics_trends(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProjectTrendsReport:
    """获取项目历史执行通过率与耗时趋势分析报告（viewer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    return get_project_trends(db, pid, days=days, limit=limit)


@router.get("/projects/{pid}/analytics/flaky", response_model=ProjectFlakyReport)
def get_project_analytics_flaky(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    min_runs: Annotated[int, Query(ge=1, le=20)] = 2,
) -> ProjectFlakyReport:
    """获取项目 Flaky 不稳定用例排行榜（viewer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    return get_project_flaky_cases(db, pid, limit=limit, min_runs=min_runs)


@router.post("/runs/{rid}/cancel", response_model=TestRunRead)
def cancel_run(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestRun:
    """Cancel a pending or running test suite execution batch (maintainer+)."""
    _ensure_valid_db_id(rid)
    test_run = db.get(TestRun, rid)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="maintainer")
    with map_domain_errors(_RUN_ERRORS):
        return cancel_suite_run(db, rid, settings=settings)


@router.post(
    "/runs/{rid}/rerun-incomplete",
    response_model=TestSuiteRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def rerun_incomplete_run(
    rid: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> TestSuiteRunResponse:
    """仅重跑指定批次中失败/异常/跳过的用例，并自动补齐所需 setup 与 depends_on 前置用例。"""
    _ensure_valid_db_id(rid)

    def _prepare(
        db: Session,
    ) -> tuple[
        TestSuiteRunResponse,
        Callable[[], None] | None,
        tuple[int, int, int, bool, list[int]] | None,
    ]:
        source_run = db.scalar(
            select(TestRun).options(selectinload(TestRun.case_results)).where(TestRun.id == rid)
        )
        if source_run is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        _assert_run_project_access(db, principal, source_run, min_role="maintainer")
        if source_run.status in {"pending", "running"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Test run {rid} is still '{source_run.status}'",
            )

        incomplete_case_ids = {
            cr.case_id
            for cr in source_run.case_results
            if cr.case_id is not None and cr.status in {"failed", "error", "skipped"}
        }
        if not incomplete_case_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No failed, error, or skipped test cases found to rerun",
            )

        suite = db.get(TestSuite, source_run.suite_id)
        env = db.get(Environment, source_run.env_id) if source_run.env_id is not None else None
        if suite is None or env is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Original suite or environment no longer exists",
            )

        from api_pilot.services.runner_service import expand_suite_execution_cases

        expanded_cases, phase_overrides = expand_suite_execution_cases(db, suite)
        by_id = {tc.id: tc for tc in expanded_cases}
        by_code = {tc.case_code: tc.id for tc in expanded_cases if tc.case_code}

        remaining_incomplete = [cid for cid in incomplete_case_ids if cid in by_id]
        if not remaining_incomplete:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No incomplete test cases remain in the suite to rerun",
            )

        selected_ids: set[int] = set(incomplete_case_ids)
        for tc in expanded_cases:
            effective_phase = phase_overrides.get(tc.id, tc.phase or "main")
            if effective_phase == "setup":
                selected_ids.add(tc.id)

        queue = list(selected_ids)
        while queue:
            cid = queue.pop(0)
            tc_obj = by_id.get(cid)
            if tc_obj is None:
                continue
            for dep_code in tc_obj.depends_on or []:
                dep_id = by_code.get(str(dep_code).strip())
                if dep_id is not None and dep_id not in selected_ids:
                    selected_ids.add(dep_id)
                    queue.append(dep_id)

        ordered_filter = [tc.id for tc in expanded_cases if tc.id in selected_ids]
        if not ordered_filter:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No incomplete test cases remain in the suite to rerun",
            )
        from pathlib import Path
        from typing import cast

        runs_dir = Path(settings.runs_dir).resolve()
        if create_and_schedule_suite_run_async is not _DEFAULT_SCHEDULE_SUITE_RUN_ASYNC:
            return (
                TestSuiteRunResponse(
                    run_id=0,
                    suite_id=suite.id,
                    env_id=env.id,
                    status="pending",
                ),
                None,
                (source_run.id, suite.id, env.id, bool(source_run.allow_draft), ordered_filter),
            )
        try:
            new_run, schedule_fn = prepare_suite_run_for_dispatch(
                db,
                suite,
                env,
                runs_dir=runs_dir,
                cases_dir=resolve_cases_dir(settings),
                max_concurrent_runs=settings.max_concurrent_runs,
                mask_request_headers=settings.mask_request_headers,
                allow_private_network_urls=settings.allow_private_network_urls,
                allow_draft=bool(source_run.allow_draft),
                case_id_filter=ordered_filter,
                parent_run_id=source_run.id,
                settings=settings,
            )
        except SuiteRunValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc

        record_audit_log(
            db,
            action="run.rerun_incomplete",
            resource_type="test_run",
            resource_id=new_run.id,
            project_id=suite.project_id,
            principal=principal,
            detail={"parent_run_id": source_run.id, "case_ids": ordered_filter},
            request=request,
        )
        return (
            TestSuiteRunResponse(
                run_id=new_run.id,
                suite_id=new_run.suite_id,
                env_id=env.id,
                status=cast(TestRunStatus, new_run.status),
            ),
            schedule_fn,
            None,
        )

    resp, schedule_fn, compat_hook = await run_in_db_thread(request, _prepare)
    if compat_hook is not None:
        from pathlib import Path
        from typing import cast

        from api_pilot.core.db import open_request_db_session

        src_run_id, suite_id, env_id, allow_draft_flag, ordered_filter = compat_hook
        runs_dir = Path(settings.runs_dir).resolve()
        with open_request_db_session(request) as compat_db:
            suite_obj = get_opaque_or_404(compat_db, TestSuite, suite_id)
            env_obj = get_opaque_or_404(compat_db, Environment, env_id)
            try:
                new_run = await create_and_schedule_suite_run_async(
                    compat_db,
                    suite_obj,
                    env_obj,
                    runs_dir=runs_dir,
                    cases_dir=resolve_cases_dir(settings),
                    max_concurrent_runs=settings.max_concurrent_runs,
                    mask_request_headers=settings.mask_request_headers,
                    allow_private_network_urls=settings.allow_private_network_urls,
                    allow_draft=allow_draft_flag,
                    case_id_filter=ordered_filter,
                    parent_run_id=src_run_id,
                    settings=settings,
                )
            except SuiteRunValidationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc
            record_audit_log(
                compat_db,
                action="run.rerun_incomplete",
                resource_type="test_run",
                resource_id=new_run.id,
                project_id=suite_obj.project_id,
                principal=principal,
                detail={"parent_run_id": src_run_id, "case_ids": ordered_filter},
                request=request,
            )
            return TestSuiteRunResponse(
                run_id=new_run.id,
                suite_id=new_run.suite_id,
                env_id=env_obj.id,
                status=cast(TestRunStatus, new_run.status),
            )
    if schedule_fn is not None:
        schedule_fn()
    return resp


@router.post("/runs/{rid}/diagnose-failed", response_model=RunBatchDiagnoseResponse)
async def diagnose_run_failed(
    rid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[DiagnoseFailedRequest | None, Body()] = None,
) -> RunBatchDiagnoseResponse:
    """Batch-diagnose all failed/error CaseResults in a finished run (maintainer+)."""
    _ensure_valid_db_id(rid)
    test_run = db.get(TestRun, rid)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or DiagnoseFailedRequest()
    with map_domain_errors(_RUN_ERRORS, dynamic_status_types=(LLMClientError,)):
        result = await diagnose_run_failed_cases(
            db, rid, llm_config_id=req.llm_config_id, force=req.force,
            llm_client=llm_client, user_id=principal.user_id,
        )

    return RunBatchDiagnoseResponse(
        run_id=result.run_id,
        total_failed=result.total_failed,
        diagnosed=result.diagnosed,
        skipped=result.skipped,
        failed_diagnoses=result.failed_diagnoses,
        case_results=[CaseResultRead.model_validate(item) for item in result.case_results],
    )


@router.post(
    "/runs/{rid}/diagnose-failed/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def diagnose_run_failed_async(
    rid: int,
    request: Request,
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
    payload: Annotated[DiagnoseFailedRequest | None, Body()] = None,
) -> AiGenerationJobRead:
    """异步提交批量失败用例 AI 根因诊断任务（maintainer+，返回 202）。"""
    def _authorize_and_get_project_id(db: Session) -> int:
        test_run = get_opaque_or_404(db, TestRun, rid)
        suite = get_opaque_or_404(db, TestSuite, test_run.suite_id)
        require_project_access(db, principal, suite.project_id, min_role="maintainer")
        return suite.project_id

    project_id = await run_in_db_thread(request, _authorize_and_get_project_id)
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or DiagnoseFailedRequest()

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        with map_domain_errors(_RUN_ERRORS):
            job = submit_diagnose_run_job(
                db, run_id=rid, project_id=project_id, llm_config_id=req.llm_config_id,
                force=req.force, created_by=principal.user_id,
                settings=settings, llm_client=llm_client, auto_schedule=False,
            )
        return (
            AiGenerationJobRead.model_validate(job),
            build_embedded_ai_job_scheduler(
                db, job.id, settings=settings, llm_client=llm_client
            ),
        )

    job_read, schedule_fn = await run_in_db_thread(request, _submit)
    if schedule_fn is not None:
        schedule_fn()
    return job_read


def _load_finished_run_for_report(
    db: Session,
    principal: AuthPrincipal,
    rid: int,
) -> tuple[TestRun, str | None, str | None]:
    _ensure_valid_db_id(rid)
    stmt = (
        select(TestRun)
        .options(selectinload(TestRun.case_results))
        .where(TestRun.id == rid)
    )
    test_run = db.scalar(stmt)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="viewer")
    if test_run.status in {"pending", "running"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Test run {rid} is still '{test_run.status}'; report not ready",
        )
    suite = db.get(TestSuite, test_run.suite_id)
    env = db.get(Environment, test_run.env_id) if test_run.env_id is not None else None
    return test_run, (suite.name if suite else None), (env.name if env else None)


@router.get("/runs/{rid}/report/junit")
def export_run_junit_report(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Response:
    """Export JUnit XML report for a finished test run (viewer+)."""
    test_run, suite_name, env_name = _load_finished_run_for_report(db, principal, rid)
    summary, cases = build_report_payload_from_run(
        test_run,
        suite_name=suite_name,
        env_name=env_name,
    )
    xml_content = export_run_junit_xml(summary, cases)
    return Response(
        content=xml_content,
        media_type="application/xml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="run_{rid}_junit.xml"'},
    )


@router.get("/runs/{rid}/compare", response_model=RunComparisonRead)
def compare_run_with_baseline(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    base_run_id: Annotated[int | None, Query()] = None,
) -> RunComparisonRead:
    """对比当前运行批次与同测试集上一终态批次（或指定 base_run_id）的回归差异。"""
    _ensure_valid_db_id(rid)
    if base_run_id is not None:
        _ensure_valid_db_id(base_run_id)
    test_run = db.scalar(
        select(TestRun).options(selectinload(TestRun.case_results)).where(TestRun.id == rid)
    )
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="viewer")
    try:
        diff = build_run_comparison(db, test_run, base_run_id=base_run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return RunComparisonRead.model_validate(diff)


@router.get("/runs/{rid}/report/html")
def export_run_html_report_route(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    download: Annotated[bool, Query()] = False,
) -> Response:
    """Export standalone offline HTML report for a finished test run (viewer+)."""
    test_run, suite_name, env_name = _load_finished_run_for_report(db, principal, rid)
    summary, cases = build_report_payload_from_run(
        test_run,
        suite_name=suite_name,
        env_name=env_name,
    )
    suite = db.get(TestSuite, test_run.suite_id)
    coverage_summary: dict[str, Any] | None = None
    if suite is not None:
        proj = db.get(Project, suite.project_id)
        if proj is not None:
            proj_cov = evaluate_project_coverage(
                db,
                proj.id,
                cases_dir=resolve_cases_dir(settings),
            )
            hit_points = {
                str(pt)
                for c in cases
                for pt in (c.get("coverage_points") or [])
                if isinstance(pt, str) and pt
            }
            coverage_summary = {
                "total_points": proj_cov.total_points,
                "covered_points": proj_cov.covered_points,
                "design_coverage_rate": proj_cov.design_coverage_rate,
                "verified_pass_rate": proj_cov.verified_pass_rate,
                "run_hit_points": len(hit_points),
            }
    regression_diff = build_run_comparison(db, test_run)
    html_content = export_run_html_report(
        summary,
        cases,
        coverage_summary=coverage_summary,
        regression_diff=regression_diff,
    )
    headers = (
        {"Content-Disposition": f'attachment; filename="run_{rid}_report.html"'}
        if download
        else {
            "Content-Security-Policy": (
                "sandbox allow-scripts; default-src 'none'; "
                "style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"
            ),
            "X-Content-Type-Options": "nosniff",
        }
    )
    return Response(
        content=html_content,
        media_type="text/html; charset=utf-8",
        headers=headers,
    )


@router.post("/case-results/{crid}/diagnose", response_model=CaseResultRead)
async def diagnose_case(
    crid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[DiagnoseRequest | None, Body()] = None,
) -> CaseResult:
    """Trigger AI root-cause diagnosis for a failed/error CaseResult (maintainer+)."""
    cr = get_opaque_or_404(db, CaseResult, crid)
    run_row = get_opaque_or_404(db, TestRun, cr.run_id)
    _assert_run_project_access(db, principal, run_row, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or DiagnoseRequest()
    with map_domain_errors(_RUN_ERRORS, dynamic_status_types=(LLMClientError,)):
        return await diagnose_case_result(
            db, crid, llm_config_id=req.llm_config_id,
            llm_client=llm_client, user_id=principal.user_id,
        )