"""REST API endpoints for querying test execution runs and diagnosing case results."""

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from api_pilot.api.deps import (
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_llm_client,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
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
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.schedule import ProjectFlakyReport, ProjectTrendsReport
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
from api_pilot.services.analytics_service import get_project_flaky_cases, get_project_trends
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.report_exporter import build_run_comparison

router = APIRouter(tags=["runs"])


def _assert_run_project_access(
    db: Session,
    principal: AuthPrincipal,
    run: TestRun,
    *,
    min_role: ProjectRole = "viewer",
) -> None:
    suite = db.get(TestSuite, run.suite_id)
    if suite is not None:
        require_project_access(db, principal, suite.project_id, min_role=min_role)


@router.get("/runs/{rid}", response_model=TestRunDetailRead)
def get_run_detail(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestRun:
    """Fetch a test run along with its per-case execution results (viewer+)."""
    stmt = (
        select(TestRun)
        .options(selectinload(TestRun.case_results))
        .where(TestRun.id == rid)
    )
    test_run = db.scalar(stmt)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test run {rid} not found",
        )
    _assert_run_project_access(db, principal, test_run, min_role="viewer")
    test_run.case_results.sort(key=lambda item: item.id)
    return test_run


@router.get("/projects/{pid}/runs", response_model=list[TestRunRead])
def list_project_runs(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[int, Query(ge=0, description="Pagination offset")] = 0,
) -> list[TestRun]:
    """List historical test runs for a project ordered by run ID descending (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    total_count = int(
        db.scalar(
            select(func.count(TestRun.id))
            .join(TestSuite, TestRun.suite_id == TestSuite.id)
            .where(TestSuite.project_id == pid)
        )
        or 0
    )
    response.headers["X-Total-Count"] = str(total_count)

    stmt = (
        select(TestRun)
        .join(TestSuite, TestRun.suite_id == TestSuite.id)
        .where(TestSuite.project_id == pid)
        .order_by(TestRun.id.desc())
    )
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/projects/{pid}/analytics/trends", response_model=ProjectTrendsReport)
def get_project_analytics_trends(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProjectTrendsReport:
    """获取项目历史执行通过率与耗时趋势分析报告（viewer+）。"""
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
    test_run = db.get(TestRun, rid)
    if test_run is not None:
        _assert_run_project_access(db, principal, test_run, min_role="maintainer")
    try:
        return cancel_suite_run(db, rid, settings=settings)
    except TestRunNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidRunCancelStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post(
    "/runs/{rid}/rerun-incomplete",
    response_model=TestSuiteRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def rerun_incomplete_run(
    rid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuiteRunResponse:
    """仅重跑指定批次中失败/异常/跳过的用例，并自动补齐所需 setup 与 depends_on 前置用例。"""
    source_run = db.scalar(
        select(TestRun).options(selectinload(TestRun.case_results)).where(TestRun.id == rid)
    )
    if source_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test run {rid} not found",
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
    from pathlib import Path
    from typing import cast

    runs_dir = Path(settings.runs_dir).resolve()
    try:
        new_run = await create_and_schedule_suite_run_async(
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
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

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
    return TestSuiteRunResponse(
        run_id=new_run.id,
        suite_id=new_run.suite_id,
        env_id=env.id,
        status=cast(TestRunStatus, new_run.status),
    )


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
    test_run = db.get(TestRun, rid)
    if test_run is not None:
        _assert_run_project_access(db, principal, test_run, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or DiagnoseFailedRequest()
    try:
        result = await diagnose_run_failed_cases(
            db,
            rid,
            llm_config_id=req.llm_config_id,
            force=req.force,
            llm_client=llm_client,
            user_id=principal.user_id,
        )
    except LLMQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (TestRunNotFoundError, LLMConfigNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except RunNotDiagnosableStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except LLMClientError as exc:
        raise HTTPException(
            status_code=getattr(exc, "status_code", status.HTTP_502_BAD_GATEWAY),
            detail=str(exc),
        ) from exc

    return RunBatchDiagnoseResponse(
        run_id=result.run_id,
        total_failed=result.total_failed,
        diagnosed=result.diagnosed,
        skipped=result.skipped,
        failed_diagnoses=result.failed_diagnoses,
        case_results=[CaseResultRead.model_validate(item) for item in result.case_results],
    )


def _load_finished_run_for_report(
    db: Session,
    principal: AuthPrincipal,
    rid: int,
) -> tuple[TestRun, str | None, str | None]:
    stmt = (
        select(TestRun)
        .options(selectinload(TestRun.case_results))
        .where(TestRun.id == rid)
    )
    test_run = db.scalar(stmt)
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test run {rid} not found",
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
    test_run = db.scalar(
        select(TestRun).options(selectinload(TestRun.case_results)).where(TestRun.id == rid)
    )
    if test_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test run {rid} not found",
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
    cr = db.get(CaseResult, crid)
    if cr is not None:
        run_row = db.get(TestRun, cr.run_id)
        if run_row is not None:
            _assert_run_project_access(db, principal, run_row, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or DiagnoseRequest()
    try:
        return await diagnose_case_result(
            db,
            crid,
            llm_config_id=req.llm_config_id,
            llm_client=llm_client,
            user_id=principal.user_id,
        )
    except LLMQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (CaseResultNotFoundError, LLMConfigNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidCaseDiagnosisStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except LLMClientError as exc:
        raise HTTPException(
            status_code=getattr(exc, "status_code", status.HTTP_502_BAD_GATEWAY),
            detail=str(exc),
        ) from exc