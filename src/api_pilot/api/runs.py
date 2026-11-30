"""REST API endpoints for querying test execution runs and diagnosing case results."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from api_pilot.api.deps import get_llm_client, get_project_or_404
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMConfigNotFoundError
from api_pilot.models import CaseResult, Environment, TestRun, TestSuite
from api_pilot.schemas import (
    CaseResultRead,
    DiagnoseFailedRequest,
    DiagnoseRequest,
    RunBatchDiagnoseResponse,
    TestRunDetailRead,
    TestRunRead,
)
from api_pilot.schemas.schedule import ProjectFlakyReport, ProjectTrendsReport
from api_pilot.services import (
    CaseResultNotFoundError,
    InvalidCaseDiagnosisStateError,
    InvalidRunCancelStateError,
    RunNotDiagnosableStateError,
    TestRunNotFoundError,
    build_report_payload_from_run,
    cancel_suite_run,
    diagnose_case_result,
    diagnose_run_failed_cases,
    export_run_html_report,
    export_run_junit_xml,
)
from api_pilot.services.analytics_service import get_project_flaky_cases, get_project_trends

router = APIRouter(tags=["runs"])


@router.get("/runs/{rid}", response_model=TestRunDetailRead)
def get_run_detail(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
) -> TestRun:
    """Fetch a test run along with its per-case execution results."""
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
    test_run.case_results.sort(key=lambda item: item.id)
    return test_run


@router.get("/projects/{pid}/runs", response_model=list[TestRunRead])
def list_project_runs(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[TestRun]:
    """List historical test runs for a project ordered by run ID descending."""
    get_project_or_404(db, pid)
    stmt = (
        select(TestRun)
        .join(TestSuite, TestRun.suite_id == TestSuite.id)
        .where(TestSuite.project_id == pid)
        .order_by(TestRun.id.desc())
    )
    return list(db.scalars(stmt).all())


@router.get("/projects/{pid}/analytics/trends", response_model=ProjectTrendsReport)
def get_project_analytics_trends(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProjectTrendsReport:
    """获取项目历史执行通过率与耗时趋势分析报告。"""
    get_project_or_404(db, pid)
    return get_project_trends(db, pid, days=days, limit=limit)


@router.get("/projects/{pid}/analytics/flaky", response_model=ProjectFlakyReport)
def get_project_analytics_flaky(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    min_runs: Annotated[int, Query(ge=1, le=20)] = 2,
) -> ProjectFlakyReport:
    """获取项目 Flaky 不稳定用例排行榜（基于状态翻转率与重试恢复率）。"""
    get_project_or_404(db, pid)
    return get_project_flaky_cases(db, pid, limit=limit, min_runs=min_runs)


@router.post("/runs/{rid}/cancel", response_model=TestRunRead)
def cancel_run(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
) -> TestRun:
    """Cancel a pending or running test suite execution batch."""
    try:
        return cancel_suite_run(db, rid)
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


@router.post("/runs/{rid}/diagnose-failed", response_model=RunBatchDiagnoseResponse)
async def diagnose_run_failed(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    payload: Annotated[DiagnoseFailedRequest | None, Body()] = None,
) -> RunBatchDiagnoseResponse:
    """Batch-diagnose all failed/error CaseResults in a completed/cancelled test run."""
    req = payload or DiagnoseFailedRequest()
    try:
        result = await diagnose_run_failed_cases(
            db,
            rid,
            llm_config_id=req.llm_config_id,
            force=req.force,
            llm_client=llm_client,
        )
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
            status_code=status.HTTP_502_BAD_GATEWAY,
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
) -> Response:
    """Export JUnit XML report for a finished test run."""
    test_run, suite_name, env_name = _load_finished_run_for_report(db, rid)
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


@router.get("/runs/{rid}/report/html")
def export_run_html_report_route(
    rid: int,
    db: Annotated[Session, Depends(get_db)],
    download: Annotated[bool, Query()] = False,
) -> Response:
    """Export standalone offline HTML report for a finished test run."""
    test_run, suite_name, env_name = _load_finished_run_for_report(db, rid)
    summary, cases = build_report_payload_from_run(
        test_run,
        suite_name=suite_name,
        env_name=env_name,
    )
    html_content = export_run_html_report(summary, cases)
    headers = (
        {"Content-Disposition": f'attachment; filename="run_{rid}_report.html"'}
        if download
        else {}
    )
    return Response(
        content=html_content,
        media_type="text/html; charset=utf-8",
        headers=headers,
    )


@router.post("/case-results/{crid}/diagnose", response_model=CaseResultRead)
async def diagnose_case(
    crid: int,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    payload: Annotated[DiagnoseRequest | None, Body()] = None,
) -> CaseResult:
    """Trigger AI root-cause diagnosis for a failed/error CaseResult and persist it."""
    req = payload or DiagnoseRequest()
    try:
        return await diagnose_case_result(
            db,
            crid,
            llm_config_id=req.llm_config_id,
            llm_client=llm_client,
        )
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
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
