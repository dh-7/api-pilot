"""REST API endpoints for querying test execution runs and diagnosing case results."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from api_pilot.api.deps import get_llm_client, get_project_or_404
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMConfigNotFoundError
from api_pilot.models import CaseResult, TestRun, TestSuite
from api_pilot.schemas import CaseResultRead, DiagnoseRequest, TestRunDetailRead, TestRunRead
from api_pilot.services import (
    CaseResultNotFoundError,
    InvalidCaseDiagnosisStateError,
    diagnose_case_result,
)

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
