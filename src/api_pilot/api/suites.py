"""REST API endpoints for managing test suites and triggering async Pytest runs."""

import os
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.models import Environment, TestCase, TestSuite
from api_pilot.schemas import (
    DeleteResponse,
    TestSuiteCreate,
    TestSuiteRead,
    TestSuiteRunRequest,
    TestSuiteRunResponse,
    TestSuiteUpdate,
)
from api_pilot.services import SuiteRunValidationError, create_and_schedule_suite_run

router = APIRouter(tags=["suites"])


def _get_suite_or_404(db: Session, suite_id: int) -> TestSuite:
    """Fetch a test suite by ID or raise HTTP 404."""
    suite = db.get(TestSuite, suite_id)
    if suite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test suite {suite_id} not found",
        )
    return suite


def _validate_suite_case_ids(db: Session, project_id: int, case_ids: list[int]) -> None:
    """Ensure every referenced case ID exists and belongs to the target project."""
    if not case_ids:
        return
    rows = list(db.scalars(select(TestCase).where(TestCase.id.in_(set(case_ids)))).all())
    cases_by_id = {case.id: case for case in rows}

    for cid in case_ids:
        case = cases_by_id.get(cid)
        if case is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test case {cid} not found",
            )
        if case.project_id != project_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test case {cid} does not belong to project {project_id}",
            )


def _resolve_runs_dir(settings: Settings) -> Path:
    """Resolve runs directory while honoring runtime env overrides in tests."""
    if settings.runs_dir != "./runs":
        return Path(settings.runs_dir)
    return Path(os.environ.get("RUNS_DIR") or settings.runs_dir)


@router.get("/projects/{pid}/suites", response_model=list[TestSuiteRead])
def list_suites(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[TestSuite]:
    """List all test suites belonging to a project."""
    get_project_or_404(db, pid)
    stmt = select(TestSuite).where(TestSuite.project_id == pid).order_by(TestSuite.id)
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
) -> TestSuite:
    """Create a new ordered test suite after validating case ownership."""
    get_project_or_404(db, pid)
    _validate_suite_case_ids(db, pid, payload.case_ids)

    suite = TestSuite(
        project_id=pid,
        name=payload.name,
        case_ids=payload.case_ids,
    )
    db.add(suite)
    db.commit()
    db.refresh(suite)
    return suite


@router.put("/suites/{sid}", response_model=TestSuiteRead)
def update_suite(
    sid: int,
    payload: TestSuiteUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> TestSuite:
    """Update an existing test suite, validating any updated case_ids."""
    suite = _get_suite_or_404(db, sid)
    updates = payload.model_dump(exclude_unset=True)

    if "case_ids" in updates and payload.case_ids is not None:
        _validate_suite_case_ids(db, suite.project_id, payload.case_ids)
        suite.case_ids = payload.case_ids

    if "name" in updates and payload.name is not None:
        suite.name = payload.name

    db.commit()
    db.refresh(suite)
    return suite


@router.delete("/suites/{sid}", response_model=DeleteResponse)
def delete_suite(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """Delete a test suite by ID."""
    suite = _get_suite_or_404(db, sid)
    db.delete(suite)
    db.commit()
    return DeleteResponse(id=sid)


@router.post(
    "/suites/{sid}/run",
    response_model=TestSuiteRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_suite(
    sid: int,
    payload: TestSuiteRunRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TestSuiteRunResponse:
    """Schedule asynchronous Pytest execution of a test suite against an environment."""
    suite = _get_suite_or_404(db, sid)
    env = db.get(Environment, payload.env_id)
    if env is None or env.project_id != suite.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Environment {payload.env_id} not found in project {suite.project_id}",
        )

    runs_dir = _resolve_runs_dir(settings)
    try:
        test_run = create_and_schedule_suite_run(db, suite, env, runs_dir=runs_dir)
    except SuiteRunValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return TestSuiteRunResponse(
        run_id=test_run.id,
        suite_id=test_run.suite_id,
        env_id=payload.env_id,
        status="pending",
    )
