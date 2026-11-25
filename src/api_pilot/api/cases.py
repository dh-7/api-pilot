"""REST API endpoints for managing standardized test cases."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.db import get_db
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas import DeleteResponse, TestCaseCreate, TestCaseRead, TestCaseUpdate

router = APIRouter(tags=["cases"])


def _get_case_or_404(db: Session, case_id: int) -> TestCase:
    """Fetch a test case by ID or raise HTTP 404."""
    test_case = db.get(TestCase, case_id)
    if test_case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test case {case_id} not found",
        )
    return test_case


def _validate_endpoint_ownership(db: Session, project_id: int, endpoint_id: int) -> None:
    """Verify an endpoint exists and belongs to the given project."""
    endpoint = db.get(ApiEndpoint, endpoint_id)
    if endpoint is None or endpoint.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {endpoint_id} not found in project {project_id}",
        )


@router.get("/projects/{pid}/cases", response_model=list[TestCaseRead])
def list_cases(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    endpoint_id: Annotated[int | None, Query(description="Filter by endpoint ID")] = None,
) -> list[TestCase]:
    """List test cases belonging to a project with optional endpoint filter."""
    get_project_or_404(db, pid)
    stmt = select(TestCase).where(TestCase.project_id == pid).order_by(TestCase.id)
    if endpoint_id is not None:
        stmt = stmt.where(TestCase.endpoint_id == endpoint_id)
    return list(db.scalars(stmt).all())


@router.post(
    "/projects/{pid}/cases",
    response_model=TestCaseRead,
    status_code=status.HTTP_201_CREATED,
)
def create_case(
    pid: int,
    payload: TestCaseCreate,
    db: Annotated[Session, Depends(get_db)],
) -> TestCase:
    """Create a standardized test case under a project."""
    get_project_or_404(db, pid)
    if payload.endpoint_id is not None:
        _validate_endpoint_ownership(db, pid, payload.endpoint_id)

    test_case = TestCase(
        project_id=pid,
        endpoint_id=payload.endpoint_id,
        name=payload.name,
        case_type=payload.case_type,
        request_data=payload.request.model_dump(),
        extract_rules=[rule.model_dump() for rule in payload.extract],
        assertions=[rule.model_dump() for rule in payload.assertions],
        is_ai_generated=payload.is_ai_generated,
    )
    db.add(test_case)
    db.commit()
    db.refresh(test_case)
    return test_case


@router.put("/cases/{cid}", response_model=TestCaseRead)
def update_case(
    cid: int,
    payload: TestCaseUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> TestCase:
    """Update an existing standardized test case."""
    test_case = _get_case_or_404(db, cid)
    updates = payload.model_dump(exclude_unset=True)

    if "endpoint_id" in updates:
        if payload.endpoint_id is not None:
            _validate_endpoint_ownership(db, test_case.project_id, payload.endpoint_id)
        test_case.endpoint_id = payload.endpoint_id

    if "name" in updates and payload.name is not None:
        test_case.name = payload.name
    if "case_type" in updates and payload.case_type is not None:
        test_case.case_type = payload.case_type
    if "request" in updates and payload.request is not None:
        test_case.request_data = payload.request.model_dump()
    if "extract" in updates and payload.extract is not None:
        test_case.extract_rules = [rule.model_dump() for rule in payload.extract]
    if "assertions" in updates and payload.assertions is not None:
        test_case.assertions = [rule.model_dump() for rule in payload.assertions]
    if "is_ai_generated" in updates and payload.is_ai_generated is not None:
        test_case.is_ai_generated = payload.is_ai_generated

    db.commit()
    db.refresh(test_case)
    return test_case


@router.delete("/cases/{cid}", response_model=DeleteResponse)
def delete_case(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """Delete a test case by ID."""
    test_case = _get_case_or_404(db, cid)
    db.delete(test_case)
    db.commit()
    return DeleteResponse(id=cid)
