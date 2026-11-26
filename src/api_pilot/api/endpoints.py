"""REST API endpoints for OpenAPI import, endpoint asset queries, and AI generation."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_llm_client, get_project_or_404
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMConfigNotFoundError
from api_pilot.models import ApiEndpoint
from api_pilot.schemas import (
    EndpointRead,
    GenerateCasesRequest,
    GenerateCasesResponse,
    GenerateFlowRequest,
    GenerateFlowResponse,
    OpenAPIImportResult,
    TestCaseRead,
    TestCaseSpec,
)
from api_pilot.services import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
    import_openapi_for_project,
    list_project_endpoints,
    resolve_cases_dir,
)
from api_pilot.specs import OpenAPIParseError

router = APIRouter(prefix="/projects/{pid}", tags=["endpoints"])
endpoint_actions_router = APIRouter(tags=["endpoints"])


@router.post("/openapi/import", response_model=OpenAPIImportResult)
def import_openapi(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
) -> OpenAPIImportResult:
    """Import an OpenAPI 3.x JSON file and upsert endpoint definitions for a project."""
    get_project_or_404(db, pid)
    raw_bytes = file.file.read()

    try:
        result = import_openapi_for_project(db, pid, raw_bytes)
    except OpenAPIParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    endpoints = [EndpointRead.model_validate(ep) for ep in result.endpoints]
    return OpenAPIImportResult(
        project_id=pid,
        total=len(endpoints),
        created=result.created,
        updated=result.updated,
        endpoints=endpoints,
    )


@router.get("/endpoints", response_model=list[EndpointRead])
def list_endpoints(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    method: Annotated[str | None, Query(description="Filter by HTTP method")] = None,
    tag: Annotated[str | None, Query(description="Filter by OpenAPI tag")] = None,
    keyword: Annotated[str | None, Query(description="Filter by path or summary keyword")] = None,
) -> list[ApiEndpoint]:
    """List imported OpenAPI endpoints for a project with optional filters."""
    get_project_or_404(db, pid)
    return list_project_endpoints(
        db,
        pid,
        method=method,
        tag=tag,
        keyword=keyword,
    )


@endpoint_actions_router.post(
    "/endpoints/{eid}/generate-cases",
    response_model=GenerateCasesResponse,
)
async def generate_cases_for_endpoint(
    eid: int,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: Annotated[GenerateCasesRequest | None, Body()] = None,
) -> GenerateCasesResponse:
    """Generate TestCaseSpec test cases for an endpoint with AI self-repair and optional save."""
    endpoint = db.get(ApiEndpoint, eid)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {eid} not found",
        )

    req = payload or GenerateCasesRequest()
    try:
        result = await generate_test_cases_for_endpoint(
            db,
            endpoint,
            strategies=req.strategies,
            available_vars=req.available_vars,
            llm_config_id=req.llm_config_id,
            save=req.save,
            llm_client=llm_client,
            cases_dir=resolve_cases_dir(settings),
        )
    except LLMConfigNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except LLMClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    cases: list[TestCaseRead | TestCaseSpec] = (
        [TestCaseRead.model_validate(item) for item in result.saved_cases]
        if result.saved
        else list(result.specs)
    )
    return GenerateCasesResponse(
        endpoint_id=result.endpoint_id,
        project_id=result.project_id,
        saved=result.saved,
        total=len(cases),
        retries=result.retries,
        llm_mode=result.llm_mode,
        llm_provider=result.llm_provider,
        llm_model=result.llm_model,
        cases=cases,
    )


@router.post("/generate-flow", response_model=GenerateFlowResponse)
async def generate_flow_for_project(
    pid: int,
    payload: GenerateFlowRequest,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> GenerateFlowResponse:
    """Generate an ordered, variable-chained multi-endpoint test flow and optional suite."""
    get_project_or_404(db, pid)
    rows = list(
        db.scalars(
            select(ApiEndpoint).where(ApiEndpoint.id.in_(set(payload.endpoint_ids)))
        ).all()
    )
    by_id = {ep.id: ep for ep in rows}
    ordered_endpoints: list[ApiEndpoint] = []
    for eid in payload.endpoint_ids:
        ep = by_id.get(eid)
        if ep is None or ep.project_id != pid:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Endpoint {eid} not found in project {pid}",
            )
        ordered_endpoints.append(ep)

    try:
        result = await generate_flow_for_endpoints(
            db,
            pid,
            ordered_endpoints,
            scenario=payload.scenario,
            include_defect_probes=payload.include_defect_probes,
            llm_config_id=payload.llm_config_id,
            save=payload.save,
            create_suite=payload.create_suite,
            suite_name=payload.suite_name,
            llm_client=llm_client,
            cases_dir=resolve_cases_dir(settings),
        )
    except LLMConfigNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except LLMClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    cases: list[TestCaseRead | TestCaseSpec] = (
        [TestCaseRead.model_validate(item) for item in result.saved_cases]
        if result.saved
        else list(result.specs)
    )
    return GenerateFlowResponse(
        project_id=result.project_id,
        saved=result.saved,
        suite_id=result.suite_id,
        total=len(cases),
        retries=result.retries,
        llm_mode=result.llm_mode,
        llm_provider=result.llm_provider,
        llm_model=result.llm_model,
        cases=cases,
    )
