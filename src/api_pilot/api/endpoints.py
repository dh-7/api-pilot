"""REST API endpoints for OpenAPI import, endpoint asset queries, and AI generation."""

from typing import Annotated

from fastapi import (
    APIRouter,
    Body,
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

from api_pilot.api.deps import (
    enforce_debug_rate_limit_async,
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_llm_client,
    get_opaque_or_404,
    map_domain_errors,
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
from api_pilot.core.security import parse_csv_list, read_upload_bytes_limited
from api_pilot.models import ApiEndpoint, Environment, Project
from api_pilot.schemas import (
    CurlImportRequest,
    CurlImportResponse,
    DomainContextSpec,
    EndpointCoverageReport,
    EndpointDomainContextRead,
    EndpointRead,
    GenerateCasesRequest,
    GenerateCasesResponse,
    GenerateFlowRequest,
    GenerateFlowResponse,
    GraphQLTextDiffRequest,
    GraphQLTextImportRequest,
    GraphQLUrlImportRequest,
    HarImportResponse,
    OpenAPIDiffResult,
    OpenAPIImportResult,
    OpenAPIUrlDiffRequest,
    OpenAPIUrlImportRequest,
    PostmanImportResponse,
    ProjectCoverageReport,
    TestCaseRead,
    TestCaseSpec,
    TestSuiteRead,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services import (
    OpenAPIUrlFetchError,
    diff_graphql_for_project,
    diff_graphql_text_for_project,
    diff_openapi_for_project,
    diff_openapi_url_for_project,
    evaluate_endpoint_coverage,
    evaluate_project_coverage,
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
    import_curl_to_project,
    import_graphql_for_project,
    import_graphql_text_for_project,
    import_graphql_url_for_project,
    import_har_to_project,
    import_openapi_for_project,
    import_openapi_url_for_project,
    import_postman_to_project,
    list_project_endpoints_paginated,
    resolve_cases_dir,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.domain_context import (
    build_endpoint_budget_preview,
    compute_domain_context_stats,
    dump_domain_context_for_storage,
    parse_domain_context,
)
from api_pilot.specs import (
    CurlParseError,
    GraphQLParseError,
    HarParseError,
    OpenAPIParseError,
    PostmanParseError,
)

router = APIRouter(prefix="/projects/{pid}", tags=["endpoints"])
endpoint_actions_router = APIRouter(tags=["endpoints"])


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


@router.post("/openapi/import", response_model=OpenAPIImportResult)
def import_openapi(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    sync_deprecated: Annotated[
        bool, Query(description="Mark missing endpoints as deprecated")
    ] = False,
    remove_deprecated: Annotated[
        bool, Query(description="Delete endpoints absent from the incoming spec")
    ] = False,
) -> OpenAPIImportResult:
    """Import an OpenAPI 3.x or Swagger 2.0 file (JSON/YAML/ZIP) and upsert endpoints."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)

    try:
        result = import_openapi_for_project(
            db,
            pid,
            raw_bytes,
            filename=file.filename,
            sync_deprecated=sync_deprecated,
            remove_deprecated=remove_deprecated,
            cases_dir=resolve_cases_dir(settings),
        )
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
        deprecated=result.deprecated,
        removed=result.removed,
        endpoints=endpoints,
    )


@router.post("/openapi/import-url", response_model=OpenAPIImportResult)
async def import_openapi_from_url_route(
    pid: int,
    payload: OpenAPIUrlImportRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIImportResult:
    """Import an OpenAPI 3.x or Swagger 2.0 spec from a remote HTTP(S) URL."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    try:
        result = await import_openapi_url_for_project(
            db,
            pid,
            payload.url,
            headers=payload.headers,
            timeout_seconds=payload.timeout_seconds,
            sync_deprecated=payload.sync_deprecated,
            remove_deprecated=payload.remove_deprecated,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            max_response_bytes=settings.max_upload_bytes,
            cases_dir=resolve_cases_dir(settings),
        )
    except (OpenAPIParseError, OpenAPIUrlFetchError) as exc:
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
        deprecated=result.deprecated,
        removed=result.removed,
        endpoints=endpoints,
    )


@router.post("/openapi/diff", response_model=OpenAPIDiffResult)
def diff_openapi_file(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIDiffResult:
    """Preview added, changed, and deprecated endpoints against an uploaded spec file."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        return diff_openapi_for_project(db, pid, raw_bytes, filename=file.filename)
    except OpenAPIParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/openapi/diff-url", response_model=OpenAPIDiffResult)
async def diff_openapi_url(
    pid: int,
    payload: OpenAPIUrlDiffRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIDiffResult:
    """Preview added, changed, and deprecated endpoints against a remote OpenAPI/Swagger URL."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    try:
        return await diff_openapi_url_for_project(
            db,
            pid,
            payload.url,
            headers=payload.headers,
            timeout_seconds=payload.timeout_seconds,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            max_response_bytes=settings.max_upload_bytes,
        )
    except (OpenAPIParseError, OpenAPIUrlFetchError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/graphql/import", response_model=OpenAPIImportResult)
def import_graphql_file(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    endpoint_path: Annotated[str, Query(max_length=300)] = "/graphql",
    sync_deprecated: Annotated[bool, Query()] = False,
    remove_deprecated: Annotated[bool, Query()] = False,
) -> OpenAPIImportResult:
    """上传 GraphQL Introspection JSON 或 SDL（.graphql/.gql）文件导入为标准化端点资产。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        result = import_graphql_for_project(
            db,
            pid,
            raw_bytes,
            endpoint_path=endpoint_path,
            sync_deprecated=sync_deprecated,
            remove_deprecated=remove_deprecated,
            cases_dir=resolve_cases_dir(settings),
        )
    except GraphQLParseError as exc:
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
        deprecated=result.deprecated,
        removed=result.removed,
        endpoints=endpoints,
    )


@router.post("/graphql/import-text", response_model=OpenAPIImportResult)
def import_graphql_text_route(
    pid: int,
    payload: GraphQLTextImportRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIImportResult:
    """粘贴 GraphQL Introspection JSON 或 SDL 文本导入端点资产。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    try:
        result = import_graphql_text_for_project(
            db,
            pid,
            payload.schema_text,
            endpoint_path=payload.endpoint_path,
            sync_deprecated=payload.sync_deprecated,
            remove_deprecated=payload.remove_deprecated,
            cases_dir=resolve_cases_dir(settings),
        )
    except GraphQLParseError as exc:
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
        deprecated=result.deprecated,
        removed=result.removed,
        endpoints=endpoints,
    )


@router.post("/graphql/import-url", response_model=OpenAPIImportResult)
async def import_graphql_url_route(
    pid: int,
    payload: GraphQLUrlImportRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIImportResult:
    """向远端 GraphQL 端点执行受控 Introspection 查询并同步端点资产。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    try:
        result = await import_graphql_url_for_project(
            db,
            pid,
            payload.url,
            endpoint_path=payload.endpoint_path,
            headers=payload.headers,
            timeout_seconds=payload.timeout_seconds,
            sync_deprecated=payload.sync_deprecated,
            remove_deprecated=payload.remove_deprecated,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            max_response_bytes=settings.max_upload_bytes,
            cases_dir=resolve_cases_dir(settings),
        )
    except (GraphQLParseError, OpenAPIUrlFetchError) as exc:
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
        deprecated=result.deprecated,
        removed=result.removed,
        endpoints=endpoints,
    )


@router.post("/graphql/diff", response_model=OpenAPIDiffResult)
def diff_graphql_file_route(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    endpoint_path: Annotated[str, Query(max_length=300)] = "/graphql",
) -> OpenAPIDiffResult:
    """上传 GraphQL Introspection JSON 或 SDL 预览字段级 Diff 与受影响用例分析。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        return diff_graphql_for_project(db, pid, raw_bytes, endpoint_path=endpoint_path)
    except GraphQLParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/graphql/diff-text", response_model=OpenAPIDiffResult)
def diff_graphql_text_route(
    pid: int,
    payload: GraphQLTextDiffRequest,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> OpenAPIDiffResult:
    """粘贴 GraphQL Introspection JSON 或 SDL 预览字段级 Diff 与受影响用例分析。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    try:
        return diff_graphql_text_for_project(
            db, pid, payload.schema_text, endpoint_path=payload.endpoint_path
        )
    except GraphQLParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post(
    "/import/curl",
    response_model=CurlImportResponse,
    status_code=status.HTTP_201_CREATED,
)
def import_curl_command_route(
    pid: int,
    payload: CurlImportRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CurlImportResponse:
    """Parse a cURL command and save it as a standardized TestCase (and optional Endpoint)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    try:
        result = import_curl_to_project(
            db,
            pid,
            payload.command,
            case_name=payload.case_name,
            module=payload.module,
            create_endpoint=payload.create_endpoint,
            cases_dir=resolve_cases_dir(settings),
        )
    except CurlParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return CurlImportResponse(
        project_id=pid,
        endpoint=EndpointRead.model_validate(result.endpoint) if result.endpoint else None,
        case=TestCaseRead.model_validate(result.case),
    )


@router.post(
    "/import/postman",
    response_model=PostmanImportResponse,
    status_code=status.HTTP_201_CREATED,
)
def import_postman_collection_route(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    create_endpoints: Annotated[bool, Query()] = True,
    create_suite: Annotated[bool, Query()] = True,
    suite_name: Annotated[str | None, Query()] = None,
) -> PostmanImportResponse:
    """Import a Postman Collection v2.0/v2.1 JSON into endpoints, cases, and optional suite."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        result = import_postman_to_project(
            db,
            pid,
            raw_bytes,
            create_endpoints=create_endpoints,
            create_suite=create_suite,
            suite_name=suite_name,
            cases_dir=resolve_cases_dir(settings),
        )
    except PostmanParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return PostmanImportResponse(
        project_id=pid,
        collection_name=result.collection_name,
        endpoints_created=result.endpoints_created,
        endpoints_updated=result.endpoints_updated,
        cases_created=len(result.cases),
        suite=TestSuiteRead.model_validate(result.suite) if result.suite else None,
        cases=[TestCaseRead.model_validate(tc) for tc in result.cases],
    )


@router.post(
    "/import/har",
    response_model=HarImportResponse,
    status_code=status.HTTP_201_CREATED,
)
def import_har_archive_route(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    host_filter: Annotated[str | None, Query()] = None,
    path_prefix: Annotated[str | None, Query()] = None,
    create_endpoints: Annotated[bool, Query()] = True,
    create_suite: Annotated[bool, Query()] = True,
    suite_name: Annotated[str | None, Query()] = None,
    max_entries: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> HarImportResponse:
    """导入 HAR 1.2 浏览器录制流量，清洗噪声后生成接口资产、用例与回归套件。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        result = import_har_to_project(
            db,
            pid,
            raw_bytes,
            host_filter=host_filter,
            path_prefix=path_prefix,
            create_endpoints=create_endpoints,
            create_suite=create_suite,
            suite_name=suite_name,
            max_entries=max_entries,
            cases_dir=resolve_cases_dir(settings),
        )
    except HarParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return HarImportResponse(
        project_id=pid,
        archive_title=result.archive_title,
        endpoints_created=result.endpoints_created,
        endpoints_updated=result.endpoints_updated,
        cases_created=len(result.cases),
        suite=TestSuiteRead.model_validate(result.suite) if result.suite else None,
        cases=[TestCaseRead.model_validate(tc) for tc in result.cases],
    )


@router.get("/endpoints", response_model=list[EndpointRead])
def list_endpoints(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    method: Annotated[str | None, Query(description="Filter by HTTP method")] = None,
    tag: Annotated[
        str | None,
        Query(max_length=200, description="Filter by OpenAPI tag"),
    ] = None,
    keyword: Annotated[
        str | None,
        Query(max_length=200, description="Filter by path or summary keyword"),
    ] = None,
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
) -> list[ApiEndpoint]:
    """List imported OpenAPI endpoints for a project with optional filters & pagination."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    items, total_count = list_project_endpoints_paginated(
        db,
        pid,
        method=method,
        tag=tag,
        keyword=keyword,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Total-Count"] = str(total_count)
    return items


@router.get("/coverage", response_model=ProjectCoverageReport)
def get_project_coverage(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    include_spec_deprecated: Annotated[
        bool,
        Query(description="Include endpoints marked deprecated: true in OpenAPI"),
    ] = False,
) -> ProjectCoverageReport:
    """Analyze multi-dimensional contract coverage across all endpoints in a project."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    return evaluate_project_coverage(
        db,
        pid,
        cases_dir=resolve_cases_dir(settings),
        include_spec_deprecated=include_spec_deprecated,
    )


@endpoint_actions_router.get(
    "/endpoints/{eid}/domain-context",
    response_model=EndpointDomainContextRead,
)
def get_endpoint_domain_context(
    eid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EndpointDomainContextRead:
    """获取端点级持久化领域业务上下文及与项目级合并后的 Prompt 预算预览（viewer+）。"""
    endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
    project = require_project_access(db, principal, endpoint.project_id, min_role="viewer")
    spec = parse_domain_context(getattr(endpoint, "domain_context", None))
    return EndpointDomainContextRead(
        endpoint_id=endpoint.id,
        project_id=endpoint.project_id,
        domain_context=spec,
        stats=compute_domain_context_stats(spec),
        budget_preview=build_endpoint_budget_preview(
            getattr(project, "domain_context", None),
            spec,
        ),
    )


@endpoint_actions_router.put(
    "/endpoints/{eid}/domain-context",
    response_model=EndpointDomainContextRead,
)
def update_endpoint_domain_context(
    eid: int,
    payload: DomainContextSpec,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EndpointDomainContextRead:
    """更新端点级持久化领域业务上下文（maintainer+，不修改 contract_hash，写审计日志）。"""
    endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
    project = require_project_access(db, principal, endpoint.project_id, min_role="maintainer")
    endpoint.domain_context = dump_domain_context_for_storage(payload)
    db.commit()
    db.refresh(endpoint)
    stats = compute_domain_context_stats(payload)
    record_audit_log(
        db,
        action="endpoint.update_domain_context",
        resource_type="endpoint",
        resource_id=endpoint.id,
        project_id=endpoint.project_id,
        principal=principal,
        detail={
            "method": endpoint.method,
            "path": endpoint.path,
            "business_rules_count": stats.business_rules_count,
            "state_machines_count": stats.state_machines_count,
            "error_codes_count": stats.error_codes_count,
            "role_matrix_count": stats.role_matrix_count,
            "total_chars": stats.total_chars,
        },
        request=request,
    )
    proj_ctx = getattr(project, "domain_context", None) if isinstance(project, Project) else None
    return EndpointDomainContextRead(
        endpoint_id=endpoint.id,
        project_id=endpoint.project_id,
        domain_context=payload,
        stats=stats,
        budget_preview=build_endpoint_budget_preview(proj_ctx, payload),
    )


@endpoint_actions_router.get(
    "/endpoints/{eid}/coverage-preview",
    response_model=EndpointCoverageReport,
)
def get_endpoint_coverage_preview(
    eid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> EndpointCoverageReport:
    """Preview derived test points and current coverage gaps for a single endpoint."""
    endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
    require_project_access(db, principal, endpoint.project_id, min_role="viewer")
    return evaluate_endpoint_coverage(db, endpoint, cases_dir=resolve_cases_dir(settings))


@endpoint_actions_router.post(
    "/endpoints/{eid}/generate-cases",
    response_model=GenerateCasesResponse,
)
async def generate_cases_for_endpoint(
    eid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[GenerateCasesRequest | None, Body()] = None,
) -> GenerateCasesResponse:
    """Generate TestCaseSpec test cases for an endpoint with AI self-repair and optional save."""
    endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
    require_project_access(db, principal, endpoint.project_id, min_role="maintainer")
    req = payload or GenerateCasesRequest()
    env_row: Environment | None = None
    if req.env_id is not None:
        env_row = get_opaque_or_404(db, Environment, req.env_id)
        if env_row.project_id != endpoint.project_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Environment {req.env_id} not found in project {endpoint.project_id}",
            )
    if req.default_auth_profile is not None:
        from api_pilot.services.ai_gen.auth_posture import validate_explicit_auth_profile

        try:
            validate_explicit_auth_profile(env_row, req.default_auth_profile)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
    # 先释放只读事务再执行异步限流与 LLM/探测耗时操作（使用 commit 保持 ORM 对象可用）
    if db.in_transaction():
        db.commit()
    await enforce_llm_rate_limit_async(request, principal, settings)
    with map_domain_errors(
        {
            LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
            LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
        },
        dynamic_status_types=(LLMClientError,),
    ):
        result = await generate_test_cases_for_endpoint(
            db, endpoint,
            strategies=req.strategies, available_vars=req.available_vars,
            coverage_level=req.coverage_level, max_cases=req.max_cases,
            use_ddt_matrix=req.use_ddt_matrix, load_profile=req.load_profile,
            business_rules=req.business_rules, role_matrix=req.role_matrix,
            env_id=req.env_id, default_auth_profile=req.default_auth_profile,
            probe=req.probe, probe_unsafe_methods=req.probe_unsafe_methods,
            settings=settings, llm_config_id=req.llm_config_id, save=req.save,
            llm_client=llm_client, cases_dir=resolve_cases_dir(settings),
            user_id=principal.user_id,
        )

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
        data_files_created=result.data_files_created,
        coverage_summary=result.coverage_summary,
        dropped_cases=result.dropped_cases,
        quality_warnings=result.quality_warnings,
        probe_observations=result.probe_observations,
        cases=cases,
    )


@router.post("/generate-flow", response_model=GenerateFlowResponse)
async def generate_flow_for_project(
    pid: int,
    payload: GenerateFlowRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> GenerateFlowResponse:
    """Generate an ordered, variable-chained multi-endpoint test flow and optional suite."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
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

    if payload.env_id is not None:
        env_row = get_opaque_or_404(db, Environment, payload.env_id)
        if env_row.project_id != pid:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Environment {payload.env_id} not found in project {pid}",
            )

    if db.in_transaction():
        db.commit()
    await enforce_llm_rate_limit_async(request, principal, settings)
    with map_domain_errors(
        {
            LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
            LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
        },
        dynamic_status_types=(LLMClientError,),
    ):
        result = await generate_flow_for_endpoints(
            db, pid, ordered_endpoints,
            scenario=payload.scenario, flow_mode=payload.flow_mode,
            auto_order=payload.auto_order, include_defect_probes=payload.include_defect_probes,
            max_cases=payload.max_cases, business_rules=payload.business_rules,
            role_matrix=payload.role_matrix, env_id=payload.env_id,
            probe=payload.probe, probe_unsafe_methods=payload.probe_unsafe_methods,
            settings=settings, llm_config_id=payload.llm_config_id, save=payload.save,
            create_suite=payload.create_suite, suite_name=payload.suite_name,
            llm_client=llm_client, cases_dir=resolve_cases_dir(settings),
            user_id=principal.user_id,
        )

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
        ordered_endpoint_ids=result.ordered_endpoint_ids,
        dropped_cases=result.dropped_cases,
        quality_warnings=result.quality_warnings,
        probe_observations=result.probe_observations,
        cases=cases,
    )
