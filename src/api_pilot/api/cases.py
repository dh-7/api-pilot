"""REST API endpoints for managing standardized 8-element test cases and YAML storage."""

import copy
import re
from typing import Annotated, Any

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
from sqlalchemy import case as sql_case, func, or_, select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_debug_rate_limit_async,
    get_current_principal,
    get_opaque_or_404,
    map_domain_errors,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import ApiEndpoint, CaseRevision, Environment, TestCase, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas import (
    CaseDebugRequest,
    CaseDebugResponse,
    CaseModuleSummary,
    CaseReviewStatus,
    CaseType,
    DataFileRead,
    DataFileSummary,
    DataFileUpsert,
    DeleteResponse,
    DraftTriageRequest,
    DraftTriageResponse,
    ExportPytestCasesRequest,
    TestCaseBatchDeleteRequest,
    TestCaseBatchDeleteResponse,
    TestCaseBatchReviewRequest,
    TestCaseBatchReviewResponse,
    TestCaseBatchUpdateRequest,
    TestCaseBatchUpdateResponse,
    TestCaseCreate,
    TestCaseRead,
    TestCaseUpdate,
    TestCaseYamlImportResult,
)
from api_pilot.schemas.pre_vars import (
    dump_pre_var_step,
    validate_combined_case_helper_budget,
)
from api_pilot.schemas.test_case import (
    _MAX_EXPECTED_RESULT_CHARS,
    MAX_DB_INT32_ID,
    AssertionRule,
    RequestSpec,
    build_default_expected_result,
    build_default_test_data,
    dump_extract_rule,
    dump_request_spec,
    is_default_test_data,
    normalize_module_path,
    validate_case_execution_mode_compatibility,
)
from api_pilot.services import (
    CaseYamlError,
    DebugResourceNotFoundError,
    DebugValidationError,
    apply_spec_to_case,
    debug_single_case,
    delete_case_yaml,
    delete_project_data_file,
    dump_case_yaml,
    export_project_cases_yaml,
    list_project_data_files,
    parse_cases_yaml_bytes,
    read_project_data_file,
    resolve_cases_dir,
    save_case_yaml,
    save_cases_yaml_batch,
    save_project_data_file,
)
from api_pilot.services.ai_repairer import _create_revision_snapshot
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.draft_triage_service import (
    TriageResourceNotFoundError,
    TriageValidationError,
    run_safe_draft_triage,
)
from api_pilot.services.portable_yaml import sync_project_suites_yaml
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip
from api_pilot.services.tabular_ddt import (
    TabularDdtError,
    export_ddt_rows,
    normalize_ddt_target_filename,
    parse_tabular_ddt_bytes,
)

router = APIRouter(tags=["cases"])


_CASE_ERRORS: dict[type[BaseException], int] = {
    CaseYamlError: status.HTTP_400_BAD_REQUEST,
    TabularDdtError: status.HTTP_400_BAD_REQUEST,
}


def _get_case_or_404(db: Session, case_id: int) -> TestCase:
    """Fetch a test case by ID or raise unified anti-enumeration HTTP 404."""
    return get_opaque_or_404(db, TestCase, case_id)


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _read_data_file_rows(
    db: Session, pid: int, filename: str, settings: Settings
) -> list[dict[str, Any]]:
    try:
        return read_project_data_file(
            pid, filename, db=db, cases_dir=resolve_cases_dir(settings)
        )
    except CaseYamlError as exc:
        code = (
            status.HTTP_404_NOT_FOUND
            if "not found" in str(exc).lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=code, detail=str(exc)) from exc


def _validate_endpoint_ownership(db: Session, project_id: int, endpoint_id: int) -> None:
    """Verify an endpoint exists and belongs to the given project."""
    if endpoint_id < 1 or endpoint_id > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {endpoint_id} not found in project {project_id}",
        )
    endpoint = db.get(ApiEndpoint, endpoint_id)
    if endpoint is None or endpoint.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {endpoint_id} not found in project {project_id}",
        )


_MAX_CASE_IDS_PER_QUERY = 200
_PG_INT4_MAX = MAX_DB_INT32_ID


def _escape_like(value: str) -> str:
    """转义 LIKE / ILIKE 通配符，配合显式 escape='\\\\' 保证 SQLite 与 PostgreSQL 行为一致。"""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_case_ids_param(raw: str) -> list[int]:
    """解析并校验逗号分隔的用例 ID 查询参数（去重后上限 200、兼容 PG INT4 范围）。"""
    tokens = [part.strip() for part in raw.split(",") if part.strip()]
    if not tokens:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="ids must contain at least one positive integer",
        )
    parsed: list[int] = []
    seen: set[int] = set()
    for token in tokens:
        if not token.isdigit():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid case id: {token!r}",
            )
        cid = int(token)
        if cid < 1 or cid > _PG_INT4_MAX:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Case id out of range: {cid}",
            )
        if cid not in seen:
            seen.add(cid)
            parsed.append(cid)
    if len(parsed) > _MAX_CASE_IDS_PER_QUERY:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"ids supports at most {_MAX_CASE_IDS_PER_QUERY} unique IDs per request",
        )
    return parsed


@router.get("/projects/{pid}/cases/modules", response_model=list[CaseModuleSummary])
def list_case_modules(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[CaseModuleSummary]:
    """按归一化模块路径聚合项目全量用例总数及审核状态计数（viewer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    stmt = (
        select(
            TestCase.module,
            func.count(TestCase.id).label("total_count"),
            func.sum(
                sql_case((TestCase.review_status == "draft", 1), else_=0)
            ).label("draft_count"),
            func.sum(
                sql_case((TestCase.review_status == "approved", 1), else_=0)
            ).label("approved_count"),
            func.sum(
                sql_case((TestCase.review_status == "rejected", 1), else_=0)
            ).label("rejected_count"),
        )
        .where(TestCase.project_id == pid)
        .group_by(TestCase.module)
        .order_by(TestCase.module)
    )
    rows = db.execute(stmt).all()
    merged: dict[str, dict[str, int]] = {}
    for row in rows:
        try:
            key = normalize_module_path(row.module) or "default"
        except ValueError:
            key = str(row.module or "default").strip() or "default"
        bucket = merged.setdefault(
            key,
            {"count": 0, "draft_count": 0, "approved_count": 0, "rejected_count": 0},
        )
        bucket["count"] += int(row.total_count or 0)
        bucket["draft_count"] += int(row.draft_count or 0)
        bucket["approved_count"] += int(row.approved_count or 0)
        bucket["rejected_count"] += int(row.rejected_count or 0)
    return [
        CaseModuleSummary(
            module=mod_name,
            count=counts["count"],
            draft_count=counts["draft_count"],
            approved_count=counts["approved_count"],
            rejected_count=counts["rejected_count"],
        )
        for mod_name, counts in sorted(merged.items(), key=lambda item: item[0])
    ]


@router.get("/projects/{pid}/cases", response_model=list[TestCaseRead])
def list_cases(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    endpoint_id: Annotated[
        int | None,
        Query(ge=1, le=MAX_DB_INT32_ID, description="Filter by endpoint ID"),
    ] = None,
    module: Annotated[
        str | None,
        Query(max_length=100, description="Filter by normalized module name or prefix"),
    ] = None,
    module_prefix: Annotated[
        bool,
        Query(description="Match module as path prefix (exact or '<module>/%')"),
    ] = False,
    ids: Annotated[
        str | None,
        Query(max_length=4096, description="Comma-separated case IDs (max 200)"),
    ] = None,
    case_type: Annotated[CaseType | None, Query(description="Filter by case type")] = None,
    review_status: Annotated[
        CaseReviewStatus | None,
        Query(description="Filter by AI review status (draft | approved | rejected)"),
    ] = None,
    keyword: Annotated[
        str | None,
        Query(max_length=200, description="Filter by code, module or name"),
    ] = None,
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
    hydrate_yaml: Annotated[
        bool, Query(description="Hydrate each case from disk YAML")
    ] = True,
) -> list[TestCaseRead]:
    """List test cases belonging to a project with optional pagination (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    base_where: list[Any] = [TestCase.project_id == pid]
    if ids is not None:
        parsed_ids = _parse_case_ids_param(ids)
        base_where.append(TestCase.id.in_(parsed_ids))
    if endpoint_id is not None:
        base_where.append(TestCase.endpoint_id == endpoint_id)
    if module is not None and module.strip():
        try:
            clean_mod = normalize_module_path(module) or "default"
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        if module_prefix:
            escaped_mod = _escape_like(clean_mod)
            base_where.append(
                or_(
                    TestCase.module == clean_mod,
                    TestCase.module.like(f"{escaped_mod}/%", escape="\\"),
                )
            )
        else:
            base_where.append(TestCase.module == clean_mod)
    if case_type is not None:
        base_where.append(TestCase.case_type == case_type)
    if review_status is not None:
        base_where.append(TestCase.review_status == review_status)
    if keyword is not None and keyword.strip():
        pattern = f"%{_escape_like(keyword.strip())}%"
        base_where.append(
            or_(
                TestCase.case_code.ilike(pattern, escape="\\"),
                TestCase.module.ilike(pattern, escape="\\"),
                TestCase.name.ilike(pattern, escape="\\"),
            )
        )

    total_count = int(
        db.scalar(select(func.count(TestCase.id)).where(*base_where)) or 0
    )
    response.headers["X-Total-Count"] = str(total_count)

    stmt = select(TestCase).where(*base_where).order_by(TestCase.id)
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    cases = list(db.scalars(stmt).all())
    return _serialize_cases_with_db_risk(db, cases)


def _serialize_cases_with_db_risk(
    db: Session,
    cases: list[TestCase],
) -> list[TestCaseRead]:
    """统一用 DB 上下文（endpoint_path / data_file / depends_on）注入精确高危标签。"""
    if not cases:
        return []
    from api_pilot.services.case_risk import assess_cases_risk_with_db

    risk_map = assess_cases_risk_with_db(db, cases)
    serialized: list[TestCaseRead] = []
    for tc in cases:
        item = TestCaseRead.model_validate(tc)
        key = tc.id if tc.id is not None else id(tc)
        info = risk_map.get(key)
        if info is not None:
            item.apply_db_risk(info.risk_level, info.risk_reasons)
        serialized.append(item)
    return serialized


def _serialize_single_case_with_db_risk(db: Session, tc: TestCase) -> TestCaseRead:
    return _serialize_cases_with_db_risk(db, [tc])[0]


def _fetch_project_cases_by_ids(
    db: Session,
    project_id: int,
    case_ids: list[int],
    *,
    preserve_order: bool = False,
) -> tuple[list[int], list[TestCase]]:
    """去重批量查询并强校验用例 ID 范围与项目归属，缺失则抛 HTTP 404。"""
    invalid_ids = [
        cid
        for cid in case_ids
        if not isinstance(cid, int)
        or isinstance(cid, bool)
        or cid < 1
        or cid > MAX_DB_INT32_ID
    ]
    if invalid_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="case_ids must contain positive 32-bit integers",
        )
    unique_ids = list(dict.fromkeys(case_ids))
    rows = list(
        db.scalars(
            select(TestCase).where(TestCase.project_id == project_id, TestCase.id.in_(unique_ids))
        ).all()
    )
    if len(rows) != len(unique_ids):
        found_ids = {r.id for r in rows}
        missing = [cid for cid in unique_ids if cid not in found_ids]
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Test case(s) {missing} not found in project {project_id}",
        )
    if preserve_order:
        by_id = {tc.id: tc for tc in rows}
        return unique_ids, [by_id[cid] for cid in unique_ids]
    return unique_ids, rows


def _build_high_risk_conflict_detail(
    high_risk_rows: list[tuple[TestCase, list[str]]],
) -> dict[str, Any]:
    return {
        "code": "HIGH_RISK_CASES_REQUIRE_ACK",
        "message": (
            f"所选待审批用例中包含 {len(high_risk_rows)} 条高危破坏性写操作，"
            "请确认在隔离测试库执行并显式确认风险后再通过。"
        ),
        "high_risk_cases": [
            {
                "id": tc.id,
                "case_code": tc.case_code,
                "name": tc.name,
                "risk_reasons": reasons,
            }
            for tc, reasons in high_risk_rows
        ],
    }


@router.post(
    "/projects/{pid}/cases/batch-review",
    response_model=TestCaseBatchReviewResponse,
)
def batch_review_cases(
    pid: int,
    payload: TestCaseBatchReviewRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseBatchReviewResponse:
    """批量审批或驳回测试用例（需项目 maintainer+ 权限并写入审计日志）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    unique_ids, rows = _fetch_project_cases_by_ids(db, pid, payload.case_ids)

    high_risk_ids: list[int] = []
    if payload.review_status == "approved":
        from api_pilot.services.case_risk import assess_cases_risk_with_db

        risk_map = assess_cases_risk_with_db(db, rows)
        high_risk_rows = [
            (tc, risk_map[tc.id].risk_reasons)
            for tc in rows
            if risk_map[tc.id].risk_level == "high"
        ]
        high_risk_ids = [tc.id for tc, _ in high_risk_rows]
        if high_risk_rows and not payload.acknowledge_high_risk:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_build_high_risk_conflict_detail(high_risk_rows),
            )

    now = utc_now()
    for tc in rows:
        tc.review_status = payload.review_status
        tc.reviewed_by = principal.user_id
        tc.reviewed_at = now
    db.commit()

    audit_detail: dict[str, Any] = {
        "case_ids": unique_ids,
        "review_status": payload.review_status,
        "comment": payload.comment,
    }
    if payload.acknowledge_high_risk and high_risk_ids:
        audit_detail["acknowledge_high_risk"] = True
        audit_detail["high_risk_case_ids"] = high_risk_ids

    record_audit_log(
        db,
        action="case.batch_review",
        resource_type="test_case",
        resource_id=",".join(str(i) for i in unique_ids[:20]),
        project_id=pid,
        principal=principal,
        detail=audit_detail,
        request=request,
    )
    return TestCaseBatchReviewResponse(
        updated=len(rows),
        review_status=payload.review_status,
        case_ids=unique_ids,
    )


def _prune_deleted_cases_from_suites(
    db: Session,
    project_id: int,
    deleted_ids: set[int],
) -> int:
    """加行锁清理同项目套件中的已删除用例引用，返回受影响套件数量。"""
    suite_rows = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project_id)
            .with_for_update()
        ).all()
    )
    suites_updated = 0
    for suite in suite_rows:
        orig_ids = list(suite.case_ids or [])
        cleaned_ids = [cid for cid in orig_ids if cid not in deleted_ids]
        if len(cleaned_ids) != len(orig_ids):
            suite.case_ids = cleaned_ids
            suites_updated += 1
    return suites_updated


@router.post(
    "/projects/{pid}/cases/batch-delete",
    response_model=TestCaseBatchDeleteResponse,
)
def batch_delete_cases(
    pid: int,
    payload: TestCaseBatchDeleteRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseBatchDeleteResponse:
    """批量删除测试用例并加行锁清理同项目套件中的失效引用（maintainer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    unique_ids, rows = _fetch_project_cases_by_ids(db, pid, payload.case_ids)

    deleted_set = set(unique_ids)
    yaml_paths = [tc.yaml_path for tc in rows]
    suites_updated = _prune_deleted_cases_from_suites(db, pid, deleted_set)

    for tc in rows:
        db.delete(tc)
    db.commit()

    for yp in yaml_paths:
        delete_case_yaml(yp)
    if suites_updated > 0:
        sync_project_suites_yaml(db, pid, cases_dir=resolve_cases_dir(settings))

    record_audit_log(
        db,
        action="case.batch_delete",
        resource_type="test_case",
        resource_id=",".join(str(i) for i in unique_ids[:20]),
        project_id=pid,
        principal=principal,
        detail={"case_ids": unique_ids, "suites_updated": suites_updated},
        request=request,
    )
    return TestCaseBatchDeleteResponse(
        deleted=len(rows),
        case_ids=unique_ids,
        suites_updated=suites_updated,
    )


@router.post(
    "/projects/{pid}/cases/batch-update",
    response_model=TestCaseBatchUpdateResponse,
)
def batch_update_cases(
    pid: int,
    payload: TestCaseBatchUpdateRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseBatchUpdateResponse:
    """批量修改模块/优先级/角色槽位/公共请求头，自动补齐基线与更新后版本快照（maintainer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    updates = payload.model_dump(exclude_unset=True)
    remove_lower = {k.strip().lower() for k in (payload.remove_header_keys or []) if k.strip()}
    add_headers = {
        str(k).strip(): str(v)
        for k, v in (payload.add_headers or {}).items()
        if str(k).strip()
    }
    has_effective_update = (
        ("module" in updates and payload.module is not None)
        or ("priority" in updates and payload.priority is not None)
        or "auth_profile" in updates
        or bool(remove_lower)
        or bool(add_headers)
    )
    if not has_effective_update:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one field must be provided for batch update",
        )
    unique_ids, rows = _fetch_project_cases_by_ids(db, pid, payload.case_ids)

    from api_pilot.services.case_risk import assess_cases_risk_with_db

    orig_risk_map = assess_cases_risk_with_db(db, rows)
    orig_high_ids = {
        tc.id
        for tc in rows
        if orig_risk_map.get(tc.id) and orig_risk_map[tc.id].risk_level == "high"
    }

    for tc in rows:
        has_baseline = db.scalar(
            select(func.count(CaseRevision.id)).where(CaseRevision.case_id == tc.id)
        )
        cur_ver = int(getattr(tc, "version", 1) or 1)
        if not has_baseline:
            _create_revision_snapshot(
                db,
                tc,
                version=cur_ver,
                change_summary="批量更新前自动基线快照",
                source="batch_update",
            )

        changed_fields: list[str] = []
        if "module" in updates and payload.module is not None:
            tc.module = payload.module
            changed_fields.append("module")
        if "priority" in updates and payload.priority is not None:
            tc.priority = payload.priority
            changed_fields.append("priority")
        if "auth_profile" in updates:
            tc.auth_profile = payload.auth_profile
            changed_fields.append("auth_profile")
        if remove_lower or add_headers:
            req_dict = copy.deepcopy(dict(tc.request_data or {}))
            old_req_spec = RequestSpec.model_validate(req_dict) if req_dict else None
            headers = dict(req_dict.get("headers") or {})
            if remove_lower:
                headers = {
                    k: v
                    for k, v in headers.items()
                    if str(k).strip().lower() not in remove_lower
                }
            if add_headers:
                headers.update(add_headers)
            req_dict["headers"] = headers
            tc.request_data = req_dict
            if old_req_spec is not None and is_default_test_data(tc.test_data, old_req_spec):
                tc.test_data = build_default_test_data(RequestSpec.model_validate(req_dict))
            changed_fields.append("headers")

        next_ver = cur_ver + 1
        tc.version = next_ver
        _create_revision_snapshot(
            db,
            tc,
            version=next_ver,
            change_summary=f"批量更新字段: {', '.join(changed_fields) or 'none'}",
            source="batch_update",
        )

    # 校验已审批用例是否因修改 auth_profile / 请求头从安全用例升级为高危写操作
    approved_promoted_candidates = [
        tc for tc in rows if tc.review_status == "approved" and tc.id not in orig_high_ids
    ]
    elevated_high_risk_rows: list[tuple[TestCase, list[str]]] = []
    if approved_promoted_candidates:
        new_risk_map = assess_cases_risk_with_db(db, approved_promoted_candidates)
        elevated_high_risk_rows = [
            (tc, new_risk_map[tc.id].risk_reasons)
            for tc in approved_promoted_candidates
            if new_risk_map.get(tc.id) and new_risk_map[tc.id].risk_level == "high"
        ]
        if elevated_high_risk_rows and not payload.acknowledge_high_risk:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_build_high_risk_conflict_detail(elevated_high_risk_rows),
            )

    save_cases_yaml_batch(db, rows, cases_dir=resolve_cases_dir(settings))
    audit_detail: dict[str, Any] = {
        "case_ids": unique_ids,
        "fields": sorted(
            k for k in updates.keys() if k not in {"case_ids", "acknowledge_high_risk"}
        ),
    }
    if elevated_high_risk_rows and payload.acknowledge_high_risk:
        audit_detail["acknowledge_high_risk"] = True
        audit_detail["high_risk_case_ids"] = [tc.id for tc, _ in elevated_high_risk_rows]
    record_audit_log(
        db,
        action="case.batch_update",
        resource_type="test_case",
        resource_id=",".join(str(i) for i in unique_ids[:20]),
        project_id=pid,
        principal=principal,
        detail=audit_detail,
        request=request,
    )
    return TestCaseBatchUpdateResponse(updated=len(rows), case_ids=unique_ids)


@router.post("/projects/{pid}/cases/export-pytest")
def export_selected_cases_pytest(
    pid: int,
    payload: ExportPytestCasesRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Response:
    """将选中的测试用例打包导出为独立可执行 pytest + httpx ZIP（viewer+，上限 200 条）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    _, ordered_cases = _fetch_project_cases_by_ids(
        db, pid, payload.case_ids, preserve_order=True
    )
    env_obj: Environment | None = None
    if payload.env_id is not None:
        env_obj = db.get(Environment, payload.env_id)
        if env_obj is None or env_obj.project_id != pid:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Environment {payload.env_id} not found in project {pid}",
            )
    zip_bytes, filename = export_cases_as_pytest_zip(
        db,
        ordered_cases,
        env=env_obj,
        bundle_name=f"project_{pid}_cases_pytest",
        cases_dir=resolve_cases_dir(settings),
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post(
    "/projects/{pid}/cases",
    response_model=TestCaseRead,
    status_code=status.HTTP_201_CREATED,
)
def create_case(
    pid: int,
    payload: TestCaseCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseRead:
    """Create a standardized 8-element test case and persist it to YAML + DB (maintainer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if payload.endpoint_id is not None:
        _validate_endpoint_ownership(db, pid, payload.endpoint_id)

    test_case = TestCase(project_id=pid, endpoint_id=payload.endpoint_id)
    apply_spec_to_case(test_case, payload, is_ai_generated=payload.is_ai_generated)
    test_case.review_status = payload.review_status

    high_risk_acked = False
    if test_case.review_status == "approved":
        from api_pilot.services.case_risk import assess_single_case_risk_with_db

        risk_info = assess_single_case_risk_with_db(db, test_case)
        if risk_info.risk_level == "high":
            if not payload.acknowledge_high_risk:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=_build_high_risk_conflict_detail(
                        [(test_case, risk_info.risk_reasons)]
                    ),
                )
            high_risk_acked = True

    db.add(test_case)
    save_case_yaml(db, test_case, cases_dir=resolve_cases_dir(settings))
    if high_risk_acked:
        record_audit_log(
            db,
            action="case.approve_high_risk",
            resource_type="test_case",
            resource_id=test_case.id,
            project_id=test_case.project_id,
            principal=principal,
            detail={
                "case_id": test_case.id,
                "case_code": test_case.case_code,
                "acknowledge_high_risk": True,
                "source": "create_case",
            },
            request=request,
        )
    return _serialize_single_case_with_db_risk(db, test_case)


@router.post("/projects/{pid}/cases/triage-trial", response_model=DraftTriageResponse)
async def triage_draft_cases_endpoint(
    pid: int,
    payload: DraftTriageRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DraftTriageResponse:
    """安全草稿批量试跑分流审核（maintainer+，复用隔离子进程并严格跳过 R1~R3 高危用例）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    _ensure_valid_db_id(payload.env_id)
    if payload.endpoint_id is not None:
        _ensure_valid_db_id(payload.endpoint_id)
    for case_id in payload.case_ids or []:
        _ensure_valid_db_id(case_id)
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    response.headers["Cache-Control"] = "no-store"
    try:
        return await run_safe_draft_triage(
            db,
            pid,
            payload,
            settings=settings,
            cases_dir=resolve_cases_dir(settings),
        )
    except TriageResourceNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except TriageValidationError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"草稿数据校验失败：{exc}",
        ) from exc


@router.post("/projects/{pid}/cases/debug", response_model=CaseDebugResponse)
async def debug_case_endpoint(
    pid: int,
    payload: CaseDebugRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseDebugResponse:
    """在受控隔离子进程中即时调试单条用例或未保存草稿（maintainer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    response.headers["Cache-Control"] = "no-store"
    try:
        return await debug_single_case(
            db,
            pid,
            payload,
            settings=settings,
            cases_dir=resolve_cases_dir(settings),
        )
    except DebugResourceNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except DebugValidationError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        ) from exc


_CLONE_SUFFIX_RE = re.compile(r"\s*\(副本(?:\s+\d+)?\)\s*$")


def _build_clone_name(db: Session, project_id: int, source_name: str) -> str:
    """生成同项目唯一的克隆用例名称，首次保留 `(副本)` 后缀并处理 255 字符边界。"""
    stripped = source_name.strip()
    base = _CLONE_SUFFIX_RE.sub("", stripped).strip() or stripped
    existing_names = set(
        db.scalars(select(TestCase.name).where(TestCase.project_id == project_id)).all()
    )
    index = 1
    while True:
        suffix = " (副本)" if index == 1 else f" (副本 {index})"
        max_base_len = max(0, 255 - len(suffix))
        candidate = f"{base[:max_base_len].rstrip()}{suffix}"
        if candidate not in existing_names:
            return candidate
        index += 1


@router.post(
    "/cases/{cid}/clone",
    response_model=TestCaseRead,
    status_code=status.HTTP_201_CREATED,
)
def clone_case(
    cid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseRead:
    """一键深拷贝已有测试用例为新草稿副本并写入独立 YAML（maintainer+）。"""
    orig = _get_case_or_404(db, cid)
    require_project_access(db, principal, orig.project_id, min_role="maintainer")
    src = orig

    cloned = TestCase(
        project_id=src.project_id,
        endpoint_id=src.endpoint_id,
        case_code=src.case_code,
        module=src.module,
        name=_build_clone_name(db, src.project_id, src.name),
        case_type=src.case_type,
        priority=src.priority,
        phase=src.phase,
        preconditions=copy.deepcopy(list(src.preconditions or [])),
        steps=copy.deepcopy(list(src.steps or [])),
        test_data=copy.deepcopy(dict(src.test_data or {})),
        expected_result=src.expected_result,
        parameters=copy.deepcopy(list(src.parameters or [])),
        data_file=src.data_file,
        load_profile=copy.deepcopy(src.load_profile) if src.load_profile is not None else None,
        coverage_points=copy.deepcopy(list(src.coverage_points or [])),
        depends_on=copy.deepcopy(list(src.depends_on or [])),
        skip_if=copy.deepcopy(src.skip_if) if src.skip_if is not None else None,
        for_each=copy.deepcopy(src.for_each) if src.for_each is not None else None,
        auth_profile=getattr(src, "auth_profile", None),
        data_checks=copy.deepcopy(list(getattr(src, "data_checks", None) or [])),
        pre_vars=copy.deepcopy(list(getattr(src, "pre_vars", None) or [])),
        post_vars=copy.deepcopy(list(getattr(src, "post_vars", None) or [])),
        version=1,
        contract_fingerprint=None,
        yaml_path=None,
        request_data=copy.deepcopy(dict(src.request_data or {})),
        extract_rules=copy.deepcopy(list(src.extract_rules or [])),
        assertions=copy.deepcopy(list(src.assertions or [])),
        is_ai_generated=False,
        review_status="draft",
        reviewed_by=None,
        reviewed_at=None,
    )
    db.add(cloned)
    save_case_yaml(db, cloned, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="case.clone",
        resource_type="test_case",
        resource_id=cloned.id,
        project_id=cloned.project_id,
        principal=principal,
        detail={"source_case_id": src.id, "case_code": cloned.case_code, "name": cloned.name},
        request=request,
    )
    return _serialize_single_case_with_db_risk(db, cloned)


@router.get("/cases/{cid}", response_model=TestCaseRead)
def get_case(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseRead:
    """Get a single standardized test case by ID (viewer+)."""
    tc = _get_case_or_404(db, cid)
    require_project_access(db, principal, tc.project_id, min_role="viewer")
    return _serialize_single_case_with_db_risk(db, tc)


@router.get("/cases/{cid}/yaml")
def get_case_yaml(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Response:
    """Return the standardized 8-element YAML representation of a test case (viewer+)."""
    tc = _get_case_or_404(db, cid)
    require_project_access(db, principal, tc.project_id, min_role="viewer")
    test_case = tc
    return Response(
        content=dump_case_yaml(test_case),
        media_type="text/yaml; charset=utf-8",
    )


@router.get("/projects/{pid}/cases/export-yaml")
def export_project_cases_as_yaml(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> Response:
    """Export all test cases of a project as a single UTF-8 YAML document (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    stmt = select(TestCase).where(TestCase.project_id == pid).order_by(TestCase.id)
    cases = list(db.scalars(stmt).all())
    return Response(
        content=export_project_cases_yaml(pid, cases),
        media_type="text/yaml; charset=utf-8",
    )


@router.post(
    "/projects/{pid}/cases/import-yaml",
    response_model=TestCaseYamlImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_project_cases_from_yaml(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseYamlImportResult:
    """Import one or more 8-element test cases from an uploaded YAML file (maintainer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        parsed_cases = parse_cases_yaml_bytes(raw_bytes)
    except CaseYamlError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    from api_pilot.services.case_risk import assess_cases_risk_with_db

    rows: list[TestCase] = []
    for item in parsed_cases:
        if item.endpoint_id is not None:
            _validate_endpoint_ownership(db, pid, item.endpoint_id)
        row = TestCase(project_id=pid, endpoint_id=item.endpoint_id)
        apply_spec_to_case(row, item, is_ai_generated=item.is_ai_generated)
        row.review_status = item.review_status
        rows.append(row)

    # 上传 YAML 自带的 acknowledge_high_risk 不可信，高危用例一律强制降级 draft 待人工确认
    risk_map = assess_cases_risk_with_db(db, rows)
    for row in rows:
        info = risk_map.get(id(row))
        if (
            row.review_status == "approved"
            and info is not None
            and info.risk_level == "high"
        ):
            row.review_status = "draft"

    save_cases_yaml_batch(db, rows, cases_dir=resolve_cases_dir(settings))
    return TestCaseYamlImportResult(
        project_id=pid,
        total=len(rows),
        cases=_serialize_cases_with_db_risk(db, rows),
    )


@router.put("/cases/{cid}", response_model=TestCaseRead)
def update_case(
    cid: int,
    payload: TestCaseUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestCaseRead:
    """Update an existing standardized test case and sync its YAML file (maintainer+)."""
    raw_tc = _get_case_or_404(db, cid)
    require_project_access(db, principal, raw_tc.project_id, min_role="maintainer")
    test_case = raw_tc
    updates = payload.model_dump(exclude_unset=True)

    from api_pilot.services.case_risk import assess_single_case_risk_with_db

    orig_review_status = test_case.review_status
    orig_was_high = assess_single_case_risk_with_db(db, test_case).risk_level == "high"

    old_request_data = dict(test_case.request_data or {})
    old_test_data_was_default = is_default_test_data(test_case.test_data, old_request_data)

    if "endpoint_id" in updates:
        if payload.endpoint_id is not None:
            _validate_endpoint_ownership(db, test_case.project_id, payload.endpoint_id)
        test_case.endpoint_id = payload.endpoint_id

    if "case_code" in updates and payload.case_code is not None:
        test_case.case_code = payload.case_code.strip()
    if "module" in updates and payload.module is not None:
        test_case.module = payload.module.strip()
    if "name" in updates and payload.name is not None:
        test_case.name = payload.name
    if "case_type" in updates and payload.case_type is not None:
        test_case.case_type = payload.case_type
    if "priority" in updates and payload.priority is not None:
        test_case.priority = payload.priority
    if "phase" in updates and payload.phase is not None:
        test_case.phase = payload.phase
    if "preconditions" in updates and payload.preconditions is not None:
        test_case.preconditions = list(payload.preconditions)
    if "steps" in updates and payload.steps is not None:
        test_case.steps = list(payload.steps)
    if "test_data" in updates and payload.test_data is not None:
        if payload.test_data:
            test_case.test_data = dict(payload.test_data)
        else:
            # 传入空对象时重置为随 request 自动派生
            if payload.request is not None:
                test_case.test_data = build_default_test_data(payload.request)
            elif old_request_data:
                test_case.test_data = build_default_test_data(
                    RequestSpec.model_validate(old_request_data)
                )
            else:
                test_case.test_data = {}
    if "parameters" in updates and payload.parameters is not None:
        test_case.parameters = [dict(row) for row in payload.parameters]
    if "data_file" in updates:
        test_case.data_file = payload.data_file
    if "load_profile" in updates:
        test_case.load_profile = (
            payload.load_profile.model_dump() if payload.load_profile is not None else None
        )
    if "coverage_points" in updates and payload.coverage_points is not None:
        test_case.coverage_points = list(payload.coverage_points)
    if "depends_on" in updates and payload.depends_on is not None:
        test_case.depends_on = list(payload.depends_on)
    if "skip_if" in updates:
        test_case.skip_if = payload.skip_if.model_dump() if payload.skip_if is not None else None
    if "for_each" in updates:
        test_case.for_each = payload.for_each.model_dump() if payload.for_each is not None else None
    if "auth_profile" in updates:
        raw_ap = payload.auth_profile
        test_case.auth_profile = raw_ap.strip() if raw_ap and raw_ap.strip() else None
    if "data_checks" in updates:
        test_case.data_checks = (
            [rule.model_dump() for rule in payload.data_checks]
            if payload.data_checks is not None
            else []
        )
    if "pre_vars" in updates:
        test_case.pre_vars = (
            [dump_pre_var_step(step) for step in payload.pre_vars]
            if payload.pre_vars is not None
            else []
        )
    if "post_vars" in updates:
        test_case.post_vars = (
            [dump_pre_var_step(step) for step in payload.post_vars]
            if payload.post_vars is not None
            else []
        )
    try:
        validate_combined_case_helper_budget(test_case.pre_vars, test_case.post_vars)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    if "request" in updates and payload.request is not None:
        test_case.request_data = dump_request_spec(payload.request)
        explicit_custom_td = (
            "test_data" in updates and payload.test_data is not None and bool(payload.test_data)
        )
        if not explicit_custom_td and old_test_data_was_default:
            test_case.test_data = build_default_test_data(payload.request)
    # 在 request/load_profile/for_each/DDT 全部合并后再统一复验组合互斥，避免顺序漏洞。
    if payload.request is not None:
        merged_request = payload.request
    elif test_case.request_data:
        try:
            merged_request = RequestSpec.model_validate(test_case.request_data)
        except ValueError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Stored request specification is invalid",
            ) from exc
    else:
        merged_request = RequestSpec(method="GET", path="/")
    try:
        validate_case_execution_mode_compatibility(
            merged_request,
            load_profile=test_case.load_profile,
            for_each=test_case.for_each,
            has_ddt=bool(test_case.parameters or test_case.data_file),
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    if "extract" in updates and payload.extract is not None:
        test_case.extract_rules = [dump_extract_rule(rule) for rule in payload.extract]
    if "assertions" in updates and payload.assertions is not None:
        test_case.assertions = [rule.model_dump() for rule in payload.assertions]
    if "expected_result" in updates and payload.expected_result is not None:
        cleaned_expected = payload.expected_result.strip()
        if cleaned_expected:
            test_case.expected_result = cleaned_expected
        else:
            # 显式空白值按最新断言重新推导，避免写入空串破坏 min_length=1 契约
            source_assertions = payload.assertions
            if source_assertions is None:
                source_assertions = [
                    AssertionRule.model_validate(item)
                    for item in (test_case.assertions or [])
                ]
            derived_expected = build_default_expected_result(source_assertions)
            test_case.expected_result = derived_expected[:_MAX_EXPECTED_RESULT_CHARS]
    elif (
        "assertions" in updates
        and payload.assertions is not None
        and not (test_case.expected_result or "").strip()
    ):
        # 原预期为空且本次更新了断言时，同步补齐默认预期摘要
        derived_expected = build_default_expected_result(payload.assertions)
        test_case.expected_result = derived_expected[:_MAX_EXPECTED_RESULT_CHARS]
    if "is_ai_generated" in updates and payload.is_ai_generated is not None:
        test_case.is_ai_generated = payload.is_ai_generated
    high_risk_acked = False
    target_review_status = (
        payload.review_status
        if ("review_status" in updates and payload.review_status is not None)
        else orig_review_status
    )
    if target_review_status == "approved":
        new_risk = assess_single_case_risk_with_db(db, test_case)
        transitioning_to_approved = orig_review_status != "approved"
        elevated_to_high_risk = not orig_was_high
        if new_risk.risk_level == "high" and (transitioning_to_approved or elevated_to_high_risk):
            if not payload.acknowledge_high_risk:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=_build_high_risk_conflict_detail(
                        [(test_case, new_risk.risk_reasons)]
                    ),
                )
            high_risk_acked = True

    if "review_status" in updates and payload.review_status is not None:
        test_case.review_status = payload.review_status
        test_case.reviewed_by = principal.user_id
        test_case.reviewed_at = utc_now()

    save_case_yaml(db, test_case, cases_dir=resolve_cases_dir(settings))
    if high_risk_acked:
        record_audit_log(
            db,
            action="case.approve_high_risk",
            resource_type="test_case",
            resource_id=test_case.id,
            project_id=test_case.project_id,
            principal=principal,
            detail={
                "case_id": test_case.id,
                "case_code": test_case.case_code,
                "acknowledge_high_risk": True,
            },
            request=request,
        )
    return _serialize_single_case_with_db_risk(db, test_case)


@router.get("/projects/{pid}/data-files", response_model=list[DataFileSummary])
def list_data_files(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[DataFileSummary]:
    """List DDT YAML data files under a project's data/ directory (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    with map_domain_errors(_CASE_ERRORS):
        items = list_project_data_files(pid, db=db, cases_dir=resolve_cases_dir(settings))
    return [DataFileSummary.model_validate(item) for item in items]


def _normalize_data_file_label(filename: str) -> str:
    raw = (filename or "").strip()
    return raw[5:] if raw.startswith("data/") else raw


def _reject_data_file_overwrite(
    db: Session,
    pid: int,
    filename: str,
    settings: Settings,
) -> None:
    """overwrite=false 时拒绝覆盖同名 DDT 数据文件，已存在则抛出 HTTP 409。"""
    resolved_name = _normalize_data_file_label(filename)
    existing = list_project_data_files(pid, db=db, cases_dir=resolve_cases_dir(settings))
    if any(str(item.get("filename")) == resolved_name for item in existing):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Data file '{resolved_name}' already exists",
        )


@router.post("/projects/{pid}/data-files/import", response_model=DataFileRead)
def import_data_file(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    file: Annotated[UploadFile, File(...)],
    target_filename: Annotated[str | None, Query(max_length=120)] = None,
    sheet_name: Annotated[str | None, Query(max_length=120)] = None,
    overwrite: Annotated[bool, Query()] = True,
) -> DataFileRead:
    """导入 .csv / .xlsx / .yaml DDT 数据文件并归一化存入 DB SSOT（maintainer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    upload_name = file.filename or "dataset.yaml"
    with map_domain_errors(_CASE_ERRORS):
        rows = parse_tabular_ddt_bytes(raw_bytes, upload_name, sheet_name=sheet_name)
        resolved_name = normalize_ddt_target_filename(target_filename or upload_name)
        if not overwrite:
            _reject_data_file_overwrite(db, pid, resolved_name, settings)
        saved = save_project_data_file(
            pid, resolved_name, rows, db=db, cases_dir=resolve_cases_dir(settings)
        )
    return DataFileRead.model_validate(saved)


@router.get("/projects/{pid}/data-files/{filename}/export")
def export_data_file(
    pid: int,
    filename: str,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    format: Annotated[str, Query(pattern=r"^(yaml|csv|xlsx)$")] = "yaml",
) -> Response:
    """导出项目 DDT 数据文件为 yaml / csv / xlsx（CSV 与 Excel 自动防公式注入，viewer+）。"""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    rows = _read_data_file_rows(db, pid, filename, settings)
    content, media_type, dl_name = export_ddt_rows(
        rows, fmt=format, base_name=filename  # type: ignore[arg-type]
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
    )


@router.get("/projects/{pid}/data-files/{filename}", response_model=DataFileRead)
def get_data_file(
    pid: int,
    filename: str,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DataFileRead:
    """Read rows of a project's DDT YAML data file (viewer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="viewer")
    rows = _read_data_file_rows(db, pid, filename, settings)
    return DataFileRead(
        filename=filename, data_file=f"data/{filename}", row_count=len(rows), rows=rows
    )


@router.put("/projects/{pid}/data-files/{filename}", response_model=DataFileRead)
def upsert_data_file(
    pid: int,
    filename: str,
    payload: DataFileUpsert,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    overwrite: Annotated[bool, Query()] = True,
) -> DataFileRead:
    """Create or replace a project's DDT YAML data file (maintainer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    with map_domain_errors(_CASE_ERRORS):
        if not overwrite:
            _reject_data_file_overwrite(db, pid, filename, settings)
        saved = save_project_data_file(
            pid, filename, payload.rows, db=db, cases_dir=resolve_cases_dir(settings)
        )
    return DataFileRead.model_validate(saved)


@router.delete("/projects/{pid}/data-files/{filename}")
def remove_data_file(
    pid: int,
    filename: str,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> dict[str, Any]:
    """Delete a project's DDT YAML data file (maintainer+)."""
    _ensure_valid_db_id(pid)
    require_project_access(db, principal, pid, min_role="maintainer")
    with map_domain_errors(_CASE_ERRORS):
        deleted = delete_project_data_file(
            pid, filename, db=db, cases_dir=resolve_cases_dir(settings)
        )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Data file 'data/{filename}' not found in project {pid}",
        )
    return {"deleted": True, "filename": filename}


@router.delete("/cases/{cid}", response_model=DeleteResponse)
def delete_case(
    cid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Delete a test case by ID, prune suite references, and sync persisted YAML files."""
    test_case = _get_case_or_404(db, cid)
    require_project_access(db, principal, test_case.project_id, min_role="maintainer")
    project_id = test_case.project_id
    case_name = test_case.name
    yaml_path = test_case.yaml_path
    suites_updated = _prune_deleted_cases_from_suites(db, project_id, {cid})
    db.delete(test_case)
    db.commit()
    delete_case_yaml(yaml_path)
    if suites_updated > 0:
        sync_project_suites_yaml(db, project_id, cases_dir=resolve_cases_dir(settings))
    record_audit_log(
        db,
        action="case.delete",
        resource_type="test_case",
        resource_id=cid,
        project_id=project_id,
        principal=principal,
        detail={"name": case_name, "suites_updated": suites_updated},
        request=request,
    )
    return DeleteResponse(id=cid)