"""REST API endpoints for controlled AI self-healing repair proposals and case revisions."""

from collections.abc import Callable
from typing import Annotated, NoReturn

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_debug_rate_limit_async,
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_current_principal_detached,
    get_llm_client,
    get_opaque_or_404,
    map_domain_errors,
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
from api_pilot.models import (
    CaseRepairProposal,
    CaseResult,
    CaseRevision,
    TestCase,
    TestRun,
)
from api_pilot.schemas.ai_job import AiGenerationJobRead
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.repair import (
    ApplyRepairProposalRequest,
    CaseRevisionRead,
    CreateRepairProposalRequest,
    RejectRepairProposalRequest,
    RepairProposalRead,
    RollbackCaseRequest,
    RollbackCaseResponse,
    VerifyRepairProposalRequest,
)
from api_pilot.services.ai_job_service import (
    AiJobActiveLimitError,
    AiJobConflictError,
    submit_repair_proposal_job,
)
from api_pilot.services.ai_jobs.submitters import build_embedded_ai_job_scheduler
from api_pilot.services.ai_repairer import (
    HighRiskRepairApprovalRequiredError,
    RepairNotAllowedError,
    RepairNotFoundError,
    apply_repair_proposal,
    generate_repair_proposal,
    list_case_repair_proposals,
    list_case_revisions,
    reject_repair_proposal,
    rollback_case_to_version,
    verify_repair_proposal,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.case_risk import assess_single_case_risk_with_db
from api_pilot.services.case_storage import CaseYamlError, resolve_cases_dir

router = APIRouter(tags=["repairs"])

_REPAIR_ERRORS: dict[type[BaseException], int] = {
    LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobActiveLimitError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobConflictError: status.HTTP_409_CONFLICT,
    RepairNotFoundError: status.HTTP_404_NOT_FOUND,
    LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
    RepairNotAllowedError: status.HTTP_400_BAD_REQUEST,
    CaseYamlError: status.HTTP_422_UNPROCESSABLE_CONTENT,
    ValidationError: status.HTTP_422_UNPROCESSABLE_CONTENT,
}
_VERIFY_REPAIR_ERRORS: dict[type[BaseException], int] = {
    **_REPAIR_ERRORS,
    RuntimeError: status.HTTP_500_INTERNAL_SERVER_ERROR,
}
_VERIFY_REPAIR_SAFE_DETAIL = (
    "Repair verification executor failed; check server logs for details"
)
# 仅验证路由使用脱敏静态文案，保持 _VERIFY_REPAIR_ERRORS 的既有公开形态兼容。
_VERIFY_REPAIR_ROUTE_ERRORS: dict[type[BaseException], int | tuple[int, str]] = {
    **_VERIFY_REPAIR_ERRORS,
    CaseYamlError: status.HTTP_422_UNPROCESSABLE_CONTENT,
    ValidationError: status.HTTP_422_UNPROCESSABLE_CONTENT,
    RuntimeError: (
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        _VERIFY_REPAIR_SAFE_DETAIL,
    ),
}


def _assert_case_access(
    db: Session, principal: AuthPrincipal, case_id: int, *, min_role: ProjectRole = "viewer"
) -> int:
    tc = get_opaque_or_404(db, TestCase, case_id)
    require_project_access(db, principal, tc.project_id, min_role=min_role)
    return tc.project_id


def _raise_high_risk_409(exc: HighRiskRepairApprovalRequiredError) -> NoReturn:
    """将高危确认缺失异常转换为结构化 409，避免被通用领域错误映射压平。"""
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "code": "HIGH_RISK_CASES_REQUIRE_ACK",
            "message": str(exc),
            "high_risk_cases": exc.risk_reports,
        },
    ) from exc


@router.post(
    "/case-results/{crid}/repair-proposals",
    response_model=RepairProposalRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_repair_proposal(
    crid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[CreateRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """为可自修类别的失败用例结果生成受控 AI 增量修复提案（maintainer+）。"""
    cr = get_opaque_or_404(db, CaseResult, crid)
    if cr.case_id is not None:
        _assert_case_access(db, principal, cr.case_id, min_role="maintainer")
    else:
        run_row = db.get(TestRun, cr.run_id)
        if run_row is None or run_row.suite is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        require_project_access(db, principal, run_row.suite.project_id, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or CreateRepairProposalRequest()
    with map_domain_errors(_REPAIR_ERRORS, dynamic_status_types=(LLMClientError,)):
        return await generate_repair_proposal(
            db, crid, llm_config_id=req.llm_config_id, llm_client=llm_client,
            cases_dir=resolve_cases_dir(settings), user_id=principal.user_id,
        )


@router.post(
    "/case-results/{crid}/repair-proposals/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_repair_proposal_async(
    crid: int,
    request: Request,
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
    payload: Annotated[CreateRepairProposalRequest | None, Body()] = None,
) -> AiGenerationJobRead:
    """异步提交受控 AI 自愈提案任务（maintainer+，返回 202；同 crid 活跃任务去重返 409）。"""
    def _authorize_and_get_project_id(db: Session) -> int:
        cr = get_opaque_or_404(db, CaseResult, crid)
        project_id: int | None = None
        if cr.case_id is not None:
            project_id = _assert_case_access(db, principal, cr.case_id, min_role="maintainer")
        else:
            run_row = db.get(TestRun, cr.run_id)
            if run_row is None or run_row.suite is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Not found",
                )
            require_project_access(db, principal, run_row.suite.project_id, min_role="maintainer")
            project_id = run_row.suite.project_id
        if project_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        return project_id

    project_id = await run_in_db_thread(request, _authorize_and_get_project_id)
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or CreateRepairProposalRequest()

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        with map_domain_errors(_REPAIR_ERRORS, dynamic_status_types=(LLMClientError,)):
            job = submit_repair_proposal_job(
                db,
                case_result_id=crid,
                project_id=project_id,
                llm_config_id=req.llm_config_id,
                created_by=principal.user_id,
                settings=settings,
                llm_client=llm_client,
                auto_schedule=False,
            )
        record_audit_log(
            db,
            action="ai_job.submit",
            resource_type="ai_generation_job",
            resource_id=job.id,
            project_id=job.project_id,
            principal=principal,
            detail={"job_type": job.job_type, "case_result_id": crid},
            request=request,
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


@router.get("/cases/{cid}/repair-proposals", response_model=list[RepairProposalRead])
def get_case_repair_proposals(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[CaseRepairProposal]:
    """查询指定测试用例的修复提案列表（viewer+）。"""
    _assert_case_access(db, principal, cid, min_role="viewer")
    with map_domain_errors(_VERIFY_REPAIR_ERRORS):
        return list_case_repair_proposals(db, cid)


@router.get("/repair-proposals/{pid}", response_model=RepairProposalRead)
def get_repair_proposal(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseRepairProposal:
    """查询单条修复提案详情（viewer+）。"""
    proposal = get_opaque_or_404(db, CaseRepairProposal, pid)
    _assert_case_access(db, principal, proposal.case_id, min_role="viewer")
    return proposal


@router.post("/repair-proposals/{pid}/verify", response_model=RepairProposalRead)
async def verify_repair_proposal_route(
    pid: int,
    payload: VerifyRepairProposalRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseRepairProposal:
    """在隔离沙箱子进程中验证修复提案（maintainer+，含速率限制与并发隔离）。"""
    proposal = get_opaque_or_404(db, CaseRepairProposal, pid)
    _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
    if db.in_transaction():
        db.rollback()
    await enforce_debug_rate_limit_async(request, principal, settings)
    with map_domain_errors(_VERIFY_REPAIR_ROUTE_ERRORS):
        return await verify_repair_proposal(
            db, pid, env_id=payload.env_id, override_vars=payload.override_vars,
            replay_prerequisites=payload.replay_prerequisites,
            cases_dir=resolve_cases_dir(settings), settings=settings,
        )


@router.post("/repair-proposals/{pid}/apply", response_model=RepairProposalRead)
def apply_repair_proposal_route(
    pid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[ApplyRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """人工审核通过后应用修复提案（maintainer+ 并写入审计日志）。"""
    proposal = get_opaque_or_404(db, CaseRepairProposal, pid)
    project_id = _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
    req = payload or ApplyRepairProposalRequest()
    # 非匿名鉴权态强制使用真实登录主体用户名，禁止客户端伪造审计操作人
    if principal.auth_method != "anonymous_disabled":
        operator = principal.username
    else:
        operator = req.operator if req.operator and req.operator != "user" else principal.username
    with map_domain_errors(_VERIFY_REPAIR_ERRORS):
        try:
            applied = apply_repair_proposal(
                db, pid, force=req.force, operator=operator,
                operator_user_id=principal.user_id, note=req.note,
                acknowledge_high_risk=req.acknowledge_high_risk,
                cases_dir=resolve_cases_dir(settings),
            )
        except HighRiskRepairApprovalRequiredError as exc:
            _raise_high_risk_409(exc)
    record_audit_log(
        db, action="repair.apply", resource_type="repair_proposal",
        resource_id=applied.id, project_id=project_id, principal=principal,
        detail={"case_id": applied.case_id, "force": req.force, "note": req.note},
        request=request,
    )
    if req.acknowledge_high_risk:
        confirmed_high = any(
            isinstance(entry, dict) and entry.get("high_risk_acknowledged") is True
            for entry in (applied.audit_log or [])
        )
        tc_row = db.get(TestCase, applied.case_id)
        current_risk = (
            assess_single_case_risk_with_db(db, tc_row) if tc_row is not None else None
        )
        if confirmed_high or (current_risk is not None and current_risk.risk_level == "high"):
            record_audit_log(
                db,
                action="case.approve_high_risk",
                resource_type="test_case",
                resource_id=applied.case_id,
                project_id=project_id,
                principal=principal,
                detail={
                    "source": "repair.apply",
                    "proposal_id": applied.id,
                    "acknowledge_high_risk": True,
                },
                request=request,
            )
    return applied


@router.post("/repair-proposals/{pid}/reject", response_model=RepairProposalRead)
def reject_repair_proposal_route(
    pid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[RejectRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """人工拒绝修复提案并写入审计记录（maintainer+）。"""
    proposal = get_opaque_or_404(db, CaseRepairProposal, pid)
    project_id = _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
    req = payload or RejectRepairProposalRequest()
    if principal.auth_method != "anonymous_disabled":
        operator = principal.username
    else:
        operator = req.operator if req.operator and req.operator != "user" else principal.username
    with map_domain_errors(_VERIFY_REPAIR_ERRORS):
        rejected = reject_repair_proposal(db, pid, reason=req.reason, operator=operator)
    record_audit_log(
        db, action="repair.reject", resource_type="repair_proposal",
        resource_id=rejected.id, project_id=project_id, principal=principal,
        detail={"case_id": rejected.case_id, "reason": req.reason}, request=request,
    )
    return rejected


@router.get("/cases/{cid}/revisions", response_model=list[CaseRevisionRead])
def get_case_revisions(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[CaseRevision]:
    """查询测试用例的全部历史版本快照（viewer+）。"""
    _assert_case_access(db, principal, cid, min_role="viewer")
    with map_domain_errors(_VERIFY_REPAIR_ERRORS):
        return list_case_revisions(db, cid)


@router.post("/cases/{cid}/rollback/{version}", response_model=RollbackCaseResponse)
def rollback_case_route(
    cid: int,
    version: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[RollbackCaseRequest | None, Body()] = None,
) -> RollbackCaseResponse:
    """一键回滚测试用例到指定历史版本（maintainer+ 并写入审计日志）。"""
    project_id = _assert_case_access(db, principal, cid, min_role="maintainer")
    req = payload or RollbackCaseRequest()
    with map_domain_errors(_VERIFY_REPAIR_ERRORS):
        try:
            tc, new_rev = rollback_case_to_version(
                db, cid, version,
                acknowledge_high_risk=req.acknowledge_high_risk,
                cases_dir=resolve_cases_dir(settings),
            )
        except HighRiskRepairApprovalRequiredError as exc:
            _raise_high_risk_409(exc)
    new_version = int(tc.version)
    revision_read = CaseRevisionRead.model_validate(new_rev)
    record_audit_log(
        db, action="case.rollback", resource_type="test_case",
        resource_id=tc.id, project_id=project_id, principal=principal,
        detail={"restored_from_version": version, "new_version": new_version},
        request=request,
    )
    if (
        req.acknowledge_high_risk
        and assess_single_case_risk_with_db(db, tc).risk_level == "high"
    ):
        record_audit_log(
            db,
            action="case.approve_high_risk",
            resource_type="test_case",
            resource_id=tc.id,
            project_id=project_id,
            principal=principal,
            detail={
                "source": "case.rollback",
                "restored_from_version": version,
                "new_version": new_version,
                "acknowledge_high_risk": True,
            },
            request=request,
        )
    return RollbackCaseResponse(
        case_id=tc.id, restored_from_version=version, new_version=new_version,
        revision=revision_read,
    )
