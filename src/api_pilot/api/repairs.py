"""REST API endpoints for controlled AI self-healing repair proposals and case revisions."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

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
from api_pilot.models import CaseRepairProposal, CaseResult, CaseRevision, TestCase, TestRun
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.repair import (
    ApplyRepairProposalRequest,
    CaseRevisionRead,
    CreateRepairProposalRequest,
    RejectRepairProposalRequest,
    RepairProposalRead,
    RollbackCaseResponse,
    VerifyRepairProposalRequest,
)
from api_pilot.services.ai_repairer import (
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
from api_pilot.services.case_storage import resolve_cases_dir

router = APIRouter(tags=["repairs"])


def _assert_case_access(
    db: Session,
    principal: AuthPrincipal,
    case_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> int | None:
    tc = db.get(TestCase, case_id)
    if tc is not None:
        require_project_access(db, principal, tc.project_id, min_role=min_role)
        return tc.project_id
    return None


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
    cr = db.get(CaseResult, crid)
    if cr is not None:
        if cr.case_id is not None:
            _assert_case_access(db, principal, cr.case_id, min_role="maintainer")
        else:
            run_row = db.get(TestRun, cr.run_id)
            if run_row is not None and run_row.suite is not None:
                require_project_access(
                    db, principal, run_row.suite.project_id, min_role="maintainer"
                )
    if db.in_transaction():
        db.rollback()
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or CreateRepairProposalRequest()
    try:
        return await generate_repair_proposal(
            db,
            crid,
            llm_config_id=req.llm_config_id,
            llm_client=llm_client,
            cases_dir=resolve_cases_dir(settings),
            user_id=principal.user_id,
        )
    except LLMQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (RepairNotFoundError, LLMConfigNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LLMClientError as exc:
        raise HTTPException(
            status_code=getattr(exc, "status_code", status.HTTP_502_BAD_GATEWAY),
            detail=str(exc),
        ) from exc


@router.get("/cases/{cid}/repair-proposals", response_model=list[RepairProposalRead])
def get_case_repair_proposals(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[CaseRepairProposal]:
    """查询指定测试用例的修复提案列表（viewer+）。"""
    _assert_case_access(db, principal, cid, min_role="viewer")
    try:
        return list_case_repair_proposals(db, cid)
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/repair-proposals/{pid}", response_model=RepairProposalRead)
def get_repair_proposal(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseRepairProposal:
    """查询单条修复提案详情（viewer+）。"""
    proposal = db.get(CaseRepairProposal, pid)
    if proposal is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repair proposal {pid} not found",
        )
    _assert_case_access(db, principal, proposal.case_id, min_role="viewer")
    return proposal


@router.post("/repair-proposals/{pid}/verify", response_model=RepairProposalRead)
async def verify_repair_proposal_route(
    pid: int,
    payload: VerifyRepairProposalRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> CaseRepairProposal:
    """在隔离沙箱子进程中验证修复提案（maintainer+）。"""
    proposal = db.get(CaseRepairProposal, pid)
    if proposal is not None:
        _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
    try:
        return await verify_repair_proposal(
            db,
            pid,
            env_id=payload.env_id,
            override_vars=payload.override_vars,
            replay_prerequisites=payload.replay_prerequisites,
            cases_dir=resolve_cases_dir(settings),
            settings=settings,
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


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
    proposal = db.get(CaseRepairProposal, pid)
    project_id = (
        _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
        if proposal is not None
        else None
    )
    req = payload or ApplyRepairProposalRequest()
    operator = req.operator if req.operator and req.operator != "user" else principal.username
    try:
        applied = apply_repair_proposal(
            db,
            pid,
            force=req.force,
            operator=operator,
            operator_user_id=principal.user_id,
            note=req.note,
            cases_dir=resolve_cases_dir(settings),
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="repair.apply",
        resource_type="repair_proposal",
        resource_id=applied.id,
        project_id=project_id,
        principal=principal,
        detail={"case_id": applied.case_id, "force": req.force, "note": req.note},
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
    proposal = db.get(CaseRepairProposal, pid)
    project_id = (
        _assert_case_access(db, principal, proposal.case_id, min_role="maintainer")
        if proposal is not None
        else None
    )
    req = payload or RejectRepairProposalRequest()
    operator = req.operator if req.operator and req.operator != "user" else principal.username
    try:
        rejected = reject_repair_proposal(
            db,
            pid,
            reason=req.reason,
            operator=operator,
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="repair.reject",
        resource_type="repair_proposal",
        resource_id=rejected.id,
        project_id=project_id,
        principal=principal,
        detail={"case_id": rejected.case_id, "reason": req.reason},
        request=request,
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
    try:
        return list_case_revisions(db, cid)
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/cases/{cid}/rollback/{version}", response_model=RollbackCaseResponse)
def rollback_case_route(
    cid: int,
    version: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> RollbackCaseResponse:
    """一键回滚测试用例到指定历史版本（maintainer+ 并写入审计日志）。"""
    project_id = _assert_case_access(db, principal, cid, min_role="maintainer")
    try:
        tc, new_rev = rollback_case_to_version(
            db,
            cid,
            version,
            cases_dir=resolve_cases_dir(settings),
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="case.rollback",
        resource_type="test_case",
        resource_id=tc.id,
        project_id=project_id,
        principal=principal,
        detail={"restored_from_version": version, "new_version": tc.version},
        request=request,
    )
    return RollbackCaseResponse(
        case_id=tc.id,
        restored_from_version=version,
        new_version=tc.version,
        revision=CaseRevisionRead.model_validate(new_rev),
    )