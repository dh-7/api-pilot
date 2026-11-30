"""REST API endpoints for controlled AI self-healing repair proposals and case revisions."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_llm_client
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMConfigNotFoundError
from api_pilot.models import CaseRepairProposal, CaseRevision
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
from api_pilot.services.case_storage import resolve_cases_dir

router = APIRouter(tags=["repairs"])


@router.post(
    "/case-results/{crid}/repair-proposals",
    response_model=RepairProposalRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_repair_proposal(
    crid: int,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: Annotated[CreateRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """为可自修类别的失败用例结果生成受控 AI 增量修复提案（real_bug 直接拒绝）。"""
    req = payload or CreateRepairProposalRequest()
    try:
        return await generate_repair_proposal(
            db,
            crid,
            llm_config_id=req.llm_config_id,
            llm_client=llm_client,
            cases_dir=resolve_cases_dir(settings),
        )
    except (RepairNotFoundError, LLMConfigNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LLMClientError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.get("/cases/{cid}/repair-proposals", response_model=list[RepairProposalRead])
def get_case_repair_proposals(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[CaseRepairProposal]:
    """查询指定测试用例的修复提案列表。"""
    try:
        return list_case_repair_proposals(db, cid)
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/repair-proposals/{pid}", response_model=RepairProposalRead)
def get_repair_proposal(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> CaseRepairProposal:
    """查询单条修复提案详情（含 Unified Diff、验证结果与审计日志）。"""
    proposal = db.get(CaseRepairProposal, pid)
    if proposal is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repair proposal {pid} not found",
        )
    return proposal


@router.post("/repair-proposals/{pid}/verify", response_model=RepairProposalRead)
async def verify_repair_proposal_route(
    pid: int,
    payload: VerifyRepairProposalRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CaseRepairProposal:
    """在隔离沙箱子进程中验证修复提案（支持自动回放前置依赖链路），绝不污染原用例。"""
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
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: Annotated[ApplyRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """人工审核通过后应用修复提案：存档快照、更新用例/DDT 并递增版本号。"""
    req = payload or ApplyRepairProposalRequest()
    try:
        return apply_repair_proposal(
            db,
            pid,
            force=req.force,
            operator=req.operator,
            note=req.note,
            cases_dir=resolve_cases_dir(settings),
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/repair-proposals/{pid}/reject", response_model=RepairProposalRead)
def reject_repair_proposal_route(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    payload: Annotated[RejectRepairProposalRequest | None, Body()] = None,
) -> CaseRepairProposal:
    """人工拒绝修复提案并写入审计记录。"""
    req = payload or RejectRepairProposalRequest()
    try:
        return reject_repair_proposal(
            db,
            pid,
            reason=req.reason,
            operator=req.operator,
        )
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RepairNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/cases/{cid}/revisions", response_model=list[CaseRevisionRead])
def get_case_revisions(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[CaseRevision]:
    """查询测试用例的全部历史版本快照。"""
    try:
        return list_case_revisions(db, cid)
    except RepairNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/cases/{cid}/rollback/{version}", response_model=RollbackCaseResponse)
def rollback_case_route(
    cid: int,
    version: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> RollbackCaseResponse:
    """一键回滚测试用例到指定历史版本并原子同步 YAML 与 DDT 文件。"""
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

    return RollbackCaseResponse(
        case_id=tc.id,
        restored_from_version=version,
        new_version=tc.version,
        revision=CaseRevisionRead.model_validate(new_rev),
    )
