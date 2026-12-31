"""Pydantic schemas for controlled AI self-healing repair proposals and case revisions."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from api_pilot.schemas.test_case import MAX_DB_INT32_ID

RepairProposalStatus = Literal[
    "draft",
    "verified",
    "verification_failed",
    "applied",
    "rejected",
]
RepairTargetScope = Literal["case_spec", "data_file"]


class CreateRepairProposalRequest(BaseModel):
    """触发为失败 CaseResult 生成受控 AI 修复提案的请求体。"""

    llm_config_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)


class VerifyRepairProposalRequest(BaseModel):
    """隔离回归验证修复提案请求体（支持前置依赖链路回放与变量覆盖）。"""

    env_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    override_vars: dict[str, Any] = Field(default_factory=dict)
    replay_prerequisites: bool = True


class ApplyRepairProposalRequest(BaseModel):
    """人工审核后应用修复提案的请求体。"""

    force: bool = False
    acknowledge_high_risk: bool = False
    operator: str = Field(default="user", min_length=1, max_length=100)
    note: str = Field(default="", max_length=500)


class RollbackCaseRequest(BaseModel):
    """一键回滚用例版本的可选请求体（高危用例需显式二次确认）。"""

    acknowledge_high_risk: bool = False


class RejectRepairProposalRequest(BaseModel):
    """人工拒绝修复提案的请求体。"""

    reason: str = Field(default="", max_length=500)
    operator: str = Field(default="user", min_length=1, max_length=100)


class RepairProposalRead(BaseModel):
    """序列化后的修复提案详情。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    case_result_id: int
    case_id: int
    diagnosis_category: str
    status: RepairProposalStatus
    target_scope: RepairTargetScope
    dataset_row_index: int | None = None
    summary: str
    patch_json: dict[str, Any]
    unified_diff: str
    verification_result: dict[str, Any] | None = None
    audit_log: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class CaseRevisionRead(BaseModel):
    """序列化后的测试用例历史版本快照。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    case_id: int
    version: int
    snapshot_json: dict[str, Any]
    change_summary: str
    source: str
    created_at: datetime


class RollbackCaseResponse(BaseModel):
    """一键回滚用例版本后的响应。"""

    case_id: int
    restored_from_version: int
    new_version: int
    revision: CaseRevisionRead
