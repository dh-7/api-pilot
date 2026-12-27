"""持久化领域业务上下文（Domain Knowledge Context）Pydantic Schema 契约。"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DOMAIN_CONTEXT_MAX_TOTAL_CHARS = 16_000
DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS = 4_000


def _clean_text_list(
    raw: Any,
    *,
    max_items: int,
    max_item_chars: int,
    field_label: str,
) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw_items = [line.strip() for line in raw.splitlines() if line.strip()]
    elif isinstance(raw, list):
        raw_items = [str(item).strip() for item in raw if item is not None and str(item).strip()]
    else:
        raise ValueError(f"{field_label} 必须为字符串列表")

    deduped: list[str] = []
    seen: set[str] = set()
    for text in raw_items:
        if len(text) > max_item_chars:
            raise ValueError(f"{field_label} 单条长度不能超过 {max_item_chars} 字符")
        if text not in seen:
            seen.add(text)
            deduped.append(text)
    if len(deduped) > max_items:
        raise ValueError(f"{field_label} 最多允许 {max_items} 条")
    return deduped


class DomainStateMachine(BaseModel):
    """业务实体状态机与合法/禁止流转规则。"""

    model_config = ConfigDict(extra="forbid")

    entity: str = Field(min_length=1, max_length=80)
    states: list[str] = Field(default_factory=list)
    transitions: list[str] = Field(default_factory=list)
    forbidden_transitions: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("entity")
    @classmethod
    def _strip_entity(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("状态机 entity 不能为空")
        return cleaned

    @field_validator("states", mode="before")
    @classmethod
    def _validate_states(cls, value: Any) -> list[str]:
        return _clean_text_list(value, max_items=20, max_item_chars=60, field_label="states")

    @field_validator("transitions", mode="before")
    @classmethod
    def _validate_transitions(cls, value: Any) -> list[str]:
        return _clean_text_list(
            value, max_items=30, max_item_chars=200, field_label="transitions"
        )

    @field_validator("forbidden_transitions", mode="before")
    @classmethod
    def _validate_forbidden_transitions(cls, value: Any) -> list[str]:
        return _clean_text_list(
            value, max_items=30, max_item_chars=200, field_label="forbidden_transitions"
        )

    @field_validator("notes")
    @classmethod
    def _strip_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class DomainErrorCode(BaseModel):
    """全局或接口级业务错误码规范。"""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    http_status: int | None = Field(default=None, ge=100, le=599)
    meaning: str = Field(min_length=1, max_length=200)
    when: str | None = Field(default=None, max_length=250)

    @field_validator("code", "meaning")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("字段不能为空")
        return cleaned

    @field_validator("when")
    @classmethod
    def _strip_when(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class DomainContextSpec(BaseModel):
    """项目级或端点级持久化结构化领域业务规则。"""

    model_config = ConfigDict(extra="forbid")

    business_rules: list[str] = Field(default_factory=list)
    state_machines: list[DomainStateMachine] = Field(default_factory=list, max_length=10)
    error_codes: list[DomainErrorCode] = Field(default_factory=list, max_length=40)
    role_matrix: list[str] = Field(default_factory=list)
    code_summary: str | None = Field(
        default=None,
        max_length=DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS,
    )

    @field_validator("business_rules", mode="before")
    @classmethod
    def _validate_business_rules(cls, value: Any) -> list[str]:
        return _clean_text_list(
            value, max_items=40, max_item_chars=400, field_label="business_rules"
        )

    @field_validator("role_matrix", mode="before")
    @classmethod
    def _validate_role_matrix(cls, value: Any) -> list[str]:
        return _clean_text_list(
            value, max_items=30, max_item_chars=300, field_label="role_matrix"
        )

    @field_validator("code_summary")
    @classmethod
    def _strip_code_summary(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    def serialized_chars(self) -> int:
        dumped = self.model_dump(mode="json")
        return len(json.dumps(dumped, ensure_ascii=False, separators=(",", ":")))

    def is_empty(self) -> bool:
        return not (
            self.business_rules
            or self.state_machines
            or self.error_codes
            or self.role_matrix
            or self.code_summary
        )

    @model_validator(mode="after")
    def _check_total_budget(self) -> DomainContextSpec:
        total = self.serialized_chars()
        if total > DOMAIN_CONTEXT_MAX_TOTAL_CHARS:
            raise ValueError(
                f"领域上下文总长度（{total} 字符）超出上限 "
                f"{DOMAIN_CONTEXT_MAX_TOTAL_CHARS} 字符，请精简描述"
            )
        return self


class DomainContextStats(BaseModel):
    """领域上下文条目计数与字符占用统计。"""

    business_rules_count: int = 0
    state_machines_count: int = 0
    error_codes_count: int = 0
    role_matrix_count: int = 0
    has_code_summary: bool = False
    total_chars: int = 0
    max_total_chars: int = DOMAIN_CONTEXT_MAX_TOTAL_CHARS


class DomainContextBudgetPreview(BaseModel):
    """注入 Prompt 时的合并裁剪预算预览。"""

    generate_chars: int = 0
    generate_budget: int = 4500
    generate_truncated: bool = False
    diagnose_chars: int = 0
    diagnose_budget: int = 3500
    diagnose_truncated: bool = False
    repair_chars: int = 0
    repair_budget: int = 2500
    repair_truncated: bool = False


class ProjectDomainContextRead(BaseModel):
    """项目级领域上下文响应。"""

    project_id: int
    domain_context: DomainContextSpec
    stats: DomainContextStats


class EndpointDomainContextRead(BaseModel):
    """端点级领域上下文响应（含与项目级合并后的预算预览）。"""

    endpoint_id: int
    project_id: int
    domain_context: DomainContextSpec
    stats: DomainContextStats
    budget_preview: DomainContextBudgetPreview
