"""AI 用例生成共享异常、结果数据模型与进度控制工具。"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from api_pilot.core.llm_client import LLMClientError
from api_pilot.models import TestCase
from api_pilot.schemas.test_case import (
    TestCaseSpec,
)


class AIGenerationError(LLMClientError):
    """Raised when AI test case generation fails after exhausting self-repair retries."""


@dataclass(slots=True)
class FailedCaseItem:
    """逐条校验失败的单条原始用例及具体错误列表（用于局部定向自修复）。"""

    index: int
    case_code: str | None
    raw_item: Any
    errors: list[str]

    def to_dropped_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "case_code": self.case_code,
            "errors": list(self.errors),
        }


@dataclass(slots=True)
class AIGenerationResult:
    """Result returned by AI test case generation and optional persistence."""

    endpoint_id: int
    project_id: int
    saved: bool
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    specs: list[TestCaseSpec]
    saved_cases: list[TestCase]
    data_files_created: list[str] = field(default_factory=list)
    coverage_summary: dict[str, Any] | None = None
    dropped_cases: list[dict[str, Any]] = field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = field(default_factory=list)
    probe_observations: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class AIFlowGenerationResult:
    """Result returned by chained multi-endpoint AI flow generation."""

    project_id: int
    saved: bool
    suite_id: int | None
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    specs: list[TestCaseSpec]
    saved_cases: list[TestCase]
    ordered_endpoint_ids: list[int] = field(default_factory=list)
    dropped_cases: list[dict[str, Any]] = field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = field(default_factory=list)
    probe_observations: list[dict[str, Any]] = field(default_factory=list)



ProgressCallback = Callable[[str, str], Awaitable[None]]
CancelCheck = Callable[[], bool]

_PRIORITY_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def _raise_if_cancelled(cancel_check: CancelCheck | None) -> None:
    if cancel_check is not None and cancel_check():
        raise asyncio.CancelledError("AI generation cancelled by user")


async def _notify_progress(
    progress_callback: ProgressCallback | None,
    stage: str,
    message: str,
) -> None:
    if progress_callback is not None:
        await progress_callback(stage, message)
