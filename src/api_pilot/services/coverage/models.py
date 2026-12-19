"""覆盖率规划器核心数据模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from api_pilot.schemas.endpoint import CoveragePointSource
from api_pilot.schemas.test_case import TestCaseSpec


@dataclass(slots=True)
class PlannedCoveragePoint:
    """Single deterministic test point derived from an endpoint's contract."""

    key: str
    category: str
    title: str
    description: str
    expected_statuses: list[int] = field(default_factory=list)
    source: CoveragePointSource = "contract"
    indeterminate_reason: str | None = None


@dataclass(slots=True)
class SynthesizedDdtMatrix:
    """Generated DDT dataset rows paired with an executable template TestCaseSpec."""

    filename: str
    data_file: str
    rows: list[dict[str, Any]]
    case_spec: TestCaseSpec
    truncated: bool = False


__all__ = ["PlannedCoveragePoint", "SynthesizedDdtMatrix"]
