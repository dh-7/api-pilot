"""ORM model registry exporting all database tables."""

from api_pilot.models.case_repair import CaseRepairProposal, CaseRevision
from api_pilot.models.endpoint import ApiEndpoint
from api_pilot.models.llm_config import LLMConfig, mask_api_key
from api_pilot.models.project import Environment, Project
from api_pilot.models.schedule import RegressionSchedule
from api_pilot.models.test_case import TestCase, TestSuite
from api_pilot.models.test_run import CaseResult, TestRun

__all__ = [
    "ApiEndpoint",
    "CaseRepairProposal",
    "CaseResult",
    "CaseRevision",
    "Environment",
    "LLMConfig",
    "Project",
    "RegressionSchedule",
    "TestCase",
    "TestRun",
    "TestSuite",
    "mask_api_key",
]
