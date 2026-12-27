"""ORM model registry exporting all database tables."""

from api_pilot.models.ai_generation_job import AiGenerationJob
from api_pilot.models.auth import ApiToken, AuditLog, ProjectMember, User
from api_pilot.models.case_repair import CaseRepairProposal, CaseRevision
from api_pilot.models.data_file import ProjectDataFile
from api_pilot.models.endpoint import ApiEndpoint
from api_pilot.models.llm_config import LLMConfig, LLMTaskRoute, mask_api_key
from api_pilot.models.llm_usage import LLMUsageLog
from api_pilot.models.mock_stub import MockStub, ProjectMockToken
from api_pilot.models.project import Environment, Project
from api_pilot.models.schedule import RegressionSchedule
from api_pilot.models.test_case import TestCase, TestSuite
from api_pilot.models.test_run import CaseResult, TestRun

__all__ = [
    "AiGenerationJob",
    "ApiEndpoint",
    "ApiToken",
    "AuditLog",
    "CaseRepairProposal",
    "CaseResult",
    "CaseRevision",
    "Environment",
    "LLMConfig",
    "LLMTaskRoute",
    "LLMUsageLog",
    "MockStub",
    "Project",
    "ProjectDataFile",
    "ProjectMember",
    "ProjectMockToken",
    "RegressionSchedule",
    "TestCase",
    "TestRun",
    "TestSuite",
    "User",
    "mask_api_key",
]
