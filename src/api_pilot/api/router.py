"""Top-level /api/v1 router aggregation."""

from fastapi import APIRouter

from api_pilot.api.admin import router as admin_router
from api_pilot.api.ai_jobs import router as ai_jobs_router
from api_pilot.api.auth import router as auth_router
from api_pilot.api.cases import router as cases_router
from api_pilot.api.endpoints import endpoint_actions_router, router as endpoints_router
from api_pilot.api.environments import router as environments_router
from api_pilot.api.llm_configs import router as llm_configs_router
from api_pilot.api.mocks import import_router as mocks_import_router, router as mocks_router
from api_pilot.api.projects import router as projects_router
from api_pilot.api.repairs import router as repairs_router
from api_pilot.api.runs import router as runs_router
from api_pilot.api.schedules import router as schedules_router
from api_pilot.api.suites import router as suites_router
from api_pilot.api.webhooks import router as webhooks_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth_router)
api_router.include_router(admin_router)
api_router.include_router(projects_router)
api_router.include_router(environments_router)
api_router.include_router(llm_configs_router)
api_router.include_router(mocks_router)
api_router.include_router(mocks_import_router)
api_router.include_router(endpoints_router)
api_router.include_router(endpoint_actions_router)
api_router.include_router(ai_jobs_router)
api_router.include_router(cases_router)
api_router.include_router(suites_router)
api_router.include_router(runs_router)
api_router.include_router(repairs_router)
api_router.include_router(schedules_router)
api_router.include_router(webhooks_router)