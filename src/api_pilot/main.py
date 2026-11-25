"""FastAPI application entry point."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI

from api_pilot.api import api_router
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import init_db
from api_pilot.services import recover_interrupted_runs


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema and recover interrupted runs on startup."""
    init_db()
    recover_interrupted_runs()
    yield


app = FastAPI(
    title="ApiPilot",
    version="0.1.0",
    description="AI-assisted OpenAPI test generation, execution, and diagnosis platform",
    lifespan=lifespan,
)

app.include_router(api_router)


@app.get("/health")
async def health_check(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, str]:
    """Return service health status and active runtime mode."""
    return {
        "status": "ok",
        "app": settings.app_name,
        "env": settings.app_env,
        "llm_mode": settings.llm_mode,
    }
