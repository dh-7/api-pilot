"""FastAPI application entry point."""

from typing import Annotated

from fastapi import Depends, FastAPI

from api_pilot.core.config import Settings, get_settings

app = FastAPI(
    title="ApiPilot",
    version="0.1.0",
    description="AI-assisted OpenAPI test generation, execution, and diagnosis platform",
)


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
