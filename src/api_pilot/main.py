"""FastAPI application entry point."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse

from api_pilot.api import api_router
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import SessionLocal, init_db
from api_pilot.services import recover_interrupted_runs
from api_pilot.services.scheduler_service import scheduler_loop

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def resolve_frontend_dist_dir(settings: Settings) -> Path:
    """Resolve built frontend dist directory from settings or repo root fallback."""
    configured = Path(settings.frontend_dist_dir)
    if settings.frontend_dist_dir == "./frontend/dist" and not configured.exists():
        repo_dist = _REPO_ROOT / "frontend" / "dist"
        if repo_dist.exists():
            return repo_dist
    return configured


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema, recover interrupted runs, and run optional scheduler."""
    init_db()
    recover_interrupted_runs()
    settings = get_settings()
    sched_task: asyncio.Task[None] | None = None
    if settings.enable_scheduler:
        sched_task = asyncio.create_task(
            scheduler_loop(SessionLocal, settings=settings),
            name="apipilot-regression-scheduler",
        )
    try:
        yield
    finally:
        if sched_task is not None:
            sched_task.cancel()
            with suppress(asyncio.CancelledError):
                await sched_task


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


@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa_frontend(
    full_path: str,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve built frontend static assets and SPA index fallback without shadowing APIs."""
    normalized = full_path.lstrip("/")
    if (
        normalized == "api"
        or normalized.startswith("api/")
        or normalized == "health"
        or normalized.startswith("health/")
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not Found",
        )

    dist_dir = resolve_frontend_dist_dir(settings).resolve()
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Frontend bundle not built",
        )

    if normalized:
        candidate = (dist_dir / normalized).resolve()
        if candidate.is_relative_to(dist_dir) and candidate.is_file():
            return FileResponse(candidate)

    return FileResponse(index_file)
