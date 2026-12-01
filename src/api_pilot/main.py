"""FastAPI application entry point with observability, RBAC bootstrap & graceful shutdown."""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from api_pilot.api import api_router
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import SessionLocal, get_db, init_db
from api_pilot.core.llm_client import LLMQuotaExceededError
from api_pilot.core.migrations import get_migration_status
from api_pilot.core.observability import (
    configure_logging,
    metrics_registry,
    request_id_ctx,
)
from api_pilot.services import recover_interrupted_runs
from api_pilot.services.auth_service import ensure_initial_admin
from api_pilot.services.runner_service import get_active_run_count, shutdown_active_runs
from api_pilot.services.scheduler_service import scheduler_loop

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_DEV_SECRET = "apipilot-dev-secret-key-change-in-production-32bytes"
logger = logging.getLogger(__name__)


def resolve_frontend_dist_dir(settings: Settings) -> Path:
    """Resolve built frontend dist directory from settings or repo root fallback."""
    configured = Path(settings.frontend_dist_dir)
    if settings.frontend_dist_dir == "./frontend/dist" and not configured.exists():
        repo_dist = _REPO_ROOT / "frontend" / "dist"
        if repo_dist.exists():
            return repo_dist
    return configured


def _warn_production_baseline(settings: Settings) -> None:
    if settings.app_env.lower() not in {"prod", "production"}:
        return
    if (
        settings.apipilot_secret_key == _DEFAULT_DEV_SECRET
        or len(settings.apipilot_secret_key) < 32
    ):
        logger.warning(
            "Production security warning: APIPILOT_SECRET_KEY is using the default or short value"
        )
    if not settings.auth_enabled:
        logger.warning("Production security warning: AUTH_ENABLED is false in production mode")
    if settings.allow_private_network_urls:
        logger.warning(
            "Production security warning: ALLOW_PRIVATE_NETWORK_URLS is true in production mode"
        )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize DB + migrations, bootstrap admin, recover runs, and gracefully drain on exit."""
    settings = get_settings()
    configure_logging(app_env=settings.app_env)
    _warn_production_baseline(settings)

    init_db()
    with SessionLocal() as bootstrap_db:
        ensure_initial_admin(bootstrap_db, settings=settings)
    recover_interrupted_runs()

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
        terminated = await shutdown_active_runs(
            timeout_seconds=settings.graceful_shutdown_timeout_seconds
        )
        if terminated > 0:
            logger.warning(
                "Graceful shutdown terminated %d still-running Pytest subprocess(es)",
                terminated,
            )


app = FastAPI(
    title="ApiPilot",
    version="0.2.0",
    description="AI-assisted OpenAPI test generation, execution, and diagnosis platform",
    lifespan=lifespan,
)


@app.middleware("http")
async def observability_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Attach X-Request-ID correlation token and record Prometheus HTTP metrics."""
    incoming_id = (request.headers.get("x-request-id") or "").strip()
    req_id = incoming_id[:64] if incoming_id else uuid.uuid4().hex
    token = request_id_ctx.set(req_id)
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = req_id
        return response
    finally:
        elapsed = time.perf_counter() - started
        metrics_registry.record_http_request(
            method=request.method,
            path=request.url.path,
            status_code=status_code,
            duration_seconds=elapsed,
        )
        request_id_ctx.reset(token)


@app.exception_handler(LLMQuotaExceededError)
async def _handle_llm_quota_exceeded(
    _request: Request,
    exc: LLMQuotaExceededError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={"detail": str(exc)},
    )


app.include_router(api_router)


@app.get("/health")
async def health_check(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return lightweight liveness status and active runtime mode."""
    return {
        "status": "ok",
        "app": settings.app_name,
        "env": settings.app_env,
        "llm_mode": settings.llm_mode,
        "auth_enabled": settings.auth_enabled,
    }


@app.get("/health/ready")
def readiness_check(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    """Deep readiness probe checking DB connectivity, schema migrations, and storage dirs."""
    checks: dict[str, Any] = {}
    ready = True

    try:
        db.execute(text("SELECT 1"))
        mig = get_migration_status(db.get_bind())
        checks["database"] = {"ok": True, "migration_version": mig["current_version"]}
        if not mig["up_to_date"]:
            ready = False
    except Exception as exc:
        checks["database"] = {"ok": False, "error": str(exc)}
        ready = False

    for label, raw_dir in (("runs_dir", settings.runs_dir), ("cases_dir", settings.cases_dir)):
        try:
            target = Path(raw_dir)
            target.mkdir(parents=True, exist_ok=True)
            writable = os.access(target, os.W_OK)
            checks[label] = {"ok": writable, "path": str(target)}
            if not writable:
                ready = False
        except OSError as exc:
            checks[label] = {"ok": False, "error": str(exc)}
            ready = False

    payload = {
        "status": "ready" if ready else "degraded",
        "app": settings.app_name,
        "env": settings.app_env,
        "active_runs": get_active_run_count(),
        "checks": checks,
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Expose Prometheus text exposition metrics for scraping."""
    body = metrics_registry.render_prometheus(db, active_runs=get_active_run_count())
    return Response(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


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
        or normalized == "metrics"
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