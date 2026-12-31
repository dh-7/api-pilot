"""FastAPI application entry point with observability, RBAC bootstrap & graceful shutdown."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from api_pilot import __version__
from api_pilot.api import api_router
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import SessionLocal, engine, get_db, init_db
from api_pilot.core.llm_client import LLMQuotaExceededError, aclose_cached_llm_clients
from api_pilot.core.migrations import get_migration_status
from api_pilot.core.observability import (
    _ALLOWED_METRIC_METHODS,
    configure_logging,
    metrics_registry,
    request_id_ctx,
)
from api_pilot.core.redis_coord import close_coordinator, get_coordinator
from api_pilot.core.security import parse_csv_list
from api_pilot.models import User
from api_pilot.services import recover_interrupted_runs
from api_pilot.services.ai_job_service import (
    get_active_ai_job_count,
    recover_interrupted_ai_jobs,
    shutdown_active_ai_jobs,
)
from api_pilot.services.auth_service import (
    ensure_initial_admin,
    get_client_ip,
    get_effective_project_role,
    resolve_bearer_principal,
)
from api_pilot.services.mock_service import (
    MockResolution,
    resolve_and_record_mock_hit,
    verify_persisted_project_mock_token,
)
from api_pilot.services.runner_service import get_active_run_count, shutdown_active_runs
from api_pilot.services.scheduler_service import scheduler_loop

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_DEV_SECRET = "apipilot-dev-secret-key-change-in-production-32bytes"
_DEFAULT_ADMIN_PASSWORD = "Admin@123456"
_DOCS_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"})
_STATIC_ASSET_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".json",
        ".wasm",
    }
)
_GLOBAL_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)
logger = logging.getLogger(__name__)


def resolve_frontend_dist_dir(settings: Settings) -> Path:
    """Resolve built frontend dist directory from settings or repo root fallback."""
    configured = Path(settings.frontend_dist_dir)
    if settings.frontend_dist_dir == "./frontend/dist" and not configured.exists():
        repo_dist = _REPO_ROOT / "frontend" / "dist"
        if repo_dist.exists():
            return repo_dist
    return configured


def validate_production_baseline(
    settings: Settings,
    *,
    db_has_superadmin: bool = False,
) -> None:
    """在生产环境下强制校验安全基线，不满足红线直接阻断启动（Fail-Fast）。"""
    if not settings.is_production_env:
        return
    secret_key = settings.apipilot_secret_key.strip()
    if (
        secret_key == _DEFAULT_DEV_SECRET
        or len(secret_key) < 32
        or secret_key.upper().startswith("CHANGE_ME")
    ):
        raise RuntimeError(
            "Production startup blocked: APIPILOT_SECRET_KEY must be a custom key (>=32 chars)"
        )
    if not settings.auth_enabled:
        raise RuntimeError(
            "Production startup blocked: AUTH_ENABLED must be true in production mode"
        )
    if not db_has_superadmin:
        init_pw = settings.initial_admin_password.strip()
        if (
            init_pw == _DEFAULT_ADMIN_PASSWORD
            or init_pw.upper().startswith("CHANGE_ME")
            or len(init_pw) < 8
            or not any(c.isalpha() for c in init_pw)
            or not any(c.isdigit() for c in init_pw)
        ):
            raise RuntimeError(
                "Production startup blocked: INITIAL_ADMIN_PASSWORD must be >=8 chars "
                "(alpha+digit) and must not use default/CHANGE_ME placeholders"
            )
    metrics_tok = settings.metrics_auth_token.strip()
    if metrics_tok and (metrics_tok.upper().startswith("CHANGE_ME") or len(metrics_tok) < 16):
        raise RuntimeError(
            "Production startup blocked: METRICS_AUTH_TOKEN must be >=16 chars "
            "and must not use CHANGE_ME placeholders"
        )
    webhook_secret = settings.webhook_secret.strip()
    if webhook_secret:
        if len(webhook_secret) < 32 or webhook_secret.upper().startswith("CHANGE_ME"):
            raise RuntimeError(
                "Production startup blocked: WEBHOOK_SECRET must be >=32 chars "
                "and must not use CHANGE_ME placeholders (prefer project-scoped API tokens)"
            )
        logger.warning(
            "Production security warning: global WEBHOOK_SECRET bypasses per-project RBAC; "
            "prefer issuing project-scoped CI API tokens instead"
        )
    cors_origins = parse_csv_list(settings.cors_allowed_origins)
    if "*" in cors_origins:
        raise RuntimeError(
            "Production startup blocked: CORS_ALLOWED_ORIGINS cannot contain '*' with credentials"
        )
    db_url = settings.database_url.strip()
    if "CHANGE_ME" in db_url.upper():
        raise RuntimeError(
            "Production startup blocked: DATABASE_URL contains unreplaced CHANGE_ME placeholder"
        )
    redis_url = settings.redis_url.strip()
    if "CHANGE_ME" in redis_url.upper():
        raise RuntimeError(
            "Production startup blocked: REDIS_URL contains unreplaced CHANGE_ME placeholder"
        )
    if (
        settings.run_dispatch_mode == "worker"
        and db_url.lower().startswith("sqlite")
    ):
        raise RuntimeError(
            "Production startup blocked: RUN_DISPATCH_MODE=worker requires PostgreSQL, "
            "SQLite is not supported for multi-node distributed worker deployments"
        )
    enc_key = settings.apipilot_encryption_key.strip()
    if (
        not enc_key
        or len(enc_key) < 32
        or enc_key == _DEFAULT_DEV_SECRET
        or enc_key.upper().startswith("CHANGE_ME")
        or enc_key == secret_key
    ):
        raise RuntimeError(
            "Production startup blocked: APIPILOT_ENCRYPTION_KEY must be set (>=32 chars), "
            "must not use default/CHANGE_ME placeholders, and must differ from APIPILOT_SECRET_KEY"
        )
    if settings.run_dispatch_mode == "worker" and not redis_url:
        raise RuntimeError(
            "Production startup blocked: RUN_DISPATCH_MODE=worker requires REDIS_URL"
        )
    if settings.llm_mode == "openai_compatible":
        llm_key = settings.llm_api_key.strip()
        template_llm_placeholder = "sk-" + "replace-with-your-key"
        if llm_key.upper().startswith("CHANGE_ME") or llm_key == template_llm_placeholder:
            raise RuntimeError(
                "Production startup blocked: LLM_API_KEY contains unreplaced template placeholder"
            )
        if not llm_key or llm_key == "sk-mock-replace-me":
            logger.warning(
                "Production security note: LLM_MODE=openai_compatible without env LLM_API_KEY; "
                "relying solely on encrypted DB llm_configs"
            )
    if settings.oidc_enabled:
        oidc_client_id = settings.oidc_client_id.strip()
        oidc_client_secret = settings.oidc_client_secret.strip()
        oidc_discovery = settings.oidc_discovery_url.strip()
        oidc_redirect = settings.oidc_redirect_uri.strip()
        if not oidc_client_id or "CHANGE_ME" in oidc_client_id.upper():
            raise RuntimeError(
                "Production startup blocked: OIDC_ENABLED=true requires valid non-placeholder "
                "OIDC_CLIENT_ID"
            )
        if oidc_client_secret and "CHANGE_ME" in oidc_client_secret.upper():
            raise RuntimeError(
                "Production startup blocked: OIDC_CLIENT_SECRET contains unreplaced CHANGE_ME "
                "placeholder"
            )
        if (
            not oidc_discovery.lower().startswith("https://")
            or "CHANGE_ME" in oidc_discovery.upper()
        ):
            raise RuntimeError(
                "Production startup blocked: OIDC_DISCOVERY_URL must use https:// in production"
            )
        if (
            not oidc_redirect.lower().startswith("https://")
            or "CHANGE_ME" in oidc_redirect.upper()
        ):
            raise RuntimeError(
                "Production startup blocked: OIDC_REDIRECT_URI must use https:// in production"
            )
    if settings.mock_gateway_allow_anonymous:
        raise RuntimeError(
            "Production startup blocked: MOCK_GATEWAY_ALLOW_ANONYMOUS must be false in production"
        )
    if settings.run_dispatch_mode == "embedded" and (
        db_url.lower().startswith("sqlite") or not redis_url
    ):
        logger.warning(
            "Production topology warning: RUN_DISPATCH_MODE=embedded with SQLite or without Redis "
            "is supported for single-replica deployments only"
        )
    if settings.run_dispatch_mode == "worker" and settings.auto_migrate_on_startup:
        logger.warning(
            "Production topology warning: AUTO_MIGRATE_ON_STARTUP=true in worker mode; "
            "prefer setting false and running a dedicated migrate Job"
        )
    if settings.allow_private_network_urls:
        logger.warning(
            "Production security warning: ALLOW_PRIVATE_NETWORK_URLS is true in production mode"
        )


def has_active_superadmin(db: Session) -> bool:
    """仅统计活跃超管，停用超管不计入，防止绕过生产初始管理员密码基线。"""
    return bool(
        db.scalar(
            select(func.count(User.id)).where(
                User.is_superadmin.is_(True),
                User.is_active.is_(True),
            )
        )
        or 0
    )


def _is_in_memory_sqlite_engine(db_engine: Engine) -> bool:
    """判断是否为 SQLite 内存库：此类库随连接存续，dispose 会销毁进程内库状态。"""
    url = db_engine.url
    if not url.drivername.startswith("sqlite"):
        return False
    database = url.database or ""
    return not database or ":memory:" in database


async def _drain_runtime(settings: Settings) -> None:
    """在共享停机总预算内排干活跃任务，并释放 LLM 客户端、协同器与数据库引擎资源。"""
    deadline = time.monotonic() + max(1.0, float(settings.graceful_shutdown_timeout_seconds))
    remaining = max(0.5, deadline - time.monotonic())
    terminated = await shutdown_active_runs(timeout_seconds=remaining)
    if terminated > 0:
        logger.warning(
            "Graceful shutdown terminated %d still-running Pytest subprocess(es)",
            terminated,
        )
    remaining = max(0.5, deadline - time.monotonic())
    terminated_ai = await shutdown_active_ai_jobs(timeout_seconds=remaining)
    if terminated_ai > 0:
        logger.warning(
            "Graceful shutdown cancelled %d still-running AI generation job(s)",
            terminated_ai,
        )
    try:
        await aclose_cached_llm_clients()
    except Exception:
        logger.warning("Failed to close LLM clients during shutdown", exc_info=True)
    try:
        close_coordinator()
    except Exception:
        logger.warning("Failed to close coordinator during shutdown", exc_info=True)
    try:
        # 仅释放非 SQLite :memory: 引擎；内存库跨 TestClient 共享，dispose 会清空其状态
        if not _is_in_memory_sqlite_engine(engine):
            engine.dispose()
    except Exception:
        logger.warning("Failed to dispose database engine during shutdown", exc_info=True)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize DB + migrations, bootstrap admin, recover runs, and gracefully drain on exit."""
    settings = get_settings()
    configure_logging(app_env=settings.app_env)
    validate_production_baseline(settings, db_has_superadmin=True)

    if settings.auto_migrate_on_startup:
        init_db()
    else:
        import api_pilot.models  # noqa: F401

        logger.info("Skipped startup DB migrations (AUTO_MIGRATE_ON_STARTUP=false)")
    with SessionLocal() as bootstrap_db:
        has_superadmin = has_active_superadmin(bootstrap_db)
        validate_production_baseline(settings, db_has_superadmin=has_superadmin)
        ensure_initial_admin(bootstrap_db, settings=settings)
    recover_interrupted_runs(runs_dir=Path(settings.runs_dir), settings=settings)
    recover_interrupted_ai_jobs(SessionLocal, settings=settings)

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
        await _drain_runtime(settings)


_initial_settings = get_settings()
_hide_docs_at_boot = (
    _initial_settings.is_production_env
    and _initial_settings.disable_docs_in_prod
)

app = FastAPI(
    title="ApiPilot",
    version=__version__,
    description="AI-assisted OpenAPI test generation, execution, and diagnosis platform",
    lifespan=lifespan,
    docs_url=None if _hide_docs_at_boot else "/docs",
    redoc_url=None if _hide_docs_at_boot else "/redoc",
    openapi_url=None if _hide_docs_at_boot else "/openapi.json",
)

_startup_cors_origins = tuple(
    origin for origin in parse_csv_list(_initial_settings.cors_allowed_origins) if origin != "*"
)
if _startup_cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(_startup_cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "X-Request-ID",
            "X-Webhook-Token",
            "X-ApiPilot-Mock-Token",
        ],
        expose_headers=["X-Total-Count", "X-Request-ID"],
    )


def _active_runtime_settings() -> Settings:
    provider = app.dependency_overrides.get(get_settings, get_settings)
    return provider()  # type: ignore[no-any-return]


class _PayloadTooLargeError(Exception):
    """内部信号：分块请求体累计字节数超过全局上限。"""


class RequestBodySizeLimitMiddleware:
    """纯 ASGI 请求体大小限制：优先 Content-Length 快拒，流式请求累计字节拦截。"""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        active_settings = _active_runtime_settings()
        max_upload = int(active_settings.max_upload_bytes)
        path = str(scope.get("path") or "")
        content_type = ""
        raw_content_length: bytes | None = None
        for raw_key, raw_value in scope.get("headers") or []:
            key = bytes(raw_key).lower()
            if key == b"content-type":
                content_type = bytes(raw_value).decode("latin-1").lower()
            elif key == b"content-length":
                raw_content_length = bytes(raw_value)

        is_upload_request = "multipart/form-data" in content_type or any(
            marker in path for marker in ("/import", "/upload", "/restore")
        )
        if is_upload_request:
            limit_bytes = max(max_upload + 1_048_576, 12 * 1024 * 1024)
        else:
            limit_bytes = min(max_upload, 4 * 1024 * 1024)

        too_large_response = JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": "Request payload too large"},
        )
        if raw_content_length is not None:
            try:
                content_length = int(raw_content_length)
            except (TypeError, ValueError):
                content_length = -1
            if content_length > limit_bytes:
                await too_large_response(scope, receive, send)
                return

        total_bytes = 0
        exceeded = False
        response_started = False

        async def limited_receive() -> Any:
            nonlocal total_bytes, exceeded
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body") or b""
                total_bytes += len(body)
                if total_bytes > limit_bytes:
                    exceeded = True
                    raise _PayloadTooLargeError
            return message

        async def tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            # 一旦流式体超限，丢弃内层框架捕获异常后可能误生成的 400/500 响应，统一由外层返回 413
            if exceeded:
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _PayloadTooLargeError:
            pass
        if exceeded:
            if response_started:
                raise _PayloadTooLargeError
            await too_large_response(scope, receive, send)


app.add_middleware(RequestBodySizeLimitMiddleware)


@app.middleware("http")
async def observability_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Attach X-Request-ID, enforce prod docs hide & security headers, and record metrics."""
    active_settings = _active_runtime_settings()
    if (
        active_settings.is_production_env
        and active_settings.disable_docs_in_prod
        and request.url.path in _DOCS_PATHS
    ):
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Not Found"},
        )

    incoming_id = (request.headers.get("x-request-id") or "").strip()
    req_id = incoming_id[:64] if incoming_id else uuid.uuid4().hex
    token = request_id_ctx.set(req_id)
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = req_id
        if active_settings.enable_security_headers:
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault(
                "Referrer-Policy",
                "strict-origin-when-cross-origin",
            )
            response.headers.setdefault(
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=()",
            )
            response.headers.setdefault("Content-Security-Policy", _GLOBAL_CSP)
            if active_settings.is_production_env:
                response.headers.setdefault(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains",
                )
        clean_req_path = request.url.path.rstrip("/")
        if (
            request.url.path.startswith("/api/v1/auth/")
            or request.url.path.endswith("/tokens")
            or request.url.path.endswith(("/mocks/token", "/mocks/token/rotate"))
            or (
                clean_req_path.startswith("/api/v1/")
                and clean_req_path.endswith(("/cases/debug", "/environments/test-auth"))
            )
        ):
            response.headers["Cache-Control"] = "no-store"
        if request.url.path == "/mock" or request.url.path.startswith("/mock/"):
            # Mock 网关强制开启 sandbox CSP 与 nosniff，彻底阻断脚本注入
            response.headers["Content-Security-Policy"] = "sandbox"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    finally:
        elapsed = time.perf_counter() - started
        route_obj = request.scope.get("route")
        route_path = getattr(route_obj, "path", None)
        if not route_path or route_path == "/{full_path:path}":
            metric_path = "/__spa_or_unmatched__"
        else:
            metric_path = str(route_path)
        metric_path = (
            metric_path.replace("\r", "").replace("\n", "").replace("\x00", "")[:120]
        )
        raw_metric_method = str(request.method or "").strip().upper()
        metric_method = (
            raw_metric_method
            if raw_metric_method in _ALLOWED_METRIC_METHODS
            else "OTHER"
        )
        metrics_registry.record_http_request(
            method=metric_method,
            path=metric_path,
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
    is_prod = settings.is_production_env

    try:
        db.execute(text("SELECT 1"))
        mig = get_migration_status(db.get_bind())
        checks["database"] = {"ok": True, "migration_version": mig["current_version"]}
        if not mig["up_to_date"]:
            ready = False
    except Exception as exc:
        checks["database"] = {
            "ok": False,
            "error": "database_check_failed" if is_prod else str(exc),
        }
        ready = False

    coordinator = get_coordinator(settings)
    if settings.redis_url.strip():
        try:
            ping_ok, latency_ms = coordinator.ping()
            checks["redis"] = {
                "ok": bool(ping_ok),
                "mode": coordinator.mode,
                "latency_ms": latency_ms,
            }
            if not ping_ok:
                ready = False
        except Exception as exc:
            checks["redis"] = {
                "ok": False,
                "mode": "redis",
                "error": "redis_check_failed" if is_prod else str(exc),
            }
            ready = False
    else:
        checks["redis"] = {"ok": True, "mode": coordinator.mode}

    dir_targets: list[tuple[str, str]] = [("runs_dir", settings.runs_dir)]
    if settings.yaml_mirror_enabled:
        dir_targets.append(("cases_dir", settings.cases_dir))
    else:
        checks["cases_dir"] = (
            {"ok": True}
            if is_prod
            else {"ok": True, "skipped": True, "reason": "yaml_mirror_disabled"}
        )

    for label, raw_dir in dir_targets:
        try:
            target = Path(raw_dir)
            target.mkdir(parents=True, exist_ok=True)
            writable = os.access(target, os.W_OK)
            if is_prod:
                checks[label] = (
                    {"ok": True}
                    if writable
                    else {"ok": False, "error": "storage_unwritable"}
                )
            else:
                checks[label] = {"ok": writable, "path": str(target)}
            if not writable:
                ready = False
        except OSError as exc:
            checks[label] = {
                "ok": False,
                "error": "storage_unwritable" if is_prod else str(exc),
            }
            ready = False

    payload: dict[str, Any] = {
        "status": "ready" if ready else "degraded",
        "app": settings.app_name,
        "env": settings.app_env,
        "active_runs": get_active_run_count(),
        "active_ai_jobs": get_active_ai_job_count(),
        "checks": checks,
    }
    if settings.run_dispatch_mode == "worker":
        online_workers = 0
        try:
            online_workers = coordinator.count_online_workers()
        except Exception:
            online_workers = 0
        payload["online_workers"] = online_workers
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(
    settings: Annotated[Settings, Depends(get_settings)],
    scope: Annotated[
        Literal["all", "process", "cluster"],
        Query(description="Metrics scope: process (no DB/Redis), cluster, or all"),
    ] = "all",
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Response:
    """Expose Prometheus metrics (scope=process avoids DB/Redis completely)."""
    needs_db_for_auth = False
    bearer_token: str | None = None
    if settings.auth_enabled:
        raw_header = (authorization or "").strip()
        parts = raw_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication credentials required for /metrics",
                headers={"WWW-Authenticate": "Bearer"},
            )
        bearer_token = parts[1].strip()
        metrics_secret = settings.metrics_auth_token.strip()
        if not (metrics_secret and hmac.compare_digest(bearer_token, metrics_secret)):
            needs_db_for_auth = True

    needs_db_for_metrics = scope in {"all", "cluster"}

    def _run_with_optional_db(db: Session | None) -> str:
        if needs_db_for_auth and bearer_token is not None:
            assert db is not None
            principal = resolve_bearer_principal(db, bearer_token, settings=settings)
            if principal.auth_method in {"jwt", "api_token"} and principal.must_change_password:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Password change required before accessing platform APIs",
                )
            if not principal.is_superadmin:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: superadmin or metrics token required",
                )

        online_workers = 0
        if needs_db_for_metrics:
            try:
                online_workers = get_coordinator(settings).count_online_workers()
            except Exception:
                online_workers = 0

        return metrics_registry.render_prometheus(
            db if needs_db_for_metrics else None,
            active_runs=get_active_run_count(),
            online_workers=online_workers,
            scope=scope,
        )

    if not needs_db_for_auth and not needs_db_for_metrics:
        body = _run_with_optional_db(None)
    else:
        override = app.dependency_overrides.get(get_db)
        if override is not None:
            gen = override()
            db_obj = next(gen)
            try:
                body = _run_with_optional_db(db_obj)
            finally:
                with suppress(StopIteration):
                    next(gen)
        else:
            with SessionLocal() as db_obj:
                body = _run_with_optional_db(db_obj)

    return Response(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


_MOCK_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


async def _dispatch_mock_gateway(
    project_id: int,
    full_path: str,
    request: Request,
    settings: Settings,
) -> Response:
    """无状态契约 Mock 运行时入口：先限流与鉴权，短事务匹配写库释放连接后再异步延迟。"""
    query_params = dict(request.query_params)
    headers = dict(request.headers)
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    client_ip = get_client_ip(request, trusted_proxies=proxies) or "local"

    await asyncio.to_thread(
        get_coordinator(settings).check_rate_limit,
        "mock_ip",
        f"ip:{client_ip}",
        limit_per_minute=300,
    )

    def _authorize_mock_access(db: Session) -> None:
        if not settings.auth_enabled or settings.mock_gateway_allow_anonymous:
            return
        # 仅接受请求头鉴权，彻底禁止 ?mock_token= 明文落入反代日志
        candidate_mock_token = headers.get("x-apipilot-mock-token")
        if verify_persisted_project_mock_token(db, project_id, candidate_mock_token):
            return
        raw_auth = (headers.get("authorization") or "").strip()
        parts = raw_auth.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mock gateway authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = resolve_bearer_principal(db, parts[1].strip(), settings=settings)
        if principal.auth_method in {"jwt", "api_token"} and principal.must_change_password:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password change required before accessing platform APIs",
            )
        if get_effective_project_role(db, principal, project_id) is None:
            # 统一返回 403，不暴露 project_id 是否存在
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: no access to mock gateway",
            )

    def _run_short_db_match() -> MockResolution:
        override = app.dependency_overrides.get(get_db)
        if override is not None:
            gen = override()
            db = next(gen)
            try:
                _authorize_mock_access(db)
                return resolve_and_record_mock_hit(
                    db,
                    project_id,
                    request.method,
                    full_path,
                    query_params,
                    headers,
                    client_ip=client_ip,
                    settings=settings,
                    rate_limit_checked=True,
                )
            finally:
                try:
                    next(gen)
                except StopIteration:
                    pass
                except Exception:
                    gen.close()

        with SessionLocal() as db:
            _authorize_mock_access(db)
            return resolve_and_record_mock_hit(
                db,
                project_id,
                request.method,
                full_path,
                query_params,
                headers,
                client_ip=client_ip,
                settings=settings,
                rate_limit_checked=True,
            )

    resolution = await asyncio.to_thread(_run_short_db_match)
    if resolution.delay_ms > 0:
        await asyncio.sleep(resolution.delay_ms / 1000.0)

    if (
        request.method.upper() == "HEAD"
        or resolution.status_code < 200
        or resolution.status_code in {204, 304}
        or (resolution.body is None and resolution.media_type is None)
    ):
        return Response(status_code=resolution.status_code, headers=resolution.headers)

    if resolution.media_type is not None and "json" not in resolution.media_type.lower():
        if resolution.body is None:
            content: str | bytes = b""
        elif isinstance(resolution.body, str):
            content = resolution.body
        else:
            content = json.dumps(resolution.body, ensure_ascii=False)
        return Response(
            content=content,
            status_code=resolution.status_code,
            headers=resolution.headers,
            media_type=resolution.media_type,
        )

    if isinstance(resolution.body, str):
        return Response(
            content=resolution.body,
            status_code=resolution.status_code,
            headers=resolution.headers,
            media_type=resolution.media_type or "text/plain; charset=utf-8",
        )

    return JSONResponse(
        content=resolution.body,
        status_code=resolution.status_code,
        headers=resolution.headers,
    )


@app.api_route("/mock/{project_id}", methods=_MOCK_METHODS, include_in_schema=False)
async def serve_mock_root(
    project_id: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    """命中项目 Mock 根路径（/mock/{pid}）。"""
    return await _dispatch_mock_gateway(project_id, "/", request, settings)


@app.api_route(
    "/mock/{project_id}/{full_path:path}",
    methods=_MOCK_METHODS,
    include_in_schema=False,
)
async def serve_mock_subpath(
    project_id: int,
    full_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    """命中项目 Mock 子路径（/mock/{pid}/{path}）。"""
    return await _dispatch_mock_gateway(project_id, full_path, request, settings)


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
        or normalized == "mock"
        or normalized.startswith("mock/")
        or normalized == "health"
        or normalized.startswith("health/")
        or normalized == "metrics"
        or normalized == "docs"
        or normalized.startswith("docs/")
        or normalized == "redoc"
        or normalized.startswith("redoc/")
        or normalized == "openapi.json"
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
            headers = (
                {"Cache-Control": "public, max-age=31536000, immutable"}
                if normalized.startswith("assets/")
                else None
            )
            return FileResponse(candidate, headers=headers)
        is_static_path = (
            normalized.startswith("assets/")
            or Path(normalized).suffix.lower() in _STATIC_ASSET_EXTS
        )
        if is_static_path:
            # 缺失的静态资源必须返回 404，严禁回退 index.html 导致发版后 ES Module MIME 错误白屏
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Static asset not found",
            )

    return FileResponse(
        index_file,
        headers={"Cache-Control": "no-cache, must-revalidate"},
    )