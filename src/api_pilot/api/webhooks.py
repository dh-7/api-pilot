"""CI/CD Webhook trigger endpoints supporting Webhook Secret and CI API Token auth."""

from __future__ import annotations

import asyncio
import hmac
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, cast
from weakref import WeakKeyDictionary

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import require_project_access
from api_pilot.api.suites import _resolve_runs_dir
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread, session_factory_from_db
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    parse_csv_list,
    validate_static_outbound_url,
)
from api_pilot.models import Environment, TestSuite
from api_pilot.schemas import TestRunStatus, WebhookTriggerRequest, WebhookTriggerResponse
from api_pilot.services import (
    SuiteRunValidationError,
    resolve_cases_dir,
    wait_for_run_completion,
)
from api_pilot.services.auth_service import (
    AuthPrincipal,
    get_client_ip,
    record_audit_log,
    resolve_bearer_principal,
)
from api_pilot.services.notification_service import parse_and_validate_webhook_url_async
from api_pilot.services.runner_service import prepare_suite_run_for_dispatch

router = APIRouter(prefix="/webhooks", tags=["webhooks"])

_WEBHOOK_RATE_LIMIT_PER_MINUTE = 60
_MAX_CONCURRENT_WEBHOOK_WAITS = 16
_WEBHOOK_WAIT_SEMAPHORES: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    WeakKeyDictionary()
)


@dataclass(slots=True)
class _PreparedWebhookRun:
    run_id: int
    suite_id: int
    env_id: int
    project_id: int
    status: TestRunStatus
    total: int
    passed: int
    failed: int
    skipped: int
    duration_ms: int


def _get_webhook_wait_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _WEBHOOK_WAIT_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_MAX_CONCURRENT_WEBHOOK_WAITS)
        _WEBHOOK_WAIT_SEMAPHORES[loop] = sem
    return sem


def _enforce_webhook_rate_limit(
    request: Request,
    principal: AuthPrincipal | None,
    settings: Settings,
) -> None:
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    client_ip = get_client_ip(request, trusted_proxies=proxies) or "local"
    coord = get_coordinator(settings)
    actor_key = (
        f"actor:{principal.user_id if principal.user_id is not None else principal.username}"
        if principal is not None
        else "actor:webhook_secret"
    )
    coord.check_rate_limit(
        "webhook_trigger", actor_key, limit_per_minute=_WEBHOOK_RATE_LIMIT_PER_MINUTE
    )
    coord.check_rate_limit(
        "webhook_trigger_ip",
        f"ip:{client_ip}",
        limit_per_minute=_WEBHOOK_RATE_LIMIT_PER_MINUTE * 2,
    )


def _authenticate_webhook_caller(
    db: Session,
    settings: Settings,
    x_webhook_token: str | None,
    authorization: str | None,
) -> tuple[bool, AuthPrincipal | None]:
    """Authenticate via X-Webhook-Token / legacy secret OR Bearer API token/JWT.

    Returns (verified_by_shared_secret, resolved_principal_or_None).
    """
    expected = settings.webhook_secret.strip()
    bearer_token = ""
    if authorization and authorization.lower().startswith("bearer "):
        bearer_token = authorization[7:].strip()

    if expected:
        if x_webhook_token and hmac.compare_digest(x_webhook_token.strip(), expected):
            return True, None
        if bearer_token and hmac.compare_digest(bearer_token, expected):
            return True, None
        # Fall back to Bearer API token / JWT if it wasn't the shared webhook secret
        if bearer_token:
            principal = resolve_bearer_principal(db, bearer_token, settings=settings)
            if (
                principal.auth_method in {"jwt", "api_token"}
                and principal.must_change_password
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Password change required before accessing platform APIs",
                )
            return False, principal
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing webhook token",
        )

    if bearer_token:
        principal = resolve_bearer_principal(db, bearer_token, settings=settings)
        if (
            principal.auth_method in {"jwt", "api_token"}
            and principal.must_change_password
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password change required before accessing platform APIs",
            )
        return False, principal

    if settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: provide Bearer API token or configure WEBHOOK_SECRET",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return True, None


def _resolve_suite(
    db: Session,
    payload: WebhookTriggerRequest,
) -> TestSuite:
    suite: TestSuite | None = None
    if payload.suite_id is not None:
        suite = db.get(TestSuite, payload.suite_id)
        if (
            suite is not None
            and payload.project_id is not None
            and suite.project_id != payload.project_id
        ):
            suite = None
    elif payload.project_id is not None and payload.suite_name is not None:
        suite = db.scalars(
            select(TestSuite).where(
                TestSuite.project_id == payload.project_id,
                TestSuite.name == payload.suite_name,
            )
        ).first()
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide suite_id or (project_id and suite_name)",
        )

    if suite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    return suite


def _resolve_env_for_suite(
    db: Session,
    suite: TestSuite,
    payload: WebhookTriggerRequest,
) -> Environment:
    env: Environment | None = None
    if payload.env_id is not None:
        env = db.get(Environment, payload.env_id)
    elif payload.env_name is not None:
        env = db.scalars(
            select(Environment).where(
                Environment.project_id == suite.project_id,
                Environment.name == payload.env_name,
            )
        ).first()
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide env_id or env_name",
        )

    if env is None or env.project_id != suite.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target environment not found",
        )
    return env


@router.post("/trigger", response_model=WebhookTriggerResponse)
async def trigger_suite_webhook(
    payload: WebhookTriggerRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_webhook_token: Annotated[str | None, Header(alias="X-Webhook-Token")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Response:
    """Trigger a suite run from CI/CD webhooks with optional sync wait & callback."""
    verified_secret, principal = _authenticate_webhook_caller(
        db, settings, x_webhook_token, authorization
    )
    if db.in_transaction():
        db.rollback()
    await asyncio.to_thread(_enforce_webhook_rate_limit, request, principal, settings)

    # 受信任的全局 Secret/离线禁用鉴权调用方先做零 DNS 静态 SSRF 预检；
    # 认证主体则严格先验项目权限再解析环境与执行带出站 DNS 的回调 URL 校验，防枚举与内网探测
    if verified_secret and payload.callback_url and payload.callback_url.strip():
        try:
            validate_static_outbound_url(
                payload.callback_url.strip(),
                allow_private_networks=settings.allow_private_network_urls,
                allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            )
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    if not verified_secret and principal is not None and payload.project_id is not None:
        require_project_access(db, principal, payload.project_id, min_role="maintainer")

    suite = _resolve_suite(db, payload)
    if not verified_secret and principal is not None:
        try:
            require_project_access(db, principal, suite.project_id, min_role="maintainer")
        except HTTPException as exc:
            # 经 suite_id 触发鉴权失败时不回显 suite.project_id，杜绝跨项目枚举
            if exc.status_code == status.HTTP_403_FORBIDDEN and payload.project_id is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: insufficient permissions for target suite",
                ) from exc
            raise

    env = _resolve_env_for_suite(db, suite, payload)
    if payload.callback_url and payload.callback_url.strip():
        if db.in_transaction():
            db.commit()
        try:
            await parse_and_validate_webhook_url_async(
                payload.callback_url.strip(),
                allow_private_networks=settings.allow_private_network_urls,
                allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    resolved_suite_id = int(suite.id)
    resolved_env_id = int(env.id)
    runs_dir = _resolve_runs_dir(settings)
    cases_dir = resolve_cases_dir(settings)
    callback_meta = {
        "trigger_source": payload.trigger_source,
        "ref": payload.ref,
    }

    def _prepare(
        db_thread: Session,
    ) -> tuple[_PreparedWebhookRun, Callable[[], None] | None]:
        suite_row = db_thread.get(TestSuite, resolved_suite_id)
        if suite_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
        env_row = db_thread.get(Environment, resolved_env_id)
        if env_row is None or env_row.project_id != suite_row.project_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target environment not found",
            )
        test_run, schedule_fn = prepare_suite_run_for_dispatch(
            db_thread,
            suite_row,
            env_row,
            runs_dir=runs_dir,
            cases_dir=cases_dir,
            callback_url=payload.callback_url,
            callback_meta=callback_meta,
            max_concurrent_runs=settings.max_concurrent_runs,
            mask_request_headers=settings.mask_request_headers,
            allow_private_network_urls=settings.allow_private_network_urls,
            trigger_source="webhook",
            allow_draft=False,
            settings=settings,
        )
        prepared = _PreparedWebhookRun(
            run_id=int(test_run.id),
            suite_id=int(test_run.suite_id),
            env_id=int(test_run.env_id) if test_run.env_id is not None else resolved_env_id,
            project_id=int(suite_row.project_id),
            status=cast(TestRunStatus, test_run.status),
            total=int(test_run.total),
            passed=int(test_run.passed),
            failed=int(test_run.failed),
            skipped=int(test_run.skipped),
            duration_ms=int(test_run.duration_ms),
        )
        return prepared, schedule_fn

    # 释放请求线程只读事务，避免线程内独立写事务与 SQLite 读快照升级冲突
    if db.in_transaction():
        db.rollback()
    try:
        prepared, schedule_fn = await run_in_db_thread(request, _prepare)
    except SuiteRunValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    if schedule_fn is not None:
        schedule_fn()

    run_id = prepared.run_id
    suite_id = prepared.suite_id
    env_id = prepared.env_id
    fallback_status = prepared.status
    fallback_total = prepared.total
    fallback_passed = prepared.passed
    fallback_failed = prepared.failed
    fallback_skipped = prepared.skipped
    fallback_duration_ms = prepared.duration_ms

    record_audit_log(
        db,
        action="webhook.trigger",
        resource_type="test_run",
        resource_id=run_id,
        project_id=prepared.project_id,
        principal=principal,
        detail={"suite_id": suite_id, "env_id": env_id, "ref": payload.ref},
        request=request,
    )

    if not payload.wait:
        resp_model = WebhookTriggerResponse(
            run_id=run_id,
            suite_id=suite_id,
            env_id=env_id,
            status=fallback_status,
            total=fallback_total,
            passed=fallback_passed,
            failed=fallback_failed,
            skipped=fallback_skipped,
            duration_ms=fallback_duration_ms,
            junit_report_url=f"/api/v1/runs/{run_id}/report/junit",
            html_report_url=f"/api/v1/runs/{run_id}/report/html",
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=resp_model.model_dump(),
        )

    session_factory = session_factory_from_db(db)
    # 进入异步轮询等待前确保释放请求级数据库连接池事务
    if db.in_transaction():
        db.commit()
    wait_sem = _get_webhook_wait_semaphore()
    if wait_sem.locked():
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many concurrent synchronous webhook wait requests; use wait=false and poll",
        )
    async with wait_sem:
        final_run = await wait_for_run_completion(
            session_factory,
            run_id,
            timeout_seconds=float(payload.timeout_seconds),
        )
    if final_run is not None:
        resp_total = int(final_run.total)
        resp_passed = int(final_run.passed)
        resp_failed = int(final_run.failed)
        resp_skipped = int(final_run.skipped)
        resp_duration_ms = int(final_run.duration_ms)
        resp_status = cast(TestRunStatus, final_run.status)
        resp_run_id = int(final_run.id)
        resp_suite_id = int(final_run.suite_id)
    else:
        resp_total = fallback_total
        resp_passed = fallback_passed
        resp_failed = fallback_failed
        resp_skipped = fallback_skipped
        resp_duration_ms = fallback_duration_ms
        resp_status = fallback_status
        resp_run_id = run_id
        resp_suite_id = suite_id

    pass_rate = round((resp_passed / resp_total) * 100.0, 2) if resp_total > 0 else 0.0
    resp_model = WebhookTriggerResponse(
        run_id=resp_run_id,
        suite_id=resp_suite_id,
        env_id=env_id,
        status=resp_status,
        total=resp_total,
        passed=resp_passed,
        failed=resp_failed,
        skipped=resp_skipped,
        pass_rate=pass_rate,
        duration_ms=resp_duration_ms,
        junit_report_url=f"/api/v1/runs/{resp_run_id}/report/junit",
        html_report_url=f"/api/v1/runs/{resp_run_id}/report/html",
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=resp_model.model_dump(),
    )