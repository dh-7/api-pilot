"""CI/CD Webhook trigger endpoints supporting Webhook Secret and CI API Token auth."""

from __future__ import annotations

import hmac
from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api.deps import require_project_access
from api_pilot.api.suites import _resolve_runs_dir
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import SSRFBlockedError, validate_outbound_url
from api_pilot.models import Environment, TestSuite
from api_pilot.schemas import WebhookTriggerRequest, WebhookTriggerResponse
from api_pilot.services import (
    SuiteRunValidationError,
    create_and_schedule_suite_run,
    resolve_cases_dir,
    wait_for_run_completion,
)
from api_pilot.services.auth_service import (
    AuthPrincipal,
    record_audit_log,
    resolve_bearer_principal,
)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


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
            return False, resolve_bearer_principal(db, bearer_token, settings=settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing webhook token",
        )

    if bearer_token:
        return False, resolve_bearer_principal(db, bearer_token, settings=settings)

    if settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: provide Bearer API token or configure WEBHOOK_SECRET",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return True, None


def _resolve_suite_and_env(
    db: Session,
    payload: WebhookTriggerRequest,
) -> tuple[TestSuite, Environment]:
    suite: TestSuite | None = None
    if payload.suite_id is not None:
        suite = db.get(TestSuite, payload.suite_id)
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
            detail="Target test suite not found",
        )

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
            detail=f"Target environment not found in project {suite.project_id}",
        )
    return suite, env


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
    if payload.callback_url and payload.callback_url.strip():
        try:
            validate_outbound_url(
                payload.callback_url.strip(),
                allow_private_networks=settings.allow_private_network_urls,
            )
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    suite, env = _resolve_suite_and_env(db, payload)
    if not verified_secret and principal is not None:
        require_project_access(db, principal, suite.project_id, min_role="maintainer")

    runs_dir = _resolve_runs_dir(settings)
    cases_dir = resolve_cases_dir(settings)
    callback_meta = {
        "trigger_source": payload.trigger_source,
        "ref": payload.ref,
    }
    try:
        test_run = create_and_schedule_suite_run(
            db,
            suite,
            env,
            runs_dir=runs_dir,
            cases_dir=cases_dir,
            callback_url=payload.callback_url,
            callback_meta=callback_meta,
            max_concurrent_runs=settings.max_concurrent_runs,
            mask_request_headers=settings.mask_request_headers,
            allow_private_network_urls=settings.allow_private_network_urls,
            trigger_source="webhook",
        )
    except SuiteRunValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    record_audit_log(
        db,
        action="webhook.trigger",
        resource_type="test_run",
        resource_id=test_run.id,
        project_id=suite.project_id,
        principal=principal,
        detail={"suite_id": suite.id, "env_id": env.id, "ref": payload.ref},
        request=request,
    )

    if not payload.wait:
        resp_model = WebhookTriggerResponse(
            run_id=test_run.id,
            suite_id=test_run.suite_id,
            env_id=env.id,
            status=cast(
                Literal["pending", "running", "completed", "failed", "cancelled"],
                test_run.status,
            ),
            total=test_run.total,
            passed=test_run.passed,
            failed=test_run.failed,
            skipped=test_run.skipped,
            duration_ms=test_run.duration_ms,
            junit_report_url=f"/api/v1/runs/{test_run.id}/report/junit",
            html_report_url=f"/api/v1/runs/{test_run.id}/report/html",
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=resp_model.model_dump(),
        )

    session_factory = sessionmaker(
        bind=db.get_bind(),
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    final_run = await wait_for_run_completion(
        session_factory,
        test_run.id,
        timeout_seconds=float(payload.timeout_seconds),
    )
    target = final_run or test_run
    pass_rate = round((target.passed / target.total) * 100.0, 2) if target.total > 0 else 0.0
    resp_model = WebhookTriggerResponse(
        run_id=target.id,
        suite_id=target.suite_id,
        env_id=env.id,
        status=cast(
            Literal["pending", "running", "completed", "failed", "cancelled"],
            target.status,
        ),
        total=target.total,
        passed=target.passed,
        failed=target.failed,
        skipped=target.skipped,
        pass_rate=pass_rate,
        duration_ms=target.duration_ms,
        junit_report_url=f"/api/v1/runs/{target.id}/report/junit",
        html_report_url=f"/api/v1/runs/{target.id}/report/html",
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=resp_model.model_dump(),
    )