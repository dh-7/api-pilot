"""CI/CD Webhook trigger endpoints."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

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

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def _verify_webhook_secret(
    settings: Settings,
    x_webhook_token: str | None,
    authorization: str | None,
) -> None:
    expected = settings.webhook_secret.strip()
    if not expected:
        return

    candidate = ""
    if x_webhook_token:
        candidate = x_webhook_token.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()

    if not candidate or not hmac.compare_digest(candidate, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing webhook token",
        )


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
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_webhook_token: Annotated[str | None, Header(alias="X-Webhook-Token")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Response:
    """Trigger a suite run from CI/CD webhooks with optional sync wait & callback."""
    _verify_webhook_secret(settings, x_webhook_token, authorization)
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
        )
    except SuiteRunValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    active_run = test_run
    status_code = status.HTTP_202_ACCEPTED
    if payload.wait:
        session_factory = sessionmaker(
            bind=db.get_bind(),
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        waited = await wait_for_run_completion(
            session_factory,
            test_run.id,
            timeout_seconds=payload.timeout_seconds,
        )
        if waited is not None:
            active_run = waited
        status_code = status.HTTP_200_OK

    pass_rate = (
        round((active_run.passed / active_run.total) * 100.0, 2)
        if active_run.total > 0
        else 0.0
    )
    body = WebhookTriggerResponse(
        run_id=active_run.id,
        suite_id=active_run.suite_id,
        env_id=active_run.env_id,
        status=active_run.status,  # type: ignore[arg-type]
        total=active_run.total,
        passed=active_run.passed,
        failed=active_run.failed,
        skipped=active_run.skipped,
        duration_ms=active_run.duration_ms,
        pass_rate=pass_rate,
        trigger_source=payload.trigger_source,
        ref=payload.ref,
        junit_report_url=f"/api/v1/runs/{active_run.id}/report/junit",
        html_report_url=f"/api/v1/runs/{active_run.id}/report/html",
    )
    return JSONResponse(status_code=status_code, content=body.model_dump(mode="json"))
