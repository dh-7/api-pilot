"""R2-A5 回归：路由参数安全、OpenAPI 307/308 防 500、Webhook 卸载与超管并发保护。"""

from __future__ import annotations

import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from helpers import make_test_settings
from sqlalchemy.orm import Session
from starlette.requests import Request

from api_pilot.api import auth as auth_api, webhooks as webhooks_api
from api_pilot.api.auth import delete_user, update_user
from api_pilot.core.config import get_settings
from api_pilot.core.db import run_in_db_thread as real_run_in_db_thread
from api_pilot.core.security import hash_password
from api_pilot.main import app
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.schemas import UserUpdate
from api_pilot.services import openapi_service
from api_pilot.services.auth_service import AuthPrincipal
from api_pilot.services.openapi_service import (
    OpenAPIUrlFetchError,
    fetch_graphql_introspection_from_url,
)


class _FakeRedirectResp:
    def __init__(self, status_code: int, headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self.headers = headers or {}


class _FakeStreamCtx:
    def __init__(self, resp: _FakeRedirectResp) -> None:
        self._resp = resp

    async def __aenter__(self) -> _FakeRedirectResp:
        return self._resp

    async def __aexit__(self, *_args: Any) -> None:
        return None


class _FakeGraphQLClient:
    def __init__(self, resp: _FakeRedirectResp) -> None:
        self._resp = resp

    def stream(self, *_args: Any, **_kwargs: Any) -> _FakeStreamCtx:
        return _FakeStreamCtx(self._resp)

    async def __aenter__(self) -> _FakeGraphQLClient:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None


def _patch_graphql_redirect_without_location(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    async def _fake_validate(url: str, **_kwargs: Any) -> str:
        return url

    monkeypatch.setattr(openapi_service, "validate_outbound_url_async", _fake_validate)
    monkeypatch.setattr(
        openapi_service,
        "create_ssrf_safe_async_httpx_client",
        lambda **_kwargs: _FakeGraphQLClient(_FakeRedirectResp(status_code)),
    )


def _fake_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "PUT",
            "path": "/api/v1/users/1",
            "headers": [],
            "query_string": b"",
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "scheme": "http",
        }
    )


@pytest.mark.parametrize("redirect_status", [307, 308])
async def test_final_p1_39_graphql_redirect_without_location_raises(
    monkeypatch: pytest.MonkeyPatch,
    redirect_status: int,
) -> None:
    _patch_graphql_redirect_without_location(monkeypatch, redirect_status)
    with pytest.raises(OpenAPIUrlFetchError, match="redirect without Location header"):
        await fetch_graphql_introspection_from_url("http://127.0.0.1:9/graphql")


async def test_final_p1_39_graphql_import_url_route_returns_400(
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_graphql_redirect_without_location(monkeypatch, 307)
    project_resp = await client.post("/api/v1/projects", json={"name": "R2A5 GQL"})
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])
    resp = await client.post(
        f"/api/v1/projects/{pid}/graphql/import-url",
        json={"url": "http://127.0.0.1:9/graphql"},
    )
    assert resp.status_code == 400, resp.text
    assert "redirect without Location header" in resp.text


async def test_final_p2_015_endpoints_filters_bounds_and_like_escape(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    project_resp = await client.post("/api/v1/projects", json={"name": "R2A5 Endpoints"})
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])

    db_session.add_all(
        [
            ApiEndpoint(
                project_id=pid,
                method="GET",
                path="/orders/list",
                summary="orders list",
                tags=["orders"],
            ),
            ApiEndpoint(
                project_id=pid,
                method="GET",
                path="/users/profile",
                summary="users profile",
                tags=["users"],
            ),
            ApiEndpoint(
                project_id=pid,
                method="GET",
                path="/zh/detail",
                summary="中文标签端点",
                tags=["订单"],
            ),
        ]
    )
    db_session.commit()

    url = f"/api/v1/projects/{pid}/endpoints"
    literal = await client.get(url, params={"keyword": "%_"})
    assert literal.status_code == 200, literal.text
    assert literal.headers.get("X-Total-Count") == "0"
    assert literal.json() == []

    orders = await client.get(url, params={"keyword": "orders"})
    assert orders.status_code == 200, orders.text
    assert orders.headers.get("X-Total-Count") == "1"
    assert [item["path"] for item in orders.json()] == ["/orders/list"]

    by_tag = await client.get(url, params={"tag": "orders"})
    assert by_tag.status_code == 200, by_tag.text
    assert [item["path"] for item in by_tag.json()] == ["/orders/list"]

    partial_tag = await client.get(url, params={"tag": "ord"})
    assert partial_tag.status_code == 200, partial_tag.text
    assert partial_tag.headers.get("X-Total-Count") == "0"

    chinese_tag = await client.get(url, params={"tag": "订单"})
    assert chinese_tag.status_code == 200, chinese_tag.text
    assert [item["path"] for item in chinese_tag.json()] == ["/zh/detail"]

    assert (await client.get(url, params={"keyword": "a" * 201})).status_code == 422
    assert (await client.get(url, params={"tag": "t" * 201})).status_code == 422


async def test_final_p2_015_run_case_results_status_whitelist_and_bounds(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    project_resp = await client.post("/api/v1/projects", json={"name": "R2A5 Runs"})
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])

    suite = TestSuite(project_id=pid, name="R2A5 Suite", case_ids=[])
    db_session.add(suite)
    db_session.flush()
    run = TestRun(
        suite_id=suite.id,
        env_id=None,
        status="completed",
        total=4,
        passed=1,
        failed=2,
        skipped=1,
    )
    db_session.add(run)
    db_session.flush()
    db_session.add_all(
        [
            CaseResult(run_id=run.id, case_name="case_ok", status="passed"),
            CaseResult(run_id=run.id, case_name="case_fail", status="failed"),
            CaseResult(run_id=run.id, case_name="case_err", status="error"),
            CaseResult(run_id=run.id, case_name="case_skip", status="skipped"),
        ]
    )
    db_session.commit()
    rid = int(run.id)

    url = f"/api/v1/runs/{rid}/case-results"
    filtered = await client.get(url, params={"status": "failed,error"})
    assert filtered.status_code == 200, filtered.text
    assert filtered.headers.get("X-Total-Count") == "2"
    assert [item["case_name"] for item in filtered.json()] == ["case_fail", "case_err"]

    assert (await client.get(url, params={"status": "bogus"})).status_code == 422
    assert (await client.get(url, params={"status": "failed,bogus"})).status_code == 422
    too_many = ",".join(["failed"] * 11)
    assert (await client.get(url, params={"status": too_many})).status_code == 422
    assert (await client.get(url, params={"status": "s" * 201})).status_code == 422
    assert (
        await client.get(url, params={"diagnosis_category": "d" * 201})
    ).status_code == 422
    assert (await client.get(url, params={"keyword": "k" * 201})).status_code == 422


async def test_final_p2_014_webhook_offloads_preparation_to_db_thread(
    client: httpx.AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app.dependency_overrides[get_settings] = lambda: make_test_settings(
        tmp_path,
        "r2a5_webhook.db",
        webhook_secret="",
        auth_enabled=False,
        allow_private_network_urls=True,
    )
    project_resp = await client.post("/api/v1/projects", json={"name": "R2A5 Webhook"})
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])
    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "dev", "base_url": "http://127.0.0.1:9"},
    )
    assert env_resp.status_code == 201, env_resp.text
    eid = int(env_resp.json()["id"])
    suite_resp = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "R2A5 Smoke", "case_ids": []},
    )
    assert suite_resp.status_code == 201, suite_resp.text
    sid = int(suite_resp.json()["id"])

    calls: dict[str, Any] = {"spy": 0, "schedule": 0}

    async def _spy_run_in_db_thread(request: Any, fn: Any) -> Any:
        calls["spy"] += 1
        return await real_run_in_db_thread(request, fn)

    def _fake_prepare(
        db: Session,
        suite: TestSuite,
        env: Environment,
        **_kwargs: Any,
    ) -> tuple[SimpleNamespace, Any]:
        calls["prepare_thread"] = threading.get_ident()
        calls["prepared_suite_id"] = int(suite.id)
        calls["prepared_env_id"] = int(env.id)
        fake_run = SimpleNamespace(
            id=4242,
            suite_id=suite.id,
            env_id=env.id,
            status="pending",
            total=0,
            passed=0,
            failed=0,
            skipped=0,
            duration_ms=0,
        )

        def _schedule() -> None:
            calls["schedule"] += 1
            calls["schedule_thread"] = threading.get_ident()

        return fake_run, _schedule

    monkeypatch.setattr(webhooks_api, "run_in_db_thread", _spy_run_in_db_thread)
    monkeypatch.setattr(webhooks_api, "prepare_suite_run_for_dispatch", _fake_prepare)
    main_thread = threading.get_ident()

    resp = await client.post(
        "/api/v1/webhooks/trigger",
        json={"suite_id": sid, "env_id": eid, "wait": False},
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["run_id"] == 4242
    assert body["suite_id"] == sid
    assert body["env_id"] == eid
    assert calls["spy"] == 1
    assert calls["prepared_suite_id"] == sid
    assert calls["prepared_env_id"] == eid
    assert calls["prepare_thread"] != main_thread
    assert calls["schedule"] == 1
    assert calls["schedule_thread"] == main_thread


async def test_final_p2_017_api_token_must_change_password_blocked_on_webhook(
    client: httpx.AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal = AuthPrincipal(
        user_id=7,
        username="r2a5_api_user",
        is_superadmin=False,
        auth_method="api_token",
        must_change_password=True,
    )
    monkeypatch.setattr(
        webhooks_api,
        "resolve_bearer_principal",
        lambda *_args, **_kwargs: principal,
    )
    for secret in ("", "shared-secret"):
        app.dependency_overrides[get_settings] = lambda s=secret: make_test_settings(
            tmp_path,
            "r2a5_webhook_auth.db",
            webhook_secret=s,
            auth_enabled=True,
        )
        resp = await client.post(
            "/api/v1/webhooks/trigger",
            headers={"Authorization": "Bearer ap_live_r2a5_dummy_token"},
            json={"suite_id": 1},
        )
        assert resp.status_code == 403, resp.text
        assert "password change required" in resp.json()["detail"].lower()


@pytest.mark.parametrize("update_payload", [{"is_active": False}, {"is_superadmin": False}])
def test_final_p1_12_update_user_post_flush_recheck_rolls_back(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    update_payload: dict[str, bool],
) -> None:
    actor = User(
        username="r2a5_actor_upd",
        email="actor@r2a5.local",
        password_hash=hash_password("R2a5Pass123!"),
        is_superadmin=True,
        is_active=True,
        token_version=1,
    )
    target = User(
        username="r2a5_target_upd",
        email="target@r2a5.local",
        password_hash=hash_password("R2a5Pass123!"),
        is_superadmin=True,
        is_active=True,
        token_version=1,
    )
    db_session.add_all([actor, target])
    db_session.commit()
    actor_id, target_id = int(actor.id), int(target.id)
    principal = AuthPrincipal(
        user_id=actor_id,
        username=actor.username,
        is_superadmin=True,
        auth_method="jwt",
    )
    monkeypatch.setattr(auth_api, "count_active_superadmins", lambda _db: 0)

    with pytest.raises(HTTPException) as exc_info:
        update_user(
            target_id,
            UserUpdate(**update_payload),
            _fake_request(),
            db_session,
            principal,
        )
    assert exc_info.value.status_code == 400
    assert "last active superadmin" in str(exc_info.value.detail).lower()
    db_session.expire_all()
    refreshed = db_session.get(User, target_id)
    assert refreshed is not None
    assert refreshed.is_superadmin is True
    assert refreshed.is_active is True


def test_final_p1_12_delete_user_post_flush_recheck_rolls_back(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    actor = User(
        username="r2a5_actor_del",
        email="actor_del@r2a5.local",
        password_hash=hash_password("R2a5Pass123!"),
        is_superadmin=True,
        is_active=True,
        token_version=1,
    )
    target = User(
        username="r2a5_target_del",
        email="target_del@r2a5.local",
        password_hash=hash_password("R2a5Pass123!"),
        is_superadmin=True,
        is_active=True,
        token_version=1,
    )
    db_session.add_all([actor, target])
    db_session.commit()
    actor_id, target_id = int(actor.id), int(target.id)
    principal = AuthPrincipal(
        user_id=actor_id,
        username=actor.username,
        is_superadmin=True,
        auth_method="jwt",
    )
    monkeypatch.setattr(auth_api, "count_active_superadmins", lambda _db: 0)

    with pytest.raises(HTTPException) as exc_info:
        delete_user(target_id, _fake_request(), db_session, principal)
    assert exc_info.value.status_code == 400
    assert "last active superadmin" in str(exc_info.value.detail).lower()
    db_session.expire_all()
    assert db_session.get(User, target_id) is not None
