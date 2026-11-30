"""Phase A (T10~T12): OpenAPI metadata, atomic YAML, SSRF, uploads, masking, concurrency."""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.security import (
    SSRFBlockedError,
    mask_sensitive_value,
    sanitize_request_snapshot,
    validate_outbound_url,
)
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import TestCase
from api_pilot.services.case_storage import atomic_write_text, hydrate_case_from_yaml
from api_pilot.specs import parse_openapi_dict


def _build_phase_a_helper_app() -> FastAPI:
    helper = FastAPI(title="PhaseAHelperTarget")

    @helper.get("/redirect-to-metadata")
    def redirect_to_metadata() -> RedirectResponse:
        return RedirectResponse(url="http://169.254.169.254/latest/meta-data/", status_code=302)

    @helper.get("/slow")
    def slow_endpoint() -> dict[str, Any]:
        time.sleep(1.0)
        return {"code": 0, "data": {"ok": True}}

    @helper.get("/auth-echo")
    def auth_echo() -> dict[str, Any]:
        return {"code": 0, "data": {"access_token": "eyJ_real_response_token_9999"}}

    return helper


@pytest.fixture(scope="module")
def helper_server_url() -> Iterator[str]:
    helper_app = _build_phase_a_helper_app()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(helper_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    db_file = tmp_path / "test_phase_a.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


def _make_client_factory(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    max_upload_bytes: int = 20 * 1024 * 1024,
    max_concurrent_runs: int = 4,
    allow_private_network_urls: bool = True,
) -> tuple[Any, Any]:
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
            max_upload_bytes=max_upload_bytes,
            max_concurrent_runs=max_concurrent_runs,
            allow_private_network_urls=allow_private_network_urls,
        )

    return _override_get_db, _override_get_settings


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    override_db, override_settings = _make_client_factory(db_engine, tmp_path, monkeypatch)
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = override_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_openapi_cookie_params_alt_content_types_and_contract_metadata() -> None:
    """T10: parser extracts cookie_params, alt_content_types, deprecated flag, version, hash."""
    doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Meta API", "version": "2.4.1"},
        "paths": {
            "/sessions": {
                "post": {
                    "deprecated": True,
                    "summary": "Create session",
                    "parameters": [
                        {
                            "name": "session_id",
                            "in": "cookie",
                            "required": True,
                            "schema": {"type": "string", "minLength": 8},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"user": {"type": "string"}},
                                }
                            },
                            "application/x-www-form-urlencoded": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"user": {"type": "string"}},
                                }
                            },
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    parsed = parse_openapi_dict(doc)
    assert len(parsed) == 1
    ep = parsed[0]
    assert ep.is_spec_deprecated is True
    assert ep.contract_version == "2.4.1"
    assert len(ep.contract_hash) == 16
    assert "session_id" in ep.request_schema["cookie_params"]
    assert ep.request_schema["cookie_params"]["session_id"]["required"] is True
    assert "application/x-www-form-urlencoded" in ep.request_schema["body"]["alt_content_types"]


async def test_atomic_yaml_warning_update_case_clean_and_case_code_disambiguation(
    client: httpx.AsyncClient,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """T11: atomic writes leave no tmp, broken YAML logs warning, update_case omits null keys."""
    sample_file = tmp_path / "atomic_dir" / "sample.yaml"
    atomic_write_text(sample_file, "key: value\n")
    assert sample_file.read_text(encoding="utf-8") == "key: value\n"
    assert not list(sample_file.parent.glob("*.tmp"))

    broken_file = tmp_path / "broken.yaml"
    broken_file.write_text(":::invalid_yaml: [", encoding="utf-8")
    dummy_case = TestCase(
        id=99,
        project_id=1,
        case_code="TC_BROKEN",
        module="demo",
        name="broken",
        case_type="positive",
        priority="P1",
        yaml_path=broken_file.as_posix(),
        request_data={
            "method": "GET",
            "path": "/ok",
            "headers": {},
            "query": {},
            "json_body": None,
        },
        extract_rules=[],
        assertions=[],
    )
    with caplog.at_level(logging.WARNING):
        hydrate_case_from_yaml(dummy_case)
    assert any("Failed to hydrate TestCase #99" in rec.message for rec in caplog.records)

    proj = (await client.post("/api/v1/projects", json={"name": "T11 Proj"})).json()
    pid = proj["id"]
    c1 = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_DUP_001",
                "name": "First",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/a"},
            },
        )
    ).json()
    c2 = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_DUP_001",
                "name": "Second",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/b"},
            },
        )
    ).json()
    assert c1["case_code"] == "TC_DUP_001"
    assert c2["case_code"] == "TC_DUP_001_2"

    # Update case and verify persisted YAML does not contain redundant null transport fields
    upd = await client.put(
        f"/api/v1/cases/{c1['id']}",
        json={"request": {"method": "GET", "path": "/updated"}},
    )
    assert upd.status_code == 200
    yaml_resp = await client.get(f"/api/v1/cases/{c1['id']}/yaml")
    assert yaml_resp.status_code == 200
    assert "form_body:" not in yaml_resp.text
    assert "multipart_body:" not in yaml_resp.text
    assert "timeout_ms:" not in yaml_resp.text


async def test_ssrf_blocking_direct_and_302_redirect_and_webhook_validation(
    client: httpx.AsyncClient,
    helper_server_url: str,
) -> None:
    """T12: SSRF blocks metadata hosts directly, across 302 redirects, and on webhook trigger."""
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("http://metadata.google.internal/computeMetadata/v1/")
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("http://127.0.0.1:8000/openapi.json", allow_private_networks=False)

    proj = (await client.post("/api/v1/projects", json={"name": "SSRF Proj"})).json()
    pid = proj["id"]

    # Direct metadata URL rejected
    resp_direct = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert resp_direct.status_code == 400
    assert "blocked" in resp_direct.json()["detail"].lower()

    # 302 redirect to metadata URL rejected per-hop
    resp_redir = await client.post(
        f"/api/v1/projects/{pid}/openapi/diff-url",
        json={"url": f"{helper_server_url}/redirect-to-metadata"},
    )
    assert resp_redir.status_code == 400
    assert "blocked" in resp_redir.json()["detail"].lower()

    # Webhook trigger rejects unsafe callback_url up front
    resp_hook = await client.post(
        "/api/v1/webhooks/trigger",
        json={
            "suite_id": 1,
            "env_id": 1,
            "callback_url": "http://169.254.169.254/hook",
        },
    )
    assert resp_hook.status_code == 400
    assert "blocked" in resp_hook.json()["detail"].lower()


async def test_upload_size_limit_returns_413_across_all_7_routes(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T12: all 7 synchronous file upload endpoints enforce max_upload_bytes with HTTP 413."""
    override_db, override_settings = _make_client_factory(
        db_engine,
        tmp_path,
        monkeypatch,
        max_upload_bytes=64,
    )
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = override_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            proj = (await ac.post("/api/v1/projects", json={"name": "Upload Limit Proj"})).json()
            pid = proj["id"]
            oversized = b"x" * 128

            routes = [
                f"/api/v1/projects/{pid}/openapi/import",
                f"/api/v1/projects/{pid}/openapi/diff",
                f"/api/v1/projects/{pid}/import/postman",
                f"/api/v1/projects/{pid}/cases/import-yaml",
                "/api/v1/projects/import-bundle",
                f"/api/v1/projects/{pid}/environments/import-yaml",
                f"/api/v1/projects/{pid}/suites/import-yaml",
            ]
            for route in routes:
                resp = await ac.post(
                    route,
                    files={"file": ("big.yaml", oversized, "application/octet-stream")},
                )
                assert resp.status_code == 413, f"Expected 413 on {route}, got {resp.status_code}"
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_sensitive_header_masking_preserves_unresolved_placeholders_and_json_body(
    helper_server_url: str,
) -> None:
    """T12 (Scheme A): mask real Authorization header, preserve {{var}}, keep JSON body intact."""
    assert mask_sensitive_value("Bearer {{invalid_token}}") == "Bearer {{invalid_token}}"
    assert mask_sensitive_value("Bearer eyJ1234567890abcd") == "Bearer eyJ****abcd"

    snap = sanitize_request_snapshot(
        {
            "headers": {
                "Authorization": "Bearer eyJ1234567890abcd",
                "X-Trace": "trace-1",
            },
            "unresolved_vars": ["missing_var"],
        },
        mask_headers=True,
    )
    assert snap["headers"]["Authorization"] == "Bearer eyJ****abcd"
    assert snap["headers"]["X-Trace"] == "trace-1"
    assert snap["unresolved_vars"] == ["missing_var"]

    result = execute_run(
        {
            "run_id": 1,
            "base_url": helper_server_url,
            "global_vars": {"real_token": "eyJ_super_secret_token_7788"},
            "mask_request_headers": True,
            "cases": [
                {
                    "case_id": 1,
                    "name": "Masked real token",
                    "request": {
                        "method": "GET",
                        "path": "/auth-echo",
                        "headers": {"Authorization": "Bearer {{real_token}}"},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "name": "Unresolved placeholder kept intact",
                    "request": {
                        "method": "GET",
                        "path": "/auth-echo",
                        "headers": {"Authorization": "Bearer {{missing_token}}"},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    res_1, res_2 = result["case_results"]
    assert res_1["status"] == "passed"
    assert res_1["actual_request"]["headers"]["Authorization"] == "Bearer eyJ****7788"
    assert (
        res_1["actual_response"]["json"]["data"]["access_token"]
        == "eyJ_real_response_token_9999"
    )

    assert res_2["status"] == "failed"
    assert res_2["actual_request"]["headers"]["Authorization"] == "Bearer {{missing_token}}"
    assert res_2["actual_request"]["unresolved_vars"] == ["missing_token"]


async def test_loop_scoped_concurrency_limit_and_queued_run_cancel(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    helper_server_url: str,
) -> None:
    """T12: max_concurrent_runs=1 queues run #2 in pending state and supports cancelling it."""
    override_db, override_settings = _make_client_factory(
        db_engine,
        tmp_path,
        monkeypatch,
        max_concurrent_runs=1,
    )
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = override_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            proj = (await ac.post("/api/v1/projects", json={"name": "Concurrency Proj"})).json()
            pid = proj["id"]
            env = (
                await ac.post(
                    f"/api/v1/projects/{pid}/environments",
                    json={"name": "local", "base_url": helper_server_url, "global_vars": {}},
                )
            ).json()
            c1 = (
                await ac.post(
                    f"/api/v1/projects/{pid}/cases",
                    json={
                        "name": "Slow case",
                        "case_type": "positive",
                        "request": {"method": "GET", "path": "/slow"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                )
            ).json()
            suite = (
                await ac.post(
                    f"/api/v1/projects/{pid}/suites",
                    json={"name": "Slow Suite", "case_ids": [c1["id"]]},
                )
            ).json()

            r1 = (
                await ac.post(
                    f"/api/v1/suites/{suite['id']}/run",
                    json={"env_id": env["id"]},
                )
            ).json()
            r2 = (
                await ac.post(
                    f"/api/v1/suites/{suite['id']}/run",
                    json={"env_id": env["id"]},
                )
            ).json()

            # Wait briefly for run #1 to acquire the semaphore and enter running
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                d1 = (await ac.get(f"/api/v1/runs/{r1['run_id']}")).json()
                if d1["status"] == "running":
                    break
                await asyncio.sleep(0.05)

            d2_queued = (await ac.get(f"/api/v1/runs/{r2['run_id']}")).json()
            assert d2_queued["status"] == "pending"

            cancel_resp = await ac.post(f"/api/v1/runs/{r2['run_id']}/cancel")
            assert cancel_resp.status_code == 200
            assert cancel_resp.json()["status"] == "cancelled"

            # Wait for run #1 to finish cleanly
            deadline = time.monotonic() + 15.0
            d1_final: dict[str, Any] = {}
            while time.monotonic() < deadline:
                d1_final = (await ac.get(f"/api/v1/runs/{r1['run_id']}")).json()
                if d1_final["status"] in {"completed", "failed", "cancelled"}:
                    break
                await asyncio.sleep(0.1)
            assert d1_final["status"] == "completed"
            assert d1_final["passed"] == 1

            # Confirm run #2 stayed cancelled
            d2_final = (await ac.get(f"/api/v1/runs/{r2['run_id']}")).json()
            assert d2_final["status"] == "cancelled"
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
