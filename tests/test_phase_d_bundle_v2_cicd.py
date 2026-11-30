"""Phase D tests (T19 ~ T20): Bundle v2.0 self-contained contracts, run-bundle, CLI exit codes."""

from __future__ import annotations

import json
import socket
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import yaml
from fastapi import FastAPI, Request
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
)
from api_pilot.cli import (
    main as cli_main,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app as api_app
from api_pilot.services.report_exporter import export_run_junit_xml


def _create_phase_d_target() -> FastAPI:
    app = FastAPI(title="Phase D Contract Target", version="2.1.0")

    @app.get("/items/{item_id}")
    def get_item(item_id: int, request: Request) -> dict[str, Any]:
        return {
            "id": item_id,
            "name": f"item-{item_id}",
            "region": request.headers.get("x-region", "default"),
        }

    @app.get("/items-broken")
    def get_broken_item() -> dict[str, Any]:
        # Intentionally violates contract (id should be integer)
        return {"id": "not-an-int", "name": "broken"}

    @app.get("/slow")
    def slow_endpoint() -> dict[str, Any]:
        time.sleep(2.5)
        return {"ok": True}

    return app


@pytest.fixture
def phase_d_server() -> Iterator[str]:
    srv_app = _create_phase_d_target()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(srv_app, host="127.0.0.1", port=port, log_level="warning")
    )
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
    db_file = tmp_path / "phase_d.db"
    eng = create_db_engine(f"sqlite:///{db_file}")
    init_db(eng)
    yield eng
    eng.dispose()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    session_factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def _override_settings() -> Settings:
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir), llm_mode="mock")

    api_app.dependency_overrides[get_db] = _override_db
    api_app.dependency_overrides[get_settings] = _override_settings
    try:
        transport = ASGITransport(app=api_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
    finally:
        api_app.dependency_overrides.clear()
        get_settings.cache_clear()


_SAMPLE_OPENAPI: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Contract Demo", "version": "2.1.0"},
    "paths": {
        "/items/{item_id}": {
            "get": {
                "summary": "Get item by id",
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Item"}
                            }
                        },
                    }
                },
            }
        },
        "/items-broken": {
            "get": {
                "summary": "Broken item schema check",
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Item"}
                            }
                        },
                    }
                },
            }
        },
    },
    "components": {
        "schemas": {
            "Item": {
                "type": "object",
                "required": ["id", "name"],
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string"},
                    "region": {"type": "string"},
                },
            }
        }
    },
}


async def test_bundle_v2_contracts_sync_and_v1_compat(
    client: httpx.AsyncClient,
    phase_d_server: str,
    tmp_path: Path,
) -> None:
    """T19: OpenAPI import syncs contracts.yaml, Bundle v2.0 roundtrips endpoints & supports v1."""
    proj = (await client.post("/api/v1/projects", json={"name": "BundleV2Proj"})).json()
    pid = proj["id"]

    imp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={
            "file": (
                "spec.json",
                json.dumps(_SAMPLE_OPENAPI).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert imp.status_code == 200
    eps = imp.json()["endpoints"]
    item_ep = next(ep for ep in eps if ep["path"] == "/items/{item_id}")

    # contracts.yaml synced atomically to project directory
    contracts_file = tmp_path / "cases" / f"project_{pid}" / "contracts.yaml"
    assert contracts_file.is_file()
    contracts_doc = yaml.safe_load(contracts_file.read_text(encoding="utf-8"))
    assert contracts_doc["version"] == "2.0"
    assert len(contracts_doc["contracts"]) == 2
    assert "$ref" not in json.dumps(contracts_doc)

    # Create env, case linked to endpoint with json_schema assertion, and suite
    await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "ci",
            "base_url": phase_d_server,
            "global_vars": {"region": "default-region"},
        },
    )
    case_resp = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "endpoint_id": item_ep["id"],
                "case_code": "TC_ITEM_SCHEMA",
                "module": "items",
                "name": "Get item validates contract schema",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/items/42",
                    "headers": {"X-Region": "{{region}}"},
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "json_schema", "target": "$", "expected": None},
                    {"type": "jsonpath_eq", "target": "$.region", "expected": "{{region}}"},
                ],
            },
        )
    ).json()
    await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "Contract Smoke", "case_ids": [case_resp["id"]]},
    )

    # Export Bundle v2.0
    bundle_resp = await client.get(f"/api/v1/projects/{pid}/export-bundle")
    assert bundle_resp.status_code == 200
    bundle_doc = yaml.safe_load(bundle_resp.text)
    assert bundle_doc["version"] == "2.0"
    assert len(bundle_doc["contracts"]) == 2
    assert bundle_doc["cases"][0]["contract_key"] == "GET /items/{item_id}"

    # Import Bundle v2.0 into new project -> endpoints recreated & linked
    imp_v2 = await client.post(
        "/api/v1/projects/import-bundle",
        files={"file": ("bundle_v2.yaml", bundle_resp.content, "text/yaml")},
    )
    assert imp_v2.status_code == 201
    v2_summary = imp_v2.json()
    assert v2_summary["contracts_imported"] == 2
    new_pid = v2_summary["project_id"]
    new_cases = (await client.get(f"/api/v1/projects/{new_pid}/cases")).json()
    assert new_cases[0]["endpoint_id"] is not None

    # Import legacy v1.0 bundle (no contracts key) -> backward compatible
    v1_bundle = {
        "version": "1.0",
        "project": {"name": "LegacyV1Proj"},
        "environments": [{"name": "local", "base_url": phase_d_server, "global_vars": {}}],
        "data_files": [],
        "cases": [
            {
                "case_code": "TC_V1",
                "module": "items",
                "name": "Legacy case",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/items/7"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            }
        ],
        "suites": [{"name": "V1Suite", "case_codes": ["TC_V1"]}],
    }
    imp_v1 = await client.post(
        "/api/v1/projects/import-bundle",
        files={
            "file": (
                "bundle_v1.yaml",
                yaml.safe_dump(v1_bundle).encode("utf-8"),
                "text/yaml",
            )
        },
    )
    assert imp_v1.status_code == 201
    assert imp_v1.json()["contracts_imported"] == 0

    # Zero-DB run-yaml ignores contracts.yaml and injects response schema for json_schema!
    project_dir = tmp_path / "cases" / f"project_{pid}"
    junit_yaml = tmp_path / "out_yaml.xml"
    rc_yaml = cli_main(
        [
            "run-yaml",
            "--project-dir",
            str(project_dir),
            "--suite",
            "Contract Smoke",
            "--env",
            "ci",
            "--var",
            "region=ci-override",
            "--junit-out",
            str(junit_yaml),
        ]
    )
    assert rc_yaml == EXIT_SUCCESS
    assert junit_yaml.is_file()

    # Zero-DB run-bundle executes directly from single YAML bundle with --var & json_schema!
    bundle_file = tmp_path / "portable_v2.yaml"
    bundle_file.write_bytes(bundle_resp.content)
    json_out = tmp_path / "bundle_result.json"
    rc_bundle = cli_main(
        [
            "run-bundle",
            "--bundle",
            str(bundle_file),
            "--suite",
            "Contract Smoke",
            "--env",
            "ci",
            "--var",
            "region=bundle-secret",
            "--json-out",
            str(json_out),
        ]
    )
    assert rc_bundle == EXIT_SUCCESS
    bundle_res = json.loads(json_out.read_text(encoding="utf-8"))
    assert bundle_res["passed"] == 1
    assert bundle_res["case_results"][0]["assertion_results"][1]["type"] == "json_schema"
    assert bundle_res["case_results"][0]["assertion_results"][1]["passed"] is True
    assert bundle_res["case_results"][0]["actual_response"]["json"]["region"] == "bundle-secret"


def test_cli_zero_db_schema_violation_timeout_exit_codes_and_junit_sanitization(
    phase_d_server: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T20: Verify json_schema failure (code 1), invalid --var (code 2), timeout (code 3), XML."""
    # 1. Bundle with broken response violates json_schema -> exit code 1
    broken_bundle = {
        "version": "2.0",
        "project": {"name": "BrokenSchemaProj"},
        "contracts": [
            {
                "key": "GET /items-broken",
                "method": "GET",
                "path": "/items-broken",
                "response_schema": {
                    "status_code": 200,
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "required": ["id", "name"],
                        "properties": {"id": {"type": "integer"}, "name": {"type": "string"}},
                    },
                },
            }
        ],
        "cases": [
            {
                "case_code": "TC_BROKEN",
                "name": "Detect schema mismatch zero-DB",
                "case_type": "positive",
                "contract_key": "GET /items-broken",
                "request": {"method": "GET", "path": "/items-broken"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "json_schema", "target": "$", "expected": None},
                ],
            }
        ],
    }
    broken_file = tmp_path / "broken.yaml"
    broken_file.write_text(yaml.safe_dump(broken_bundle), encoding="utf-8")
    rc_fail = cli_main(
        ["run-bundle", "--bundle", str(broken_file), "--base-url", phase_d_server]
    )
    assert rc_fail == EXIT_TEST_FAILED

    # 2. Invalid --var syntax -> exit code 2
    rc_bad_var = cli_main(
        [
            "run-bundle",
            "--bundle",
            str(broken_file),
            "--base-url",
            phase_d_server,
            "--var",
            "MISSING_EQUALS",
        ]
    )
    assert rc_bad_var == EXIT_CONFIG_ERROR

    # 3. Local --timeout exceeded -> exit code 3
    slow_bundle = {
        "version": "2.0",
        "project": {"name": "SlowProj"},
        "cases": [
            {
                "case_code": "TC_SLOW",
                "name": "Slow endpoint triggers timeout",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/slow"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            }
        ],
    }
    slow_file = tmp_path / "slow.yaml"
    slow_file.write_text(yaml.safe_dump(slow_bundle), encoding="utf-8")
    rc_timeout = cli_main(
        [
            "run-bundle",
            "--bundle",
            str(slow_file),
            "--base-url",
            phase_d_server,
            "--timeout",
            "0.4",
        ]
    )
    assert rc_timeout == EXIT_TIMEOUT_OR_CANCELLED

    # 4. Remote trigger returns exit code 3 on cancelled status
    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def post(self, url: str, **kwargs: Any) -> _FakeResp:
            return _FakeResp(202, {"run_id": 99})

        def get(self, url: str, **kwargs: Any) -> _FakeResp:
            return _FakeResp(
                200,
                {"status": "cancelled", "total": 2, "passed": 0, "failed": 0, "skipped": 2},
            )

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    rc_cancelled = cli_main(
        [
            "trigger",
            "--server",
            "http://fake-apipilot",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "2",
        ]
    )
    assert rc_cancelled == EXIT_TIMEOUT_OR_CANCELLED

    # 5. JUnit XML strips illegal XML 1.0 control chars and emits <skipped/> cleanly
    xml_out = export_run_junit_xml(
        {
            "run_id": 1,
            "suite_name": "Sanitize\x00Suite",
            "total": 2,
            "passed": 0,
            "failed": 1,
            "skipped": 1,
            "duration_ms": 50,
        },
        [
            {
                "case_name": "Bad\x07CharCase",
                "status": "failed",
                "duration_ms": 30,
                "error_msg": "Crash\x0bDetail",
            },
            {
                "case_name": "SkippedCase",
                "status": "skipped",
                "duration_ms": 0,
                "error_msg": "Skipped due to setup failure",
            },
        ],
    )
    root = ET.fromstring(xml_out)
    suite_el = root.find("testsuite")
    assert suite_el is not None
    assert suite_el.attrib["skipped"] == "1"
    assert root.find(".//skipped") is not None
