"""Unit and integration tests for Stage 2: URL import, diff sync, cURL, and Postman import."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse, Response
from helpers import start_uvicorn_server
from sqlalchemy import inspect, text

from api_pilot.core.db import create_db_engine, init_db
from api_pilot.specs import (
    CurlParseError,
    PostmanParseError,
    parse_curl_command,
    parse_postman_collection_bytes,
    parse_swagger_or_openapi_bytes,
)

_CAPTURED_SPEC_HEADERS: list[dict[str, str]] = []


def _build_spec_host_app() -> FastAPI:
    """Serve OpenAPI 3.0 v1/v2 and Swagger 2.0 docs on localhost for URL import/diff tests."""
    host = FastAPI(title="SpecHost")

    v1_doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Demo API", "version": "1.0.0"},
        "paths": {
            "/users": {
                "get": {
                    "summary": "List users",
                    "tags": ["users"],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/legacy": {
                "delete": {
                    "summary": "Legacy endpoint",
                    "tags": ["legacy"],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    v2_doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Demo API", "version": "2.0.0"},
        "paths": {
            "/users": {
                "get": {
                    "summary": "List users (v2)",
                    "tags": ["users"],
                    "parameters": [
                        {
                            "name": "page",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/orders": {
                "post": {
                    "summary": "Create order",
                    "tags": ["orders"],
                    "responses": {"201": {"description": "Created"}},
                }
            },
        },
    }

    swagger2_doc: dict[str, Any] = {
        "swagger": "2.0",
        "info": {"title": "Legacy Swagger", "version": "1.0"},
        "basePath": "/v2",
        "paths": {
            "/items": {
                "post": {
                    "summary": "Create swagger item",
                    "tags": ["items"],
                    "parameters": [
                        {
                            "name": "body",
                            "in": "body",
                            "required": True,
                            "schema": {"$ref": "#/definitions/ItemIn"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "schema": {"$ref": "#/definitions/ItemOut"},
                        }
                    },
                }
            }
        },
        "definitions": {
            "ItemIn": {
                "type": "object",
                "properties": {"title": {"type": "string"}},
            },
            "ItemOut": {
                "type": "object",
                "properties": {"id": {"type": "integer"}},
            },
        },
    }

    @host.get("/v1/openapi.json")
    def get_v1(x_doc_token: str | None = Header(default=None)) -> Response:
        if x_doc_token == "require-secret":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return JSONResponse(v1_doc)

    @host.get("/protected/openapi.json")
    def get_protected(
        x_doc_token: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
        x_custom_trace: str | None = Header(default=None),
    ) -> JSONResponse:
        _CAPTURED_SPEC_HEADERS.append(
            {
                "x-doc-token": x_doc_token or "",
                "authorization": authorization or "",
                "x-custom-trace": x_custom_trace or "",
            }
        )
        if x_doc_token != "allow-secret" or authorization != "Bearer doc-bearer-secret":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return JSONResponse(v1_doc)

    @host.get("/unavailable/openapi.json")
    def get_unavailable() -> JSONResponse:
        return JSONResponse({"detail": "upstream exploded"}, status_code=500)

    @host.get("/v2/openapi.json")
    def get_v2() -> JSONResponse:
        return JSONResponse(v2_doc)

    @host.get("/swagger2.json")
    def get_swagger2() -> JSONResponse:
        return JSONResponse(swagger2_doc)

    return host


@pytest.fixture(scope="module")
def spec_host_url() -> Iterator[str]:
    """Run local HTTP host serving OpenAPI/Swagger documents."""
    with start_uvicorn_server(_build_spec_host_app()) as base_url:
        yield base_url

def test_parse_curl_variants_unit() -> None:
    """Parse JSON, form-urlencoded, multipart, Basic Auth, multiline, and timeout cURL."""
    json_curl = """
    curl -X POST 'https://api.example.com/v1/orders?dry_run=true' \\
      -H 'Authorization: Bearer {{auth_token}}' \\
      -H 'Content-Type: application/json' \\
      -m 5.5 \\
      --data-raw '{"product_id": 1, "quantity": 2}'
    """
    parsed = parse_curl_command(json_curl)
    assert parsed.method == "POST"
    assert parsed.path == "/v1/orders"
    assert parsed.query == {"dry_run": "true"}
    assert parsed.headers["Authorization"] == "Bearer {{auth_token}}"
    assert parsed.json_body == {"product_id": 1, "quantity": 2}
    assert parsed.timeout_ms == 5500

    form_curl = "curl -u alice:secret -d 'username=alice&role=qa' https://example.com/login"
    parsed_form = parse_curl_command(form_curl)
    assert parsed_form.method == "POST"
    assert parsed_form.form_body == {"username": "alice", "role": "qa"}
    assert parsed_form.headers["Authorization"].startswith("Basic ")

    mp_curl = "curl -F 'note=hello' -F 'file=@/tmp/demo.txt' https://example.com/upload"
    parsed_mp = parse_curl_command(mp_curl)
    assert parsed_mp.method == "POST"
    assert parsed_mp.multipart_body is not None
    assert parsed_mp.multipart_body["note"] == "hello"
    assert parsed_mp.multipart_body["file"]["filename"] == "demo.txt"

    with pytest.raises(CurlParseError):
        parse_curl_command("wget https://example.com")


def test_parse_swagger2_and_postman_unit() -> None:
    """Verify Swagger 2.0 conversion and Postman v2.1 nested folder/param parsing."""
    swagger2 = {
        "swagger": "2.0",
        "basePath": "/api",
        "paths": {
            "/ping": {
                "get": {
                    "summary": "Ping",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    endpoints = parse_swagger_or_openapi_bytes(json.dumps(swagger2).encode("utf-8"))
    assert len(endpoints) == 1
    assert endpoints[0].path == "/api/ping"

    postman_doc = {
        "info": {"name": "Shop API"},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{auth_token}}"}]},
        "item": [
            {
                "name": "订单模块",
                "item": [
                    {
                        "name": "获取订单详情",
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": "{{base_url}}/orders/:order_id?verbose=1",
                                "path": ["orders", ":order_id"],
                                "query": [{"key": "verbose", "value": "1"}],
                            },
                        },
                    },
                    {
                        "name": "表单提交",
                        "request": {
                            "method": "POST",
                            "url": "{{base_url}}/form",
                            "body": {
                                "mode": "urlencoded",
                                "urlencoded": [{"key": "k1", "value": "v1"}],
                            },
                        },
                    },
                ],
            }
        ],
    }
    parsed_pm = parse_postman_collection_bytes(json.dumps(postman_doc).encode("utf-8"))
    assert parsed_pm.collection_name == "Shop API"
    assert len(parsed_pm.items) == 2
    assert parsed_pm.items[0].module == "订单模块"
    assert parsed_pm.items[0].path == "/orders/{order_id}"
    assert parsed_pm.items[0].headers["Authorization"] == "Bearer {{auth_token}}"
    assert parsed_pm.items[1].form_body == {"k1": "v1"}

    with pytest.raises(PostmanParseError):
        parse_postman_collection_bytes(b"{}")


def test_init_db_migrates_legacy_sqlite_api_endpoints_is_deprecated(tmp_path: Path) -> None:
    """init_db should backfill is_deprecated on legacy api_endpoints tables."""
    db_file = tmp_path / "legacy_endpoints.db"
    legacy_engine = create_db_engine(f"sqlite:///{db_file}")
    with legacy_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE projects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(200) NOT NULL,
                    description TEXT,
                    created_at DATETIME NOT NULL
                );
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE api_endpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id INTEGER NOT NULL,
                    method VARCHAR(16) NOT NULL,
                    path VARCHAR(500) NOT NULL,
                    summary VARCHAR(500),
                    tags JSON NOT NULL DEFAULT '[]',
                    request_schema JSON NOT NULL DEFAULT '{}',
                    response_schema JSON NOT NULL DEFAULT '{}',
                    created_at DATETIME NOT NULL
                );
                """
            )
        )
    init_db(legacy_engine)
    cols = {col["name"] for col in inspect(legacy_engine).get_columns("api_endpoints")}
    assert "is_deprecated" in cols
    legacy_engine.dispose()


@pytest.mark.asyncio
async def test_url_import_diff_sync_and_deprecated_lifecycle(
    client: httpx.AsyncClient,
    spec_host_url: str,
) -> None:
    """Verify URL import (OpenAPI 3.x & Swagger 2.0), diff preview, and deprecated sync."""
    proj_resp = await client.post("/api/v1/projects", json={"name": "Sync Project"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    # Bad URL or remote 401 returns 400
    bad_url = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": "ftp://invalid.local/spec.json"},
    )
    assert bad_url.status_code == 400

    # Import v1 via URL
    v1_imp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": f"{spec_host_url}/v1/openapi.json"},
    )
    assert v1_imp.status_code == 200
    assert v1_imp.json()["created"] == 2
    legacy_ep = next(ep for ep in v1_imp.json()["endpoints"] if ep["path"] == "/legacy")

    # Link a test case to /legacy to verify linked_case_count and ON DELETE SET NULL preservation
    tc_resp = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "endpoint_id": legacy_ep["id"],
            "name": "旧接口用例",
            "case_type": "positive",
            "request": {"method": "DELETE", "path": "/legacy"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )
    assert tc_resp.status_code == 201
    tc_id = tc_resp.json()["id"]

    # Diff against v2 URL
    diff_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/diff-url",
        json={"url": f"{spec_host_url}/v2/openapi.json"},
    )
    assert diff_resp.status_code == 200
    diff_body = diff_resp.json()
    assert diff_body["total_incoming"] == 2
    assert [(x["method"], x["path"]) for x in diff_body["added"]] == [("POST", "/orders")]
    assert len(diff_body["changed"]) == 1
    assert diff_body["changed"][0]["path"] == "/users"
    assert set(diff_body["changed"][0]["changed_fields"]) == {"summary", "request_schema"}
    assert len(diff_body["deprecated"]) == 1
    assert diff_body["deprecated"][0]["path"] == "/legacy"
    assert diff_body["deprecated"][0]["linked_case_count"] == 1

    # Sync with sync_deprecated=True (marks /legacy as is_deprecated=True without deleting)
    sync_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": f"{spec_host_url}/v2/openapi.json", "sync_deprecated": True},
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["deprecated"] == 1
    eps_after_sync = (await client.get(f"/api/v1/projects/{pid}/endpoints")).json()
    legacy_after = next(ep for ep in eps_after_sync if ep["path"] == "/legacy")
    assert legacy_after["is_deprecated"] is True

    # Import Swagger 2.0 URL with remove_deprecated=True
    sw2_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": f"{spec_host_url}/swagger2.json", "remove_deprecated": True},
    )
    assert sw2_resp.status_code == 200
    assert sw2_resp.json()["removed"] == 3  # /users, /legacy, /orders removed
    eps_sw2 = (await client.get(f"/api/v1/projects/{pid}/endpoints")).json()
    assert [(ep["method"], ep["path"]) for ep in eps_sw2] == [("POST", "/v2/items")]
    assert "ItemIn" not in json.dumps(eps_sw2[0]["request_schema"])
    assert "title" in eps_sw2[0]["request_schema"]["body"]["schema"]["properties"]

    # Existing test case survives endpoint deletion with endpoint_id=None
    tc_after = await client.get(f"/api/v1/cases/{tc_id}")
    assert tc_after.status_code == 200
    assert tc_after.json()["endpoint_id"] is None


@pytest.mark.asyncio
async def test_url_import_diff_remote_errors_sanitization_and_auth_header_passthrough(
    client: httpx.AsyncClient,
    spec_host_url: str,
) -> None:
    """Remote 401/500 map to 400 without leaking secrets; auth headers pass through."""
    _CAPTURED_SPEC_HEADERS.clear()
    proj_resp = await client.post("/api/v1/projects", json={"name": "Remote Auth Project"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    secret_headers = {
        "X-Doc-Token": "require-secret",
        "Authorization": "Bearer super-secret-doc-header",
    }
    secret_markers = ("require-secret", "super-secret-doc-header")

    # 1. 远端 401/500 -> 平台 400，detail 不得回显传入的自定义敏感头值
    remote_cases = [
        ("/v1/openapi.json", "HTTP 401"),
        ("/unavailable/openapi.json", "HTTP 500"),
    ]
    for route in ("import-url", "diff-url"):
        for path, status_marker in remote_cases:
            resp = await client.post(
                f"/api/v1/projects/{pid}/openapi/{route}",
                json={"url": f"{spec_host_url}{path}", "headers": secret_headers},
            )
            assert resp.status_code == 400
            detail = resp.json()["detail"]
            assert status_marker in detail
            for marker in secret_markers:
                assert marker not in detail

    # 2. 401 路径下 URL userinfo 凭据同样不得回显（若源码拒绝 userinfo 也须 400 且不泄露）
    host_port = spec_host_url.removeprefix("http://")
    userinfo_url = (
        f"http://doc_user_credential:doc_password_secret@{host_port}/v1/openapi.json"
    )
    for route in ("import-url", "diff-url"):
        resp_ui = await client.post(
            f"/api/v1/projects/{pid}/openapi/{route}",
            json={"url": userinfo_url, "headers": {"X-Doc-Token": "require-secret"}},
        )
        assert resp_ui.status_code == 400
        detail_ui = resp_ui.json()["detail"]
        assert "doc_user_credential" not in detail_ui
        assert "doc_password_secret" not in detail_ui

    # 3. 正确自定义鉴权头必须透传到受保护远端端点并成功返回 200
    valid_headers = {
        "X-Doc-Token": "allow-secret",
        "Authorization": "Bearer doc-bearer-secret",
        "X-Custom-Trace": "trace-abc-123",
    }
    expected_capture = {
        "x-doc-token": "allow-secret",
        "authorization": "Bearer doc-bearer-secret",
        "x-custom-trace": "trace-abc-123",
    }
    imp_ok = await client.post(
        f"/api/v1/projects/{pid}/openapi/import-url",
        json={"url": f"{spec_host_url}/protected/openapi.json", "headers": valid_headers},
    )
    assert imp_ok.status_code == 200
    assert imp_ok.json()["created"] == 2
    assert _CAPTURED_SPEC_HEADERS[-1] == expected_capture

    diff_ok = await client.post(
        f"/api/v1/projects/{pid}/openapi/diff-url",
        json={"url": f"{spec_host_url}/protected/openapi.json", "headers": valid_headers},
    )
    assert diff_ok.status_code == 200
    assert diff_ok.json()["total_incoming"] == 2
    assert _CAPTURED_SPEC_HEADERS[-1] == expected_capture
    assert len(_CAPTURED_SPEC_HEADERS) == 2


@pytest.mark.asyncio
async def test_curl_and_postman_import_endpoints(client: httpx.AsyncClient) -> None:
    """Verify POST /import/curl and POST /import/postman persist endpoints, cases, and suite."""
    proj_resp = await client.post("/api/v1/projects", json={"name": "Quick Import"})
    pid = proj_resp.json()["id"]

    curl_resp = await client.post(
        f"/api/v1/projects/{pid}/import/curl",
        json={
            "command": (
                "curl -X POST http://127.0.0.1:8000/orders "
                "-H 'Authorization: Bearer {{auth_token}}' "
                "-d '{\"product_id\": 2, \"quantity\": 1}'"
            ),
            "case_name": "快捷创建订单",
            "create_endpoint": True,
        },
    )
    assert curl_resp.status_code == 201
    curl_body = curl_resp.json()
    assert curl_body["endpoint"]["method"] == "POST"
    assert curl_body["endpoint"]["path"] == "/orders"
    assert curl_body["case"]["name"] == "快捷创建订单"
    assert curl_body["case"]["request"]["json_body"] == {"product_id": 2, "quantity": 1}

    postman_doc = {
        "info": {"name": "E-Commerce Smoke"},
        "item": [
            {
                "name": "Auth",
                "item": [
                    {
                        "name": "登录",
                        "request": {
                            "method": "POST",
                            "url": "{{base_url}}/auth/login",
                            "body": {
                                "mode": "raw",
                                "raw": json.dumps({"username": "u1", "password": "p1"}),
                            },
                        },
                    }
                ],
            },
            {
                "name": "查询商品",
                "request": {
                    "method": "GET",
                    "url": "{{base_url}}/products/:product_id",
                },
            },
        ],
    }
    pm_resp = await client.post(
        f"/api/v1/projects/{pid}/import/postman",
        files={
            "file": (
                "collection.json",
                json.dumps(postman_doc).encode("utf-8"),
                "application/json",
            )
        },
        params={"create_endpoints": True, "create_suite": True},
    )
    assert pm_resp.status_code == 201
    pm_body = pm_resp.json()
    assert pm_body["collection_name"] == "E-Commerce Smoke"
    assert pm_body["endpoints_created"] == 2
    assert pm_body["cases_created"] == 2
    assert pm_body["suite"]["name"] == "E-Commerce Smoke Suite"
    assert len(pm_body["suite"]["case_ids"]) == 2
