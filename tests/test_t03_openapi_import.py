"""Unit and integration tests for T03: OpenAPI 3.x parser and endpoint import APIs."""

import json
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.db import get_db
from api_pilot.main import app
from api_pilot.models import ApiEndpoint
from api_pilot.specs import (
    OpenAPIParseError,
    parse_openapi_bytes,
    parse_openapi_dict,
    parse_openapi_json,
    parse_openapi_yaml,
)
from target_app.main import app as target_app


@pytest.fixture
async def client(db_engine: Engine) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to the isolated test database."""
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

    app.dependency_overrides[get_db] = _override_get_db
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()


def test_parse_target_app_openapi_expands_all_refs() -> None:
    """Verify target_app OpenAPI 3.1 schema parses cleanly with all $refs expanded."""
    raw_spec = target_app.openapi()
    endpoints = parse_openapi_dict(raw_spec)

    by_key = {(ep.method, ep.path): ep for ep in endpoints}
    assert set(by_key.keys()) == {
        ("GET", "/health"),
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("GET", "/products"),
        ("GET", "/products/{product_id}"),
        ("POST", "/orders"),
        ("GET", "/orders"),
        ("GET", "/orders/{order_id}"),
    }

    for ep in endpoints:
        assert '"$ref"' not in json.dumps(ep.request_schema)
        assert '"$ref"' not in json.dumps(ep.response_schema)

    # Query parameters extraction
    list_products = by_key[("GET", "/products")]
    assert list_products.tags == ["products"]
    assert set(list_products.request_schema["query_params"].keys()) == {"keyword", "category"}
    assert list_products.request_schema["query_params"]["keyword"]["required"] is False
    assert (
        "items"
        in list_products.response_schema["schema"]["properties"]["data"]["properties"]
    )
    product_item_props = list_products.response_schema["schema"]["properties"]["data"][
        "properties"
    ]["items"]["items"]["properties"]
    assert {"id", "name", "price", "stock"}.issubset(product_item_props.keys())

    # Path parameter extraction
    get_product = by_key[("GET", "/products/{product_id}")]
    assert "product_id" in get_product.request_schema["path_params"]
    assert get_product.request_schema["path_params"]["product_id"]["required"] is True
    assert get_product.request_schema["path_params"]["product_id"]["schema"]["type"] == "integer"

    # RequestBody & 201 response extraction
    create_order = by_key[("POST", "/orders")]
    body = create_order.request_schema["body"]
    assert body["required"] is True
    assert body["content_type"] == "application/json"
    assert set(body["schema"]["required"]) == {"product_id", "quantity"}
    assert set(body["schema"]["properties"].keys()) == {"product_id", "quantity"}
    assert create_order.response_schema["status_code"] == "201"
    assert (
        "remaining_stock"
        in create_order.response_schema["schema"]["properties"]["data"]["properties"]
    )

    # Multi-level nested $ref in response: ApiResponse[TokenData] -> TokenData -> UserOut
    login = by_key[("POST", "/auth/login")]
    token_props = login.response_schema["schema"]["properties"]["data"]["properties"]
    assert "access_token" in token_props
    assert "email" in token_props["user"]["properties"]

    # Security requirements resolved against components.securitySchemes
    assert create_order.request_schema["security"] == [
        {"scheme_name": "HTTPBearer", "scopes": [], "type": "http", "scheme": "bearer"}
    ]
    assert "security" not in list_products.request_schema


def test_parse_security_root_fallback_and_operation_override() -> None:
    """Verify root-level security inheritance, $ref schemes, and security: [] opt-out."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Secured Spec", "version": "1.0.0"},
        "security": [{"BearerAuth": []}],
        "paths": {
            "/private": {
                "get": {"responses": {"200": {"description": "ok"}}},
            },
            "/public": {
                "get": {"security": [], "responses": {"200": {"description": "ok"}}},
            },
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            }
        },
    }
    by_path = {ep.path: ep for ep in parse_openapi_dict(spec)}
    assert by_path["/private"].request_schema["security"] == [
        {
            "scheme_name": "BearerAuth",
            "scopes": [],
            "type": "http",
            "scheme": "bearer",
            "bearer_format": "JWT",
        }
    ]
    assert "security" not in by_path["/public"].request_schema


def test_parse_nested_component_refs_parameter_merging_and_cycles() -> None:
    """Verify nested refs across parameters/bodies/responses, param merging, and cycle guards."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Nested Spec", "version": "1.0.0"},
        "paths": {
            "/tenants/{tenant_id}/nodes": {
                "parameters": [
                    {"$ref": "#/components/parameters/TenantPathParam"},
                    {
                        "name": "X-Trace-Id",
                        "in": "header",
                        "required": False,
                        "schema": {"type": "string"},
                    },
                ],
                "post": {
                    "summary": "Create tree node",
                    "tags": ["nodes"],
                    "parameters": [
                        {
                            "name": "X-Trace-Id",
                            "in": "header",
                            "required": True,
                            "description": "Operation-level override",
                            "schema": {"type": "string", "format": "uuid"},
                        },
                        {
                            "name": "dry_run",
                            "in": "query",
                            "required": False,
                            "schema": {"$ref": "#/components/schemas/BoolFlag"},
                        },
                    ],
                    "requestBody": {"$ref": "#/components/requestBodies/CreateNodeBody"},
                    "responses": {
                        "201": {"$ref": "#/components/responses/NodeCreatedResponse"},
                        "400": {"description": "Bad request"},
                    },
                },
            }
        },
        "components": {
            "parameters": {
                "TenantPathParam": {
                    "name": "tenant_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            },
            "requestBodies": {
                "CreateNodeBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/NodeCreateWrapper"}
                        }
                    },
                }
            },
            "responses": {
                "NodeCreatedResponse": {
                    "description": "Node created",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/TreeNode"}
                        }
                    },
                }
            },
            "schemas": {
                "BoolFlag": {"type": "boolean"},
                "Metadata": {
                    "type": "object",
                    "properties": {"source": {"type": "string"}},
                },
                "NodeCreateWrapper": {
                    "allOf": [
                        {"$ref": "#/components/schemas/TreeNode"},
                        {
                            "type": "object",
                            "properties": {
                                "primary_meta": {"$ref": "#/components/schemas/Metadata"},
                                "backup_meta": {"$ref": "#/components/schemas/Metadata"},
                            },
                        },
                    ]
                },
                "TreeNode": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "name": {"type": "string"},
                        "parent": {"$ref": "#/components/schemas/TreeNode"},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/TreeNode"},
                        },
                    },
                },
            },
        },
    }

    endpoints = parse_openapi_dict(spec)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.method == "POST"
    assert ep.path == "/tenants/{tenant_id}/nodes"
    assert ep.summary == "Create tree node"
    assert ep.tags == ["nodes"]

    # Path-level & operation-level parameters merged and overridden properly
    assert ep.request_schema["path_params"]["tenant_id"]["required"] is True
    assert ep.request_schema["query_params"]["dry_run"]["schema"] == {"type": "boolean"}
    header = ep.request_schema["header_params"]["X-Trace-Id"]
    assert header["required"] is True
    assert header["description"] == "Operation-level override"
    assert header["schema"]["format"] == "uuid"

    # Non-circular sibling reuse expanded completely without false cycle markers
    all_of = ep.request_schema["body"]["schema"]["allOf"]
    assert all_of[1]["properties"]["primary_meta"]["properties"]["source"] == {"type": "string"}
    assert all_of[1]["properties"]["backup_meta"]["properties"]["source"] == {"type": "string"}

    # Circular reference terminated cleanly without raw $ref
    tree_props = all_of[0]["properties"]
    assert tree_props["parent"]["x-circular-ref"] == "#/components/schemas/TreeNode"
    assert tree_props["children"]["items"]["x-circular-ref"] == "#/components/schemas/TreeNode"
    assert '"$ref"' not in json.dumps(ep.request_schema)
    assert '"$ref"' not in json.dumps(ep.response_schema)

    # 2xx response preferred over 400
    assert ep.response_schema["status_code"] == "201"
    assert list(ep.response_schema["responses"].keys()) == ["201"]


@pytest.mark.parametrize(
    ("payload", "expected_msg"),
    [
        ("", "empty"),
        ("{not valid json", "Invalid JSON"),
        ("[]", "JSON object"),
        ('{"swagger": "2.0", "paths": {}}', "OpenAPI 3.x"),
        ('{"openapi": "3.0.0"}', "paths"),
        ('{"openapi": "3.1.0", "paths": []}', "paths"),
        (
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "paths": {
                        "/broken": {
                            "get": {
                                "responses": {
                                    "200": {"$ref": "#/components/responses/MissingResp"}
                                }
                            }
                        }
                    },
                }
            ),
            r"Unresolved \$ref",
        ),
    ],
)
def test_parse_invalid_openapi_raises_parse_error(payload: str, expected_msg: str) -> None:
    """Verify malformed JSON, non-3.x specs, missing paths, and broken $refs raise errors."""
    with pytest.raises(OpenAPIParseError, match=expected_msg):
        parse_openapi_json(payload)


def test_parse_invalid_utf8_bytes_raises_parse_error() -> None:
    """Verify non-UTF-8 byte uploads fail cleanly with OpenAPIParseError."""
    with pytest.raises(OpenAPIParseError, match="UTF-8"):
        parse_openapi_bytes(b"\xff\xfe\x00\x01")


async def test_openapi_import_upsert_and_endpoint_queries(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Verify multipart OpenAPI import, idempotent upsert, filters, and 404/400 errors."""
    # Missing project returns 404 on import and list
    missing_import = await client.post(
        "/api/v1/projects/9999/openapi/import",
        files={"file": ("openapi.json", b"{}", "application/json")},
    )
    assert missing_import.status_code == 404
    assert (await client.get("/api/v1/projects/9999/endpoints")).status_code == 404

    # Create project
    proj_resp = await client.post(
        "/api/v1/projects",
        json={"name": "Target E-Commerce", "description": "T03 OpenAPI import test"},
    )
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    # Invalid OpenAPI upload returns 400
    bad_json_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("bad.json", b"{invalid", "application/json")},
    )
    assert bad_json_resp.status_code == 400
    assert "Invalid JSON" in bad_json_resp.json()["detail"]

    for bad_spec in ({"openapi": "1.0.0", "paths": {}}, {"swagger": "1.2", "paths": {}}):
        unsupported_resp = await client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={
                "file": (
                    "unsupported.json",
                    json.dumps(bad_spec).encode("utf-8"),
                    "application/json",
                )
            },
        )
        assert unsupported_resp.status_code == 400

    # Single-file Swagger 2.0 JSON upload converts automatically without requiring ZIP
    swagger_v2_proj_resp = await client.post(
        "/api/v1/projects",
        json={"name": "Swagger2 Single Upload", "description": "Swagger 2.0 import parity"},
    )
    assert swagger_v2_proj_resp.status_code == 201
    swagger_v2_pid = swagger_v2_proj_resp.json()["id"]
    swagger_v2_spec = {
        "swagger": "2.0",
        "info": {"title": "Legacy Service", "version": "2.0"},
        "paths": {
            "/ping": {
                "get": {
                    "summary": "Ping service",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    swagger_v2_resp = await client.post(
        f"/api/v1/projects/{swagger_v2_pid}/openapi/import",
        files={
            "file": (
                "swagger.json",
                json.dumps(swagger_v2_spec).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert swagger_v2_resp.status_code == 200
    assert swagger_v2_resp.json()["total"] == 1
    assert swagger_v2_resp.json()["created"] == 1
    assert swagger_v2_resp.json()["endpoints"][0]["path"] == "/ping"

    # Import target_app OpenAPI spec
    spec = target_app.openapi()
    spec_bytes = json.dumps(spec).encode("utf-8")
    import_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    assert import_resp.status_code == 200
    body = import_resp.json()
    assert body["project_id"] == pid
    assert body["total"] == 8
    assert body["created"] == 8
    assert body["updated"] == 0
    assert len(body["endpoints"]) == 8

    # Mutate spec fields and re-import to verify idempotent upsert (no duplicate rows)
    updated_spec = json.loads(json.dumps(spec))
    updated_spec["paths"]["/orders"]["post"]["summary"] = "Create order (v2 updated)"
    updated_spec["paths"]["/orders"]["post"]["tags"] = ["orders", "checkout"]
    updated_spec["paths"]["/orders"]["post"]["parameters"] = [
        {
            "name": "Idempotency-Key",
            "in": "header",
            "required": False,
            "schema": {"type": "string"},
        }
    ]
    reimport_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={
            "file": (
                "openapi.json",
                json.dumps(updated_spec).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert reimport_resp.status_code == 200
    reimport_body = reimport_resp.json()
    assert reimport_body["total"] == 8
    assert reimport_body["created"] == 0
    assert reimport_body["updated"] == 8

    # Verify DB row count did not double
    db_count = db_session.scalar(
        select(func.count(ApiEndpoint.id)).where(ApiEndpoint.project_id == pid)
    )
    assert db_count == 8

    # Verify GET /endpoints filters
    all_eps = await client.get(f"/api/v1/projects/{pid}/endpoints")
    assert all_eps.status_code == 200
    assert len(all_eps.json()) == 8

    post_eps = await client.get(f"/api/v1/projects/{pid}/endpoints", params={"method": "post"})
    assert post_eps.status_code == 200
    assert len(post_eps.json()) == 3
    assert all(ep["method"] == "POST" for ep in post_eps.json())

    checkout_eps = await client.get(
        f"/api/v1/projects/{pid}/endpoints",
        params={"tag": "checkout"},
    )
    assert checkout_eps.status_code == 200
    assert len(checkout_eps.json()) == 1
    created_order_ep = checkout_eps.json()[0]
    assert created_order_ep["path"] == "/orders"
    assert created_order_ep["summary"] == "Create order (v2 updated)"
    assert "Idempotency-Key" in created_order_ep["request_schema"]["header_params"]

    keyword_eps = await client.get(
        f"/api/v1/projects/{pid}/endpoints",
        params={"keyword": "ORDER"},
    )
    assert keyword_eps.status_code == 200
    assert {(ep["method"], ep["path"]) for ep in keyword_eps.json()} == {
        ("POST", "/orders"),
        ("GET", "/orders"),
        ("GET", "/orders/{order_id}"),
    }

    combined_eps = await client.get(
        f"/api/v1/projects/{pid}/endpoints",
        params={"method": "get", "tag": "orders", "keyword": "details"},
    )
    assert combined_eps.status_code == 200
    assert [(ep["method"], ep["path"]) for ep in combined_eps.json()] == [
        ("GET", "/orders/{order_id}")
    ]


async def test_openapi_yaml_parsing_and_import_endpoint(client: httpx.AsyncClient) -> None:
    """Verify YAML OpenAPI 3.x specs (with int status keys & date examples) import cleanly."""
    yaml_spec = """
openapi: "3.0.3"
info:
  title: YAML Demo API
  version: "1.0.0"
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
  schemas:
    ItemOut:
      type: object
      properties:
        id:
          type: integer
        release_date:
          type: string
          example: 2026-01-15
paths:
  /items/{item_id}:
    get:
      summary: Get YAML item
      tags: [items]
      security:
        - BearerAuth: []
      parameters:
        - name: item_id
          in: path
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Item found
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/ItemOut"
"""
    parsed = parse_openapi_yaml(yaml_spec)
    assert len(parsed) == 1
    assert parsed[0].response_schema["status_code"] == "200"
    assert (
        parsed[0].response_schema["schema"]["properties"]["release_date"]["example"]
        == "2026-01-15"
    )
    assert parsed[0].request_schema["security"][0]["scheme"] == "bearer"

    with pytest.raises(OpenAPIParseError, match="Invalid YAML"):
        parse_openapi_bytes(b"openapi: [unclosed")

    proj_resp = await client.post("/api/v1/projects", json={"name": "YAML Project"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    bad_yaml_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("broken.yaml", b"openapi: [unclosed", "application/yaml")},
    )
    assert bad_yaml_resp.status_code == 400

    import_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.yaml", yaml_spec.encode("utf-8"), "application/yaml")},
    )
    assert import_resp.status_code == 200
    body = import_resp.json()
    assert body["total"] == 1
    assert body["created"] == 1
    assert body["endpoints"][0]["path"] == "/items/{item_id}"
    assert body["endpoints"][0]["response_schema"]["status_code"] == "200"
