"""Tests for OpenAPI error_responses preservation, coverage planner, DDT matrix, and flow modes."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from api_pilot.engine.extractor import OMIT_SENTINEL, render_request_spec
from api_pilot.models import ApiEndpoint
from api_pilot.services.coverage_planner import (
    plan_endpoint_coverage,
    recommend_flow_order,
    synthesize_ddt_matrices,
)
from api_pilot.specs import parse_openapi_dict
from target_app.main import app as target_app


def uvicorn_config(port: int) -> Any:
    import uvicorn

    return uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")


def test_openapi_parser_preserves_error_responses_and_codes() -> None:
    """Verify non-2xx error responses and codes are preserved alongside 2xx responses."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Error Spec", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name", "count"],
                                    "properties": {
                                        "name": {"type": "string", "minLength": 3, "maxLength": 20},
                                        "count": {"type": "integer", "minimum": 1, "maximum": 100},
                                        "role": {"type": "string", "enum": ["admin", "user"]},
                                        "email": {"type": "string", "format": "email"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {"description": "Created"},
                        "400": {
                            "description": "Invalid input",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"detail": {"type": "string"}},
                                    }
                                }
                            },
                        },
                        "409": {"description": "Conflict duplicate"},
                        "422": {"description": "Validation Error"},
                    },
                }
            }
        },
    }

    parsed = parse_openapi_dict(spec)
    assert len(parsed) == 1
    ep_parsed = parsed[0]
    assert ep_parsed.response_schema["status_code"] == "201"
    assert list(ep_parsed.response_schema["responses"].keys()) == ["201"]
    assert ep_parsed.response_schema["error_codes"] == ["400", "409", "422"]
    assert "409" in ep_parsed.response_schema["error_responses"]
    assert (
        ep_parsed.response_schema["error_responses"]["409"]["description"]
        == "Conflict duplicate"
    )

    ep_model = ApiEndpoint(
        id=7,
        project_id=1,
        method=ep_parsed.method,
        path=ep_parsed.path,
        summary=ep_parsed.summary,
        tags=ep_parsed.tags,
        request_schema=ep_parsed.request_schema,
        response_schema=ep_parsed.response_schema,
    )
    points = plan_endpoint_coverage(ep_model)
    keys = {p.key for p in points}
    assert "param:missing:body.name" in keys
    assert "param:type:body.count" in keys
    assert "param:enum:body.role" in keys
    assert "param:format:body.email" in keys
    assert "boundary:below_min:body.count" in keys
    assert "boundary:above_max:body.count" in keys
    assert "boundary:string_len:body.name" in keys
    assert "error_code:409" in keys

    matrices = synthesize_ddt_matrices(ep_model, strategies=["negative", "boundary"])
    assert len(matrices) == 2
    neg_mat = next(m for m in matrices if m.case_spec.case_type == "negative")
    bnd_mat = next(m for m in matrices if m.case_spec.case_type == "boundary")
    assert any(r["probe_point"] == "param:missing:body.name" for r in neg_mat.rows)
    assert any(r["probe_point"] == "boundary:below_min:body.count" for r in bnd_mat.rows)

    # Verify OMIT_SENTINEL & nested placeholder rendering inside body_payload
    rendered = render_request_spec(
        {
            "method": "POST",
            "path": "{{req_path}}",
            "headers": {"X-Opt": "{{h_opt}}"},
            "query": {"kw": "{{q_kw}}"},
            "json_body": "{{body_payload}}",
        },
        context_vars={
            "req_path": "/items",
            "h_opt": OMIT_SENTINEL,
            "q_kw": OMIT_SENTINEL,
            "body_payload": {"name": "abc", "email": "{{$random_email}}"},
        },
    )
    assert rendered["headers"] == {}
    assert rendered["query"] == {}
    assert rendered["json_body"]["name"] == "abc"
    assert "@" in rendered["json_body"]["email"]


def test_recommend_flow_order_lifecycle() -> None:
    """Verify auto_order sorts register -> login -> create -> detail -> update -> delete."""
    eps = [
        ApiEndpoint(id=1, project_id=1, method="DELETE", path="/orders/{order_id}"),
        ApiEndpoint(id=2, project_id=1, method="GET", path="/orders/{order_id}"),
        ApiEndpoint(id=3, project_id=1, method="POST", path="/auth/login"),
        ApiEndpoint(id=4, project_id=1, method="POST", path="/orders"),
        ApiEndpoint(id=5, project_id=1, method="PUT", path="/orders/{order_id}"),
        ApiEndpoint(id=6, project_id=1, method="POST", path="/auth/register"),
    ]
    ordered = recommend_flow_order(eps)
    assert [(e.method, e.path) for e in ordered] == [
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("POST", "/orders"),
        ("GET", "/orders/{order_id}"),
        ("PUT", "/orders/{order_id}"),
        ("DELETE", "/orders/{order_id}"),
    ]


async def test_exhaustive_generation_coverage_api_and_idor_flow(
    client: httpx.AsyncClient,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """E2E test: exhaustive generation with DDT matrix, coverage API, and security_idor flow."""
    proj = (await client.post("/api/v1/projects", json={"name": "Coverage E2E"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()
    eid_env = env["id"]

    # Import target_app OpenAPI (FastAPI automatically declares 422 responses)
    spec_bytes = json.dumps(target_app.openapi()).encode("utf-8")
    imp = (
        await client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("openapi.json", spec_bytes, "application/json")},
        )
    ).json()
    eps = {(ep["method"], ep["path"]): ep for ep in imp["endpoints"]}

    # Initial coverage should be 0%
    cov_before = (await client.get(f"/api/v1/projects/{pid}/coverage")).json()
    assert cov_before["endpoint_count"] == 8
    assert cov_before["coverage_rate"] == 0.0

    # Compare standard vs exhaustive coverage on multi-field POST /auth/register
    register_ep = eps[("POST", "/auth/register")]
    std_preview = (
        await client.post(
            f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
            json={"coverage_level": "standard", "save": False},
        )
    ).json()
    exh_register = (
        await client.post(
            f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
            json={"coverage_level": "exhaustive", "use_ddt_matrix": True, "save": True},
        )
    ).json()
    assert (
        exh_register["coverage_summary"]["coverage_rate"]
        > std_preview["coverage_summary"]["coverage_rate"]
    )
    reg_suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={
                "name": "Register Exhaustive DDT Suite",
                "case_ids": [c["id"] for c in exh_register["cases"]],
            },
        )
    ).json()
    reg_run = (
        await client.post(
            f"/api/v1/suites/{reg_suite['id']}/run",
            json={"env_id": eid_env},
        )
    ).json()
    deadline_reg = time.monotonic() + 20.0
    reg_detail: dict[str, Any] = {}
    while time.monotonic() < deadline_reg:
        reg_detail = (await client.get(f"/api/v1/runs/{reg_run['run_id']}")).json()
        if reg_detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.15)
    assert reg_detail["status"] == "completed"
    assert reg_detail["total"] >= 10
    assert reg_detail["failed"] == 0

    # Preview exhaustive generation (save=False must not write files)
    create_order_ep = eps[("POST", "/orders")]
    preview_res = (
        await client.post(
            f"/api/v1/endpoints/{create_order_ep['id']}/generate-cases",
            json={"coverage_level": "exhaustive", "use_ddt_matrix": True, "save": False},
        )
    ).json()
    assert preview_res["saved"] is False
    assert preview_res["data_files_created"] == []
    assert preview_res["total"] >= 6
    assert preview_res["coverage_summary"]["coverage_rate"] > 60.0

    # Save exhaustive generation (writes DDT data/*.yaml files)
    save_res = (
        await client.post(
            f"/api/v1/endpoints/{create_order_ep['id']}/generate-cases",
            json={"coverage_level": "exhaustive", "use_ddt_matrix": True, "save": True},
        )
    ).json()
    assert save_res["saved"] is True
    assert len(save_res["data_files_created"]) == 2
    for rel in save_res["data_files_created"]:
        assert (tmp_path / "cases" / f"project_{pid}" / rel).is_file()

    ep_cov = (
        await client.get(f"/api/v1/endpoints/{create_order_ep['id']}/coverage-preview")
    ).json()
    assert ep_cov["coverage_rate"] >= 80.0

    # Generate multi-role IDOR security flow with scrambled endpoint order + auto_order=True
    flow_eps = [
        eps[("GET", "/orders/{order_id}")]["id"],
        eps[("POST", "/orders")]["id"],
        eps[("POST", "/auth/login")]["id"],
        eps[("POST", "/auth/register")]["id"],
    ]
    flow_res = (
        await client.post(
            f"/api/v1/projects/{pid}/generate-flow",
            json={
                "endpoint_ids": flow_eps,
                "flow_mode": "security_idor",
                "auto_order": True,
                "save": True,
                "create_suite": True,
                "suite_name": "IDOR Security Probe Suite",
            },
        )
    ).json()
    assert flow_res["suite_id"] is not None
    assert flow_res["ordered_endpoint_ids"] == [
        eps[("POST", "/auth/register")]["id"],
        eps[("POST", "/auth/login")]["id"],
        eps[("POST", "/orders")]["id"],
        eps[("GET", "/orders/{order_id}")]["id"],
    ]
    assert len(flow_res["cases"]) == 6

    # Run the IDOR flow against live target_app -> should catch horizontal IDOR bug on step 6
    run_res = (
        await client.post(
            f"/api/v1/suites/{flow_res['suite_id']}/run",
            json={"env_id": eid_env},
        )
    ).json()
    run_id = run_res["run_id"]

    deadline = time.monotonic() + 20.0
    detail: dict[str, Any] = {}
    while time.monotonic() < deadline:
        resp = await client.get(f"/api/v1/runs/{run_id}")
        detail = resp.json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.15)

    assert detail["status"] == "completed"
    assert detail["total"] == 6
    assert detail["passed"] == 5
    assert detail["failed"] == 1
    assert "IDOR-6" in detail["case_results"][-1]["case_name"]
    assert detail["case_results"][-1]["status"] == "failed"


def test_large_openapi_spec_exceeding_100k_nodes_and_per_operation_bomb_guard() -> None:
    """验证大型规范（>10万总节点）正常解析，同时单操作指数 $ref 炸弹仍被严格熔断。"""
    from api_pilot.specs.openapi_parser import OpenAPIParseError, OpenAPIParser

    shared_props = {f"field_{i}": {"type": "string"} for i in range(180)}
    large_doc = {
        "openapi": "3.1.0",
        "info": {"title": "Large API", "version": "1.0.0"},
        "paths": {
            f"/items/{idx}": {
                "post": {
                    "summary": f"Create item {idx}",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/BigItem"}
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/BigItem"}
                                }
                            },
                        }
                    },
                }
            }
            for idx in range(220)
        },
        "components": {
            "schemas": {
                "BigItem": {
                    "type": "object",
                    "properties": shared_props,
                }
            }
        },
    }
    parser = OpenAPIParser(large_doc)
    endpoints = parser.parse()
    assert len(endpoints) == 220
    assert parser._resolved_nodes > 100_000

    # 单个操作构造指数级 DAG 膨胀应触发 max_nodes_per_operation 防爆守卫
    bomb_schemas: dict[str, Any] = {"L0": {"type": "string"}}
    for lvl in range(1, 16):
        bomb_schemas[f"L{lvl}"] = {
            "type": "object",
            "properties": {
                "a": {"$ref": f"#/components/schemas/L{lvl - 1}"},
                "b": {"$ref": f"#/components/schemas/L{lvl - 1}"},
            },
        }
    bomb_doc = {
        "openapi": "3.1.0",
        "info": {"title": "Bomb", "version": "1.0.0"},
        "paths": {
            "/boom": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/L15"}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
        "components": {"schemas": bomb_schemas},
    }
    with pytest.raises(OpenAPIParseError, match="max nodes per operation"):
        OpenAPIParser(bomb_doc).parse()
