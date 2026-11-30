"""Tests for Phase B (T13~T15): deep Schema walker, constraints, Pairwise, DDT, 7-state coverage."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.db import create_db_engine, init_db
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.coverage_planner import (
    evaluate_endpoint_coverage,
    evaluate_project_coverage,
    plan_endpoint_coverage,
    synthesize_ddt_matrices,
)
from api_pilot.services.pairwise import generate_pairwise_combinations
from api_pilot.specs import parse_openapi_dict
from api_pilot.specs.schema_walker import walk_request_schema


@pytest.fixture
def db_session(tmp_path: Path) -> Iterator[Session]:
    db_file = tmp_path / "test_phase_b.db"
    engine: Engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    session = factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_deep_schema_walker_nested_arrays_combinators_and_cycles() -> None:
    """T13: recursively walk nested objects, object arrays, allOf/oneOf, and circular $ref."""
    doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Deep Spec", "version": "1.0.0"},
        "components": {
            "schemas": {
                "BaseMeta": {
                    "type": "object",
                    "required": ["trace_id"],
                    "properties": {"trace_id": {"type": "string", "minLength": 4}},
                },
                "TreeNode": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "child": {"$ref": "#/components/schemas/TreeNode"},
                    },
                },
            }
        },
        "paths": {
            "/complex": {
                "post": {
                    "parameters": [
                        {
                            "name": "X-Tenant",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "session_id",
                            "in": "cookie",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "allOf": [
                                        {"$ref": "#/components/schemas/BaseMeta"},
                                        {
                                            "type": "object",
                                            "required": ["shipping", "items", "bio"],
                                            "additionalProperties": False,
                                            "dependentRequired": {"card_no": ["cvv"]},
                                            "properties": {
                                                "shipping": {
                                                    "type": "object",
                                                    "required": ["zip_code"],
                                                    "properties": {
                                                        "zip_code": {
                                                            "type": "string",
                                                            "pattern": "^[0-9]{6}$",
                                                        }
                                                    },
                                                },
                                                "items": {
                                                    "type": "array",
                                                    "minItems": 1,
                                                    "maxItems": 3,
                                                    "uniqueItems": True,
                                                    "items": {
                                                        "type": "object",
                                                        "required": ["qty"],
                                                        "properties": {
                                                            "qty": {
                                                                "type": "integer",
                                                                "minimum": 2,
                                                                "maximum": 10,
                                                                "multipleOf": 2,
                                                            }
                                                        },
                                                    },
                                                },
                                                "bio": {"type": "string", "maxLength": 500},
                                                "huge_note": {
                                                    "type": "string",
                                                    "maxLength": 100000,
                                                },
                                                "card_no": {"type": "string"},
                                                "cvv": {"type": "string"},
                                                "tree": {"$ref": "#/components/schemas/TreeNode"},
                                                "payment": {
                                                    "oneOf": [
                                                        {
                                                            "type": "object",
                                                            "properties": {
                                                                "alipay_id": {"type": "string"}
                                                            },
                                                        },
                                                        {
                                                            "type": "object",
                                                            "properties": {
                                                                "wechat_id": {"type": "string"}
                                                            },
                                                        },
                                                    ]
                                                },
                                            },
                                        },
                                    ]
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "created"}},
                }
            }
        },
    }
    parsed = parse_openapi_dict(doc)[0]
    walk = walk_request_schema(parsed.request_schema)

    paths = {(f.location, f.path) for f in walk.fields}
    assert ("header", "X-Tenant") in paths
    assert ("cookie", "session_id") in paths
    assert ("body", "trace_id") in paths
    assert ("body", "shipping.zip_code") in paths
    assert ("body", "items[].qty") in paths
    assert ("body", "tree.label") in paths
    assert walk.truncated is True  # circular $ref safely caught
    assert any(oc.additional_properties_forbidden for oc in walk.object_constraints)
    assert any("card_no" in oc.dependent_required for oc in walk.object_constraints)
    assert len(walk.variants) == 2

    ep = ApiEndpoint(
        id=101,
        project_id=1,
        method="POST",
        path="/complex",
        request_schema=parsed.request_schema,
        response_schema=parsed.response_schema,
    )
    points = plan_endpoint_coverage(ep)
    by_key = {p.key: p for p in points}

    assert "param:missing:header.X-Tenant" in by_key
    assert "param:missing:cookie.session_id" in by_key
    assert "param:missing:body.shipping.zip_code" in by_key
    assert "param:format:body.shipping.zip_code" in by_key
    assert "param:multiple_of:body.items[].qty" in by_key
    assert "boundary:array_max:body.items" in by_key
    assert "param:unique_items:body.items" in by_key
    assert "param:dependent_required:body.card_no->cvv" in by_key
    assert "param:additional_props:body" in by_key
    assert "param:combinator_invalid:body" in by_key

    # Huge maxLength >= 65536 is explicitly flagged as indeterminate instead of faking valid data
    assert by_key["boundary:string_len:body.huge_note"].indeterminate_reason is not None

    matrices = synthesize_ddt_matrices(ep, strategies=["negative", "boundary"])
    neg = next(m for m in matrices if m.case_spec.case_type == "negative")
    bnd = next(m for m in matrices if m.case_spec.case_type == "boundary")

    # Verify maxLength=500 produces exact 501-char string (fixing old 256 hard truncation bug)
    bio_over = next(r for r in bnd.rows if r["row_name"] == "bio_超过最大长度")
    assert len(bio_over["body_payload"]["bio"]) == 501
    assert bio_over["expected_status"] == [400, 422]

    # Verify nested array item mutation & dependentRequired / additionalProperties rows
    assert any(r["probe_point"] == "param:missing:header.X-Tenant" for r in neg.rows)
    assert any(r["probe_point"] == "param:missing:cookie.session_id" for r in neg.rows)
    assert any(r["probe_point"] == "param:dependent_required:body.card_no->cvv" for r in neg.rows)
    assert any(r["probe_point"] == "param:additional_props:body" for r in neg.rows)
    assert any(r["probe_point"] == "boundary:array_max:body.items" for r in bnd.rows)


def test_pairwise_ipog_and_multipart_form_ddt_synthesis() -> None:
    """T14: IPOG covers all 2-way pairs compactly; multipart & form DDT matrices work."""
    factors = {
        "role": ["admin", "editor", "viewer"],
        "active": [True, False],
        "region": ["us", "eu", "ap"],
    }
    combos = generate_pairwise_combinations(factors, max_rows=32)
    assert 6 <= len(combos) <= 12  # far fewer than 3*2*3=18 full Cartesian
    # Verify every 2-way pair is covered
    for r in factors["role"]:
        for a in factors["active"]:
            assert any(c["role"] == r and c["active"] == a for c in combos)
    for r in factors["role"]:
        for reg in factors["region"]:
            assert any(c["role"] == r and c["region"] == reg for c in combos)

    # Multipart endpoint with file upload + enum/bool factors
    mp_ep = ApiEndpoint(
        id=202,
        project_id=1,
        method="POST",
        path="/files/upload",
        request_schema={
            "path_params": {},
            "query_params": {
                "public": {"required": False, "schema": {"type": "boolean"}},
                "tier": {"required": False, "schema": {"type": "string", "enum": ["free", "pro"]}},
            },
            "header_params": {},
            "body": {
                "required": True,
                "content_type": "multipart/form-data",
                "schema": {
                    "type": "object",
                    "required": ["avatar", "caption"],
                    "properties": {
                        "avatar": {"type": "string", "format": "binary"},
                        "caption": {"type": "string", "minLength": 2, "maxLength": 20},
                    },
                },
            },
        },
        response_schema={"status_code": "201", "responses": {"201": {"schema": {}}}},
    )
    matrices = synthesize_ddt_matrices(mp_ep, strategies=["positive", "negative", "boundary"])
    assert len(matrices) == 3  # negative + boundary + pairwise
    neg_mat = next(m for m in matrices if m.case_spec.case_type == "negative")
    bnd_mat = next(m for m in matrices if m.case_spec.case_type == "boundary")
    pw_mat = next(m for m in matrices if m.case_spec.case_type == "positive")

    assert neg_mat.case_spec.request.multipart_body is not None
    assert any(r["probe_point"] == "param:file_mime:body.avatar" for r in neg_mat.rows)
    assert any(r["probe_point"] == "param:file_empty:body.avatar" for r in bnd_mat.rows)
    assert len(pw_mat.rows) == 4  # 2x2 pairwise combinations


def test_seven_state_coverage_anti_inflation_and_traceability(db_session: Session) -> None:
    """T15: eliminate loose inflation, distinguish design vs verified_pass_rate and 7 states."""
    proj = Project(name="Coverage Trust Proj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:9", global_vars={})
    ep = ApiEndpoint(
        project_id=proj.id,
        method="POST",
        path="/widgets",
        request_schema={
            "path_params": {},
            "query_params": {},
            "header_params": {},
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["title", "count"],
                    "properties": {
                        "title": {"type": "string", "minLength": 3, "maxLength": 20},
                        "count": {"type": "integer", "minimum": 1},
                    },
                },
            },
        },
        response_schema={
            "status_code": "201",
            "responses": {"201": {"schema": {}}},
            "error_codes": ["400", "409", "422"],
            "error_responses": {
                "400": {"description": "Bad Request"},
                "409": {"description": "Conflict"},
                "422": {"description": "Unprocessable"},
            },
        },
    )
    deprecated_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/legacy",
        is_spec_deprecated=True,
        request_schema={},
        response_schema={"status_code": "200"},
    )
    db_session.add_all([env, ep, deprecated_ep])
    db_session.commit()
    db_session.refresh(ep)

    # Case 1: Broad legacy catch-all [400, 404, 409, 422] must NOT inflate error_code:409
    broad_case = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_W_BROAD",
        module="widgets",
        name="Broad error catch-all",
        case_type="negative",
        priority="P2",
        request_data={"method": "POST", "path": "/widgets", "json_body": {"title": "abc"}},
        assertions=[{"type": "status_code", "target": "", "expected": [400, 404, 409, 422]}],
    )
    # Case 2: Explicit positive case that executed and PASSED
    pos_case = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_W_POS",
        module="widgets",
        name="Create widget ok",
        case_type="positive",
        priority="P0",
        coverage_points=["positive:valid"],
        request_data={
            "method": "POST",
            "path": "/widgets",
            "json_body": {"title": "abc", "count": 2},
        },
        assertions=[{"type": "status_code", "target": "", "expected": 201}],
    )
    # Case 3: Explicit boundary case that executed and FAILED
    bnd_case = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_W_BND",
        module="widgets",
        name="Count below min",
        case_type="boundary",
        priority="P1",
        coverage_points=["boundary:below_min:body.count"],
        request_data={
            "method": "POST",
            "path": "/widgets",
            "json_body": {"title": "abc", "count": 0},
        },
        assertions=[{"type": "status_code", "target": "", "expected": [400, 422]}],
    )
    # Case 4: Overly permissive contract violation case accepting 201 -> must be indeterminate
    permissive_case = TestCase(
        project_id=proj.id,
        endpoint_id=ep.id,
        case_code="TC_W_PERM",
        module="widgets",
        name="Permissive missing title",
        case_type="negative",
        priority="P2",
        coverage_points=["param:missing:body.title"],
        request_data={"method": "POST", "path": "/widgets", "json_body": {"count": 1}},
        assertions=[{"type": "status_code", "target": "", "expected": [201, 400, 422]}],
    )
    db_session.add_all([broad_case, pos_case, bnd_case, permissive_case])
    db_session.commit()
    for c in (broad_case, pos_case, bnd_case, permissive_case):
        db_session.refresh(c)

    suite = TestSuite(project_id=proj.id, name="S1", case_ids=[pos_case.id, bnd_case.id])
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)

    run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=2, passed=1, failed=1)
    db_session.add(run)
    db_session.commit()
    db_session.refresh(run)

    db_session.add_all(
        [
            CaseResult(
                run_id=run.id,
                case_id=pos_case.id,
                case_name=pos_case.name,
                status="passed",
                coverage_points=["positive:valid"],
            ),
            CaseResult(
                run_id=run.id,
                case_id=bnd_case.id,
                case_name=bnd_case.name,
                status="failed",
                coverage_points=["boundary:below_min:body.count"],
            ),
        ]
    )
    db_session.commit()

    rep = evaluate_endpoint_coverage(db_session, ep)
    pts = {p.key: p for p in rep.points}

    # Anti-inflation: broad 4-code catch-all must NOT mark error_code:409 as covered
    assert pts["error_code:409"].covered is False
    assert pts["error_code:409"].status == "uncovered"

    # Traceable execution states
    assert pts["positive:valid"].status == "passed"
    assert pts["positive:valid"].executed is True
    assert pts["boundary:below_min:body.count"].status == "failed"
    assert pts["param:missing:body.title"].status == "indeterminate"
    assert pts["param:missing:body.count"].status == "generated"

    # Dual rates: coverage_rate == design_coverage_rate > verified_pass_rate
    assert rep.coverage_rate == rep.design_coverage_rate
    assert rep.design_coverage_rate > rep.verified_pass_rate > 0.0
    assert rep.advisory_points  # non-contract business advisories separated cleanly

    # Project coverage excludes is_spec_deprecated by default, includes when requested
    proj_cov_default = evaluate_project_coverage(db_session, proj.id)
    assert proj_cov_default.endpoint_count == 1
    proj_cov_all = evaluate_project_coverage(db_session, proj.id, include_spec_deprecated=True)
    assert proj_cov_all.endpoint_count == 2
