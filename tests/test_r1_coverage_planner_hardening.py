"""R1-WP11b 回归：DDT 命名防撞、SEC_DDT 托管头、严格正数边界与大长度防护。"""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.services.coverage.point_planner import _build_unique_string_for_length
from api_pilot.services.coverage_planner import (
    evaluate_endpoint_coverage,
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)


def _endpoint(
    ep_id: int,
    method: str,
    path: str,
    *,
    request_schema: dict[str, Any],
    response_schema: dict[str, Any],
    description: str | None = None,
) -> ApiEndpoint:
    return ApiEndpoint(
        id=ep_id,
        project_id=1,
        method=method,
        path=path,
        description=description,
        request_schema=request_schema,
        response_schema=response_schema,
    )


def test_p1_51_slug_collision_and_huge_min_length_guard() -> None:
    common = "/api/v1/organizations/shared-prefix-segment-for-long-path-collision"
    req: dict[str, Any] = {
        "query_params": {
            "filter": {"required": True, "schema": {"type": "string", "minLength": 1}}
        }
    }
    ep_a = _endpoint(
        101, "POST", f"{common}/alpha-orders",
        request_schema=req, response_schema={"status_code": "201"},
    )
    ep_b = _endpoint(
        102, "POST", f"{common}/beta-orders",
        request_schema=req, response_schema={"status_code": "201"},
    )
    ep_c = _endpoint(
        103, "POST", ep_a.path, request_schema=req,
        response_schema={"status_code": "201"},
    )
    names_a = {m.filename for m in synthesize_ddt_matrices(ep_a, strategies=["negative"])}
    names_b = {m.filename for m in synthesize_ddt_matrices(ep_b, strategies=["negative"])}
    names_c = {m.filename for m in synthesize_ddt_matrices(ep_c, strategies=["negative"])}
    assert names_a and names_b and names_c
    assert names_a.isdisjoint(names_b)
    assert names_a.isdisjoint(names_c)

    huge_ep = _endpoint(
        104, "POST", "/api/items",
        request_schema={
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["blob"],
                    "properties": {
                        "blob": {"type": "string", "minLength": 1_000_000_000}
                    },
                },
            }
        },
        response_schema={"status_code": "201"},
    )
    started = time.monotonic()
    matrices = synthesize_ddt_matrices(huge_ep, strategies=["boundary"])
    assert time.monotonic() - started < 5.0
    assert matrices
    for matrix in matrices:
        for row in matrix.rows:
            assert len(str(row.get("body_payload", ""))) < 100_000
    started = time.monotonic()
    built = _build_unique_string_for_length(1_000_000_000, field_name="blob")
    assert time.monotonic() - started < 5.0
    assert len(built) <= 65_536 + 32


def _sec_rows(ep: ApiEndpoint, managed: set[str]) -> list[dict[str, Any]]:
    extras = synthesize_protocol_and_non_functional_cases(
        ep,
        strategies=["security"],
        env_managed_auth_headers=managed,
    )
    sec_case = next(
        c for c in extras if c.case_type == "security" and "SEC_DDT" in c.case_code
    )
    return list(sec_case.parameters)


def test_p1_58_oauth2_oidc_and_cookie_sec_ddt_clears_managed_headers() -> None:
    managed = {"X-Custom-Token", "Authorization"}
    for sec_type in ("oauth2", "openIdConnect"):
        ep = _endpoint(
            201, "GET", f"/api/secure/{sec_type.lower()}",
            request_schema={"security": [{"type": sec_type, "scheme_name": "auth"}]},
            response_schema={"status_code": "200"},
        )
        rows = _sec_rows(ep, managed)
        missing = next(r for r in rows if r["row_name"] == "未携带认证凭据")
        assert missing["h_Authorization"] == ""
        assert missing["h_X_Custom_Token"] == ""
        tampered = next(r for r in rows if r["row_name"] == "篡改或无效Token")
        assert "invalid.tampered.token" in str(tampered["h_Authorization"])
        assert tampered["h_X_Custom_Token"] == "invalid_tampered_key"

    cookie_ep = _endpoint(
        202, "GET", "/api/session",
        request_schema={
            "security": [{"type": "apiKey", "in": "cookie", "name": "sid"}]
        },
        response_schema={"status_code": "200"},
    )
    cookie_rows = _sec_rows(cookie_ep, {"Cookie"})
    cookie_missing = next(r for r in cookie_rows if r["row_name"] == "未携带认证凭据")
    assert cookie_missing["h_Cookie"] == ""
    cookie_tampered = next(r for r in cookie_rows if r["row_name"] == "篡改或无效Token")
    assert "invalid" in str(cookie_tampered["h_Cookie"])


def _case_from_matrix(ep: ApiEndpoint, matrix: Any) -> TestCase:
    spec = matrix.case_spec
    return TestCase(
        project_id=1,
        endpoint_id=ep.id,
        case_code=spec.case_code,
        module=spec.module,
        name=spec.name,
        case_type=spec.case_type,
        priority=spec.priority,
        coverage_points=list(spec.coverage_points),
        request_data=spec.request.model_dump(mode="json"),
        assertions=[rule.model_dump(mode="json") for rule in spec.assertions],
        parameters=matrix.rows,
    )


def _status_codes(row: dict[str, Any]) -> list[int]:
    raw = row.get("expected_status")
    if isinstance(raw, list):
        return [int(code) for code in raw]
    return [int(raw)]


def test_p1_59_strict_positive_and_path_bounds_never_allow_2xx(
    db_session: Session,
) -> None:
    path_ep = _endpoint(
        301, "GET", "/orders/{id}",
        request_schema={
            "path_params": {
                "id": {"required": True, "schema": {"type": "integer", "minimum": 1}}
            }
        },
        response_schema={"status_code": "200", "error_codes": ["400", "422"]},
    )
    body_ep = _endpoint(
        302, "POST", "/orders",
        description="Create order; hours must be positive.",
        request_schema={
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["hours"],
                    "properties": {"hours": {"type": "number"}},
                },
            }
        },
        response_schema={"status_code": "201", "error_codes": ["422"]},
    )

    path_matrix = synthesize_ddt_matrices(path_ep, strategies=["boundary"])[0]
    path_bad = [
        r for r in path_matrix.rows
        if str(r.get("probe_point", "")) == "boundary:below_min:path.id"
    ]
    assert path_bad
    for row in path_bad:
        codes = _status_codes(row)
        assert 200 not in codes and 201 not in codes
        assert 404 in codes

    body_matrix = synthesize_ddt_matrices(body_ep, strategies=["boundary"])[0]
    body_bad = [
        r for r in body_matrix.rows
        if str(r.get("probe_point", "")) == "boundary:non_positive:body.hours"
    ]
    assert body_bad
    for row in body_bad:
        codes = _status_codes(row)
        assert 200 not in codes and 201 not in codes

    path_report = evaluate_endpoint_coverage(
        db_session, path_ep, cases=[_case_from_matrix(path_ep, path_matrix)],
        sibling_methods=["GET"],
    )
    path_points = {p.key: p for p in path_report.points}
    assert path_points["boundary:below_min:path.id"].status != "indeterminate"

    body_report = evaluate_endpoint_coverage(
        db_session, body_ep, cases=[_case_from_matrix(body_ep, body_matrix)],
        sibling_methods=["POST"],
    )
    body_points = {p.key: p for p in body_report.points}
    assert body_points["boundary:non_positive:body.hours"].status != "indeterminate"
