"""Service layer for importing cURL commands and Postman Collections into ApiPilot."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, TestCase, TestSuite
from api_pilot.schemas.test_case import (
    AssertionRule,
    RequestSpec,
    TestCaseSpec,
    infer_module_from_path,
)
from api_pilot.services.case_risk import assess_cases_risk_with_db
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    save_case_yaml,
    save_cases_yaml_batch,
)
from api_pilot.services.openapi_service import upsert_parsed_endpoints
from api_pilot.services.portable_yaml import sync_project_suites_yaml
from api_pilot.specs.curl_parser import ParsedCurlRequest, parse_curl_command
from api_pilot.specs.har_parser import ParsedHarEntry, parse_har_bytes
from api_pilot.specs.openapi_parser import ParsedEndpoint
from api_pilot.specs.postman_parser import ParsedPostmanItem, parse_postman_collection_bytes
from api_pilot.specs.schema_utils import compute_contract_hash


@dataclass(slots=True)
class CurlImportResult:
    """Persisted endpoint (optional) and test case generated from a cURL command."""

    endpoint: ApiEndpoint | None
    case: TestCase


@dataclass(slots=True)
class PostmanImportResult:
    """Persisted endpoints, test cases, and optional suite imported from Postman."""

    collection_name: str
    endpoints_created: int
    endpoints_updated: int
    cases: list[TestCase]
    suite: TestSuite | None


@dataclass(slots=True)
class HarImportResult:
    """HAR 1.2 导入生成的端点、用例与可选套件摘要。"""

    archive_title: str
    endpoints_created: int
    endpoints_updated: int
    cases: list[TestCase]
    suite: TestSuite | None


def _build_request_schema_from_spec(
    req: RequestSpec,
) -> dict[str, Any]:
    """Synthesize a lightweight OpenAPI-like request_schema from a concrete RequestSpec."""
    query_params = {
        k: {"required": False, "schema": {"type": "string"}} for k in req.query
    }
    header_params = {
        k: {"required": False, "schema": {"type": "string"}}
        for k in req.headers
        if k.lower() != "content-type"
    }
    body: dict[str, Any] = {}
    if req.json_body is not None:
        body = {
            "required": True,
            "content_type": "application/json",
            "schema": {"type": "object"} if isinstance(req.json_body, dict) else {},
        }
    elif req.form_body is not None:
        body = {
            "required": True,
            "content_type": "application/x-www-form-urlencoded",
            "schema": {
                "type": "object",
                "properties": {k: {"type": "string"} for k in req.form_body},
            },
        }
    elif req.multipart_body is not None:
        body = {
            "required": True,
            "content_type": "multipart/form-data",
            "schema": {
                "type": "object",
                "properties": {
                    k: (
                        {"type": "string", "format": "binary"}
                        if isinstance(v, dict) and "filename" in v
                        else {"type": "string"}
                    )
                    for k, v in req.multipart_body.items()
                },
            },
        }
    elif req.raw_body:
        raw_content_type = next(
            (
                str(value).strip()
                for key, value in req.headers.items()
                if str(key).lower() == "content-type" and str(value).strip()
            ),
            "text/plain",
        )
        body = {
            "required": True,
            "content_type": raw_content_type,
            "schema": {"type": "string"},
        }
    return {
        "path_params": {},
        "query_params": query_params,
        "header_params": header_params,
        "body": body,
    }


def _to_parsed_endpoint(
    method: str,
    path: str,
    *,
    summary: str | None,
    description: str | None = None,
    tags: list[str],
    req: RequestSpec,
    response_schema: dict[str, Any] | None = None,
) -> ParsedEndpoint:
    req_schema = _build_request_schema_from_spec(req)
    resp_schema = dict(response_schema or {})
    return ParsedEndpoint(
        method=method.upper(),
        path=path,
        summary=summary,
        description=description,
        tags=tags,
        request_schema=req_schema,
        response_schema=resp_schema,
        contract_hash=compute_contract_hash(req_schema, resp_schema),
    )


def import_curl_to_project(
    db: Session,
    project_id: int,
    command: str,
    *,
    case_name: str | None = None,
    module: str | None = None,
    create_endpoint: bool = True,
    cases_dir: Path | None = None,
) -> CurlImportResult:
    """Parse a cURL snippet into a standardized TestCase (and optional ApiEndpoint)."""
    parsed: ParsedCurlRequest = parse_curl_command(command)
    req_spec = parsed.to_request_spec()
    resolved_module = (module or "").strip() or infer_module_from_path(req_spec.path)
    resolved_name = (case_name or "").strip() or f"cURL 导入 - {req_spec.method} {req_spec.path}"

    endpoint: ApiEndpoint | None = None
    if create_endpoint:
        summary = upsert_parsed_endpoints(
            db,
            project_id,
            [
                _to_parsed_endpoint(
                    req_spec.method,
                    req_spec.path,
                    summary=resolved_name,
                    tags=[resolved_module],
                    req=req_spec,
                )
            ],
            cases_dir=cases_dir,
        )
        endpoint = summary.endpoints[0] if summary.endpoints else None

    spec = TestCaseSpec(
        module=resolved_module,
        name=resolved_name[:255],
        case_type="positive",
        priority="P1",
        preconditions=(
            [f"目标环境 base_url 可达（来源主机: {parsed.origin}）"]
            if parsed.origin
            else ["目标服务可达且测试环境已配置"]
        ),
        request=req_spec,
        assertions=[AssertionRule(type="status_code", target="", expected=200)],
    )

    test_case = TestCase(
        project_id=project_id,
        endpoint_id=endpoint.id if endpoint is not None else None,
    )
    apply_spec_to_case(test_case, spec, is_ai_generated=False)
    risk = assess_cases_risk_with_db(db, [test_case]).get(id(test_case))
    if risk is not None and risk.risk_level == "high":
        test_case.review_status = "draft"
    db.add(test_case)
    save_case_yaml(db, test_case, cases_dir=cases_dir)
    return CurlImportResult(endpoint=endpoint, case=test_case)


def import_postman_to_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    create_endpoints: bool = True,
    create_suite: bool = True,
    suite_name: str | None = None,
    cases_dir: Path | None = None,
) -> PostmanImportResult:
    """Import a Postman Collection v2.0/v2.1 JSON into endpoints, cases, and optional suite."""
    collection = parse_postman_collection_bytes(raw_bytes)
    endpoint_map: dict[tuple[str, str], ApiEndpoint] = {}
    endpoints_created = 0
    endpoints_updated = 0

    if create_endpoints:
        unique_endpoints: dict[tuple[str, str], ParsedEndpoint] = {}
        for item in collection.items:
            key = (item.method.upper(), item.path)
            if key not in unique_endpoints:
                req_spec = item.to_request_spec()
                unique_endpoints[key] = _to_parsed_endpoint(
                    item.method,
                    item.path,
                    summary=item.name,
                    description=item.description,
                    tags=[item.module],
                    req=req_spec,
                )
        upsert_res = upsert_parsed_endpoints(
            db,
            project_id,
            list(unique_endpoints.values()),
            cases_dir=cases_dir,
        )
        endpoints_created = upsert_res.created
        endpoints_updated = upsert_res.updated
        endpoint_map = {(ep.method.upper(), ep.path): ep for ep in upsert_res.endpoints}

    created_cases: list[TestCase] = []
    for idx, item in enumerate(collection.items, start=1):
        req_spec = item.to_request_spec()
        ep: ApiEndpoint | None = endpoint_map.get((item.method.upper(), item.path))
        spec = TestCaseSpec(
            case_code=f"TC_PM_{idx:03d}",
            module=item.module,
            name=item.name,
            case_type="positive",
            priority="P1",
            preconditions=[f"导入自 Postman Collection: {collection.collection_name}"],
            request=req_spec,
            assertions=[AssertionRule(type="status_code", target="", expected=200)],
        )
        tc = TestCase(
            project_id=project_id,
            endpoint_id=ep.id if ep is not None else None,
        )
        apply_spec_to_case(tc, spec, is_ai_generated=False)
        created_cases.append(tc)

    if created_cases:
        risk_map = assess_cases_risk_with_db(db, created_cases)
        for tc in created_cases:
            risk = risk_map.get(id(tc))
            if risk is not None and risk.risk_level == "high":
                tc.review_status = "draft"

    save_cases_yaml_batch(db, created_cases, cases_dir=cases_dir)

    suite: TestSuite | None = None
    if create_suite and created_cases:
        resolved_suite_name = (suite_name or "").strip() or f"{collection.collection_name} Suite"
        suite = TestSuite(
            project_id=project_id,
            name=resolved_suite_name[:200],
            case_ids=[tc.id for tc in created_cases],
        )
        db.add(suite)
        db.commit()
        db.refresh(suite)
        sync_project_suites_yaml(db, project_id, cases_dir=cases_dir)

    return PostmanImportResult(
        collection_name=collection.collection_name,
        endpoints_created=endpoints_created,
        endpoints_updated=endpoints_updated,
        cases=created_cases,
        suite=suite,
    )


def import_har_to_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    host_filter: str | None = None,
    path_prefix: str | None = None,
    create_endpoints: bool = True,
    create_suite: bool = True,
    suite_name: str | None = None,
    max_entries: int = 200,
    cases_dir: Path | None = None,
) -> HarImportResult:
    """导入 HAR 1.2 浏览器录制流量为标准化接口资产、测试用例与可选回归套件。"""
    archive = parse_har_bytes(
        raw_bytes,
        host_filter=host_filter,
        path_prefix=path_prefix,
        max_entries=max_entries,
    )
    endpoint_map: dict[tuple[str, str], ApiEndpoint] = {}
    endpoints_created = 0
    endpoints_updated = 0

    if create_endpoints:
        unique_endpoints: dict[tuple[str, str], ParsedEndpoint] = {}
        for entry in archive.entries:
            key = (entry.method.upper(), entry.path)
            if key not in unique_endpoints:
                req_spec = entry.to_request_spec()
                unique_endpoints[key] = _to_parsed_endpoint(
                    entry.method,
                    entry.path,
                    summary=entry.name,
                    tags=[entry.module],
                    req=req_spec,
                    response_schema=entry.response_schema,
                )
        upsert_res = upsert_parsed_endpoints(
            db,
            project_id,
            list(unique_endpoints.values()),
            preserve_existing_metadata=True,
            cases_dir=cases_dir,
        )
        endpoints_created = upsert_res.created
        endpoints_updated = upsert_res.updated
        endpoint_map = {(ep.method.upper(), ep.path): ep for ep in upsert_res.endpoints}

    created_cases: list[TestCase] = []
    for idx, entry in enumerate(archive.entries, start=1):
        req_spec = entry.to_request_spec()
        ep: ApiEndpoint | None = endpoint_map.get((entry.method.upper(), entry.path))
        spec = TestCaseSpec(
            case_code=f"TC_HAR_{idx:03d}",
            module=entry.module,
            name=entry.name,
            case_type="positive",
            priority="P1",
            preconditions=[f"导入自 HAR 流量录制: {archive.archive_title}"],
            request=req_spec,
            assertions=list(entry.assertions),
        )
        tc = TestCase(
            project_id=project_id,
            endpoint_id=ep.id if ep is not None else None,
        )
        apply_spec_to_case(tc, spec, is_ai_generated=False)
        created_cases.append(tc)

    if created_cases:
        risk_map = assess_cases_risk_with_db(db, created_cases)
        for tc in created_cases:
            risk = risk_map.get(id(tc))
            if risk is not None and risk.risk_level == "high":
                tc.review_status = "draft"

    save_cases_yaml_batch(db, created_cases, cases_dir=cases_dir)

    suite: TestSuite | None = None
    if create_suite and created_cases:
        resolved_suite_name = (suite_name or "").strip() or f"{archive.archive_title} Suite"
        suite = TestSuite(
            project_id=project_id,
            name=resolved_suite_name[:200],
            case_ids=[tc.id for tc in created_cases],
        )
        db.add(suite)
        db.commit()
        db.refresh(suite)
        sync_project_suites_yaml(db, project_id, cases_dir=cases_dir)

    return HarImportResult(
        archive_title=archive.archive_title,
        endpoints_created=endpoints_created,
        endpoints_updated=endpoints_updated,
        cases=created_cases,
        suite=suite,
    )


__all__ = [
    "CurlImportResult",
    "HarImportResult",
    "ParsedHarEntry",
    "ParsedPostmanItem",
    "PostmanImportResult",
    "import_curl_to_project",
    "import_har_to_project",
    "import_postman_to_project",
]
