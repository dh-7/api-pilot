"""Service layer for importing OpenAPI specs and querying endpoint assets."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint
from api_pilot.specs.openapi_parser import ParsedEndpoint, parse_openapi_bytes


@dataclass(slots=True)
class EndpointUpsertSummary:
    """Result returned after idempotently upserting parsed OpenAPI endpoints."""

    created: int
    updated: int
    endpoints: list[ApiEndpoint]


def import_openapi_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
) -> EndpointUpsertSummary:
    """Parse an OpenAPI 3.x payload and idempotently upsert endpoints for a project."""
    parsed_endpoints = parse_openapi_bytes(raw_bytes)
    return upsert_parsed_endpoints(db, project_id, parsed_endpoints)


def upsert_parsed_endpoints(
    db: Session,
    project_id: int,
    parsed_endpoints: list[ParsedEndpoint],
) -> EndpointUpsertSummary:
    """Idempotently upsert endpoints keyed by (project_id, method, path)."""
    existing_rows = list(
        db.scalars(select(ApiEndpoint).where(ApiEndpoint.project_id == project_id)).all()
    )
    existing_by_key: dict[tuple[str, str], ApiEndpoint] = {
        (row.method, row.path): row for row in existing_rows
    }

    created = 0
    updated = 0
    processed_by_key: dict[tuple[str, str], ApiEndpoint] = {}

    for item in parsed_endpoints:
        key = (item.method.upper(), item.path)
        existing = existing_by_key.get(key)
        if existing is not None:
            existing.summary = item.summary
            existing.tags = item.tags
            existing.request_schema = item.request_schema
            existing.response_schema = item.response_schema
            if key not in processed_by_key:
                updated += 1
            processed_by_key[key] = existing
        else:
            endpoint = ApiEndpoint(
                project_id=project_id,
                method=key[0],
                path=key[1],
                summary=item.summary,
                tags=item.tags,
                request_schema=item.request_schema,
                response_schema=item.response_schema,
            )
            db.add(endpoint)
            existing_by_key[key] = endpoint
            processed_by_key[key] = endpoint
            created += 1

    db.commit()
    result_endpoints = list(processed_by_key.values())
    for endpoint in result_endpoints:
        db.refresh(endpoint)

    return EndpointUpsertSummary(
        created=created,
        updated=updated,
        endpoints=result_endpoints,
    )


def list_project_endpoints(
    db: Session,
    project_id: int,
    *,
    method: str | None = None,
    tag: str | None = None,
    keyword: str | None = None,
) -> list[ApiEndpoint]:
    """List endpoints belonging to a project with optional method, tag, and keyword filters."""
    stmt = (
        select(ApiEndpoint)
        .where(ApiEndpoint.project_id == project_id)
        .order_by(ApiEndpoint.id)
    )
    if method is not None and method.strip():
        stmt = stmt.where(ApiEndpoint.method == method.strip().upper())

    endpoints = list(db.scalars(stmt).all())

    if tag is not None and tag.strip():
        target_tag = tag.strip()
        endpoints = [ep for ep in endpoints if target_tag in (ep.tags or [])]

    if keyword is not None and keyword.strip():
        kw = keyword.strip().lower()
        endpoints = [
            ep
            for ep in endpoints
            if kw in ep.path.lower() or (ep.summary is not None and kw in ep.summary.lower())
        ]

    return endpoints
