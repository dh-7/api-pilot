"""Service layer for importing OpenAPI/Swagger specs, diff sync, and querying endpoint assets."""

from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.endpoint import EndpointDiffItem, OpenAPIDiffResult
from api_pilot.specs.openapi_parser import (
    ParsedEndpoint,
    parse_openapi_bytes,
    parse_swagger_or_openapi_bytes,
)


class OpenAPIUrlFetchError(RuntimeError):
    """Raised when fetching an OpenAPI/Swagger document from a remote URL fails."""


@dataclass(slots=True)
class EndpointUpsertSummary:
    """Result returned after idempotently upserting parsed OpenAPI endpoints."""

    created: int
    updated: int
    endpoints: list[ApiEndpoint]
    deprecated: int = 0
    removed: int = 0


async def fetch_openapi_from_url(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
) -> bytes:
    """Fetch a remote OpenAPI/Swagger JSON or YAML document over HTTP(S)."""
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise OpenAPIUrlFetchError(f"Invalid OpenAPI URL (expected http/https): {url!r}")

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout_seconds,
        ) as client:
            response = await client.get(cleaned, headers=headers or None)
    except httpx.HTTPError as exc:
        raise OpenAPIUrlFetchError(f"Failed to fetch OpenAPI URL '{cleaned}': {exc}") from exc

    if response.status_code >= 400:
        raise OpenAPIUrlFetchError(
            f"OpenAPI URL '{cleaned}' returned HTTP {response.status_code}"
        )
    if not response.content or not response.content.strip():
        raise OpenAPIUrlFetchError(f"OpenAPI URL '{cleaned}' returned an empty body")
    return bytes(response.content)


def import_openapi_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
) -> EndpointUpsertSummary:
    """Parse an OpenAPI 3.x payload and idempotently upsert endpoints for a project."""
    parsed_endpoints = parse_openapi_bytes(raw_bytes)
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
    )


async def import_openapi_url_for_project(
    db: Session,
    project_id: int,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
) -> EndpointUpsertSummary:
    """Fetch a remote OpenAPI 3.x or Swagger 2.0 URL and upsert project endpoints."""
    raw_bytes = await fetch_openapi_from_url(
        url,
        headers=headers,
        timeout_seconds=timeout_seconds,
    )
    parsed_endpoints = parse_swagger_or_openapi_bytes(raw_bytes)
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
    )


def diff_parsed_endpoints(
    db: Session,
    project_id: int,
    parsed_endpoints: list[ParsedEndpoint],
) -> OpenAPIDiffResult:
    """Compare parsed incoming endpoints against existing DB endpoints for a project."""
    existing_rows = list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.project_id == project_id)
            .order_by(ApiEndpoint.id)
        ).all()
    )
    existing_by_key: dict[tuple[str, str], ApiEndpoint] = {
        (row.method.upper(), row.path): row for row in existing_rows
    }

    case_counts_rows = db.execute(
        select(TestCase.endpoint_id, func.count(TestCase.id))
        .where(
            TestCase.project_id == project_id,
            TestCase.endpoint_id.is_not(None),
        )
        .group_by(TestCase.endpoint_id)
    ).all()
    linked_counts: dict[int, int] = {
        int(ep_id): int(cnt) for ep_id, cnt in case_counts_rows if ep_id is not None
    }

    incoming_by_key: dict[tuple[str, str], ParsedEndpoint] = {}
    for item in parsed_endpoints:
        incoming_by_key[(item.method.upper(), item.path)] = item

    added: list[EndpointDiffItem] = []
    changed: list[EndpointDiffItem] = []
    unchanged_count = 0

    for key, item in incoming_by_key.items():
        existing = existing_by_key.get(key)
        if existing is None:
            added.append(
                EndpointDiffItem(
                    method=key[0],
                    path=key[1],
                    summary=item.summary,
                    tags=list(item.tags),
                )
            )
            continue

        changed_fields: list[str] = []
        if (existing.summary or None) != (item.summary or None):
            changed_fields.append("summary")
        if list(existing.tags or []) != list(item.tags or []):
            changed_fields.append("tags")
        if dict(existing.request_schema or {}) != dict(item.request_schema or {}):
            changed_fields.append("request_schema")
        if dict(existing.response_schema or {}) != dict(item.response_schema or {}):
            changed_fields.append("response_schema")
        if existing.is_deprecated:
            changed_fields.append("restored")

        if changed_fields:
            changed.append(
                EndpointDiffItem(
                    method=key[0],
                    path=key[1],
                    summary=item.summary,
                    tags=list(item.tags),
                    endpoint_id=existing.id,
                    changed_fields=changed_fields,
                    linked_case_count=linked_counts.get(existing.id, 0),
                )
            )
        else:
            unchanged_count += 1

    deprecated: list[EndpointDiffItem] = []
    for key, existing in existing_by_key.items():
        if key not in incoming_by_key:
            deprecated.append(
                EndpointDiffItem(
                    method=key[0],
                    path=key[1],
                    summary=existing.summary,
                    tags=list(existing.tags or []),
                    endpoint_id=existing.id,
                    linked_case_count=linked_counts.get(existing.id, 0),
                )
            )

    return OpenAPIDiffResult(
        project_id=project_id,
        total_incoming=len(incoming_by_key),
        added=added,
        changed=changed,
        deprecated=deprecated,
        unchanged_count=unchanged_count,
    )


def diff_openapi_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
) -> OpenAPIDiffResult:
    """Preview endpoint diff from uploaded OpenAPI 3.x or Swagger 2.0 bytes."""
    parsed_endpoints = parse_swagger_or_openapi_bytes(raw_bytes)
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


async def diff_openapi_url_for_project(
    db: Session,
    project_id: int,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
) -> OpenAPIDiffResult:
    """Fetch remote OpenAPI/Swagger URL and preview endpoint diff."""
    raw_bytes = await fetch_openapi_from_url(
        url,
        headers=headers,
        timeout_seconds=timeout_seconds,
    )
    parsed_endpoints = parse_swagger_or_openapi_bytes(raw_bytes)
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


def upsert_parsed_endpoints(
    db: Session,
    project_id: int,
    parsed_endpoints: list[ParsedEndpoint],
    *,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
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
            existing.is_deprecated = False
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
                is_deprecated=False,
            )
            db.add(endpoint)
            existing_by_key[key] = endpoint
            processed_by_key[key] = endpoint
            created += 1

    deprecated_count = 0
    removed_count = 0
    if sync_deprecated or remove_deprecated:
        for key, existing in existing_by_key.items():
            if key in processed_by_key:
                continue
            if remove_deprecated:
                db.delete(existing)
                removed_count += 1
            else:
                if not existing.is_deprecated:
                    existing.is_deprecated = True
                deprecated_count += 1

    db.commit()
    result_endpoints = list(processed_by_key.values())
    for endpoint in result_endpoints:
        db.refresh(endpoint)

    return EndpointUpsertSummary(
        created=created,
        updated=updated,
        endpoints=result_endpoints,
        deprecated=deprecated_count,
        removed=removed_count,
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
