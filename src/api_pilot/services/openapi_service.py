"""Service layer for importing OpenAPI/Swagger specs, diff sync, and querying endpoint assets."""

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.sec.redact import mask_url_userinfo, redact_inline_secret_text
from api_pilot.core.security import (
    SSRFBlockedError,
    UploadSizeExceededError,
    create_ssrf_safe_async_httpx_client,
    fetch_bytes_with_safe_redirects,
    is_same_origin,
    parse_csv_list,
    strip_cross_origin_headers,
    validate_outbound_url_async,
)
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.endpoint import EndpointDiffItem, OpenAPIDiffResult
from api_pilot.services.contract_impact import analyze_project_diff_impact
from api_pilot.services.portable_yaml import sync_project_contracts_yaml
from api_pilot.specs.graphql_parser import (
    GRAPHQL_INTROSPECTION_QUERY,
    normalize_graphql_endpoint_path,
    parse_graphql_bytes,
    parse_graphql_text,
)
from api_pilot.specs.openapi_parser import (
    ParsedEndpoint,
    parse_openapi_zip_bytes,
    parse_swagger_or_openapi_bytes,
)


def _is_zip_archive(raw_bytes: bytes, filename: str | None = None) -> bool:
    return raw_bytes.startswith(b"PK\x03\x04") or (filename or "").strip().lower().endswith(".zip")


class OpenAPIUrlFetchError(RuntimeError):
    """Raised when fetching an OpenAPI/Swagger document from a remote URL fails."""


def _sanitize_url_for_error(raw_url: str) -> str:
    """剥离报错信息中的 URL userinfo 并脱敏内联查询凭据，防止通过 400 detail 回显。"""
    parsed = urlsplit(raw_url)
    if parsed.scheme and parsed.hostname:
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port is not None else host
        stripped = urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
    else:
        stripped = mask_url_userinfo(raw_url) or ""
    return redact_inline_secret_text(stripped)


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
    allow_private_networks: bool = True,
    max_response_bytes: int = 20 * 1024 * 1024,
    allowed_hosts: tuple[str, ...] | None = None,
) -> bytes:
    """Fetch a remote OpenAPI/Swagger JSON or YAML document over HTTP(S) with SSRF guards."""
    cleaned = url.strip()
    safe_url = _sanitize_url_for_error(cleaned)
    effective_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else parse_csv_list(get_settings().allowed_target_hosts)
    )
    try:
        status_code, content = await fetch_bytes_with_safe_redirects(
            cleaned,
            headers=headers,
            timeout_seconds=timeout_seconds,
            allow_private_networks=allow_private_networks,
            allowed_hosts=effective_hosts,
            max_response_bytes=max_response_bytes,
        )
    except (SSRFBlockedError, UploadSizeExceededError) as exc:
        raise OpenAPIUrlFetchError(redact_inline_secret_text(str(exc))) from exc
    except httpx.HTTPError as exc:
        safe_exc = redact_inline_secret_text(str(exc))
        raise OpenAPIUrlFetchError(
            f"Failed to fetch OpenAPI URL '{safe_url}': {safe_exc}"
        ) from exc

    if status_code >= 400:
        raise OpenAPIUrlFetchError(
            f"OpenAPI URL '{safe_url}' returned HTTP {status_code}"
        )
    if not content or not content.strip():
        raise OpenAPIUrlFetchError(f"OpenAPI URL '{safe_url}' returned an empty body")
    return content


def import_openapi_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    filename: str | None = None,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
    cases_dir: Path | None = None,
) -> EndpointUpsertSummary:
    """Parse OpenAPI 3.x, Swagger 2.0 (JSON/YAML), or multi-file ZIP and upsert endpoints."""
    parsed_endpoints = (
        parse_openapi_zip_bytes(raw_bytes)
        if _is_zip_archive(raw_bytes, filename)
        else parse_swagger_or_openapi_bytes(raw_bytes)
    )
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
        cases_dir=cases_dir,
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
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] | None = None,
    max_response_bytes: int = 20 * 1024 * 1024,
    cases_dir: Path | None = None,
) -> EndpointUpsertSummary:
    """Fetch a remote OpenAPI 3.x or Swagger 2.0 URL and upsert project endpoints."""
    if db.in_transaction():
        db.rollback()
    raw_bytes = await fetch_openapi_from_url(
        url,
        headers=headers,
        timeout_seconds=timeout_seconds,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        max_response_bytes=max_response_bytes,
    )
    parsed_endpoints = await asyncio.to_thread(parse_swagger_or_openapi_bytes, raw_bytes)
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
        cases_dir=cases_dir,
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
        if (existing.description or None) != (item.description or None):
            changed_fields.append("description")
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

    impact_analysis = analyze_project_diff_impact(
        db,
        project_id,
        existing_by_key,
        incoming_by_key,
    )
    return OpenAPIDiffResult(
        project_id=project_id,
        total_incoming=len(incoming_by_key),
        added=added,
        changed=changed,
        deprecated=deprecated,
        unchanged_count=unchanged_count,
        impact_analysis=impact_analysis,
    )


def diff_openapi_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    filename: str | None = None,
) -> OpenAPIDiffResult:
    """Preview endpoint diff from uploaded OpenAPI 3.x, Swagger 2.0, or ZIP bundle bytes."""
    parsed_endpoints = (
        parse_openapi_zip_bytes(raw_bytes)
        if _is_zip_archive(raw_bytes, filename)
        else parse_swagger_or_openapi_bytes(raw_bytes)
    )
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


async def diff_openapi_url_for_project(
    db: Session,
    project_id: int,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] | None = None,
    max_response_bytes: int = 20 * 1024 * 1024,
) -> OpenAPIDiffResult:
    """Fetch remote OpenAPI/Swagger URL and preview endpoint diff."""
    if db.in_transaction():
        db.rollback()
    raw_bytes = await fetch_openapi_from_url(
        url,
        headers=headers,
        timeout_seconds=timeout_seconds,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        max_response_bytes=max_response_bytes,
    )
    parsed_endpoints = await asyncio.to_thread(parse_swagger_or_openapi_bytes, raw_bytes)
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


async def fetch_graphql_introspection_from_url(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    allow_private_networks: bool = True,
    max_response_bytes: int = 20 * 1024 * 1024,
    allowed_hosts: tuple[str, ...] | None = None,
) -> bytes:
    """通过 SSRF IP Pinning 向远端 GraphQL 端点发送标准 Introspection POST 查询。"""
    cleaned = url.strip()
    safe_url = _sanitize_url_for_error(cleaned)
    effective_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else parse_csv_list(get_settings().allowed_target_hosts)
    )
    status_code: int | None = None
    content: bytes = b""
    try:
        current_url = await validate_outbound_url_async(
            cleaned,
            allow_private_networks=allow_private_networks,
            allowed_hosts=effective_hosts,
        )
        req_headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **(dict(headers) if headers else {}),
        }
        payload = {
            "operationName": "ApiPilotIntrospectionQuery",
            "query": GRAPHQL_INTROSPECTION_QUERY,
            "variables": {},
        }
        async with create_ssrf_safe_async_httpx_client(
            allow_private_networks=allow_private_networks,
            allowed_hosts=effective_hosts,
            follow_redirects=False,
            timeout=timeout_seconds,
        ) as client:
            for _hop in range(4):
                async with client.stream(
                    "POST",
                    current_url,
                    headers=req_headers,
                    json=payload,
                ) as resp:
                    if resp.status_code in {307, 308}:
                        location = resp.headers.get("location")
                        if not location:
                            raise OpenAPIUrlFetchError(
                                f"Upstream returned HTTP {resp.status_code} redirect "
                                "without Location header"
                            )
                        next_url = await validate_outbound_url_async(
                            urljoin(current_url, location.strip()),
                            allow_private_networks=allow_private_networks,
                            allowed_hosts=effective_hosts,
                        )
                        if not is_same_origin(current_url, next_url):
                            req_headers = {
                                str(k): str(v)
                                for k, v in strip_cross_origin_headers(req_headers).items()
                            }
                        current_url = next_url
                        continue
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        total += len(chunk)
                        if total > max_response_bytes:
                            raise UploadSizeExceededError(
                                "GraphQL Introspection response exceeded "
                                f"{max_response_bytes} bytes"
                            )
                        chunks.append(chunk)
                    status_code = resp.status_code
                    content = b"".join(chunks)
                    break
            else:
                raise SSRFBlockedError(f"Too many redirects while introspecting {safe_url!r}")
    except (SSRFBlockedError, UploadSizeExceededError) as exc:
        raise OpenAPIUrlFetchError(redact_inline_secret_text(str(exc))) from exc
    except httpx.HTTPError as exc:
        safe_exc = redact_inline_secret_text(str(exc))
        raise OpenAPIUrlFetchError(
            f"Failed to fetch GraphQL Introspection from '{safe_url}': {safe_exc}"
        ) from exc

    if status_code is None:
        raise OpenAPIUrlFetchError("Failed to fetch GraphQL introspection response")
    if status_code >= 400:
        raise OpenAPIUrlFetchError(
            f"GraphQL endpoint '{safe_url}' returned HTTP {status_code}"
        )
    if not content or not content.strip():
        raise OpenAPIUrlFetchError(f"GraphQL endpoint '{safe_url}' returned an empty body")
    return content


def import_graphql_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    endpoint_path: str = "/graphql",
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
    cases_dir: Path | None = None,
) -> EndpointUpsertSummary:
    """解析上传的 GraphQL Introspection JSON 或 SDL 文件并幂等写入项目端点。"""
    parsed_endpoints = parse_graphql_bytes(raw_bytes, endpoint_path=endpoint_path)
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
        cases_dir=cases_dir,
    )


def import_graphql_text_for_project(
    db: Session,
    project_id: int,
    schema_text: str,
    *,
    endpoint_path: str = "/graphql",
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
    cases_dir: Path | None = None,
) -> EndpointUpsertSummary:
    """解析粘贴的 GraphQL Introspection JSON 或 SDL 文本并幂等写入项目端点。"""
    parsed_endpoints = parse_graphql_text(schema_text, endpoint_path=endpoint_path)
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
        cases_dir=cases_dir,
    )


async def import_graphql_url_for_project(
    db: Session,
    project_id: int,
    url: str,
    *,
    endpoint_path: str | None = None,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
    allow_private_networks: bool = True,
    allowed_hosts: tuple[str, ...] | None = None,
    max_response_bytes: int = 20 * 1024 * 1024,
    cases_dir: Path | None = None,
) -> EndpointUpsertSummary:
    """向远端 GraphQL 端点发送标准 Introspection 查询并同步项目端点资产。"""
    if db.in_transaction():
        db.rollback()
    raw_bytes = await fetch_graphql_introspection_from_url(
        url,
        headers=headers,
        timeout_seconds=timeout_seconds,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        max_response_bytes=max_response_bytes,
    )
    inferred_path = endpoint_path or urlsplit(url.strip()).path or "/graphql"
    clean_path = normalize_graphql_endpoint_path(inferred_path)
    parsed_endpoints = await asyncio.to_thread(
        parse_graphql_bytes, raw_bytes, endpoint_path=clean_path
    )
    return upsert_parsed_endpoints(
        db,
        project_id,
        parsed_endpoints,
        sync_deprecated=sync_deprecated,
        remove_deprecated=remove_deprecated,
        cases_dir=cases_dir,
    )


def diff_graphql_for_project(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    endpoint_path: str = "/graphql",
) -> OpenAPIDiffResult:
    """基于上传的 GraphQL Introspection JSON 或 SDL 文件预览字段级 Diff 与影响分析。"""
    parsed_endpoints = parse_graphql_bytes(raw_bytes, endpoint_path=endpoint_path)
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


def diff_graphql_text_for_project(
    db: Session,
    project_id: int,
    schema_text: str,
    *,
    endpoint_path: str = "/graphql",
) -> OpenAPIDiffResult:
    """基于粘贴的 GraphQL Introspection JSON 或 SDL 文本预览字段级 Diff 与影响分析。"""
    parsed_endpoints = parse_graphql_text(schema_text, endpoint_path=endpoint_path)
    return diff_parsed_endpoints(db, project_id, parsed_endpoints)


def upsert_parsed_endpoints(
    db: Session,
    project_id: int,
    parsed_endpoints: list[ParsedEndpoint],
    *,
    sync_deprecated: bool = False,
    remove_deprecated: bool = False,
    preserve_existing_metadata: bool = False,
    cases_dir: Path | None = None,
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
            if preserve_existing_metadata:
                # 流量录制（HAR）补充端点时仅填空缺字段，不覆写权威 OpenAPI 描述、标签与契约
                if not (existing.summary or "").strip() and (item.summary or "").strip():
                    existing.summary = item.summary
                if not (existing.description or "").strip() and (item.description or "").strip():
                    existing.description = item.description
                if not (existing.tags or []) and (item.tags or []):
                    existing.tags = item.tags
                if not (existing.request_schema or {}) and (item.request_schema or {}):
                    existing.request_schema = item.request_schema
                if not (existing.response_schema or {}) and (item.response_schema or {}):
                    existing.response_schema = item.response_schema
                if not (existing.contract_hash or "").strip() and item.contract_hash:
                    existing.contract_hash = item.contract_hash
                if not (existing.contract_version or "").strip() and item.contract_version:
                    existing.contract_version = item.contract_version
            else:
                existing.summary = item.summary
                existing.description = item.description
                existing.tags = item.tags
                existing.request_schema = item.request_schema
                existing.response_schema = item.response_schema
                existing.contract_hash = item.contract_hash
                existing.contract_version = item.contract_version
                existing.is_deprecated = False
                existing.is_spec_deprecated = item.is_spec_deprecated
            if key not in processed_by_key:
                updated += 1
            processed_by_key[key] = existing
        else:
            endpoint = ApiEndpoint(
                project_id=project_id,
                method=key[0],
                path=key[1],
                summary=item.summary,
                description=item.description,
                tags=item.tags,
                request_schema=item.request_schema,
                response_schema=item.response_schema,
                is_deprecated=False,
                is_spec_deprecated=item.is_spec_deprecated,
                contract_hash=item.contract_hash,
                contract_version=item.contract_version,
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

    if cases_dir is not None:
        sync_project_contracts_yaml(db, project_id, cases_dir=cases_dir)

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
    items, _total = list_project_endpoints_paginated(
        db,
        project_id,
        method=method,
        tag=tag,
        keyword=keyword,
        limit=None,
        offset=0,
    )
    return items


def _escape_like(value: str, *, escape_char: str = "\\") -> str:
    """转义 LIKE 通配符，防止用户输入放大模糊匹配扫描范围。"""
    return (
        value.replace(escape_char, escape_char * 2)
        .replace("%", f"{escape_char}%")
        .replace("_", f"{escape_char}_")
    )


def _tag_coarse_patterns(target_tag: str) -> list[tuple[str, str]]:
    """生成标签粗筛 LIKE 模式，兼容 SQLite JSON 序列化对非 ASCII 的 \\uXXXX 转义。"""
    patterns: list[tuple[str, str]] = [(f"%{_escape_like(target_tag)}%", "\\")]
    json_escaped = json.dumps(target_tag, ensure_ascii=True)[1:-1]
    if json_escaped != target_tag:
        patterns.append((f"%{_escape_like(json_escaped, escape_char='!')}%", "!"))
    return patterns


def list_project_endpoints_paginated(
    db: Session,
    project_id: int,
    *,
    method: str | None = None,
    tag: str | None = None,
    keyword: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> tuple[list[ApiEndpoint], int]:
    """SQL 层分页查询项目接口资产，返回 (当前页列表, 匹配总条数)。"""
    filters = [ApiEndpoint.project_id == project_id]
    if method is not None and method.strip():
        filters.append(ApiEndpoint.method == method.strip().upper())
    if keyword is not None and keyword.strip():
        pattern = f"%{_escape_like(keyword.strip())}%"
        filters.append(
            or_(
                ApiEndpoint.path.ilike(pattern, escape="\\"),
                ApiEndpoint.summary.ilike(pattern, escape="\\"),
                ApiEndpoint.description.ilike(pattern, escape="\\"),
            )
        )

    stmt = select(ApiEndpoint).where(*filters).order_by(ApiEndpoint.id)

    if tag is not None and tag.strip():
        target_tag = tag.strip()
        tags_text = cast(ApiEndpoint.tags, String)
        coarse_filters = [
            tags_text.ilike(pattern, escape=escape_char)
            for pattern, escape_char in _tag_coarse_patterns(target_tag)
        ]
        matched = [
            ep
            for ep in db.scalars(stmt.where(or_(*coarse_filters))).all()
            if target_tag in (ep.tags or [])
        ]
        total_count = len(matched)
        sliced = matched[offset:] if offset > 0 else matched
        if limit is not None:
            sliced = sliced[:limit]
        return sliced, total_count

    total_count = int(
        db.scalar(select(func.count(ApiEndpoint.id)).where(*filters)) or 0
    )
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt).all()), total_count
