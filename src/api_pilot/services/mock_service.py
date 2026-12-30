"""项目级 Mock Stub 管理与无状态契约 Mock 运行时服务（含 XSS/越权与短事务防护）。"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import db_utc_datetime
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.sec.redact import (
    bounded_json_loads,
    redact_inline_secret_text,
    redact_sensitive_payload,
)
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.models import ApiEndpoint, MockStub, Project, ProjectMockToken
from api_pilot.models.base import utc_now
from api_pilot.schemas.mock_stub import MockStubCreate, MockStubRead, MockStubUpdate
from api_pilot.specs.har_parser import ParsedHarArchive, parse_har_bytes
from api_pilot.specs.schema_utils import extract_primary_2xx_status, sample_valid_value

_PATH_PARAM_SEGMENT_RE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_INLINE_VAR_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_FUNC_CALL_RE = re.compile(r"^\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\((.*)\))?$", re.DOTALL)
_MAX_RENDERED_MOCK_CHARS = 1_048_576
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    }
)
_BLOCKED_MOCK_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "set-cookie",
        "location",
        "refresh",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-headers",
        "access-control-allow-methods",
        "access-control-expose-headers",
        "access-control-max-age",
        "clear-site-data",
        "content-security-policy",
        "content-security-policy-report-only",
        "x-frame-options",
        "strict-transport-security",
        "x-content-type-options",
    }
)


_LAST_USED_TOUCH_INTERVAL_SECONDS = 60.0
_last_used_touch_lock = threading.Lock()
_last_used_touch_cache: dict[int, float] = {}

_MAX_HAR_MOCK_ENTRIES = 500
# 严格白名单：仅保留无害响应元数据头，杜绝 Set-Cookie / Authorization / X-Api-Key 落库
_HAR_MOCK_SAFE_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "content-type",
        "content-language",
        "cache-control",
        "etag",
        "last-modified",
        "vary",
        "x-request-id",
        "x-trace-id",
        "x-correlation-id",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
    }
)
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HAR_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HAR_INT_SEGMENT_RE = re.compile(r"^\d+$")
_HAR_HEX_ID_SEGMENT_RE = re.compile(r"^[0-9a-fA-F]{24,64}$")


def _normalize_har_path(path: str) -> str:
    """将 HAR 路径中的整数/UUID/长十六进制动态段归一化为 {id}/{uuid} 模板。"""
    raw = (path or "/").strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    parts = [segment for segment in raw.split("/") if segment != ""]
    if not parts:
        return "/"
    normalized: list[str] = []
    for segment in parts:
        if _HAR_UUID_SEGMENT_RE.match(segment):
            normalized.append("{uuid}")
        elif _HAR_INT_SEGMENT_RE.match(segment):
            normalized.append("{id}")
        elif _HAR_HEX_ID_SEGMENT_RE.match(segment):
            normalized.append("{id}")
        else:
            normalized.append(segment)
    return "/" + "/".join(normalized)


def _hash_mock_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_project_mock_token_status(db: Session, project_id: int) -> ProjectMockToken | None:
    """获取项目当前未吊销的有效 Mock 令牌记录（仅返回元信息，无明文）。"""
    stmt = (
        select(ProjectMockToken)
        .where(
            ProjectMockToken.project_id == project_id,
            ProjectMockToken.revoked_at.is_(None),
        )
        .order_by(ProjectMockToken.id.desc())
        .limit(1)
    )
    return db.scalar(stmt)


def rotate_project_mock_token(
    db: Session,
    project_id: int,
    *,
    created_by: int | None = None,
) -> tuple[ProjectMockToken, str]:
    """单事务吊销该项目旧活令牌并签发新的持久化 Mock 令牌（仅本次返回明文）。"""
    now = db_utc_datetime(db, utc_now())
    db.execute(
        update(ProjectMockToken)
        .where(
            ProjectMockToken.project_id == project_id,
            ProjectMockToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    raw_token = f"ap_mock_{int(project_id)}_{secrets.token_urlsafe(24)}"
    token_prefix = raw_token[:20]
    row = ProjectMockToken(
        project_id=project_id,
        token_prefix=token_prefix,
        token_hash=_hash_mock_token(raw_token),
        created_by=created_by,
        created_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row, raw_token


def revoke_project_mock_token(db: Session, project_id: int) -> int:
    """吊销该项目下所有未吊销的 Mock 网关访问令牌，返回吊销条数。"""
    now = db_utc_datetime(db, utc_now())
    result = db.execute(
        update(ProjectMockToken)
        .where(
            ProjectMockToken.project_id == project_id,
            ProjectMockToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    db.commit()
    with _last_used_touch_lock:
        _last_used_touch_cache.clear()
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


def verify_persisted_project_mock_token(
    db: Session,
    project_id: int,
    raw_token: str | None,
) -> bool:
    """校验持久化项目 Mock 令牌（防跨项目/防吊销），命中后低频原子更新 last_used_at。"""
    if not raw_token or not isinstance(raw_token, str):
        return False
    cleaned = raw_token.strip()
    if not cleaned:
        return False
    token_hash = _hash_mock_token(cleaned)
    row = db.scalar(
        select(ProjectMockToken).where(
            ProjectMockToken.project_id == int(project_id),
            ProjectMockToken.token_hash == token_hash,
            ProjectMockToken.revoked_at.is_(None),
        )
    )
    if row is None:
        return False

    now_mono = time.monotonic()
    should_touch = False
    with _last_used_touch_lock:
        prev_mono = _last_used_touch_cache.get(row.id)
        if prev_mono is None or (now_mono - prev_mono) >= _LAST_USED_TOUCH_INTERVAL_SECONDS:
            _last_used_touch_cache[row.id] = now_mono
            if len(_last_used_touch_cache) > 1000:
                _last_used_touch_cache.clear()
                _last_used_touch_cache[row.id] = now_mono
            should_touch = True
    if should_touch:
        now_dt = utc_now()
        db_now = db_utc_datetime(db, now_dt)
        db_cutoff = db_utc_datetime(
            db,
            now_dt - timedelta(seconds=_LAST_USED_TOUCH_INTERVAL_SECONDS),
        )
        try:
            db.execute(
                update(ProjectMockToken)
                .where(
                    ProjectMockToken.id == row.id,
                    (ProjectMockToken.last_used_at.is_(None))
                    | (ProjectMockToken.last_used_at < db_cutoff),
                )
                .values(last_used_at=db_now)
            )
            db.commit()
        except OperationalError:
            # 高并发压测下的热路径时间戳更新失败不阻断 Mock 网关正常响应
            db.rollback()
    return True


@dataclass(slots=True)
class MockResolution:
    """Mock 网关单次请求匹配与合成结果（仅携带纯内存输出，不持有 DB 连接）。"""

    status_code: int
    delay_ms: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    media_type: str | None = None


def list_project_mock_stubs(db: Session, project_id: int) -> list[MockStub]:
    """按创建时间顺序（ID 升序）返回项目下所有 Mock Stub 规则。"""
    stmt = (
        select(MockStub)
        .where(MockStub.project_id == project_id)
        .order_by(MockStub.id.asc())
    )
    return list(db.scalars(stmt).all())


def get_mock_stub_or_404(db: Session, project_id: int, stub_id: int) -> MockStub:
    """按项目归属检索 Mock Stub，不存在或跨项目返回 404。"""
    stmt = select(MockStub).where(
        MockStub.id == stub_id,
        MockStub.project_id == project_id,
    )
    stub = db.scalar(stmt)
    if stub is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Mock stub {stub_id} not found in project {project_id}",
        )
    return stub


def _assert_endpoint_belongs_to_project(
    db: Session,
    project_id: int,
    endpoint_id: int | None,
) -> None:
    if endpoint_id is None:
        return
    ep = db.scalar(
        select(ApiEndpoint).where(
            ApiEndpoint.id == endpoint_id,
            ApiEndpoint.project_id == project_id,
        )
    )
    if ep is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {endpoint_id} not found in project {project_id}",
        )


def create_mock_stub(db: Session, project_id: int, payload: MockStubCreate) -> MockStub:
    """创建并持久化一条项目 Mock Stub 规则。"""
    _assert_endpoint_belongs_to_project(db, project_id, payload.endpoint_id)
    stub = MockStub(
        project_id=project_id,
        endpoint_id=payload.endpoint_id,
        name=payload.name,
        method=payload.method,
        path_pattern=payload.path_pattern,
        status_code=payload.status_code,
        delay_ms=payload.delay_ms,
        enabled=payload.enabled,
        match_query=dict(payload.match_query),
        match_headers=dict(payload.match_headers),
        response_headers=dict(payload.response_headers),
        response_body=payload.response_body,
    )
    db.add(stub)
    db.commit()
    db.refresh(stub)
    return stub


def update_mock_stub(
    db: Session,
    project_id: int,
    stub_id: int,
    payload: MockStubUpdate,
) -> MockStub:
    """更新指定项目 Mock Stub 规则。"""
    stub = get_mock_stub_or_404(db, project_id, stub_id)
    updates = payload.model_dump(exclude_unset=True)
    if "endpoint_id" in updates:
        _assert_endpoint_belongs_to_project(db, project_id, updates["endpoint_id"])
    for field_name, val in updates.items():
        setattr(stub, field_name, val)
    db.add(stub)
    db.commit()
    db.refresh(stub)
    return stub


def delete_mock_stub(db: Session, project_id: int, stub_id: int) -> None:
    """删除指定项目 Mock Stub 规则。"""
    stub = get_mock_stub_or_404(db, project_id, stub_id)
    db.delete(stub)
    db.commit()


def _decode_raw_har_entries(raw_bytes: bytes) -> list[dict[str, Any]]:
    """提取原始 HAR log.entries 以便读取响应头与响应体（parse_har_bytes 已完成格式校验）。"""
    try:
        document = bounded_json_loads(raw_bytes.decode("utf-8-sig"), max_depth=64)
    except (UnicodeDecodeError, ValueError):
        return []
    if not isinstance(document, dict):
        return []
    log = document.get("log")
    if not isinstance(log, dict):
        return []
    entries = log.get("entries")
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def _align_har_entries(
    raw_entries: list[dict[str, Any]],
    archive: ParsedHarArchive,
) -> list[tuple[Any, dict[str, Any]]]:
    """按原始顺序对齐解析后的条目与原始 HAR entry（过滤条目自动跳过）。"""
    raw_iter = iter(raw_entries)
    matched: list[tuple[Any, dict[str, Any]]] = []
    for parsed in archive.entries:
        for raw in raw_iter:
            req = raw.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").strip().upper()
            raw_url = str(req.get("url") or "").strip()
            if not raw_url:
                continue
            path = urlsplit(raw_url).path or "/"
            if not path.startswith("/"):
                path = "/" + path
            if method == parsed.method and path == parsed.path:
                matched.append((parsed, raw))
                break
    return matched


def _filter_har_response_headers(raw_headers: Any) -> dict[str, str]:
    """按严格白名单清洗 HAR 响应头，仅保留无敏感凭据风险的安全元数据头。"""
    pairs: list[tuple[str, Any]] = []
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if name:
                pairs.append((name, item.get("value")))
    elif isinstance(raw_headers, dict):
        for raw_key, raw_val in raw_headers.items():
            name = str(raw_key).strip()
            if name:
                pairs.append((name, raw_val))

    safe: dict[str, str] = {}
    for name, raw_val in pairs:
        lowered = name.lower()
        if lowered not in _HAR_MOCK_SAFE_RESPONSE_HEADERS:
            continue
        if not _HEADER_NAME_RE.match(name):
            continue
        value = str(raw_val if raw_val is not None else "")
        value = value.replace("\r", "").replace("\n", "").replace("\x00", "")
        safe[lowered] = value
    return safe


def _sanitize_har_mock_body(content: Any, response_headers: dict[str, str]) -> Any:
    """对 HAR 响应体执行敏感字段脱敏，JSON 保留结构、非 JSON 保持文本。"""
    if not isinstance(content, dict):
        return None
    raw_text = content.get("text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None
    mime = str(
        content.get("mimeType") or response_headers.get("content-type") or ""
    ).lower()
    stripped = raw_text.strip()
    if "json" in mime or stripped.startswith(("{", "[")):
        try:
            parsed_body = bounded_json_loads(stripped, max_depth=64)
        except ValueError:
            parsed_body = None
        if parsed_body is not None:
            sanitized = redact_sensitive_payload(parsed_body, mask_sensitive_keys=True)
            return sanitized
    redacted = redact_sensitive_payload(raw_text, mask_sensitive_keys=True)
    redacted_text = redacted if isinstance(redacted, str) else raw_text
    return redact_inline_secret_text(redacted_text)


def import_har_to_mock_stubs(db: Session, project_id: int, raw_bytes: bytes) -> dict[str, Any]:
    """解析 HAR 1.2 录制流量并幂等 upsert 为项目级契约 Mock 桩。"""
    archive: ParsedHarArchive = parse_har_bytes(raw_bytes, max_entries=_MAX_HAR_MOCK_ENTRIES)
    raw_entries = _decode_raw_har_entries(raw_bytes)
    matched = _align_har_entries(raw_entries, archive)
    skipped = len(raw_entries) - len(matched)

    drafts: dict[tuple[str, str], dict[str, Any]] = {}
    for parsed, raw in matched:
        raw_response = raw.get("response")
        response_obj: dict[str, Any] = (
            raw_response if isinstance(raw_response, dict) else {}
        )
        raw_status = response_obj.get("status")
        try:
            status_code = (
                int(raw_status) if raw_status is not None else int(parsed.expected_status)
            )
        except (TypeError, ValueError):
            status_code = int(parsed.expected_status)
        if not (200 <= status_code < 300):
            skipped += 1
            continue

        method = parsed.method.upper()
        path_pattern = _normalize_har_path(parsed.path)
        key = (method, path_pattern)
        if key in drafts:
            skipped += 1
            continue
        response_headers = _filter_har_response_headers(response_obj.get("headers"))
        response_body = _sanitize_har_mock_body(
            response_obj.get("content"),
            response_headers,
        )
        drafts[key] = {
            "name": f"[HAR] {method} {path_pattern}"[:200],
            "method": method,
            "path_pattern": path_pattern,
            "status_code": status_code,
            "response_headers": response_headers,
            "response_body": response_body,
        }

    created = 0
    updated = 0
    stubs: list[MockStub] = []
    for (method, path_pattern), draft in drafts.items():
        existing = db.scalar(
            select(MockStub)
            .where(
                MockStub.project_id == project_id,
                MockStub.method == method,
                MockStub.path_pattern == path_pattern,
            )
            .order_by(MockStub.id.asc())
            .limit(1)
        )
        if existing is None:
            stub = MockStub(
                project_id=project_id,
                endpoint_id=None,
                delay_ms=0,
                enabled=True,
                match_query={},
                match_headers={},
                name=draft["name"],
                method=method,
                path_pattern=path_pattern,
                status_code=draft["status_code"],
                response_headers=draft["response_headers"],
                response_body=draft["response_body"],
            )
            db.add(stub)
            created += 1
            stubs.append(stub)
        else:
            existing.name = draft["name"]
            existing.status_code = draft["status_code"]
            existing.response_headers = draft["response_headers"]
            existing.response_body = draft["response_body"]
            existing.enabled = True
            updated += 1
            stubs.append(existing)

    db.flush()
    payload_stubs = [
        MockStubRead.model_validate(stub).model_dump(mode="json") for stub in stubs
    ]
    db.commit()
    return {
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "stubs": payload_stubs,
    }


def _normalize_sub_path(sub_path: str) -> str:
    cleaned = "/" + sub_path.lstrip("/")
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned.rstrip("/")
    return cleaned or "/"


def _match_path_pattern(
    pattern: str,
    actual_path: str,
) -> tuple[bool, bool, dict[str, str]]:
    """匹配精确路径或 {param} 占位路径，返回 (matched, is_exact, path_params)。"""
    norm_pattern = _normalize_sub_path(pattern)
    norm_actual = _normalize_sub_path(actual_path)
    if norm_pattern == norm_actual:
        return True, True, {}

    pat_segments = [seg for seg in norm_pattern.split("/") if seg]
    act_segments = [seg for seg in norm_actual.split("/") if seg]
    if len(pat_segments) != len(act_segments):
        return False, False, {}

    captured: dict[str, str] = {}
    for pat_seg, act_seg in zip(pat_segments, act_segments, strict=True):
        param_match = _PATH_PARAM_SEGMENT_RE.match(pat_seg)
        if param_match:
            captured[param_match.group(1)] = act_seg
        elif pat_seg != act_seg:
            return False, False, {}
    return True, False, captured


_VALID_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _sanitize_mock_response_headers(
    raw_headers: dict[str, Any],
) -> tuple[dict[str, str], str | None]:
    """清洗响应头：拦截非法头名与 CR/LF 头注入、剥离危险头并降级潜在 XSS MIME。"""
    sanitized: dict[str, str] = {}
    canonical_keys: dict[str, str] = {}
    content_type: str | None = None
    for raw_k, raw_v in raw_headers.items():
        k = str(raw_k).strip()
        if not k or not _VALID_HEADER_NAME_RE.match(k):
            continue
        lowered_k = k.lower()
        if lowered_k in _HOP_BY_HOP_HEADERS or lowered_k in _BLOCKED_MOCK_RESPONSE_HEADERS:
            continue
        # 剔除 CR/LF/NUL 控制字符，防止响应头拆分注入或触发 ASGI 500
        val = str(raw_v).replace("\r", "").replace("\n", "").replace("\x00", "")
        if lowered_k == "content-type":
            lowered_ct = val.lower()
            if any(
                bad in lowered_ct
                for bad in ("html", "svg", "xhtml", "xml", "javascript", "ecmascript")
            ):
                val = "text/plain; charset=utf-8"
            content_type = val
        prev_key = canonical_keys.pop(lowered_k, None)
        if prev_key is not None:
            sanitized.pop(prev_key, None)
        canonical_keys[lowered_k] = k
        sanitized[k] = val
    return sanitized, content_type


def _subst_literal_vars_once(text: str, literal_vars: dict[str, str]) -> str:
    """单遍将 {{var}} 替换为字面量，不对替换结果二次扫描或执行函数。"""

    def _rep(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        if key in literal_vars:
            return literal_vars[key]
        return match.group(0)

    return _INLINE_VAR_RE.sub(_rep, text)


def _render_mock_string(text: str, literal_vars: dict[str, str]) -> str:
    """基于平衡括号的单遍安全模板渲染：仅执行 Stub 自身定义的 $fn，绝不对用户输入二次求值。"""
    if "{{" not in text:
        return text[:_MAX_RENDERED_MOCK_CHARS]

    out: list[str] = []
    total_len = 0
    pos = 0
    n = len(text)

    while pos < n and total_len < _MAX_RENDERED_MOCK_CHARS:
        open_idx = text.find("{{", pos)
        if open_idx == -1:
            tail = text[pos:]
            out.append(tail[: max(0, _MAX_RENDERED_MOCK_CHARS - total_len)])
            break

        if open_idx > pos:
            prefix = text[pos:open_idx]
            slice_len = min(len(prefix), _MAX_RENDERED_MOCK_CHARS - total_len)
            out.append(prefix[:slice_len])
            total_len += slice_len
            if total_len >= _MAX_RENDERED_MOCK_CHARS:
                break

        # 平衡扫描最外层 {{...}}，支持如 {{$hmac_sha256(k, {{oid}})}} 的合法嵌套
        scan = open_idx + 2
        depth = 1
        close_idx = -1
        while scan < n - 1:
            two = text[scan : scan + 2]
            if two == "{{":
                depth += 1
                scan += 2
                continue
            if two == "}}":
                depth -= 1
                if depth == 0:
                    close_idx = scan
                    break
                scan += 2
                continue
            scan += 1

        if close_idx == -1:
            tail = text[open_idx:]
            out.append(tail[: max(0, _MAX_RENDERED_MOCK_CHARS - total_len)])
            break

        raw_span = text[open_idx : close_idx + 2]
        token = text[open_idx + 2 : close_idx].strip()
        if token.startswith("$"):
            m = _FUNC_CALL_RE.match(token)
            if m:
                func_name = m.group(1)
                raw_args = m.group(2)
                eval_expr = (
                    f"${func_name}({_subst_literal_vars_once(raw_args, literal_vars)})"
                    if raw_args is not None
                    else f"${func_name}"
                )
                try:
                    replacement = evaluate_dynamic_function(eval_expr)
                except (TemplateFunctionError, ValueError):
                    replacement = raw_span
            else:
                replacement = raw_span
        elif token in literal_vars:
            replacement = literal_vars[token]
        else:
            replacement = raw_span

        slice_len = min(len(replacement), _MAX_RENDERED_MOCK_CHARS - total_len)
        out.append(replacement[:slice_len])
        total_len += slice_len
        pos = close_idx + 2

    return "".join(out)


def _render_mock_template(value: Any, literal_vars: dict[str, str]) -> Any:
    """递归对 Mock 响应结构应用单遍安全字面量替换（零 SSTI 风险）。"""
    if isinstance(value, str):
        return _render_mock_string(value, literal_vars)
    if isinstance(value, list):
        return [_render_mock_template(item, literal_vars) for item in value]
    if isinstance(value, dict):
        return {k: _render_mock_template(v, literal_vars) for k, v in value.items()}
    return value


def _match_headers_and_query(
    stub: MockStub,
    query_params: dict[str, str],
    lower_headers: dict[str, str],
) -> bool:
    for qk, qv in (stub.match_query or {}).items():
        if str(query_params.get(qk, "")) != str(qv):
            return False
    for hk, hv in (stub.match_headers or {}).items():
        if str(lower_headers.get(str(hk).lower(), "")) != str(hv):
            return False
    return True


def _extract_contract_response_schema(
    response_schema: dict[str, Any],
    status_code: int,
) -> dict[str, Any]:
    if not isinstance(response_schema, dict):
        return {}
    responses_map = response_schema.get("responses")
    if isinstance(responses_map, dict):
        entry = responses_map.get(str(status_code))
        if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
            return dict(entry["schema"])
    if isinstance(response_schema.get("schema"), dict):
        return dict(response_schema["schema"])
    return {}


def resolve_and_record_mock_hit(
    db: Session,
    project_id: int,
    method: str,
    sub_path: str,
    query_params: dict[str, str],
    headers: dict[str, str],
    *,
    client_ip: str = "local",
    settings: Settings | None = None,
    rate_limit_checked: bool = False,
) -> MockResolution:
    """匹配项目 Mock Stub（未命中则回退至 OpenAPI 契约合成），并原子记录命中计数。

    严禁在此读取或注入任何 Environment.secret_vars / variables，防秘钥通过 Mock 回显外泄。
    """
    active_settings = settings or get_settings()
    if not rate_limit_checked:
        get_coordinator(active_settings).check_rate_limit(
            "mock_ip",
            f"ip:{client_ip or 'local'}",
            limit_per_minute=300,
        )

    project = db.get(Project, project_id)
    if project is None:
        return MockResolution(
            status_code=status.HTTP_404_NOT_FOUND,
            headers={"X-ApiPilot-Mock-Source": "none"},
            body={"detail": "Mock route not found"},
        )

    req_method = method.strip().upper()
    req_path = _normalize_sub_path(sub_path)
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

    # 1. 优先匹配已启用的自定义 MockStub（精确路径优先于参数占位，其次约束数降序，再按 id ASC）
    stubs_stmt = (
        select(MockStub)
        .where(
            MockStub.project_id == project_id,
            MockStub.method == req_method,
            MockStub.enabled.is_(True),
        )
        .order_by(MockStub.id.asc())
    )
    candidates = list(db.scalars(stubs_stmt).all())

    best_match: tuple[tuple[int, int, int], MockStub, dict[str, str]] | None = None
    for stub in candidates:
        matched, is_exact, path_params = _match_path_pattern(stub.path_pattern, req_path)
        if not matched:
            continue
        if not _match_headers_and_query(stub, query_params, lower_headers):
            continue
        specificity = len(stub.match_query or {}) + len(stub.match_headers or {})
        rank = (0 if is_exact else 1, -specificity, int(stub.id))
        if best_match is None or rank < best_match[0]:
            best_match = (rank, stub, path_params)

    if best_match is not None:
        _, matched_stub, path_params = best_match
        # 先在事务提交前拷贝所需属性，防止 expire_on_commit=True 引发额外 SELECT
        stub_id = int(matched_stub.id)
        stub_status_code = int(matched_stub.status_code)
        stub_delay_ms = max(0, min(int(matched_stub.delay_ms or 0), 5000))
        raw_resp_headers = dict(matched_stub.response_headers or {})
        raw_resp_body = matched_stub.response_body

        # 原子递增命中次数
        db.execute(
            update(MockStub)
            .where(MockStub.id == stub_id)
            .values(hit_count=MockStub.hit_count + 1)
        )
        db.commit()

        # 仅注入路径参数与查询参数 + 单遍安全渲染（绝不对外部输入二次求值，不加载 secret_vars）
        safe_context: dict[str, str] = {
            **{str(k): str(v) for k, v in query_params.items()},
            **{str(k): str(v) for k, v in path_params.items()},
        }
        rendered_headers_raw = _render_mock_template(raw_resp_headers, safe_context)
        rendered_headers, explicit_ct = _sanitize_mock_response_headers(
            rendered_headers_raw if isinstance(rendered_headers_raw, dict) else {}
        )
        rendered_headers["X-ApiPilot-Mock-Source"] = "stub"
        rendered_headers["X-ApiPilot-Mock-Stub-Id"] = str(stub_id)

        rendered_body = _render_mock_template(raw_resp_body, safe_context)
        return MockResolution(
            status_code=stub_status_code,
            delay_ms=stub_delay_ms,
            headers=rendered_headers,
            body=rendered_body,
            media_type=explicit_ct,
        )

    # 2. 未命中 Stub 时回退匹配项目非废弃 OpenAPI 契约并动态合成合法示例响应
    ep_stmt = (
        select(ApiEndpoint)
        .where(
            ApiEndpoint.project_id == project_id,
            ApiEndpoint.method == req_method,
            ApiEndpoint.is_deprecated.is_(False),
        )
        .order_by(ApiEndpoint.id.asc())
    )
    ep_match: tuple[tuple[int, int], ApiEndpoint, dict[str, str]] | None = None
    for ep in db.scalars(ep_stmt).all():
        matched, is_exact, ep_path_params = _match_path_pattern(ep.path, req_path)
        if not matched:
            continue
        ep_rank = (0 if is_exact else 1, int(ep.id))
        if ep_match is None or ep_rank < ep_match[0]:
            ep_match = (ep_rank, ep, ep_path_params)

    if ep_match is not None:
        _, matched_ep, ep_path_params = ep_match
        resp_status = extract_primary_2xx_status(req_method, matched_ep.response_schema)
        schema_obj = _extract_contract_response_schema(matched_ep.response_schema, resp_status)
        if resp_status in {204, 304}:
            synth_body = None
        elif schema_obj:
            safe_ep_ctx: dict[str, str] = {
                **{str(k): str(v) for k, v in query_params.items()},
                **{str(k): str(v) for k, v in ep_path_params.items()},
            }
            synth_body = _render_mock_template(sample_valid_value(schema_obj), safe_ep_ctx)
        else:
            synth_body = {
                "mock": True,
                "source": "contract",
                "endpoint": f"{req_method} {matched_ep.path}",
            }
        return MockResolution(
            status_code=resp_status,
            delay_ms=0,
            headers={
                "X-ApiPilot-Mock-Source": "contract",
                "X-ApiPilot-Mock-Endpoint-Id": str(matched_ep.id),
            },
            body=synth_body,
        )

    return MockResolution(
        status_code=status.HTTP_404_NOT_FOUND,
        headers={"X-ApiPilot-Mock-Source": "none"},
        body={"detail": "Mock route not found"},
    )
