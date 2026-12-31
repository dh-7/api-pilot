"""Postman Collection v2.0/v2.1 parser into normalized endpoint & RequestSpec items."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    _is_pure_placeholder,
    bounded_json_loads,
)
from api_pilot.schemas.test_case import RequestSpec
from api_pilot.specs.har_parser import (
    _sanitize_har_payload_secrets,
    sanitize_imported_headers,
)

_POSTMAN_PARAM_RE = re.compile(r"^:([A-Za-z_][A-Za-z0-9_]*)$")


class PostmanParseError(ValueError):
    """Raised when a Postman Collection document is malformed or unsupported."""


@dataclass(slots=True)
class ParsedPostmanItem:
    """Normalized request item extracted from a Postman Collection."""

    name: str
    module: str
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    query: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    raw_body: str | None = None
    form_body: dict[str, Any] | None = None
    multipart_body: dict[str, Any] | None = None
    description: str | None = None

    def to_request_spec(self) -> RequestSpec:
        """Convert parsed Postman item into a validated RequestSpec."""
        return RequestSpec(
            method=self.method,
            path=self.path,
            headers=dict(self.headers),
            query=dict(self.query),
            json_body=self.json_body,
            raw_body=self.raw_body,
            form_body=dict(self.form_body) if self.form_body is not None else None,
            multipart_body=(
                dict(self.multipart_body) if self.multipart_body is not None else None
            ),
        )


@dataclass(slots=True)
class ParsedPostmanCollection:
    """Result returned by parsing a Postman Collection JSON document."""

    collection_name: str
    items: list[ParsedPostmanItem] = field(default_factory=list)


def _normalize_path_segments(raw_segments: list[str]) -> str:
    normalized: list[str] = []
    for seg in raw_segments:
        cleaned = seg.strip()
        if not cleaned:
            continue
        param_match = _POSTMAN_PARAM_RE.match(cleaned)
        if param_match:
            normalized.append(f"{{{param_match.group(1)}}}")
        else:
            normalized.append(cleaned)
    return "/" + "/".join(normalized) if normalized else "/"


def _parse_postman_url(raw_url: Any) -> tuple[str, dict[str, Any]]:
    """Extract normalized path and query dict from Postman url string or object."""
    if isinstance(raw_url, str):
        stripped = raw_url.strip()
        if not stripped:
            return "/", {}
        # Strip leading {{base_url}} placeholder if present
        stripped = re.sub(r"^\{\{[^}]+\}\}", "", stripped)
        split = urlsplit(stripped)
        raw_path = split.path or "/"
        path = _normalize_path_segments([s for s in raw_path.split("/") if s])
        query: dict[str, Any] = {}
        if split.query:
            for k, vs in parse_qs(split.query, keep_blank_values=True).items():
                query[k] = vs[0] if len(vs) == 1 else vs
        return path, query

    if not isinstance(raw_url, dict):
        return "/", {}

    raw_path_list = raw_url.get("path")
    if isinstance(raw_path_list, list):
        path = _normalize_path_segments([str(seg) for seg in raw_path_list])
    elif isinstance(raw_path_list, str):
        path = _normalize_path_segments([s for s in raw_path_list.split("/") if s])
    elif isinstance(raw_url.get("raw"), str):
        return _parse_postman_url(raw_url["raw"])
    else:
        path = "/"

    query = {}
    raw_query = raw_url.get("query")
    if isinstance(raw_query, list):
        for entry in raw_query:
            if not isinstance(entry, dict) or entry.get("disabled"):
                continue
            key = str(entry.get("key") or "").strip()
            if key:
                query[key] = "" if entry.get("value") is None else str(entry["value"])

    return path, query


def _kv_list_to_dict(entries: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not isinstance(entries, list):
        return result
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("disabled"):
            continue
        key = str(entry.get("key") or "").strip()
        if key:
            result[key] = "" if entry.get("value") is None else str(entry["value"])
    return result


def _apply_postman_auth(
    auth: Any,
    headers: dict[str, str],
    query: dict[str, Any],
) -> None:
    """Translate Postman bearer/basic/apikey auth block into headers or query params."""
    if not isinstance(auth, dict):
        return
    auth_type = str(auth.get("type") or "").strip().lower()
    if not auth_type or auth_type == "noauth":
        return

    raw_entries = auth.get(auth_type)
    kv = _kv_list_to_dict(raw_entries) if isinstance(raw_entries, list) else (
        {str(k): str(v) for k, v in raw_entries.items()} if isinstance(raw_entries, dict) else {}
    )
    if auth_type == "bearer":
        raw_token = kv.get("token") or "{{auth_token}}"
        safe_token = raw_token if _is_pure_placeholder(raw_token) else "{{auth_token}}"
        headers.setdefault("Authorization", f"Bearer {safe_token}")
    elif auth_type == "basic":
        headers.setdefault("Authorization", "Basic {{access_token}}")
    elif auth_type == "apikey":
        key_name = kv.get("key", "")
        raw_val = kv.get("value", "{{api_key}}")
        # 无论自定义头名或 query 参数名如何，非占位符的显式 auth.apikey 值一律占位符化
        safe_val = raw_val if _is_pure_placeholder(raw_val) else "{{api_key}}"
        location = kv.get("in", "header").lower()
        if key_name:
            if location == "query":
                query.setdefault(key_name, safe_val)
            else:
                headers.setdefault(key_name, safe_val)


def _parse_postman_body(
    raw_body: Any,
) -> tuple[Any, str | None, dict[str, Any] | None, dict[str, Any] | None]:
    """Parse Postman request.body into (json_body, raw_body, form_body, multipart_body)."""
    if not isinstance(raw_body, dict):
        return None, None, None, None

    mode = str(raw_body.get("mode") or "").strip().lower()
    if mode == "raw":
        raw_text = raw_body.get("raw")
        if not isinstance(raw_text, str) or not raw_text.strip():
            return None, None, None, None
        try:
            return bounded_json_loads(raw_text, max_depth=64), None, None, None
        except (JsonDepthLimitError, RecursionError) as exc:
            raise PostmanParseError(
                "Postman raw JSON body nesting depth exceeds limit"
            ) from exc
        except ValueError:
            return None, raw_text, None, None

    if mode == "urlencoded":
        entries = raw_body.get("urlencoded")
        return None, None, dict(_kv_list_to_dict(entries)), None

    if mode == "formdata":
        entries = raw_body.get("formdata")
        multipart: dict[str, Any] = {}
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict) or entry.get("disabled"):
                    continue
                key = str(entry.get("key") or "").strip()
                if not key:
                    continue
                if str(entry.get("type", "text")).lower() == "file":
                    src = str(entry.get("src") or f"{key}.bin")
                    filename = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] or f"{key}.bin"
                    multipart[key] = {
                        "filename": filename,
                        "content": f"<sample content for {filename}>",
                        "content_type": "application/octet-stream",
                    }
                else:
                    multipart[key] = "" if entry.get("value") is None else str(entry["value"])
        return None, None, None, multipart

    return None, None, None, None


def _walk_postman_items(
    raw_items: Any,
    *,
    folder_stack: list[str],
    inherited_auth: Any,
    out: list[ParsedPostmanItem],
    _depth: int = 0,
    max_items: int = 1000,
    max_folder_depth: int = 32,
) -> None:
    """显式栈迭代遍历 Postman item 树，施加目录深度与请求数上限。"""
    if not isinstance(raw_items, list):
        return
    stack: list[tuple[list[Any], int, list[str], Any, int]] = [
        (raw_items, 0, list(folder_stack), inherited_auth, _depth)
    ]
    while stack:
        items, index, current_folder_stack, inherited, depth = stack.pop()
        if index >= len(items):
            continue
        entry = items[index]
        if index + 1 < len(items):
            stack.append((items, index + 1, current_folder_stack, inherited, depth))
        if not isinstance(entry, dict):
            continue
        item_auth = entry.get("auth") if "auth" in entry else inherited
        if "item" in entry and isinstance(entry["item"], list):
            if depth >= max_folder_depth:
                raise PostmanParseError(
                    "Postman collection folder nesting exceeds limit "
                    f"({max_folder_depth})"
                )
            folder_name = str(entry.get("name") or "").strip()
            next_stack = (
                [*current_folder_stack, folder_name]
                if folder_name
                else current_folder_stack
            )
            stack.append((entry["item"], 0, next_stack, item_auth, depth + 1))
            continue
        raw_req = entry.get("request")
        if isinstance(raw_req, str):
            raw_req = {"method": "GET", "url": raw_req}
        if not isinstance(raw_req, dict):
            continue
        if len(out) >= max_items:
            raise PostmanParseError(
                f"Postman collection exceeds maximum request count ({max_items})"
            )

        method = str(raw_req.get("method") or "GET").strip().upper()
        path, query = _parse_postman_url(raw_req.get("url"))
        headers = _kv_list_to_dict(raw_req.get("header"))
        req_auth = raw_req.get("auth") if "auth" in raw_req else item_auth
        _apply_postman_auth(req_auth, headers, query)

        json_body, raw_body, form_body, multipart_body = _parse_postman_body(
            raw_req.get("body")
        )
        # 统一将明文认证头、Query 与请求体（含 multipart 文本字段）敏感凭据占位符化
        headers = sanitize_imported_headers(headers)
        query = _sanitize_har_payload_secrets(query)
        if json_body is not None:
            json_body = _sanitize_har_payload_secrets(json_body)
        if raw_body is not None:
            raw_body = _sanitize_har_payload_secrets(raw_body)
        if form_body is not None:
            form_body = _sanitize_har_payload_secrets(form_body)
        if multipart_body is not None:
            multipart_body = {
                k: (
                    v
                    if isinstance(v, dict)
                    else _sanitize_har_payload_secrets(v, key_hint=str(k))
                )
                for k, v in multipart_body.items()
            }
        module = (
            "/".join(current_folder_stack)[:100] if current_folder_stack else "postman"
        )
        item_name = str(entry.get("name") or f"{method} {path}").strip()[:255]
        desc_val = raw_req.get("description")
        description = (
            str(desc_val).strip()[:500]
            if isinstance(desc_val, str) and desc_val.strip()
            else None
        )

        out.append(
            ParsedPostmanItem(
                name=item_name,
                module=module,
                method=method,
                path=path,
                headers=headers,
                query=query,
                json_body=json_body,
                raw_body=raw_body,
                form_body=form_body,
                multipart_body=multipart_body,
                description=description,
            )
        )


def parse_postman_collection_bytes(
    raw_bytes: bytes,
    *,
    max_items: int = 1000,
    max_folder_depth: int = 32,
) -> ParsedPostmanCollection:
    """Parse a Postman Collection v2.0/v2.1 UTF-8 JSON file into normalized items."""
    if not raw_bytes or not raw_bytes.strip():
        raise PostmanParseError("Postman collection file is empty")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PostmanParseError("Postman collection must be UTF-8 encoded") from exc
    try:
        doc = bounded_json_loads(text, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise PostmanParseError(f"Invalid JSON in Postman collection: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("item"), list):
        raise PostmanParseError(
            "Invalid Postman collection: root must be a JSON object with an 'item' array"
        )

    raw_info = doc.get("info")
    info = raw_info if isinstance(raw_info, dict) else {}
    collection_name = str(info.get("name") or "Postman Collection").strip() or "Postman Collection"
    items: list[ParsedPostmanItem] = []
    _walk_postman_items(
        doc["item"],
        folder_stack=[],
        inherited_auth=doc.get("auth"),
        out=items,
        max_items=max_items,
        max_folder_depth=max_folder_depth,
    )
    if not items:
        raise PostmanParseError("Postman collection contains no executable HTTP requests")
    return ParsedPostmanCollection(collection_name=collection_name, items=items)
