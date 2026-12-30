"""HAR 1.2 浏览器录制流量解析器：过滤静态资源与浏览器噪声头，生成标准化请求与基础断言。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    bounded_json_loads,
    is_placeholder_auth_or_token,
    is_pure_placeholder,
    is_sensitive_key_name,
    redact_inline_secret_text,
)
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, infer_module_from_path

_STATIC_EXTENSIONS: tuple[str, ...] = (
    ".js",
    ".mjs",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".map",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
    ".pdf",
)

_STATIC_MIME_PREFIXES: tuple[str, ...] = (
    "text/html",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "image/",
    "font/",
    "video/",
    "audio/",
)

_STRIPPED_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "proxy-connection",
        "upgrade-insecure-requests",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_AUTH_STRIPPED_HEADERS: frozenset[str] = frozenset(
    {
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_PLACEHOLDER_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-webhook-token",
        "x-token",
        "x-pass",
        "x-pwd",
        "x-secret-key",
        "x-api-secret",
        "x-apipilot-mock-token",
    }
)
_AUTH_SCHEME_PREFIX_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey)\s+\S", re.IGNORECASE)
_SHORT_AUTH_SCHEME_RE = re.compile(
    r"""(?i)\b(Bearer|Basic)\s+(?!\{\{[^{}]+\}\}(?:$|[\s,'\";}\]]))([^\s,'\";}\]&]+)"""
)

_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}
)
_SIMPLE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def is_sensitive_har_header(lowered_name: str) -> bool:
    """判定请求头是否携带凭据，自动豁免 x-token-type 等非敏感元数据头。"""
    lowered = lowered_name.strip().lower()
    return (
        lowered in _PLACEHOLDER_HEADER_NAMES
        or lowered in _AUTH_STRIPPED_HEADERS
        or is_sensitive_key_name(lowered)
    )


def _replace_short_auth_token(match: re.Match[str]) -> str:
    token = match.group(2)
    if (
        token.startswith("***")
        or is_pure_placeholder(token)
        or token in {"<redacted>", "<secret>"}
    ):
        return match.group(0)
    return f"{match.group(1)} ***"


def redact_short_auth_tokens(text: str) -> str:
    """兜底脱敏不足 8 字符的 Bearer/Basic 内联令牌。"""
    if not text or is_placeholder_auth_or_token(text):
        return text
    return _SHORT_AUTH_SCHEME_RE.sub(_replace_short_auth_token, text)


def _redact_har_inline_text(text: str) -> str:
    """先兜底超短认证令牌，再执行统一内联凭据脱敏。"""
    if not text or is_placeholder_auth_or_token(text):
        return text
    return redact_inline_secret_text(redact_short_auth_tokens(text))


def _sanitize_har_header_value(lowered_name: str, val: str) -> str:
    """对导入请求中的认证请求头进行占位符脱敏，严禁会话令牌明文落库与落盘。"""
    if is_placeholder_auth_or_token(val):
        return val
    if lowered_name == "authorization":
        m = _AUTH_SCHEME_PREFIX_RE.match(val.strip())
        if m:
            scheme = m.group(1).capitalize()
            if scheme.lower() == "apikey":
                scheme = "ApiKey"
            return f"{scheme} {{{{access_token}}}}"
        return "{{authorization}}"
    snake_key = lowered_name.replace("-", "_")
    return f"{{{{{snake_key}}}}}"


def _sanitize_har_payload_secrets(value: Any, *, key_hint: str | None = None) -> Any:
    """递归对导入 query/form/json 请求参数中的明文敏感凭据与内联凭据执行脱敏。"""
    if isinstance(value, dict):
        return {
            k: _sanitize_har_payload_secrets(v, key_hint=str(k))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_har_payload_secrets(item, key_hint=key_hint) for item in value]
    if isinstance(value, str):
        if key_hint and is_sensitive_key_name(key_hint):
            if value.strip() and not is_pure_placeholder(value):
                clean_var = re.sub(
                    r"[^A-Za-z0-9_]+", "_", key_hint.strip().lower()
                ).strip("_")
                return f"{{{{{clean_var or 'secret_value'}}}}}"
            return value
        if value.strip() and not is_pure_placeholder(value):
            return _redact_har_inline_text(value)
    return value


def _sanitize_har_multipart_value(value: Any, *, key_hint: str) -> Any:
    """清洗 multipart 文本字段与文件字典内容，保留文件名与 MIME 元数据。"""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for sub_key, sub_val in value.items():
            sub_key_str = str(sub_key)
            if sub_key_str in {"filename", "content_type"}:
                cleaned[sub_key_str] = sub_val
            elif sub_key_str == "content":
                cleaned[sub_key_str] = _sanitize_har_payload_secrets(
                    sub_val, key_hint=key_hint
                )
            else:
                cleaned[sub_key_str] = _sanitize_har_multipart_value(
                    sub_val, key_hint=sub_key_str
                )
        return cleaned
    if isinstance(value, list):
        return [
            _sanitize_har_multipart_value(item, key_hint=key_hint) for item in value
        ]
    return _sanitize_har_payload_secrets(value, key_hint=key_hint)


def sanitize_imported_headers(headers: dict[str, str]) -> dict[str, str]:
    """统一清洗 cURL/Postman 导入请求头：脱敏敏感凭据头并清洗内联凭据。"""
    sanitized: dict[str, str] = {}
    for key, val in headers.items():
        lowered = str(key).strip().lower()
        val_str = str(val)
        if is_sensitive_har_header(lowered):
            sanitized[key] = _sanitize_har_header_value(lowered, val_str)
        else:
            sanitized[key] = _redact_har_inline_text(val_str)
    return sanitized


class HarParseError(ValueError):
    """HAR 1.2 文件格式非法或无有效 API 流量条目时抛出。"""


@dataclass(slots=True)
class ParsedHarEntry:
    """从 HAR log.entries 中提取并清洗后的单条 API 请求记录。"""

    name: str
    module: str
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    query: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    form_body: dict[str, Any] | None = None
    multipart_body: dict[str, Any] | None = None
    raw_body: str | None = None
    expected_status: int = 200
    assertions: list[AssertionRule] = field(default_factory=list)
    response_schema: dict[str, Any] = field(default_factory=dict)

    def to_request_spec(self) -> RequestSpec:
        """转换为标准 RequestSpec 对象。"""
        return RequestSpec(
            method=self.method,
            path=self.path,
            headers=dict(self.headers),
            query=dict(self.query),
            json_body=self.json_body,
            form_body=dict(self.form_body) if self.form_body is not None else None,
            multipart_body=(
                dict(self.multipart_body) if self.multipart_body is not None else None
            ),
            raw_body=self.raw_body,
        )


@dataclass(slots=True)
class ParsedHarArchive:
    """HAR 1.2 归档解析结果。"""

    archive_title: str
    entries: list[ParsedHarEntry] = field(default_factory=list)


def _infer_json_schema(value: Any, *, depth: int = 0) -> dict[str, Any]:
    """根据录制响应体推演轻量 JSON Schema 骨架。"""
    if depth >= 4:
        return {}
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if isinstance(value, list):
        item_schema = _infer_json_schema(value[0], depth=depth + 1) if value else {}
        return {"type": "array", "items": item_schema}
    if isinstance(value, dict):
        props: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 20:
                break
            props[str(k)] = _infer_json_schema(v, depth=depth + 1)
        return {"type": "object", "properties": props}
    return {}


def _is_static_asset(
    path: str,
    response_mime: str,
    headers: dict[str, str],
    status_code: int,
) -> bool:
    lowered_path = path.lower()
    if lowered_path.endswith(_STATIC_EXTENSIONS):
        return True
    lowered_mime = response_mime.split(";", 1)[0].strip().lower()
    if lowered_mime and any(lowered_mime.startswith(prefix) for prefix in _STATIC_MIME_PREFIXES):
        return True
    if status_code == 101 or headers.get("upgrade", "").lower() == "websocket":
        return True
    return False


def _extract_request_body(
    post_data: Any,
) -> tuple[Any, dict[str, Any] | None, dict[str, Any] | None, str | None]:
    if not isinstance(post_data, dict):
        return None, None, None, None
    mime_type = str(post_data.get("mimeType") or "").lower()
    raw_text = post_data.get("text")
    params = post_data.get("params")

    if "multipart/form-data" in mime_type and isinstance(params, list):
        multipart: dict[str, Any] = {}
        for param in params:
            if not isinstance(param, dict):
                continue
            pname = str(param.get("name") or "").strip()
            if not pname:
                continue
            filename = param.get("fileName")
            if isinstance(filename, str) and filename:
                entry: dict[str, Any] = {
                    "filename": filename,
                    "content": str(param.get("value") or "har-recorded-binary"),
                }
                ctype = param.get("contentType")
                if isinstance(ctype, str) and ctype:
                    entry["content_type"] = ctype
                if pname in multipart:
                    existing = multipart[pname]
                    if isinstance(existing, list):
                        existing.append(entry)
                    else:
                        multipart[pname] = [existing, entry]
                else:
                    multipart[pname] = entry
            else:
                multipart[pname] = str(param.get("value") or "")
        return None, None, multipart or None, None

    if "application/x-www-form-urlencoded" in mime_type:
        form: dict[str, Any] = {}
        if isinstance(params, list) and params:
            for param in params:
                if isinstance(param, dict) and param.get("name"):
                    form[str(param["name"])] = str(param.get("value") or "")
        elif isinstance(raw_text, str) and raw_text:
            parsed = parse_qs(raw_text, keep_blank_values=True)
            for k, vals in parsed.items():
                form[k] = vals[0] if len(vals) == 1 else vals
        return None, form or None, None, None

    if isinstance(raw_text, str) and raw_text.strip():
        stripped = raw_text.strip()
        if "json" in mime_type or stripped.startswith(("{", "[")):
            try:
                return bounded_json_loads(raw_text, max_depth=64), None, None, None
            except (JsonDepthLimitError, ValueError, RecursionError):
                pass
        return None, None, None, raw_text

    return None, None, None, None


def _build_assertions_and_schema(
    expected_status: int,
    response_mime: str,
    response_text: Any,
) -> tuple[list[AssertionRule], dict[str, Any]]:
    assertions: list[AssertionRule] = [
        AssertionRule(type="status_code", target="", expected=expected_status)
    ]
    response_schema: dict[str, Any] = {}
    if not isinstance(response_text, str) or not response_text.strip():
        return assertions, response_schema

    stripped = response_text.strip()
    if "json" not in response_mime.lower() and not stripped.startswith(("{", "[")):
        return assertions, response_schema

    try:
        parsed_body = bounded_json_loads(response_text, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError):
        return assertions, response_schema

    inferred = _infer_json_schema(parsed_body)
    response_schema = {
        "status_code": str(expected_status),
        "content_type": "application/json",
        "schema": inferred,
        "responses": {
            str(expected_status): {
                "content_type": "application/json",
                "schema": inferred,
            }
        },
    }

    if isinstance(parsed_body, dict):
        added = 0
        for key, val in parsed_body.items():
            if added >= 4:
                break
            key_str = str(key)
            if not _SIMPLE_KEY_RE.match(key_str):
                continue
            target = f"$.{key_str}"
            if is_sensitive_key_name(key_str):
                # 敏感字段禁止将明文 Token/密码写死为 jsonpath_eq 断言
                assertions.append(
                    AssertionRule(type="jsonpath_exists", target=target, expected=True)
                )
            elif isinstance(val, str) and _redact_har_inline_text(val) != val:
                # 非敏感字段若内联 Bearer/SK/KV 凭据，同样降级为 exists 防明文落库
                assertions.append(
                    AssertionRule(type="jsonpath_exists", target=target, expected=True)
                )
            elif isinstance(val, str | int | float | bool):
                # 字符串过长时不硬编码精确值，改用 exists 避免误脆弱
                if isinstance(val, str) and len(val) > 120:
                    assertions.append(
                        AssertionRule(type="jsonpath_exists", target=target, expected=True)
                    )
                else:
                    assertions.append(
                        AssertionRule(type="jsonpath_eq", target=target, expected=val)
                    )
            else:
                assertions.append(
                    AssertionRule(type="jsonpath_exists", target=target, expected=True)
                )
            added += 1
    elif isinstance(parsed_body, list):
        assertions.append(AssertionRule(type="jsonpath_type", target="$", expected="array"))

    return assertions, response_schema


def parse_har_bytes(
    raw_bytes: bytes,
    *,
    host_filter: str | None = None,
    path_prefix: str | None = None,
    max_entries: int = 200,
) -> ParsedHarArchive:
    """解析 HAR 1.2 字节流，过滤静态资源与非目标主机后输出标准请求列表。"""
    if not raw_bytes or not raw_bytes.strip():
        raise HarParseError("HAR 文件内容为空")
    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HarParseError(f"HAR 文件 JSON 解析失败: {exc}") from exc
    try:
        document = bounded_json_loads(decoded, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise HarParseError(f"HAR 文件 JSON 解析失败: {exc}") from exc

    if not isinstance(document, dict):
        raise HarParseError("HAR 根节点必须为 JSON 对象")
    log = document.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise HarParseError("HAR 缺少标准 log.entries 数组")

    title = "HAR Recording"
    pages = log.get("pages")
    if isinstance(pages, list) and pages and isinstance(pages[0], dict):
        page_title = str(pages[0].get("title") or "").strip()
        if page_title:
            title = page_title[:120]
    elif isinstance(log.get("creator"), dict):
        creator_name = str(log["creator"].get("name") or "").strip()
        if creator_name:
            title = f"{creator_name} HAR"[:120]

    normalized_host = host_filter.strip().lower() if host_filter and host_filter.strip() else None
    normalized_prefix: str | None = None
    if path_prefix and path_prefix.strip():
        normalized_prefix = "/" + path_prefix.strip().lstrip("/")

    limit = max(1, min(int(max_entries), 1000))
    parsed_entries: list[ParsedHarEntry] = []

    for raw_entry in log["entries"]:
        if len(parsed_entries) >= limit:
            break
        if not isinstance(raw_entry, dict):
            continue
        req = raw_entry.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").strip().upper()
        if method not in _ALLOWED_METHODS:
            continue

        raw_url = str(req.get("url") or "").strip()
        if not raw_url:
            continue
        split_url = urlsplit(raw_url)
        if split_url.scheme.lower() not in {"http", "https"}:
            continue

        if normalized_host:
            netloc_lower = split_url.netloc.lower()
            hostname_lower = (split_url.hostname or "").lower()
            if normalized_host not in {netloc_lower, hostname_lower}:
                continue

        req_path = split_url.path or "/"
        if not req_path.startswith("/"):
            req_path = "/" + req_path
        if normalized_prefix and not req_path.startswith(normalized_prefix):
            continue
        req_path = _redact_har_inline_text(req_path)

        raw_headers_dict: dict[str, str] = {}
        clean_headers: dict[str, str] = {}
        if isinstance(req.get("headers"), list):
            for hdr in req["headers"]:
                if not isinstance(hdr, dict):
                    continue
                hname = str(hdr.get("name") or "").strip()
                if not hname:
                    continue
                hval = str(hdr.get("value") or "")
                lowered_name = hname.lower()
                raw_headers_dict[lowered_name] = hval
                if hname.startswith(":") or lowered_name in _STRIPPED_HEADERS:
                    continue
                if is_sensitive_har_header(lowered_name):
                    hval = _sanitize_har_header_value(lowered_name, hval)
                else:
                    hval = _redact_har_inline_text(hval)
                clean_headers[hname] = hval

        raw_resp = raw_entry.get("response")
        resp: dict[str, Any] = raw_resp if isinstance(raw_resp, dict) else {}
        try:
            raw_status = int(resp.get("status") or 200)
        except (TypeError, ValueError):
            raw_status = 200
        expected_status = raw_status if 200 <= raw_status <= 599 else 200

        raw_content = resp.get("content")
        resp_content: dict[str, Any] = raw_content if isinstance(raw_content, dict) else {}
        resp_mime = str(resp_content.get("mimeType") or "")

        if _is_static_asset(req_path, resp_mime, raw_headers_dict, raw_status):
            continue

        query: dict[str, Any] = {}
        raw_qs = req.get("queryString")
        if isinstance(raw_qs, list) and raw_qs:
            for item in raw_qs:
                if not isinstance(item, dict):
                    continue
                qname = str(item.get("name") or "").strip()
                if not qname:
                    continue
                qval = str(item.get("value") or "")
                if qname in query:
                    existing = query[qname]
                    if isinstance(existing, list):
                        existing.append(qval)
                    else:
                        query[qname] = [existing, qval]
                else:
                    query[qname] = qval
        elif split_url.query:
            for qk, qvals in parse_qs(split_url.query, keep_blank_values=True).items():
                query[qk] = qvals[0] if len(qvals) == 1 else qvals

        raw_post_data = req.get("postData")
        json_body, form_body, multipart_body, raw_body = _extract_request_body(
            raw_post_data if isinstance(raw_post_data, dict) else None
        )
        query = _sanitize_har_payload_secrets(query)
        if json_body is not None:
            json_body = _sanitize_har_payload_secrets(json_body)
        if form_body is not None:
            form_body = _sanitize_har_payload_secrets(form_body)
        if multipart_body is not None:
            multipart_body = {
                str(k): _sanitize_har_multipart_value(v, key_hint=str(k))
                for k, v in multipart_body.items()
            }
        if raw_body is not None:
            raw_body = _redact_har_inline_text(raw_body)
        assertions, response_schema = _build_assertions_and_schema(
            expected_status,
            resp_mime,
            resp_content.get("text"),
        )

        parsed_entries.append(
            ParsedHarEntry(
                name=f"{method} {req_path}"[:250],
                module=infer_module_from_path(req_path),
                method=method,
                path=req_path,
                headers=clean_headers,
                query=query,
                json_body=json_body,
                form_body=form_body,
                multipart_body=multipart_body,
                raw_body=raw_body,
                expected_status=expected_status,
                assertions=assertions,
                response_schema=response_schema,
            )
        )

    if not parsed_entries:
        raise HarParseError("HAR 文件过滤静态资源与条件后未包含有效 API 请求条目")

    return ParsedHarArchive(archive_title=title, entries=parsed_entries)
