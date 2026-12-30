"""录制条目依赖串联合成器：识别动态令牌/主键并生成带 ExtractRule 与 depends_on 的用例。"""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    bounded_json_loads,
    redact_inline_secret_text,
    redact_sensitive_payload,
)
from api_pilot.schemas.test_case import (
    ALLOWED_HTTP_METHODS,
    TestCaseSpec,
    infer_module_from_path,
)
from api_pilot.specs.har_parser import (
    _STRIPPED_HEADERS,
    _sanitize_har_payload_secrets,
    redact_short_auth_tokens,
    sanitize_imported_headers,
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER_SPLIT_RE = re.compile(r"(\{\{[^{}]+\}\})")


@dataclass(slots=True)
class _FlowRequest:
    """规范化后的单条录制请求/响应视图。"""

    method: str
    path: str
    query: dict[str, Any]
    headers: dict[str, str]
    json_body: Any
    status_code: int
    response_json: Any
    index: int


@dataclass(slots=True)
class _ExtractCandidate:
    """从前序 2xx JSON 响应中识别出的可提取变量。"""

    var_name: str
    jsonpath: str
    literal: str
    int_value: int | None
    sensitive: bool
    producer_index: int
    used: bool = False


def _parse_headers(raw_headers: Any) -> dict[str, str]:
    """兼容 HAR headers 列表与扁平字典两种请求头形态。"""
    headers: dict[str, str] = {}
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            headers[name] = str(item.get("value") or "")
    elif isinstance(raw_headers, dict):
        for raw_key, value in raw_headers.items():
            name = str(raw_key).strip()
            if not name:
                continue
            headers[name] = str(value) if value is not None else ""
    return headers


def _add_query_value(query: dict[str, Any], name: str, value: Any) -> None:
    if name in query:
        existing = query[name]
        if isinstance(existing, list):
            existing.append(value)
        else:
            query[name] = [existing, value]
    else:
        query[name] = value


def _parse_query(raw_query: Any) -> dict[str, Any]:
    """解析 HAR queryString 列表、query_items 列表或扁平 query 字典。"""
    query: dict[str, Any] = {}
    if isinstance(raw_query, list):
        for item in raw_query:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            value = item.get("value")
            _add_query_value(query, name, "" if value is None else str(value))
    elif isinstance(raw_query, dict):
        for raw_key, value in raw_query.items():
            name = str(raw_key).strip()
            if not name:
                continue
            query[name] = copy.deepcopy(value)
    return query


def _parse_url_query(query_str: str) -> dict[str, Any]:
    query: dict[str, Any] = {}
    if not query_str:
        return query
    for name, value in parse_qsl(query_str, keep_blank_values=True):
        if name:
            _add_query_value(query, name, value)
    return query


def _parse_json_text(text: Any, mime: str = "") -> Any:
    """仅当文本疑似 JSON 时解析，失败返回 None。"""
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    if "json" not in mime.lower() and not stripped.startswith(("{", "[")):
        return None
    try:
        return bounded_json_loads(stripped, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError):
        return None


def _parse_entry(entry: dict[str, Any], index: int) -> _FlowRequest | None:
    """从 HAR entry 或扁平录制条目字典中提取请求/响应信息。"""
    raw_request = entry.get("request")
    req: dict[str, Any] = raw_request if isinstance(raw_request, dict) else entry
    method = str(req.get("method") or "GET").strip().upper()
    if method not in ALLOWED_HTTP_METHODS:
        return None

    raw_url = str(req.get("url") or "").strip()
    path = ""
    url_query_str = ""
    if raw_url:
        parsed_url = urlsplit(raw_url)
        path = parsed_url.path or "/"
        url_query_str = parsed_url.query
    if not path:
        raw_path = str(req.get("path") or req.get("raw_path") or "/").strip() or "/"
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        path = raw_path

    query = _parse_url_query(url_query_str)
    raw_query = req.get("queryString")
    if raw_query is None:
        raw_query = req.get("query_items")
    if raw_query is None:
        raw_query = req.get("query")
    if raw_query:
        parsed_query = _parse_query(raw_query)
        if parsed_query:
            query = parsed_query

    raw_headers = req.get("headers")
    if raw_headers is None:
        raw_headers = req.get("request_headers")
    headers = _parse_headers(raw_headers)

    json_body: Any = None
    if req.get("json_body") is not None:
        json_body = copy.deepcopy(req.get("json_body"))
    else:
        post_data = req.get("postData")
        if isinstance(post_data, dict):
            mime_type = str(post_data.get("mimeType") or "")
            parsed_body = _parse_json_text(post_data.get("text"), mime_type)
            if parsed_body is not None:
                json_body = parsed_body
        if json_body is None:
            flat_body_text = req.get("request_body_text")
            if flat_body_text is None:
                flat_body_text = req.get("raw_body")
            parsed_flat = _parse_json_text(flat_body_text)
            if parsed_flat is not None:
                json_body = parsed_flat

    raw_response = entry.get("response")
    resp: dict[str, Any] = raw_response if isinstance(raw_response, dict) else {}
    raw_status = resp.get("status") if resp else entry.get("status_code")
    if raw_status is None:
        raw_status = entry.get("response_status", 200)
    try:
        status_code = int(raw_status)
    except (TypeError, ValueError):
        status_code = 200

    response_json: Any = None
    if 200 <= status_code < 300:
        if resp:
            raw_content = resp.get("content")
            content: dict[str, Any] = raw_content if isinstance(raw_content, dict) else {}
            parsed_resp = _parse_json_text(
                content.get("text"), str(content.get("mimeType") or "")
            )
            if parsed_resp is not None:
                response_json = parsed_resp
        if response_json is None:
            for key in ("response_body", "response_json"):
                candidate = entry.get(key)
                if isinstance(candidate, (dict, list)):
                    response_json = copy.deepcopy(candidate)
                    break
                if isinstance(candidate, str):
                    parsed_candidate = _parse_json_text(candidate)
                    if parsed_candidate is not None:
                        response_json = parsed_candidate
                        break
        if response_json is None:
            parsed_resp_text = _parse_json_text(entry.get("response_body_text"))
            if parsed_resp_text is not None:
                response_json = parsed_resp_text

    return _FlowRequest(
        method=method,
        path=path,
        query=query,
        headers=headers,
        json_body=json_body,
        status_code=status_code,
        response_json=response_json,
        index=index,
    )


def _entry_timestamp(entry: dict[str, Any]) -> str:
    raw = entry.get("startedDateTime")
    if not isinstance(raw, str) or not raw.strip():
        raw = entry.get("started_datetime_iso")
    return raw.strip() if isinstance(raw, str) else ""


def _ordered_entries(entries: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """存在完整时间戳时按时间排序，否则保持输入顺序。"""
    dict_entries = [entry for entry in entries if isinstance(entry, dict)]
    if dict_entries and all(_entry_timestamp(entry) for entry in dict_entries):
        return sorted(dict_entries, key=_entry_timestamp)
    return dict_entries


def _is_candidate_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in {"token", "access_token", "refresh_token", "id", "uuid"}:
        return True
    return lowered.endswith(("_token", "_id", "_uuid"))


def _is_sensitive_candidate(key: str) -> bool:
    lowered = key.strip().lower()
    return any(part in lowered for part in ("token", "secret", "password"))


def _candidate_literal(value: Any) -> tuple[str, int | None] | None:
    """字符串长度 >= 4 或正整数 >= 100 才作为可提取字面值，避免短值误匹配。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value >= 100:
            return str(value), value
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if len(cleaned) < 4:
            return None
        if "***" in cleaned or "{{" in cleaned:
            return None
        return cleaned, None
    return None


def _make_var_name(key: str, used_var_names: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_]+", "_", key.strip().lower()).strip("_") or "var"
    if base[0].isdigit():
        base = f"v_{base}"
    base = base[:80]
    candidate = base
    suffix = 2
    while candidate in used_var_names:
        candidate = f"{base}_{suffix}"[:100]
        suffix += 1
    used_var_names.add(candidate)
    return candidate


def _build_jsonpath(parts: Sequence[str | int]) -> str:
    out = "$"
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        elif _IDENTIFIER_RE.match(part):
            out += f".{part}"
        else:
            escaped = part.replace("'", "\\'")
            out += f"['{escaped}']"
    return out


def _collect_candidates(
    data: Any,
    *,
    producer_index: int,
    used_var_names: set[str],
) -> list[_ExtractCandidate]:
    """递归扫描 2xx JSON 响应，收集令牌与主键候选字段。"""
    candidates: list[_ExtractCandidate] = []

    def _walk(node: Any, parts: list[str | int]) -> None:
        if isinstance(node, dict):
            for raw_key, value in node.items():
                key = str(raw_key)
                next_parts: list[str | int] = [*parts, key]
                if _is_candidate_key(key) and not isinstance(value, (dict, list)):
                    literal_info = _candidate_literal(value)
                    if literal_info is not None:
                        literal, int_value = literal_info
                        candidates.append(
                            _ExtractCandidate(
                                var_name=_make_var_name(key, used_var_names),
                                jsonpath=_build_jsonpath(next_parts),
                                literal=literal,
                                int_value=int_value,
                                sensitive=_is_sensitive_candidate(key),
                                producer_index=producer_index,
                            )
                        )
                if isinstance(value, (dict, list)):
                    _walk(value, next_parts)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, [*parts, idx])

    _walk(data, [])
    return candidates


def _replace_literal_in_text(text: str, candidate: _ExtractCandidate) -> tuple[str, bool]:
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(candidate.literal) + r"(?![A-Za-z0-9_])"
    placeholder = f"{{{{{candidate.var_name}}}}}"
    replaced, count = re.subn(pattern, placeholder, text)
    return replaced, count > 0


class _Substitutor:
    """按字面值精准替换为 {{var_name}}，并记录命中的前序变量与依赖。"""

    def __init__(self, candidates: Sequence[_ExtractCandidate], depends: set[int]) -> None:
        self._candidates = sorted(candidates, key=lambda c: len(c.literal), reverse=True)
        self._depends = depends

    def _hit(self, candidate: _ExtractCandidate) -> None:
        candidate.used = True
        self._depends.add(candidate.producer_index)

    def text(self, value: str) -> str:
        parts = _PLACEHOLDER_SPLIT_RE.split(value)
        # 仅对非占位符片段执行替换，避免误伤已生成的 {{var}} 模板
        for idx in range(0, len(parts), 2):
            segment = parts[idx]
            for candidate in self._candidates:
                segment, hit = _replace_literal_in_text(segment, candidate)
                if hit:
                    self._hit(candidate)
            parts[idx] = segment
        return "".join(parts)

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            for candidate in self._candidates:
                if candidate.int_value is not None and value == candidate.int_value:
                    self._hit(candidate)
                    return f"{{{{{candidate.var_name}}}}}"
            return value
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.value(item) for item in value]
        return value


def _build_request_dict(
    req: _FlowRequest,
    substitutor: _Substitutor,
    *,
    secret_literals: Sequence[str],
) -> dict[str, Any]:
    new_path = substitutor.text(req.path) or "/"
    new_path = redact_inline_secret_text(redact_short_auth_tokens(new_path))
    filtered_headers: dict[str, str] = {}
    for name, value in req.headers.items():
        stripped_name = name.strip()
        lowered = stripped_name.lower()
        if not stripped_name or stripped_name.startswith(":") or lowered in _STRIPPED_HEADERS:
            continue
        filtered_headers[stripped_name] = substitutor.text(value)
    sanitized_headers = sanitize_imported_headers(filtered_headers)

    new_query = substitutor.value(copy.deepcopy(req.query))
    sanitized_query = (
        _sanitize_har_payload_secrets(new_query) if isinstance(new_query, dict) else {}
    )
    new_json_body: Any = None
    if req.json_body is not None:
        new_json_body = substitutor.value(copy.deepcopy(req.json_body))
        new_json_body = _sanitize_har_payload_secrets(new_json_body)

    request_dict: dict[str, Any] = {
        "method": req.method,
        "path": new_path,
        "headers": sanitized_headers,
        "query": sanitized_query,
        "json_body": new_json_body,
    }
    if secret_literals:
        redacted = redact_sensitive_payload(
            request_dict,
            sensitive_values=secret_literals,
            mask_sensitive_keys=False,
        )
        if isinstance(redacted, dict):
            request_dict = redacted
    return request_dict


def _append_extract_rule(
    raw_cases: list[dict[str, Any]],
    candidate: _ExtractCandidate,
) -> None:
    producer = raw_cases[candidate.producer_index]
    extracts = producer["extract"]
    if not isinstance(extracts, list):
        return
    for existing in extracts:
        if (
            isinstance(existing, dict)
            and existing.get("var_name") == candidate.var_name
            and existing.get("jsonpath") == candidate.jsonpath
        ):
            return
    extracts.append(
        {
            "var_name": candidate.var_name,
            "source": "json",
            "jsonpath": candidate.jsonpath,
            "sensitive": candidate.sensitive,
        }
    )


def synthesize_recorded_flow(
    entries: Sequence[dict[str, Any]],
    *,
    max_cases: int = 30,
) -> list[dict[str, Any]]:
    """将按时间序排列的录制条目合成为带 ExtractRule / depends_on 的 TestCaseSpec 字典列表。"""
    limit = max(0, int(max_cases))
    if limit == 0:
        return []

    parsed_requests: list[_FlowRequest] = []
    for entry in _ordered_entries(entries):
        if len(parsed_requests) >= limit:
            break
        flow_req = _parse_entry(entry, len(parsed_requests))
        if flow_req is not None:
            parsed_requests.append(flow_req)

    if not parsed_requests:
        return []

    raw_cases: list[dict[str, Any]] = []
    known_candidates: list[_ExtractCandidate] = []
    secret_literals: list[str] = []
    used_var_names: set[str] = set()
    extracted_seen: set[tuple[int, str]] = set()

    for idx, flow_req in enumerate(parsed_requests):
        depends: set[int] = set()
        substitutor = _Substitutor(known_candidates, depends)
        request_dict = _build_request_dict(
            flow_req,
            substitutor,
            secret_literals=secret_literals,
        )
        new_path = str(request_dict.get("path") or "/")
        case_code = f"TC_FLOW_{idx + 1:03d}"
        raw_cases.append(
            {
                "case_code": case_code,
                "module": infer_module_from_path(new_path),
                "name": f"{flow_req.method} {new_path}"[:255],
                "case_type": "positive",
                "priority": "P1",
                "depends_on": [f"TC_FLOW_{dep + 1:03d}" for dep in sorted(depends)],
                "request": request_dict,
                "extract": [],
                "assertions": [
                    {
                        "type": "status_code",
                        "target": "",
                        "expected": flow_req.status_code,
                    }
                ],
            }
        )

        for candidate in known_candidates:
            key = (candidate.producer_index, candidate.var_name)
            if candidate.used and key not in extracted_seen:
                _append_extract_rule(raw_cases, candidate)
                extracted_seen.add(key)

        new_candidates = _collect_candidates(
            flow_req.response_json,
            producer_index=idx,
            used_var_names=used_var_names,
        )
        for candidate in new_candidates:
            known_candidates.append(candidate)
            if candidate.sensitive:
                secret_literals.append(candidate.literal)

    result: list[dict[str, Any]] = []
    for raw_case in raw_cases:
        spec = TestCaseSpec.model_validate(raw_case)
        result.append(spec.model_dump(mode="json", exclude_none=True))
    return result
