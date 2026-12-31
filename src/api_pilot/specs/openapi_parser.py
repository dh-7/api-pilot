"""OpenAPI 3.x specification parser and $ref expander (ADR-003)."""

from __future__ import annotations

import base64
import io
import json
import math
import posixpath
import re
import stat
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import PurePosixPath
from typing import Any, cast
from urllib.parse import unquote

import yaml

from api_pilot.core.security import safe_load_yaml_bounded
from api_pilot.specs.schema_utils import compute_contract_hash

HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)
_OPENAPI_3_VERSION_RE = re.compile(r"^3\.\d+(?:\.\d+)?(?:[-+].*)?$")


class OpenAPIParseError(ValueError):
    """Raised when an OpenAPI document is malformed, unsupported, or has broken $ref pointers."""


_MAX_ENDPOINT_DESCRIPTION_LEN = 4000
_MAX_ENDPOINT_SUMMARY_LEN = 500
_MAX_ENDPOINT_PATH_LEN = 500


def _strip_control_chars(raw: str) -> str:
    """移除 NUL/DEL 等控制字符（保留换行与制表），避免写库触发 PostgreSQL DataError。"""
    return "".join(
        ch
        for ch in raw
        if ch != "\x00"
        and ord(ch) != 127
        and (ord(ch) >= 32 or ch in {"\n", "\r", "\t"})
    )


def _clean_description(raw: Any) -> str | None:
    """规范化并截断 OpenAPI operation/path description，避免超长文本撑爆提示词。"""
    if not isinstance(raw, str):
        return None
    cleaned = _strip_control_chars(raw).strip()
    if not cleaned:
        return None
    return cleaned[:_MAX_ENDPOINT_DESCRIPTION_LEN]


def _clean_summary(raw: Any) -> str | None:
    """移除摘要中的 NUL/控制字符并截断至数据库列长度上限。"""
    if not isinstance(raw, str):
        return None
    return _strip_control_chars(raw)[:_MAX_ENDPOINT_SUMMARY_LEN]


def _validate_openapi_path(path: str) -> None:
    """拦截超长或含 NUL/控制字符的路径，避免写库触发 PostgreSQL DataError。"""
    if len(path) > _MAX_ENDPOINT_PATH_LEN or any(
        ch == "\x00" or ord(ch) < 32 for ch in path
    ):
        raise OpenAPIParseError(
            f"Invalid OpenAPI path {path[:64]!r}: must be <= "
            f"{_MAX_ENDPOINT_PATH_LEN} chars and contain no control characters"
        )


@dataclass(slots=True)
class ParsedEndpoint:
    """Normalized internal contract for a single OpenAPI operation."""

    method: str
    path: str
    summary: str | None = None
    description: str | None = None
    tags: list[str] = field(default_factory=list)
    request_schema: dict[str, Any] = field(default_factory=dict)
    response_schema: dict[str, Any] = field(default_factory=dict)
    is_spec_deprecated: bool = False
    contract_version: str | None = None
    contract_hash: str = ""


class OpenAPIParser:
    """Stateless OpenAPI 3.x parser that expands internal $ref pointers and normalizes endpoints."""

    def __init__(
        self,
        document: dict[str, Any],
        max_depth: int = 64,
        *,
        docs_by_path: dict[str, dict[str, Any]] | None = None,
        current_doc_path: str = "",
        max_resolved_nodes: int = 1_000_000,
        max_nodes_per_operation: int = 50_000,
    ) -> None:
        self.document = document
        self.max_depth = max_depth
        self.docs_by_path = dict(docs_by_path or {})
        self.current_doc_path = current_doc_path
        self.root_doc_path = current_doc_path
        self.max_resolved_nodes = max(100, int(max_resolved_nodes))
        self.max_nodes_per_operation = max(100, int(max_nodes_per_operation))
        self._resolved_nodes = 0
        self._operation_resolved_nodes = 0

    def parse(self) -> list[ParsedEndpoint]:
        """Validate the OpenAPI 3.x root structure and extract normalized endpoints."""
        self._resolved_nodes = 0
        self._validate_root()
        raw_paths = self.document["paths"]
        endpoints: list[ParsedEndpoint] = []

        for path, raw_path_item in raw_paths.items():
            if not isinstance(path, str):
                raise OpenAPIParseError(f"Invalid path key in OpenAPI paths: {path!r}")
            _validate_openapi_path(path)
            if not isinstance(raw_path_item, dict):
                raise OpenAPIParseError(f"Path item for {path!r} must be a JSON object")

            path_item, path_doc_path = self._resolve_path_item(raw_path_item)
            path_level_params = path_item.get("parameters")
            path_summary = (
                path_item["summary"] if isinstance(path_item.get("summary"), str) else None
            )
            path_description = _clean_description(path_item.get("description"))

            for method_key, raw_operation in path_item.items():
                method_lower = method_key.lower()
                if method_lower not in HTTP_METHODS:
                    continue
                if not isinstance(raw_operation, dict):
                    raise OpenAPIParseError(
                        f"Operation {method_lower.upper()} {path} must be a JSON object"
                    )

                prev_doc_path = self.current_doc_path
                self.current_doc_path = path_doc_path
                try:
                    endpoints.append(
                        self._parse_operation(
                            method=method_lower.upper(),
                            path=path,
                            operation=raw_operation,
                            path_level_params=path_level_params,
                            path_summary=path_summary,
                            path_description=path_description,
                        )
                    )
                finally:
                    self.current_doc_path = prev_doc_path

        return endpoints

    def _validate_root(self) -> None:
        if not isinstance(self.document, dict):
            raise OpenAPIParseError("OpenAPI document root must be a JSON object")

        version = self.document.get("openapi")
        if not isinstance(version, str) or not _OPENAPI_3_VERSION_RE.match(version.strip()):
            raise OpenAPIParseError(
                f"Unsupported or missing OpenAPI version: {version!r}; expected OpenAPI 3.x"
            )

        paths = self.document.get("paths")
        if not isinstance(paths, dict):
            raise OpenAPIParseError("OpenAPI document must contain a 'paths' object")

    def _resolve_path_item(self, raw_path_item: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """循环展开链式 path-level $ref（含环与深度限制），保持外层 sibling 覆盖优先级。"""
        current = raw_path_item
        curr_doc_path = self.current_doc_path
        seen_refs: set[str] = set()
        depth = 0
        while "$ref" in current:
            if depth >= self.max_depth:
                raise OpenAPIParseError(
                    f"Path item $ref chain exceeded max_depth ({self.max_depth})"
                )
            ref = current["$ref"]
            if not isinstance(ref, str):
                raise OpenAPIParseError("Path item $ref must be a string")
            target_doc_path, pointer = self._split_and_normalize_ref(ref, curr_doc_path)
            canonical_ref = f"{target_doc_path}{pointer}"
            if canonical_ref in seen_refs:
                raise OpenAPIParseError(f"Circular path item $ref detected: {ref!r}")
            seen_refs.add(canonical_ref)
            target = self._lookup_pointer_in_doc(target_doc_path, pointer, raw_ref=ref)
            if not isinstance(target, dict):
                raise OpenAPIParseError(f"Resolved path item $ref {ref!r} is not an object")
            merged = dict(target)
            for key, value in current.items():
                if key != "$ref":
                    merged[key] = value
            current = merged
            curr_doc_path = target_doc_path
            depth += 1
        return current, curr_doc_path

    def _parse_operation(
        self,
        *,
        method: str,
        path: str,
        operation: dict[str, Any],
        path_level_params: Any,
        path_summary: str | None,
        path_description: str | None = None,
    ) -> ParsedEndpoint:
        self._operation_resolved_nodes = 0
        summary_val = operation.get("summary")
        summary = _clean_summary(
            summary_val if isinstance(summary_val, str) else path_summary
        )
        description = _clean_description(operation.get("description")) or path_description

        raw_tags = operation.get("tags")
        tags = [str(tag) for tag in raw_tags] if isinstance(raw_tags, list) else []

        raw_security = (
            operation.get("security")
            if "security" in operation
            else self.document.get("security")
        )
        request_schema = self._extract_request_schema(
            path_level_params=path_level_params,
            operation_params=operation.get("parameters"),
            request_body=operation.get("requestBody"),
            raw_security=raw_security,
        )
        response_schema = self._extract_response_schema(operation.get("responses"))
        raw_info = self.document.get("info")
        contract_version = (
            str(raw_info["version"]).strip()[:64]
            if isinstance(raw_info, dict) and raw_info.get("version") is not None
            else None
        )
        is_spec_deprecated = bool(operation.get("deprecated") is True)
        try:
            contract_hash = compute_contract_hash(request_schema, response_schema)
        except (TypeError, ValueError) as exc:
            raise OpenAPIParseError(f"Invalid OpenAPI contract schema: {exc}") from exc

        return ParsedEndpoint(
            method=method,
            path=path,
            summary=summary,
            description=description,
            tags=tags,
            request_schema=request_schema,
            response_schema=response_schema,
            is_spec_deprecated=is_spec_deprecated,
            contract_version=contract_version,
            contract_hash=contract_hash,
        )

    def _extract_request_schema(
        self,
        *,
        path_level_params: Any,
        operation_params: Any,
        request_body: Any,
        raw_security: Any = None,
    ) -> dict[str, Any]:
        merged_params: dict[tuple[str, str], dict[str, Any]] = {}

        for param_list in (path_level_params, operation_params):
            if param_list is None:
                continue
            if not isinstance(param_list, list):
                raise OpenAPIParseError("Operation 'parameters' must be a list")
            for raw_param in param_list:
                resolved_param = self.resolve_node(raw_param)
                if not isinstance(resolved_param, dict):
                    raise OpenAPIParseError("Resolved parameter entry must be a JSON object")
                name = resolved_param.get("name")
                location = resolved_param.get("in")
                if not isinstance(name, str) or not isinstance(location, str):
                    raise OpenAPIParseError(
                        "OpenAPI parameter must contain string 'name' and 'in' fields"
                    )
                merged_params[(name, location.lower())] = resolved_param

        path_params: dict[str, Any] = {}
        query_params: dict[str, Any] = {}
        header_params: dict[str, Any] = {}
        cookie_params: dict[str, Any] = {}

        for (name, location), param in merged_params.items():
            param_schema = param.get("schema")
            entry: dict[str, Any] = {
                "required": bool(param.get("required", False)) or location == "path",
                "schema": param_schema if isinstance(param_schema, dict) else {},
            }
            if isinstance(param.get("description"), str):
                entry["description"] = param["description"]
            if "example" in param:
                entry["example"] = param["example"]

            if location == "path":
                path_params[name] = entry
            elif location == "query":
                query_params[name] = entry
            elif location == "header":
                header_params[name] = entry
            elif location == "cookie":
                cookie_params[name] = entry

        body_payload: dict[str, Any] = {}
        if request_body is not None:
            resolved_body = self.resolve_node(request_body)
            if not isinstance(resolved_body, dict):
                raise OpenAPIParseError("Resolved requestBody must be a JSON object")
            content = resolved_body.get("content")
            if isinstance(content, dict) and content:
                content_type, media_schema = self._pick_media_schema(content)
                body_payload = {
                    "required": bool(resolved_body.get("required", False)),
                    "content_type": content_type,
                    "schema": media_schema,
                }
                alt_types: dict[str, Any] = {}
                for mt, mobj in content.items():
                    mt_str = str(mt)
                    if mt_str != content_type and isinstance(mobj, dict):
                        alt_schema = mobj.get("schema")
                        alt_types[mt_str] = alt_schema if isinstance(alt_schema, dict) else {}
                if alt_types:
                    body_payload["alt_content_types"] = alt_types
                if isinstance(resolved_body.get("description"), str):
                    body_payload["description"] = resolved_body["description"]

        security = self._extract_security_requirements(raw_security)

        result: dict[str, Any] = {
            "path_params": path_params,
            "query_params": query_params,
            "header_params": header_params,
            "body": body_payload,
        }
        if cookie_params:
            result["cookie_params"] = cookie_params
        if security:
            result["security"] = security
        return result

    def _extract_security_requirements(self, raw_security: Any) -> list[dict[str, Any]]:
        """Resolve OpenAPI security requirements against components.securitySchemes."""
        if not isinstance(raw_security, list):
            return []

        components = self.document.get("components")
        raw_schemes = (
            components.get("securitySchemes") if isinstance(components, dict) else None
        )
        schemes_map = raw_schemes if isinstance(raw_schemes, dict) else {}

        extracted: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str | None, str | None]] = set()
        for requirement in raw_security:
            if not isinstance(requirement, dict):
                continue
            for scheme_name, raw_scopes in requirement.items():
                if not isinstance(scheme_name, str):
                    continue
                resolved_scheme = (
                    self.resolve_node(
                        schemes_map[scheme_name],
                        current_doc_path=self.root_doc_path,
                    )
                    if scheme_name in schemes_map
                    else {}
                )
                scheme_dict = resolved_scheme if isinstance(resolved_scheme, dict) else {}
                scheme_type = scheme_dict.get("type")
                scheme_kind = scheme_dict.get("scheme")
                dedupe_key = (
                    scheme_name,
                    str(scheme_type) if scheme_type is not None else None,
                    str(scheme_kind) if scheme_kind is not None else None,
                )
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)

                entry: dict[str, Any] = {
                    "scheme_name": scheme_name,
                    "scopes": [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else [],
                }
                for src_key, dst_key in (
                    ("type", "type"),
                    ("scheme", "scheme"),
                    ("in", "in"),
                    ("name", "name"),
                    ("bearerFormat", "bearer_format"),
                ):
                    if isinstance(scheme_dict.get(src_key), str):
                        entry[dst_key] = scheme_dict[src_key]
                if isinstance(scheme_dict.get("flows"), dict):
                    entry["flows"] = scheme_dict["flows"]
                extracted.append(entry)

        return extracted

    def _extract_response_schema(self, raw_responses: Any) -> dict[str, Any]:
        if raw_responses is None:
            return {}
        if not isinstance(raw_responses, dict):
            raise OpenAPIParseError("Operation 'responses' must be a JSON object")
        if not raw_responses:
            return {}

        responses_by_code = {str(code): resp for code, resp in raw_responses.items()}
        two_xx_codes = [code for code in responses_by_code if _is_2xx_status(code)]
        selected_codes = (
            sorted(two_xx_codes) if two_xx_codes else self._fallback_codes(responses_by_code)
        )
        selected_set = set(selected_codes)

        def _normalize_resp_entry(code: str) -> dict[str, Any]:
            resolved_resp = self.resolve_node(responses_by_code[code])
            if not isinstance(resolved_resp, dict):
                raise OpenAPIParseError(f"Response {code!r} must resolve to a JSON object")

            content = resolved_resp.get("content")
            content_type: str | None = None
            schema: dict[str, Any] = {}
            if isinstance(content, dict) and content:
                content_type, schema = self._pick_media_schema(content)

            resp_entry: dict[str, Any] = {
                "content_type": content_type,
                "schema": schema,
            }
            if isinstance(resolved_resp.get("description"), str):
                resp_entry["description"] = resolved_resp["description"]
            return resp_entry

        normalized_responses: dict[str, Any] = {
            code: _normalize_resp_entry(code) for code in selected_codes
        }
        error_responses: dict[str, Any] = {}
        error_codes: list[str] = []
        for code in sorted(responses_by_code.keys()):
            if _is_2xx_status(code):
                continue
            if code in selected_set and not two_xx_codes and code == "default":
                continue
            error_responses[code] = (
                normalized_responses[code]
                if code in normalized_responses
                else _normalize_resp_entry(code)
            )
            if code != "default":
                error_codes.append(code)

        primary_code = selected_codes[0]
        primary_resp = normalized_responses[primary_code]
        result: dict[str, Any] = {
            "status_code": primary_code,
            "content_type": primary_resp["content_type"],
            "schema": primary_resp["schema"],
            "responses": normalized_responses,
        }
        if error_responses:
            result["error_responses"] = error_responses
        if error_codes:
            result["error_codes"] = error_codes
        return result

    def _pick_media_schema(self, content: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        """Select application/json (or +json / first available) media object and its schema."""
        preferred_order: list[str] = []
        if "application/json" in content:
            preferred_order.append("application/json")
        for media_type in content:
            lowered = str(media_type).lower()
            if media_type not in preferred_order and (
                lowered.startswith("application/json;") or lowered.endswith("+json")
            ):
                preferred_order.append(str(media_type))
        for media_type in content:
            if str(media_type) not in preferred_order:
                preferred_order.append(str(media_type))

        for media_type in preferred_order:
            media_obj = content.get(media_type)
            if isinstance(media_obj, dict):
                raw_schema = media_obj.get("schema")
                return media_type, raw_schema if isinstance(raw_schema, dict) else {}
        return None, {}

    @staticmethod
    def _fallback_codes(raw_responses: dict[str, Any]) -> list[str]:
        if "default" in raw_responses:
            return ["default"]
        return sorted(str(code) for code in raw_responses)[:1]

    def resolve_node(
        self,
        node: Any,
        active_refs: frozenset[str] = frozenset(),
        depth: int = 0,
        current_doc_path: str | None = None,
    ) -> Any:
        """Expand internal and ZIP-local $ref references with cycle/depth/budget guards."""
        self._resolved_nodes += 1
        self._operation_resolved_nodes += 1
        if self._resolved_nodes > self.max_resolved_nodes:
            raise OpenAPIParseError(
                f"OpenAPI $ref expansion exceeded max resolved nodes ({self.max_resolved_nodes})"
            )
        if self._operation_resolved_nodes > self.max_nodes_per_operation:
            raise OpenAPIParseError(
                "OpenAPI operation $ref expansion exceeded max nodes per operation "
                f"({self.max_nodes_per_operation})"
            )
        doc_path = self.current_doc_path if current_doc_path is None else current_doc_path
        if isinstance(node, str | int | float | bool) or node is None:
            return node

        if depth > self.max_depth:
            return {"x-max-depth-exceeded": True}

        if isinstance(node, list):
            return [
                self.resolve_node(item, active_refs, depth + 1, doc_path)
                for item in node
            ]

        if not isinstance(node, dict):
            return node

        if "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str):
                raise OpenAPIParseError(f"Invalid $ref value: {ref!r}")

            siblings = {
                key: self.resolve_node(value, active_refs, depth + 1, doc_path)
                for key, value in node.items()
                if key != "$ref"
            }

            target_doc_path, pointer = self._split_and_normalize_ref(ref, doc_path)
            canonical_ref = f"{target_doc_path}{pointer}"
            if canonical_ref in active_refs:
                circular: dict[str, Any] = {"type": "object", "x-circular-ref": ref}
                circular.update(siblings)
                return circular

            target = self._lookup_pointer_in_doc(target_doc_path, pointer, raw_ref=ref)
            resolved_target = self.resolve_node(
                target,
                active_refs | {canonical_ref},
                depth + 1,
                target_doc_path,
            )
            if isinstance(resolved_target, dict):
                merged = dict(resolved_target)
                merged.update(siblings)
                return merged
            return resolved_target

        return {
            key: self.resolve_node(value, active_refs, depth + 1, doc_path)
            for key, value in node.items()
        }

    def _split_and_normalize_ref(self, ref: str, doc_path: str) -> tuple[str, str]:
        """解析局部或相对文件 $ref，阻断远程 URL 与目录穿越。"""
        stripped = ref.strip()
        if not stripped:
            raise OpenAPIParseError(f"Empty $ref is not supported: {ref!r}")
        lowered = stripped.lower()
        if lowered.startswith(("http://", "https://", "file://", "//")):
            raise OpenAPIParseError(f"Unsupported remote external $ref: {ref!r}")

        if stripped.startswith("#"):
            return doc_path, stripped

        if not self.docs_by_path:
            raise OpenAPIParseError(f"Unsupported external or malformed $ref: {ref!r}")

        file_part, has_hash, frag = stripped.partition("#")
        file_part = file_part.replace("\\", "/").strip()
        if (
            not file_part
            or file_part.startswith("/")
            or (".." in PurePosixPath(file_part).parts and not doc_path)
        ):
            raise OpenAPIParseError(f"Invalid relative $ref path: {ref!r}")

        base_dir = posixpath.dirname(doc_path) if doc_path else ""
        joined = posixpath.join(base_dir, file_part) if base_dir else file_part
        normalized_path = posixpath.normpath(joined)
        if normalized_path.startswith("..") or normalized_path.startswith("/"):
            raise OpenAPIParseError(f"Illegal path traversal in $ref: {ref!r}")
        if normalized_path not in self.docs_by_path:
            raise OpenAPIParseError(
                f"Unresolved $ref {ref!r}: referenced file {normalized_path!r} not found in archive"
            )
        pointer = f"#{frag}" if has_hash else "#"
        return normalized_path, pointer

    def _lookup_pointer_in_doc(
        self,
        target_doc_path: str,
        pointer: str,
        *,
        raw_ref: str,
    ) -> Any:
        doc = (
            self.docs_by_path[target_doc_path]
            if target_doc_path and target_doc_path in self.docs_by_path
            else self.document
        )
        if pointer == "#":
            return doc
        if not pointer.startswith("#/"):
            raise OpenAPIParseError(f"Unsupported external or malformed $ref: {raw_ref!r}")

        pointer_parts = pointer[2:].split("/")
        current: Any = doc
        for raw_part in pointer_parts:
            token = unquote(raw_part).replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict):
                if token not in current:
                    raise OpenAPIParseError(f"Unresolved $ref {raw_ref!r}: key {token!r} not found")
                current = current[token]
            elif isinstance(current, list):
                try:
                    idx = int(token)
                    current = current[idx]
                except (ValueError, IndexError) as exc:
                    raise OpenAPIParseError(
                        f"Unresolved $ref {raw_ref!r}: invalid array index {token!r}"
                    ) from exc
            else:
                raise OpenAPIParseError(
                    f"Unresolved $ref {raw_ref!r}: cannot traverse non-container at {token!r}"
                )
        return current

    def _lookup_ref_with_doc(self, ref: str, doc_path: str) -> tuple[Any, str]:
        target_doc_path, pointer = self._split_and_normalize_ref(ref, doc_path)
        return self._lookup_pointer_in_doc(target_doc_path, pointer, raw_ref=ref), target_doc_path


def _is_2xx_status(code: str) -> bool:
    upper = code.strip().upper()
    return len(upper) == 3 and upper.startswith("2") and (upper[1:].isdigit() or upper == "2XX")


def parse_openapi_dict(document: dict[str, Any], *, max_depth: int = 64) -> list[ParsedEndpoint]:
    """Parse an in-memory OpenAPI 3.x dict into normalized endpoints."""
    return OpenAPIParser(document, max_depth=max_depth).parse()


def _normalize_yaml_value(value: Any) -> Any:
    """将 YAML 特有标量/容器类型归一化为 JSON 安全值，阻断后续写库 500。"""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise OpenAPIParseError(
                "Non-finite float value is not permitted in OpenAPI spec"
            )
        return value
    if isinstance(value, dict):
        return {str(k): _normalize_yaml_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_yaml_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        normalized_items = [_normalize_yaml_value(item) for item in value]
        return sorted(
            normalized_items,
            key=lambda item: (type(item).__name__, str(item)),
        )
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return base64.b64encode(raw).decode("ascii")
    return str(value)


def parse_openapi_json(raw_json: str, *, max_depth: int = 64) -> list[ParsedEndpoint]:
    """Parse an OpenAPI 3.x JSON string into normalized endpoints."""
    if not raw_json.strip():
        raise OpenAPIParseError("OpenAPI document is empty")
    _assert_bounded_json_nesting(
        raw_json,
        max_depth=max(_MAX_JSON_NESTING_DEPTH, max_depth * 2),
    )
    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise OpenAPIParseError(f"Invalid JSON in OpenAPI document: {exc}") from exc

    if not isinstance(parsed, dict):
        raise OpenAPIParseError("OpenAPI document root must be a JSON object")
    return parse_openapi_dict(parsed, max_depth=max_depth)


def parse_openapi_yaml(raw_yaml: str, *, max_depth: int = 64) -> list[ParsedEndpoint]:
    """Parse an OpenAPI 3.x YAML string into normalized endpoints."""
    if not raw_yaml.strip():
        raise OpenAPIParseError("OpenAPI document is empty")
    try:
        parsed = safe_load_yaml_bounded(raw_yaml)
    except (yaml.YAMLError, ValueError) as exc:
        raise OpenAPIParseError(f"Invalid YAML in OpenAPI document: {exc}") from exc

    if not isinstance(parsed, dict):
        raise OpenAPIParseError("OpenAPI document root must be a JSON/YAML mapping object")
    normalized = _normalize_yaml_value(parsed)
    return parse_openapi_dict(normalized, max_depth=max_depth)


def parse_openapi_text(raw_text: str, *, max_depth: int = 64) -> list[ParsedEndpoint]:
    """Parse an OpenAPI 3.x JSON or YAML string into normalized endpoints."""
    stripped = raw_text.lstrip()
    if not stripped:
        raise OpenAPIParseError("OpenAPI document is empty")
    if stripped.startswith(("{", "[")):
        return parse_openapi_json(raw_text, max_depth=max_depth)
    return parse_openapi_yaml(raw_text, max_depth=max_depth)


def parse_openapi_bytes(raw_bytes: bytes, *, max_depth: int = 64) -> list[ParsedEndpoint]:
    """Decode UTF-8 bytes and parse an OpenAPI 3.x JSON or YAML document."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenAPIParseError("OpenAPI file must be UTF-8 encoded") from exc
    return parse_openapi_text(text, max_depth=max_depth)


def _rewrite_swagger2_refs(node: Any) -> Any:
    """Recursively rewrite Swagger 2.0 #/definitions/* refs to OpenAPI 3.0 #/components/*."""
    if isinstance(node, list):
        return [_rewrite_swagger2_refs(item) for item in node]
    if isinstance(node, dict):
        rewritten: dict[str, Any] = {}
        for key, val in node.items():
            if key == "$ref" and isinstance(val, str):
                if val.startswith("#/definitions/"):
                    rewritten[key] = "#/components/schemas/" + val[len("#/definitions/") :]
                elif val.startswith("#/parameters/"):
                    rewritten[key] = "#/components/parameters/" + val[len("#/parameters/") :]
                elif val.startswith("#/responses/"):
                    rewritten[key] = "#/components/responses/" + val[len("#/responses/") :]
                else:
                    rewritten[key] = val
            else:
                rewritten[key] = _rewrite_swagger2_refs(val)
        return rewritten
    return node


_SWAGGER2_PARAM_SCHEMA_KEYS: tuple[str, ...] = (
    "type",
    "format",
    "enum",
    "default",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "collectionFormat",
    "allowEmptyValue",
)


def _convert_swagger2_param(param: dict[str, Any]) -> dict[str, Any] | None:
    """将 Swagger 2.0 非 body/formData 参数约束迁移到 OpenAPI 3 schema。"""
    location = str(param.get("in", "")).lower()
    if location in {"body", "formdata"}:
        return None
    param_copy = dict(param)
    if "schema" not in param_copy:
        param_schema: dict[str, Any] = {}
        for schema_key in _SWAGGER2_PARAM_SCHEMA_KEYS:
            if schema_key in param_copy:
                param_schema[schema_key] = param_copy.pop(schema_key)
        if param_schema:
            param_copy["schema"] = param_schema
    return cast(dict[str, Any], _rewrite_swagger2_refs(param_copy))


def _resolve_swagger2_param(
    raw_param: dict[str, Any],
    global_params: dict[str, Any],
) -> dict[str, Any]:
    """解析 Swagger 2.0 本地 #/parameters/* 引用链（含循环保护），返回合并后的参数定义。"""
    current: dict[str, Any] = raw_param
    seen: set[str] = set()
    for _ in range(32):
        ref = current.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/parameters/"):
            return current
        token = ref[len("#/parameters/") :]
        name = unquote(token).replace("~1", "/").replace("~0", "~")
        if name in seen:
            raise OpenAPIParseError(
                f"Circular Swagger 2.0 parameter $ref detected: {ref!r}"
            )
        target = global_params.get(name)
        if not isinstance(target, dict):
            return current
        seen.add(name)
        merged = dict(target)
        for key, value in current.items():
            if key != "$ref":
                merged[key] = value
        current = merged
    return current


def _convert_swagger2_to_openapi3(doc: dict[str, Any]) -> dict[str, Any]:
    """Convert a Swagger 2.0 specification dict into an OpenAPI 3.0.3 dict."""
    base_path = str(doc.get("basePath") or "").rstrip("/")
    if base_path == "/":
        base_path = ""
    default_consumes = [
        str(c) for c in (doc.get("consumes") or []) if isinstance(c, str)
    ] or ["application/json"]
    default_produces = [
        str(p) for p in (doc.get("produces") or []) if isinstance(p, str)
    ] or ["application/json"]

    global_params_raw = doc.get("parameters")
    global_params: dict[str, Any] = (
        global_params_raw if isinstance(global_params_raw, dict) else {}
    )

    converted_paths: dict[str, Any] = {}
    raw_paths = doc.get("paths")
    if not isinstance(raw_paths, dict):
        raise OpenAPIParseError("Swagger 2.0 document must contain a 'paths' object")

    for raw_path, raw_path_item in raw_paths.items():
        if not isinstance(raw_path, str) or not isinstance(raw_path_item, dict):
            continue
        full_path = f"{base_path}{raw_path}" if base_path else raw_path
        if not full_path.startswith("/"):
            full_path = f"/{full_path}"
        new_path_item: dict[str, Any] = {}
        if isinstance(raw_path_item.get("summary"), str):
            new_path_item["summary"] = raw_path_item["summary"]
        if isinstance(raw_path_item.get("description"), str):
            new_path_item["description"] = raw_path_item["description"]

        path_level_request_params: list[dict[str, Any]] = []
        if "parameters" in raw_path_item and isinstance(raw_path_item["parameters"], list):
            converted_path_params: list[dict[str, Any]] = []
            for raw_param in raw_path_item["parameters"]:
                if not isinstance(raw_param, dict):
                    continue
                resolved_param = _resolve_swagger2_param(raw_param, global_params)
                location = str(resolved_param.get("in", "")).lower()
                if location in {"body", "formdata"}:
                    path_level_request_params.append(resolved_param)
                    continue
                converted_param = _convert_swagger2_param(raw_param)
                if converted_param is not None:
                    converted_path_params.append(converted_param)
            new_path_item["parameters"] = converted_path_params

        for method_key, raw_op in raw_path_item.items():
            if method_key.lower() not in HTTP_METHODS or not isinstance(raw_op, dict):
                continue
            op = dict(raw_op)
            raw_op_consumes = op.pop("consumes", None)
            op_consumes = (
                [str(c) for c in raw_op_consumes if isinstance(c, str)]
                if isinstance(raw_op_consumes, list) and raw_op_consumes
                else default_consumes
            )
            raw_op_produces = op.pop("produces", None)
            op_produces = (
                [str(p) for p in raw_op_produces if isinstance(p, str)]
                if isinstance(raw_op_produces, list) and raw_op_produces
                else default_produces
            )

            op_params_raw = op.get("parameters")
            raw_params = op_params_raw if isinstance(op_params_raw, list) else []
            kept_params: list[dict[str, Any]] = []
            body_param: dict[str, Any] | None = None
            form_params: list[dict[str, Any]] = []

            for param in [*path_level_request_params, *raw_params]:
                if not isinstance(param, dict):
                    continue
                resolved_param = _resolve_swagger2_param(param, global_params)
                location = str(resolved_param.get("in", "")).lower()
                if location == "body":
                    body_param = resolved_param
                elif location == "formdata":
                    form_params.append(resolved_param)
                else:
                    converted_param = _convert_swagger2_param(param)
                    if converted_param is not None:
                        kept_params.append(converted_param)

            if kept_params:
                op["parameters"] = kept_params
            else:
                op.pop("parameters", None)

            if body_param is not None:
                media_type = op_consumes[0] if op_consumes else "application/json"
                op["requestBody"] = {
                    "required": bool(body_param.get("required", False)),
                    "content": {
                        media_type: {
                            "schema": _rewrite_swagger2_refs(body_param.get("schema") or {})
                        }
                    },
                }
            elif form_params:
                has_file = any(str(p.get("type", "")).lower() == "file" for p in form_params)
                media_type = (
                    "multipart/form-data" if has_file else "application/x-www-form-urlencoded"
                )
                props: dict[str, Any] = {}
                required_fields: list[str] = []
                for fp in form_params:
                    fname = str(fp.get("name", ""))
                    if not fname:
                        continue
                    ftype = str(fp.get("type", "string"))
                    if ftype == "file":
                        prop_schema: dict[str, Any] = {
                            "type": "string",
                            "format": "binary",
                        }
                    else:
                        prop_schema = {"type": ftype}
                    for schema_key in _SWAGGER2_PARAM_SCHEMA_KEYS:
                        if schema_key == "type":
                            continue
                        if ftype == "file" and schema_key == "format":
                            continue
                        if schema_key in fp:
                            prop_schema[schema_key] = _rewrite_swagger2_refs(fp[schema_key])
                    props[fname] = prop_schema
                    if fp.get("required"):
                        required_fields.append(fname)
                schema_obj: dict[str, Any] = {"type": "object", "properties": props}
                if required_fields:
                    schema_obj["required"] = required_fields
                op["requestBody"] = {
                    "required": bool(required_fields),
                    "content": {media_type: {"schema": schema_obj}},
                }

            raw_responses = op.get("responses")
            if isinstance(raw_responses, dict):
                new_responses: dict[str, Any] = {}
                resp_media = op_produces[0] if op_produces else "application/json"
                for code, resp_obj in raw_responses.items():
                    if not isinstance(resp_obj, dict):
                        continue
                    resp_copy = dict(resp_obj)
                    if "schema" in resp_copy:
                        resp_schema = _rewrite_swagger2_refs(resp_copy.pop("schema"))
                        schema_dict = resp_schema if isinstance(resp_schema, dict) else {}
                        resp_copy["content"] = {
                            resp_media: {"schema": schema_dict}
                        }
                    new_responses[str(code)] = _rewrite_swagger2_refs(resp_copy)
                op["responses"] = new_responses

            new_path_item[method_key] = op

        converted_paths[full_path] = new_path_item

    components: dict[str, Any] = {}
    if isinstance(doc.get("definitions"), dict):
        components["schemas"] = _rewrite_swagger2_refs(doc["definitions"])
    if isinstance(doc.get("parameters"), dict):
        converted_parameters: dict[str, Any] = {}
        for name, raw_param in doc["parameters"].items():
            if not isinstance(raw_param, dict):
                continue
            converted_param = _convert_swagger2_param(raw_param)
            if converted_param is None:
                converted_param = _rewrite_swagger2_refs(dict(raw_param))
            converted_parameters[str(name)] = converted_param
        components["parameters"] = converted_parameters
    if isinstance(doc.get("responses"), dict):
        components["responses"] = _rewrite_swagger2_refs(doc["responses"])
    if isinstance(doc.get("securityDefinitions"), dict):
        sec_schemes: dict[str, Any] = {}
        for name, scheme in doc["securityDefinitions"].items():
            if not isinstance(scheme, dict):
                continue
            stype = scheme.get("type")
            if stype == "basic":
                sec_schemes[name] = {"type": "http", "scheme": "basic"}
            else:
                sec_schemes[name] = dict(scheme)
        components["securitySchemes"] = sec_schemes

    raw_info = doc.get("info")
    info = raw_info if isinstance(raw_info, dict) else {"title": "Swagger", "version": "1.0.0"}
    converted: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": info,
        "paths": converted_paths,
        "components": components,
    }
    if isinstance(doc.get("security"), list):
        converted["security"] = doc["security"]
    return converted


_MAX_JSON_NESTING_DEPTH = 128
_JSON_DEPTH_TOKEN_RE = re.compile(r'\\[\\"]|"|[{}\[\]]')


def _assert_bounded_json_nesting(
    text: str,
    *,
    max_depth: int = _MAX_JSON_NESTING_DEPTH,
) -> None:
    """线性扫描 JSON 嵌套深度，不依赖平台 C 栈上限，跨平台阻断深层 JSON 炸弹。"""
    depth = 0
    in_string = False
    for match in _JSON_DEPTH_TOKEN_RE.finditer(text):
        tok = match.group(0)
        if tok == '"':
            in_string = not in_string
        elif not in_string:
            if tok in "{[":
                depth += 1
                if depth > max_depth:
                    raise OpenAPIParseError(
                        f"OpenAPI/Swagger JSON nesting depth exceeded limit ({max_depth})"
                    )
            elif tok in "}]" and depth > 0:
                depth -= 1


def parse_swagger_or_openapi_bytes(
    raw_bytes: bytes,
    *,
    max_depth: int = 64,
) -> list[ParsedEndpoint]:
    """Parse OpenAPI 3.x or Swagger 2.0 (JSON or YAML) bytes into normalized endpoints."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenAPIParseError("OpenAPI/Swagger file must be UTF-8 encoded") from exc

    stripped = text.lstrip()
    if not stripped:
        raise OpenAPIParseError("OpenAPI/Swagger document is empty")

    try:
        if stripped.startswith(("{", "[")):
            _assert_bounded_json_nesting(
                text,
                max_depth=max(_MAX_JSON_NESTING_DEPTH, max_depth * 2),
            )
            loaded = json.loads(text)
        else:
            loaded = _normalize_yaml_value(safe_load_yaml_bounded(text))
    except (json.JSONDecodeError, yaml.YAMLError, ValueError, RecursionError) as exc:
        raise OpenAPIParseError(f"Invalid JSON/YAML in OpenAPI/Swagger document: {exc}") from exc

    if not isinstance(loaded, dict):
        raise OpenAPIParseError("OpenAPI/Swagger document root must be an object")

    if str(loaded.get("swagger", "")).strip() == "2.0":
        loaded = _convert_swagger2_to_openapi3(loaded)

    return parse_openapi_dict(loaded, max_depth=max_depth)


def _normalize_zip_member_path(raw_name: str) -> str:
    """校验并规范化 ZIP 内成员路径，阻断绝对路径、空字符、驱动器号与路径穿越。"""
    if "\x00" in raw_name:
        raise OpenAPIParseError("ZIP 成员路径包含非法空字符")
    replaced = raw_name.replace("\\", "/")
    if replaced.startswith("/") or (len(replaced) >= 2 and replaced[1] == ":"):
        raise OpenAPIParseError(f"ZIP 包含非法绝对路径: {raw_name!r}")
    parts = PurePosixPath(replaced).parts
    if ".." in parts:
        raise OpenAPIParseError(f"ZIP 包含非法路径穿越: {raw_name!r}")
    normalized = posixpath.normpath(replaced)
    if normalized in {"", "."} or normalized.startswith(".."):
        raise OpenAPIParseError(f"ZIP 成员路径非法: {raw_name!r}")
    return normalized


def _parse_yaml_or_json_object(raw_bytes: bytes, label: str) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise OpenAPIParseError(f"{label} 必须为 UTF-8 编码") from exc
    stripped = text.lstrip()
    if not stripped:
        raise OpenAPIParseError(f"{label} 内容为空")
    try:
        if stripped.startswith(("{", "[")):
            _assert_bounded_json_nesting(text)
            loaded = json.loads(text)
        else:
            loaded = _normalize_yaml_value(safe_load_yaml_bounded(text))
    except (json.JSONDecodeError, yaml.YAMLError, ValueError, RecursionError) as exc:
        raise OpenAPIParseError(f"{label} JSON/YAML 解析失败: {exc}") from exc
    if not isinstance(loaded, dict):
        raise OpenAPIParseError(f"{label} 根节点必须为对象")
    return loaded


def parse_openapi_zip_bytes(
    raw_bytes: bytes,
    *,
    root_file: str | None = None,
    max_total_uncompressed_bytes: int = 20 * 1024 * 1024,
    max_entries: int = 200,
    max_depth: int = 64,
) -> list[ParsedEndpoint]:
    """解析多文件 OpenAPI/Swagger ZIP 包，按流式解压防 Zip Bomb 并展开跨文件 $ref。"""
    if not raw_bytes:
        raise OpenAPIParseError("OpenAPI ZIP 文件为空")
    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise OpenAPIParseError("无效的 ZIP 压缩包格式") from exc

    docs_by_path: dict[str, dict[str, Any]] = {}
    total_uncompressed = 0

    try:
        with zf_ctx as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise OpenAPIParseError(
                    f"ZIP 文件条目数过多 ({len(infos)} > {max_entries})，已拒绝解压"
                )

            for info in infos:
                # 阻止符号链接逃逸
                file_mode = (info.external_attr >> 16) & 0o170000
                if file_mode == stat.S_IFLNK:
                    raise OpenAPIParseError(f"ZIP 压缩包禁止包含符号链接: {info.filename!r}")
                if info.is_dir():
                    continue

                norm_path = _normalize_zip_member_path(info.filename)
                is_apple_meta = (
                    norm_path.startswith("__MACOSX/")
                    or posixpath.basename(norm_path) == ".DS_Store"
                )
                if is_apple_meta:
                    continue

                # 不信任 header 声明的 file_size，始终流式分块计数实际解压字节
                chunks: list[bytes] = []
                with zf.open(info, "r") as member_fp:
                    while True:
                        chunk = member_fp.read(65536)
                        if not chunk:
                            break
                        total_uncompressed += len(chunk)
                        if total_uncompressed > max_total_uncompressed_bytes:
                            raise OpenAPIParseError(
                                f"ZIP 解压总大小超过上限 ({max_total_uncompressed_bytes} bytes)"
                            )
                        chunks.append(chunk)

                lower_name = norm_path.lower()
                if not lower_name.endswith((".yaml", ".yml", ".json")):
                    continue
                member_bytes = b"".join(chunks)
                docs_by_path[norm_path] = _parse_yaml_or_json_object(member_bytes, norm_path)
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        RuntimeError,
        NotImplementedError,
        zlib.error,
        EOFError,
    ) as exc:
        raise OpenAPIParseError(f"ZIP 压缩包读取或解压失败（可能已损坏或加密）: {exc}") from exc

    if not docs_by_path:
        raise OpenAPIParseError("ZIP 压缩包中未包含有效的 YAML/JSON OpenAPI 文件")

    chosen_root: str | None = None
    if root_file is not None and root_file.strip():
        req_root = _normalize_zip_member_path(root_file.strip())
        if req_root not in docs_by_path:
            raise OpenAPIParseError(f"指定的根契约文件 {req_root!r} 不存在于 ZIP 中")
        chosen_root = req_root
    else:
        preferred_names = (
            "openapi.yaml",
            "openapi.yml",
            "openapi.json",
            "swagger.yaml",
            "swagger.yml",
            "swagger.json",
        )
        for cand in preferred_names:
            if cand in docs_by_path:
                chosen_root = cand
                break
        if chosen_root is None:
            candidates = [
                path
                for path, doc in docs_by_path.items()
                if ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), dict)
            ]
            if candidates:
                candidates.sort(key=lambda p: (p.count("/"), p))
                chosen_root = candidates[0]

    if chosen_root is None:
        raise OpenAPIParseError("未能从 ZIP 压缩包中识别包含 openapi/swagger 与 paths 的根契约文件")

    root_doc = docs_by_path[chosen_root]
    if str(root_doc.get("swagger", "")).strip() == "2.0":
        root_doc = _convert_swagger2_to_openapi3(root_doc)
        docs_by_path[chosen_root] = root_doc

    return OpenAPIParser(
        root_doc,
        max_depth=max_depth,
        docs_by_path=docs_by_path,
        current_doc_path=chosen_root,
    ).parse()
