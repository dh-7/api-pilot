"""导出用例数据清洗与脱敏辅助逻辑。"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.sec.redact import (
    _SENSITIVE_HEADER_NAMES,
    is_placeholder_auth_or_token,
    is_pure_placeholder,
    is_sensitive_key_name,
    mask_url_userinfo,
    redact_inline_secret_text,
)
from api_pilot.engine.extraction.templates import (
    _MAX_REGEX_EXPRESSION_LEN,
    _is_unsafe_regex_pattern,
)
from api_pilot.models import ApiEndpoint, Environment, ProjectDataFile, TestCase
from api_pilot.services.case_storage import read_project_data_file
from api_pilot.services.portable_yaml import (
    _mask_assertions_for_export,
    _mask_data_checks_for_export,
    _mask_extract_rules_for_export,
    _mask_multipart_body_for_export,
    _mask_pre_vars_for_export,
    _mask_sensitive_mapping,
)

_IDENT_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9_]")
_PLACEHOLDER_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_VAR_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SENSITIVE_HEADER_KEYS = _SENSITIVE_HEADER_NAMES
_EXTRA_SENSITIVE_VAR_TOKENS = frozenset(
    {
        "authorization",
        "cookie",
        "auth",
        "credential",
        "credentials",
        "bearer",
        "session",
        "pass",
        "pwd",
    }
)
_PLAIN_SECRET_VAR_NAMES = frozenset(
    {"key", "keys", "token", "secret", "password", "passwd"}
)
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)",
    re.IGNORECASE,
)
_RAW_SECRET_HINT_RE = re.compile(
    r"(bearer\s+[A-Za-z0-9._\-]{8,}|sk-[A-Za-z0-9_\-]{8,}|"
    r"[\"']?(?:authentication|credentials?|password|passwd|pass|pwd|secret|token|"
    r"jwt|sid|api[-_]?key|auth|session)"
    r"[\"']?\s*[:=]\s*[\"']?[^\s&'\",{}]{2,})",
    re.IGNORECASE,
)


def sanitize_test_func_name(case_code: str, case_id: int, used: set[str]) -> str:
    """将任意用例编码消毒为安全合法且唯一的 Python 测试函数标识符。"""
    cleaned = _IDENT_SANITIZE_RE.sub("_", str(case_code or "case")).strip("_") or "case"
    if cleaned[0].isdigit():
        cleaned = f"c_{cleaned}"
    base = f"test_{cleaned.lower()}"
    if base not in used:
        used.add(base)
        return base
    candidate = f"{base}_{case_id}"
    suffix = 2
    while candidate in used:
        candidate = f"{base}_{case_id}_{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _is_export_secret_var_name(name: str) -> bool:
    """判定占位符变量名是否应登记进 secret_keys 与 .env.example。"""
    cleaned = name.strip()
    if not cleaned:
        return False
    if is_sensitive_key_name(cleaned):
        return True
    lowered = cleaned.lower()
    if lowered in _PLAIN_SECRET_VAR_NAMES:
        return True
    tokens = [t for t in _VAR_TOKEN_SPLIT_RE.split(lowered) if t]
    if any(token in _EXTRA_SENSITIVE_VAR_TOKENS for token in tokens):
        return True
    return any(
        keyword in lowered
        for keyword in (
            "authorization",
            "cookie",
            "credential",
            "bearer",
            "session",
        )
    )


def _collect_placeholder_vars(value: Any, keys: set[str]) -> None:
    """递归扫描任意结构字符串中的敏感 {{var}} 占位符并登记变量名。"""
    if isinstance(value, dict):
        for child in value.values():
            _collect_placeholder_vars(child, keys)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_placeholder_vars(item, keys)
    elif isinstance(value, str):
        for var_name in _PLACEHOLDER_VAR_RE.findall(value):
            if _is_export_secret_var_name(var_name):
                keys.add(var_name)


def _collect_secret_keys_from_structure(obj: Any) -> list[str]:
    """从任意导出结构（如 config_payload 片段）提取敏感占位符变量名。"""
    keys: set[str] = set()
    _collect_placeholder_vars(obj, keys)
    return sorted(keys)


def _register_placeholder_vars(value: Any, secret_keys: set[str] | None) -> None:
    if secret_keys is not None:
        _collect_placeholder_vars(value, secret_keys)


def _header_placeholder_var(name: str) -> str:
    normalized = _IDENT_SANITIZE_RE.sub(
        "_", name.strip().lower().replace("-", "_")
    )
    return normalized.strip("_") or "authorization"


def _cookie_placeholder_var(name: str) -> str:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name.strip())
    normalized = _IDENT_SANITIZE_RE.sub("_", separated.lower()).strip("_")
    return f"cookie_{normalized or 'value'}"


def _collect_sensitive_keys_from_rows(obj: Any, keys: set[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key).strip()
            if key_str and is_sensitive_key_name(key_str):
                keys.add(key_str)
            _collect_sensitive_keys_from_rows(value, keys)
    elif isinstance(obj, list):
        for item in obj:
            _collect_sensitive_keys_from_rows(item, keys)


def _collect_secret_keys_from_cases(
    cases: Sequence[dict[str, Any]],
    env: Environment | None,
) -> list[str]:
    keys: set[str] = set()
    if env is not None:
        for k in (env.secret_vars or {}).keys():
            if str(k).strip():
                keys.add(str(k).strip())
    for case in cases:
        rows = case.get("dataset_rows")
        if isinstance(rows, list):
            _collect_sensitive_keys_from_rows(rows, keys)
    raw_env: dict[str, Any] = {}
    if env is not None:
        for attr_name in (
            "global_vars",
            "default_headers",
            "auth_config",
            "auth_profiles",
            "pre_var_presets",
        ):
            attr_value = getattr(env, attr_name, None)
            if attr_value:
                raw_env[attr_name] = attr_value
    raw = json.dumps({"cases": cases, "env": raw_env}, ensure_ascii=False)
    for var_name in _PLACEHOLDER_VAR_RE.findall(raw):
        if _is_export_secret_var_name(var_name):
            keys.add(var_name)
    if env is not None:
        _collect_placeholder_vars(
            _sanitize_headers(getattr(env, "default_headers", None) or {}),
            keys,
        )
    return sorted(keys)


def _sanitize_headers(
    headers: dict[str, Any] | None,
    *,
    secret_keys: set[str] | None = None,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks = str(k)
        vs = "" if v is None else str(v)
        if ks.lower() in _SENSITIVE_HEADER_KEYS or is_sensitive_key_name(ks):
            if is_placeholder_auth_or_token(vs):
                out[ks] = vs
                _register_placeholder_vars(vs, secret_keys)
            else:
                var_name = _header_placeholder_var(ks)
                out[ks] = f"{{{{{var_name}}}}}"
                if secret_keys is not None:
                    secret_keys.add(var_name)
        else:
            redacted = redact_inline_secret_text(vs)
            out[ks] = redacted
            _register_placeholder_vars(redacted, secret_keys)
    return out


def _sanitize_cookies(
    cookies: dict[str, Any] | None,
    *,
    secret_keys: set[str] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in (cookies or {}).items():
        ks = str(k)
        vs = str(v) if v is not None else ""
        is_sensitive_cookie = bool(
            _SENSITIVE_COOKIE_KEY_RE.search(ks) or is_sensitive_key_name(ks)
        )
        if is_sensitive_cookie and not is_pure_placeholder(vs):
            var_name = _cookie_placeholder_var(ks)
            out[ks] = f"{{{{{var_name}}}}}"
            if secret_keys is not None:
                secret_keys.add(var_name)
        elif isinstance(v, str):
            redacted = redact_inline_secret_text(v)
            out[ks] = redacted
            _register_placeholder_vars(redacted, secret_keys)
        else:
            out[ks] = v
    return out


def _sanitize_raw_body_for_export(raw_body: Any) -> Any:
    if not isinstance(raw_body, str) or not raw_body:
        return raw_body
    if "{{" not in raw_body and _RAW_SECRET_HINT_RE.search(raw_body):
        return "***"
    return redact_inline_secret_text(raw_body)


def _sanitize_path_for_export(path: str) -> str:
    masked = mask_url_userinfo(path) if "://" in path else path
    raw = masked if isinstance(masked, str) else "***"
    return redact_inline_secret_text(raw)


def _sanitize_ws_step_data(data: Any) -> Any:
    """脱敏 WebSocket 步骤载荷中的敏感键与内联明文凭据（保留模板占位符）。"""
    if isinstance(data, (dict, list)):
        return _mask_sensitive_mapping(data, mask_secrets=True)
    if isinstance(data, str):
        stripped = data.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                masked = _mask_sensitive_mapping(parsed, mask_secrets=True)
                if masked != parsed:
                    return json.dumps(masked, ensure_ascii=False)
        return _sanitize_raw_body_for_export(data)
    return data


def _sanitize_websocket_config(
    websocket: dict[str, Any],
    *,
    secret_keys: set[str] | None = None,
) -> dict[str, Any]:
    """脱敏导出的 request.websocket 配置，重点清洗 steps 的发送数据与期望片段。"""
    ws_copy = dict(websocket)
    if isinstance(ws_copy.get("headers"), dict):
        ws_copy["headers"] = _sanitize_headers(
            ws_copy["headers"], secret_keys=secret_keys
        )
    raw_steps = ws_copy.get("steps")
    if isinstance(raw_steps, list):
        sanitized_steps: list[Any] = []
        for raw_step in raw_steps:
            if not isinstance(raw_step, dict):
                sanitized_steps.append(raw_step)
                continue
            step_copy = _mask_sensitive_mapping(raw_step, mask_secrets=True)
            if not isinstance(step_copy, dict):
                sanitized_steps.append(raw_step)
                continue
            if "data" in step_copy:
                step_copy["data"] = _sanitize_ws_step_data(step_copy["data"])
            if isinstance(step_copy.get("expect_contains"), str):
                step_copy["expect_contains"] = _sanitize_ws_step_data(
                    step_copy["expect_contains"]
                )
            sanitized_steps.append(step_copy)
        ws_copy["steps"] = sanitized_steps
    return ws_copy


_MAX_EXPORT_SCHEMA_DEPTH = 32
_MAX_EXPORT_SCHEMA_NODES = 2000
_SCHEMA_DROP = object()


def _sanitize_schema_literal(value: Any, *, sensitive: bool) -> Any:
    if sensitive:
        if isinstance(value, list):
            return ["***" for _ in value]
        return "***"
    if isinstance(value, str):
        return redact_inline_secret_text(value)
    if isinstance(value, (dict, list)):
        return _mask_sensitive_mapping(value, mask_secrets=True)
    return value


def _sanitize_endpoint_response_schema(schema: Any) -> dict[str, Any] | None:
    """安全裁剪并脱敏 endpoint response_schema，限制深度/节点并剔除外部 $ref。"""
    if not isinstance(schema, dict) or not schema:
        return None
    budget = [_MAX_EXPORT_SCHEMA_NODES]

    def _walk(node: Any, depth: int, sensitive: bool) -> Any:
        if depth > _MAX_EXPORT_SCHEMA_DEPTH or budget[0] <= 0:
            return _SCHEMA_DROP
        budget[0] -= 1
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for raw_key, raw_val in node.items():
                key = str(raw_key)
                if key in {"example", "examples"}:
                    continue
                if key in {"$ref", "$dynamicRef"}:
                    if (
                        isinstance(raw_val, str)
                        and raw_val.strip().startswith("#")
                        and "://" not in raw_val
                    ):
                        out[key] = raw_val
                    continue
                if key in {"default", "const", "enum"}:
                    out[key] = _sanitize_schema_literal(
                        raw_val, sensitive=sensitive
                    )
                    continue
                if key in {
                    "description",
                    "title",
                    "summary",
                    "$comment",
                } and isinstance(raw_val, str):
                    out[key] = (
                        "***"
                        if sensitive
                        else redact_inline_secret_text(raw_val)
                    )
                    continue
                if key == "pattern" and isinstance(raw_val, str):
                    if (
                        len(raw_val) <= _MAX_REGEX_EXPRESSION_LEN
                        and not _is_unsafe_regex_pattern(raw_val)
                    ):
                        out[key] = raw_val
                    continue
                if key == "patternProperties" and isinstance(raw_val, dict):
                    safe_props: dict[str, Any] = {}
                    for pat_key, pat_val in raw_val.items():
                        pat_text = str(pat_key)
                        if (
                            len(pat_text) > _MAX_REGEX_EXPRESSION_LEN
                            or _is_unsafe_regex_pattern(pat_text)
                        ):
                            continue
                        child = _walk(pat_val, depth + 1, sensitive)
                        if child is not _SCHEMA_DROP:
                            safe_props[pat_text] = child
                    if safe_props:
                        out[key] = safe_props
                    continue
                if key == "properties" and isinstance(raw_val, dict):
                    props: dict[str, Any] = {}
                    for prop_name, prop_schema in raw_val.items():
                        prop_text = str(prop_name)
                        child = _walk(
                            prop_schema,
                            depth + 1,
                            sensitive or is_sensitive_key_name(prop_text),
                        )
                        if child is not _SCHEMA_DROP:
                            props[prop_text] = child
                    if props:
                        out[key] = props
                    continue
                child = _walk(raw_val, depth + 1, sensitive)
                if child is not _SCHEMA_DROP:
                    out[key] = child
            return out
        if isinstance(node, list):
            items: list[Any] = []
            for item in node:
                child = _walk(item, depth + 1, sensitive)
                if child is not _SCHEMA_DROP:
                    items.append(child)
            return items
        if isinstance(node, str):
            return redact_inline_secret_text(node)
        return node

    sanitized = _walk(schema, 0, False)
    if isinstance(sanitized, dict) and sanitized:
        return {str(k): v for k, v in sanitized.items()}
    return None


def _contains_json_schema_rule(assertions: Any) -> bool:
    if not isinstance(assertions, list):
        return False
    return any(
        isinstance(rule, dict) and rule.get("type") == "json_schema"
        for rule in assertions
    )


def _case_needs_endpoint_schema(case: TestCase, req: dict[str, Any]) -> bool:
    if _contains_json_schema_rule(getattr(case, "assertions", None)):
        return True
    for dc_rule in getattr(case, "data_checks", None) or []:
        if isinstance(dc_rule, dict) and _contains_json_schema_rule(
            dc_rule.get("assertions")
        ):
            return True
    poll_cfg = req.get("poll_until")
    if isinstance(poll_cfg, dict) and _contains_json_schema_rule(
        poll_cfg.get("until_assertions")
    ):
        return True
    return False


def _case_to_export_dict(
    case: TestCase,
    db: Session,
    *,
    cases_dir: Path | None = None,
    secret_keys: set[str] | None = None,
) -> dict[str, Any]:
    dataset_rows: list[dict[str, Any]] = list(case.parameters or [])
    if case.data_file:
        filename = Path(case.data_file).name
        try:
            dataset_rows = [
                *read_project_data_file(
                    case.project_id,
                    filename,
                    db=db,
                    cases_dir=cases_dir,
                ),
                *dataset_rows,
            ]
        except Exception:
            row = (
                db.query(ProjectDataFile)
                .filter(
                    ProjectDataFile.project_id == case.project_id,
                    ProjectDataFile.filename == filename,
                )
                .first()
            )
            if row and isinstance(row.rows_json, list):
                dataset_rows = [*list(row.rows_json), *dataset_rows]

    sanitized_dataset_rows = [
        _mask_sensitive_mapping(row, mask_secrets=True)
        if isinstance(row, dict)
        else row
        for row in dataset_rows
    ]

    req = dict(case.request_data or {})
    if isinstance(req.get("headers"), dict):
        req["headers"] = _sanitize_headers(req["headers"], secret_keys=secret_keys)
    if isinstance(req.get("cookies"), dict):
        req["cookies"] = _sanitize_cookies(req["cookies"], secret_keys=secret_keys)
    for mapping_key in ("query", "json_body", "form_body"):
        if mapping_key in req and req[mapping_key] is not None:
            req[mapping_key] = _mask_sensitive_mapping(req[mapping_key], mask_secrets=True)
    if req.get("multipart_body") is not None:
        req["multipart_body"] = _mask_multipart_body_for_export(req["multipart_body"])
    if isinstance(req.get("path"), str):
        req["path"] = _sanitize_path_for_export(req["path"])
    if "raw_body" in req and req["raw_body"] is not None:
        req["raw_body"] = _sanitize_raw_body_for_export(req["raw_body"])
    if isinstance(req.get("graphql"), dict):
        gql_copy = dict(req["graphql"])
        if isinstance(gql_copy.get("variables"), dict):
            gql_copy["variables"] = _mask_sensitive_mapping(
                gql_copy["variables"], mask_secrets=True
            )
        if isinstance(gql_copy.get("query"), str):
            gql_copy["query"] = redact_inline_secret_text(gql_copy["query"])
        req["graphql"] = gql_copy
    if isinstance(req.get("websocket"), dict):
        req["websocket"] = _sanitize_websocket_config(
            req["websocket"], secret_keys=secret_keys
        )

    raw_data_checks = list(getattr(case, "data_checks", None) or [])
    sanitized_checks = _mask_data_checks_for_export(raw_data_checks)
    sanitized_extract = _mask_extract_rules_for_export(list(case.extract_rules or []))
    sanitized_assertions = _mask_assertions_for_export(list(case.assertions or []))

    sanitized_pre_vars = _mask_pre_vars_for_export(
        list(getattr(case, "pre_vars", None) or []),
        mask_secrets=True,
    )
    sanitized_post_vars = _mask_pre_vars_for_export(
        list(getattr(case, "post_vars", None) or []),
        mask_secrets=True,
    )

    exported: dict[str, Any] = {
        "case_id": case.id,
        "case_code": case.case_code,
        "name": case.name,
        "phase": case.phase or "main",
        "depends_on": list(case.depends_on or []),
        "auth_profile": getattr(case, "auth_profile", None),
        "skip_if": case.skip_if,
        "for_each": case.for_each,
        "pre_vars": sanitized_pre_vars,
        "post_vars": sanitized_post_vars,
        "request": req,
        "extract": sanitized_extract,
        "assertions": sanitized_assertions,
        "dataset_rows": sanitized_dataset_rows,
        "data_checks": sanitized_checks,
    }
    endpoint_id = getattr(case, "endpoint_id", None)
    if endpoint_id and _case_needs_endpoint_schema(case, req):
        endpoint = db.get(ApiEndpoint, endpoint_id)
        if endpoint is not None and endpoint.project_id == case.project_id:
            schema = _sanitize_endpoint_response_schema(
                getattr(endpoint, "response_schema", None)
            )
            if schema is not None:
                exported["endpoint_response_schema"] = schema
    return exported
