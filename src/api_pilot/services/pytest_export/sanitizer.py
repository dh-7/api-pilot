"""导出用例数据清洗与脱敏辅助逻辑。"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.sec.redact import _SENSITIVE_HEADER_NAMES
from api_pilot.models import Environment, ProjectDataFile, TestCase
from api_pilot.services.case_storage import read_project_data_file
from api_pilot.services.portable_yaml import (
    _SECRET_KEY_RE,
    _mask_pre_vars_for_export,
    _mask_sensitive_mapping,
)

_IDENT_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9_]")
_PLACEHOLDER_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_SENSITIVE_HEADER_KEYS = _SENSITIVE_HEADER_NAMES
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)",
    re.IGNORECASE,
)
_RAW_SECRET_HINT_RE = re.compile(
    r"(bearer\s+[A-Za-z0-9._\-]{8,}|sk-[A-Za-z0-9_\-]{8,}|"
    r"(password|passwd|secret|token|api[-_]?key)\s*[:=]\s*['\"]?[^\s&'\",{}]{2,})",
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


def _collect_secret_keys_from_cases(
    cases: Sequence[dict[str, Any]],
    env: Environment | None,
) -> list[str]:
    keys: set[str] = set()
    if env is not None:
        for k in (env.secret_vars or {}).keys():
            if str(k).strip():
                keys.add(str(k).strip())
    raw = json.dumps(cases, ensure_ascii=False)
    for var_name in _PLACEHOLDER_VAR_RE.findall(raw):
        if any(tok in var_name.lower() for tok in ("secret", "password", "token", "key")):
            keys.add(var_name)
    return sorted(keys)


def _sanitize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks = str(k)
        vs = str(v)
        if (ks.lower() in _SENSITIVE_HEADER_KEYS or _SECRET_KEY_RE.search(ks)) and "{{" not in vs:
            out[ks] = f"{{{{{ks.lower().replace('-', '_')}}}}}"
        else:
            out[ks] = vs
    return out


def _sanitize_cookies(cookies: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in (cookies or {}).items():
        ks = str(k)
        vs = str(v) if v is not None else ""
        if _SENSITIVE_COOKIE_KEY_RE.search(ks) and "{{" not in vs:
            out[ks] = "***"
        else:
            out[ks] = v
    return out


def _sanitize_raw_body_for_export(raw_body: Any) -> Any:
    if not isinstance(raw_body, str) or not raw_body:
        return raw_body
    if "{{" not in raw_body and _RAW_SECRET_HINT_RE.search(raw_body):
        return "***"
    return raw_body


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


def _sanitize_websocket_config(websocket: dict[str, Any]) -> dict[str, Any]:
    """脱敏导出的 request.websocket 配置，重点清洗 steps 的发送数据与期望片段。"""
    ws_copy = dict(websocket)
    if isinstance(ws_copy.get("headers"), dict):
        ws_copy["headers"] = _sanitize_headers(ws_copy["headers"])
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


def _case_to_export_dict(
    case: TestCase,
    db: Session,
    *,
    cases_dir: Path | None = None,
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

    req = dict(case.request_data or {})
    if isinstance(req.get("headers"), dict):
        req["headers"] = _sanitize_headers(req["headers"])
    if isinstance(req.get("cookies"), dict):
        req["cookies"] = _sanitize_cookies(req["cookies"])
    for mapping_key in ("query", "json_body", "form_body"):
        if mapping_key in req and req[mapping_key] is not None:
            req[mapping_key] = _mask_sensitive_mapping(req[mapping_key], mask_secrets=True)
    if "raw_body" in req and req["raw_body"] is not None:
        req["raw_body"] = _sanitize_raw_body_for_export(req["raw_body"])
    if isinstance(req.get("graphql"), dict):
        gql_copy = dict(req["graphql"])
        if isinstance(gql_copy.get("variables"), dict):
            gql_copy["variables"] = _mask_sensitive_mapping(
                gql_copy["variables"], mask_secrets=True
            )
        req["graphql"] = gql_copy
    if isinstance(req.get("websocket"), dict):
        req["websocket"] = _sanitize_websocket_config(req["websocket"])

    raw_data_checks = list(getattr(case, "data_checks", None) or [])
    sanitized_checks: list[Any] = []
    for chk in raw_data_checks:
        if isinstance(chk, dict) and "params" in chk and chk["params"] is not None:
            next_chk = dict(chk)
            next_chk["params"] = _mask_sensitive_mapping(chk["params"], mask_secrets=True)
            sanitized_checks.append(next_chk)
        else:
            sanitized_checks.append(chk)

    sanitized_pre_vars = _mask_pre_vars_for_export(
        list(getattr(case, "pre_vars", None) or []),
        mask_secrets=True,
    )
    sanitized_post_vars = _mask_pre_vars_for_export(
        list(getattr(case, "post_vars", None) or []),
        mask_secrets=True,
    )

    return {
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
        "extract": list(case.extract_rules or []),
        "assertions": list(case.assertions or []),
        "dataset_rows": dataset_rows,
        "data_checks": sanitized_checks,
    }
