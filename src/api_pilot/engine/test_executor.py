"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from contextvars import ContextVar, copy_context
from io import TextIOWrapper
from pathlib import Path
from typing import Any

import httpx

# Ensure src/ is importable when pytest invokes this script from outside the repo root.
_SRC_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from api_pilot.core.security import (  # noqa: E402
    SSRFBlockedError,
    _is_sensitive_key_name,
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
    redact_sensitive_payload,
    sanitize_request_snapshot,
    sanitize_response_headers_snapshot,
)
from api_pilot.engine.data_checker import run_data_checks  # noqa: E402
from api_pilot.engine.extractor import (  # noqa: E402
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)

_MAX_TEXT_PREVIEW = 4000
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_DATA_CHECK_RUNTIME_VAR: ContextVar[dict[str, Any] | None] = ContextVar(
    "apipilot_data_check_runtime",
    default=None,
)
_MAX_DDT_ROWS = 1000
_MAX_DDT_LOAD_ROWS = 5
_MAX_REPEAT_RESPONSES_STORED = 20

from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry  # noqa: E402
from api_pilot.engine.http_transport import (  # noqa: E402
    _async_send_bounded_request,
    _bound_persisted_json,
    _disable_cookie_persistence,
    _parse_response_cookies,
    _prepare_request_kwargs,
    _send_with_safe_retry,
)
from api_pilot.engine.load_runner import percentile as _percentile  # noqa: E402, F401


def _finalize_case_outcome(
    assertion_results: list[dict[str, Any]],
    unresolved_vars: list[str],
    extra_errors: list[str] | None = None,
) -> tuple[bool, str | None]:
    """Aggregate assertion results, unresolved placeholders, render/extraction errors."""
    failed_messages = [
        str(item["error"])
        for item in assertion_results
        if not item.get("passed") and item.get("error")
    ]
    all_passed = all(bool(item.get("passed")) for item in assertion_results)
    if unresolved_vars:
        all_passed = False
        failed_messages.append(
            f"Unresolved template variable(s): {', '.join(unresolved_vars)}"
        )
    for err in extra_errors or []:
        if err:
            all_passed = False
            failed_messages.append(err)
    return all_passed, "; ".join(failed_messages) if failed_messages else None



async def _run_concurrent_load(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """委托 engine.load_runner 执行并发压测，并动态传入当前模块工厂以保障 monkeypatch 穿透。"""
    from api_pilot.engine.load_runner import run_concurrent_load

    return await run_concurrent_load(
        base_url,
        raw_request,
        effective_context,
        global_vars,
        load_profile,
        async_client_factory=create_ssrf_safe_async_httpx_client,
        disable_cookie_persistence_fn=_disable_cookie_persistence,
        prepare_request_kwargs_fn=_prepare_request_kwargs,
        async_send_bounded_request_fn=_async_send_bounded_request,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        max_response_bytes=max_response_bytes,
        verify_tls=verify_tls,
        service_urls=service_urls,
        rendered_default_headers=rendered_default_headers,
        auth_header=auth_header,
    )



def _make_skipped_result(
    case_payload: dict[str, Any],
    *,
    reason: str,
    case_name_override: str | None = None,
    dataset_row_index: int | None = None,
    coverage_points: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "case_id": case_payload.get("case_id"),
        "case_name": case_name_override or str(case_payload.get("name", "")),
        "status": "skipped",
        "duration_ms": 0,
        "actual_request": {},
        "actual_response": {},
        "assertion_results": [],
        "coverage_points": list(coverage_points or case_payload.get("coverage_points") or []),
        "attempts": 0,
        "dataset_row_index": dataset_row_index,
        "error_msg": reason,
    }



def _resolve_var_path(merged_vars: dict[str, Any], raw_expr: str) -> tuple[bool, Any]:
    """支持扁平变量名与 dot 路径（如 'data.items'）直接查找。"""
    key = raw_expr.strip()
    if key in merged_vars:
        return True, merged_vars[key]
    if "." in key:
        curr: Any = merged_vars
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def _evaluate_skip_if(
    skip_if: dict[str, Any] | None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
) -> str | None:
    """在发包前求值声明式 skip_if 条件，命中时返回跳过原因，否则返回 None。"""
    if not isinstance(skip_if, dict) or not skip_if.get("left"):
        return None
    merged_vars = {**global_vars, **context_vars}
    raw_left = str(skip_if.get("left") or "").strip()
    op = str(skip_if.get("operator") or "eq").strip().lower()
    raw_right = skip_if.get("right", "")
    reason = str(skip_if.get("reason") or "").strip()

    if "{{" not in raw_left:
        found, direct_val = _resolve_var_path(merged_vars, raw_left)
        left_val: Any = direct_val if found else None
    else:
        left_val = render_template(raw_left, context_vars=context_vars, global_vars=global_vars)
        if isinstance(left_val, str) and find_unresolved_placeholders(left_val):
            left_val = None

    right_val = render_template(raw_right, context_vars=context_vars, global_vars=global_vars)

    def _is_empty(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, str):
            return val.strip() == ""
        if isinstance(val, (list, dict, set, tuple)):
            return len(val) == 0
        return False

    matched = False
    if op == "empty":
        matched = _is_empty(left_val)
    elif op == "not_empty":
        matched = not _is_empty(left_val)
    elif op == "eq":
        matched = (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "ne":
        matched = not (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) in left_val
        elif left_val is not None:
            matched = str(right_val) in str(left_val)
    elif op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val not in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) not in left_val
        else:
            matched = left_val is None or str(right_val) not in str(left_val)

    if matched:
        return reason or f"Skipped by skip_if ({raw_left} {op})"
    return None


_DEBUG_MAX_EXTRACTED_VARS = 100
_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS = 4096


def _build_debug_extracted_preview(
    step_extracted: dict[str, Any],
    extract_rules: list[dict[str, Any]],
    *,
    snap_sensitive: tuple[str, ...],
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
    auth_export_vars: frozenset[str] = frozenset(),
) -> dict[str, dict[str, Any]]:
    """为单用例调试生成严格脱敏后的提取变量预览（仅包含本步提取变量，禁止混入环境变量）。"""
    if not step_extracted:
        return {}
    rule_sensitive_map: dict[str, bool] = {}
    rule_source_map: dict[str, str] = {}
    for rule in extract_rules:
        if not isinstance(rule, dict):
            continue
        vname = str(rule.get("var_name") or "").strip()
        if not vname:
            continue
        # 同名规则 sensitive 标记按 OR 合并，防止后续非敏感规则覆盖
        rule_sensitive_map[vname] = rule_sensitive_map.get(vname, False) or bool(
            rule.get("sensitive", False)
        )
        rule_source_map[vname] = str(rule.get("source") or "json")

    previews: dict[str, dict[str, Any]] = {}
    for idx, (var_name, raw_val) in enumerate(step_extracted.items()):
        if idx >= _DEBUG_MAX_EXTRACTED_VARS:
            break
        raw_str = "" if raw_val is None else str(raw_val)
        src = rule_source_map.get(var_name, "json")
        force_mask = (
            rule_sensitive_map.get(var_name, False)
            or _is_sensitive_key_name(var_name)
            or var_name in secret_keys
            or (bool(auth_export_var) and var_name == auth_export_var)
            or var_name in auth_export_vars
        )
        if force_mask:
            previews[var_name] = {
                "value": "***",
                "masked": True,
                "source": src,
                "length": len(raw_str),
            }
            continue

        redacted = redact_sensitive_payload(
            raw_val,
            snap_sensitive,
            mask_sensitive_keys=True,
        )
        was_masked = redacted != raw_val
        if isinstance(redacted, str):
            preview_val: Any = (
                redacted
                if len(redacted) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                else f"{redacted[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            )
        elif isinstance(redacted, (int, float, bool)) or redacted is None:
            preview_val = redacted
        else:
            try:
                encoded = json.dumps(redacted, ensure_ascii=False)
                if len(encoded) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS:
                    preview_val = redacted
                else:
                    preview_val = f"{encoded[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            except (TypeError, ValueError):
                fallback = str(redacted)
                preview_val = (
                    fallback
                    if len(fallback) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                    else f"{fallback[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
                )
        previews[var_name] = {
            "value": preview_val,
            "masked": was_masked,
            "source": src,
            "length": len(raw_str),
        }
    return previews


def _execute_single_request_core(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    *,
    row_vars: dict[str, Any] | None = None,
    case_name_override: str | None = None,
    mask_request_headers: bool = True,
    sensitive_values: list[str] | None = None,
    dataset_row_index: int | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    auth_registry: _MultiProfileAuthRegistry | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
    auth_export_vars: frozenset[str] = frozenset(),
    data_sources: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one standardized test case (single or load_profile), handling 401 auto-refresh."""
    case_id = case_payload.get("case_id")
    case_name = case_name_override or str(case_payload.get("name", ""))
    raw_request = dict(case_payload.get("request") or {})
    extract_rules = list(case_payload.get("extract") or [])
    assertions = list(case_payload.get("assertions") or [])
    endpoint_response_schema = case_payload.get("endpoint_response_schema")
    load_profile = case_payload.get("load_profile")
    effective_global_vars = dict(global_vars)
    if service_urls:
        effective_global_vars.setdefault("service_urls", dict(service_urls))
    effective_context = {**context_vars, **(row_vars or {})}
    active_sensitive = sensitive_values if sensitive_values is not None else []
    resolved_auth_manager = auth_manager
    is_named_profile = False
    def _build_error_result(
        err_msg: str,
        *,
        duration_ms: int = 0,
        actual_req: dict[str, Any] | None = None,
        actual_resp: dict[str, Any] | None = None,
        attempts: int = 1,
        cov_points: list[str] | None = None,
        mask_keys: bool = False,
    ) -> dict[str, Any]:
        snap_sens = _snapshot_sensitive()
        safe_req = (
            sanitize_request_snapshot(
                actual_req, mask_headers=mask_request_headers, sensitive_values=snap_sens
            )
            if actual_req is not None
            else {}
        )
        safe_resp = (
            redact_sensitive_payload(actual_resp, snap_sens)
            if snap_sens and actual_resp
            else (actual_resp or {})
        )
        safe_err = (
            redact_sensitive_payload(err_msg, snap_sens, mask_sensitive_keys=mask_keys)
            if (snap_sens or mask_keys)
            else err_msg
        )
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "error",
            "duration_ms": duration_ms,
            "actual_request": safe_req,
            "actual_response": safe_resp,
            "assertion_results": [],
            "coverage_points": (
                cov_points
                if cov_points is not None
                else list(case_payload.get("coverage_points") or [])
            ),
            "attempts": attempts,
            "dataset_row_index": dataset_row_index,
            "error_msg": str(safe_err),
        }

    def _snapshot_sensitive() -> tuple[str, ...]:
        if not active_sensitive:
            return ()
        with (sensitive_lock or nullcontext()):
            return tuple(active_sensitive)

    def _record_sensitive(new_vals: list[str]) -> None:
        if not new_vals or sensitive_values is None:
            return
        with (sensitive_lock or nullcontext()):
            for item in new_vals:
                if item and item not in sensitive_values:
                    sensitive_values.append(item)

    def _evaluate_and_pack_response(
        *,
        resp_obj: httpx.Response | None,
        actual_req: dict[str, Any],
        duration_ms: int,
        unresolved: list[str],
        attempts: int,
        cov_points: list[str],
        base_errors: list[str] | None = None,
        load_metrics: dict[str, Any] | None = None,
        extra_resp_fields: dict[str, Any] | None = None,
        repeat_statuses_val: list[int] | None = None,
        repeat_json_val: list[Any] | None = None,
    ) -> dict[str, Any]:
        resp_json: Any = None
        resp_headers: dict[str, str] = {}
        resp_cookies: dict[str, str] = {}
        resp_status = 0
        resp_text_full = ""
        resp_bytes_raw = b""
        resp_sha256: str | None = None
        resp_byte_len: int | None = None
        if resp_obj is not None:
            resp_status = (
                int(load_metrics.get("dominant_status") or resp_obj.status_code)
                if load_metrics is not None
                else resp_obj.status_code
            )
            resp_headers = dict(resp_obj.headers)
            resp_cookies = _parse_response_cookies(resp_obj)
            resp_bytes_raw = resp_obj.content
            resp_byte_len = len(resp_bytes_raw)
            resp_sha256 = hashlib.sha256(resp_bytes_raw).hexdigest()
            resp_text_full = resp_obj.text
            try:
                resp_json = resp_obj.json()
            except ValueError:
                resp_json = None

        extraction_errors: list[str] = []
        local_sens: list[str] = []
        extracted = extract_variables(
            resp_json,
            extract_rules,
            context_vars,
            response_headers=resp_headers,
            response_cookies=resp_cookies,
            response_text=resp_text_full,
            response_bytes=resp_bytes_raw,
            response_sha256=resp_sha256,
            response_byte_length=resp_byte_len,
            extraction_errors=extraction_errors,
            sensitive_values=local_sens,
        )
        _record_sensitive(local_sens)

        actual_resp: dict[str, Any] = {
            "status_code": resp_status,
            "headers": sanitize_response_headers_snapshot(
                resp_headers, mask_headers=mask_request_headers
            ),
            "json": _bound_persisted_json(resp_json, resp_text_full),
            "text": resp_text_full[:_MAX_TEXT_PREVIEW],
            "duration_ms": duration_ms,
        }
        if load_metrics is not None:
            actual_resp["load_metrics"] = load_metrics
        if resp_byte_len is not None:
            actual_resp["byte_length"] = resp_byte_len
        if resp_sha256 is not None:
            actual_resp["sha256"] = resp_sha256
        if extra_resp_fields:
            actual_resp.update(extra_resp_fields)

        assert_results = evaluate_assertions(
            assertions,
            status_code=resp_status,
            response_json=resp_json,
            duration_ms=duration_ms,
            response_headers=resp_headers,
            response_text=resp_text_full,
            response_byte_length=resp_byte_len,
            response_sha256=resp_sha256,
            endpoint_response_schema=(
                endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
            ),
            context_vars=effective_context,
            global_vars=effective_global_vars,
            load_metrics=load_metrics,
            repeat_statuses=repeat_statuses_val,
            repeat_responses_json=repeat_json_val,
        )
        extra_errs = [*(base_errors or ()), *extraction_errors]
        data_check_rules = list(case_payload.get("data_checks") or [])
        dc_runtime = _DATA_CHECK_RUNTIME_VAR.get() or {}
        if data_check_rules and dc_runtime.get("enabled", True):
            dc_extracted_vars: dict[str, Any] = {}
            dc_local_sens: list[str] = []
            dc_assertions, dc_errs = run_data_checks(
                data_check_rules,
                data_sources,
                context_vars=effective_context,
                global_vars=effective_global_vars,
                sensitive_values=_snapshot_sensitive(),
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                sqlite_root=str(dc_runtime.get("sqlite_root") or ""),
                platform_db_path=dc_runtime.get("platform_db_path"),
                platform_redis_url=dc_runtime.get("platform_redis_url"),
                extracted_out=dc_extracted_vars,
                sensitive_out=dc_local_sens,
            )
            # 回写共享上下文与全局脱敏集，保证下游用例可引用 data_checks 提取变量且敏感列不泄露
            if dc_extracted_vars:
                context_vars.update(dc_extracted_vars)
                extracted.update(dc_extracted_vars)
            if dc_local_sens:
                _record_sensitive(dc_local_sens)
            assert_results.extend(dc_assertions)
            extra_errs.extend(dc_errs)

        all_passed, error_msg = _finalize_case_outcome(
            assert_results, unresolved, extra_errors=extra_errs
        )
        snap_sens = _snapshot_sensitive()
        result: dict[str, Any] = {
            "case_id": case_id,
            "case_name": case_name,
            "status": "passed" if all_passed else "failed",
            "duration_ms": duration_ms,
            "actual_request": sanitize_request_snapshot(
                actual_req, mask_headers=mask_request_headers, sensitive_values=snap_sens
            ),
            "actual_response": (
                redact_sensitive_payload(actual_resp, snap_sens) if snap_sens else actual_resp
            ),
            "assertion_results": (
                redact_sensitive_payload(assert_results, snap_sens) if snap_sens else assert_results
            ),
            "coverage_points": cov_points,
            "attempts": attempts,
            "dataset_row_index": dataset_row_index,
            "error_msg": (
                redact_sensitive_payload(error_msg, snap_sens)
                if snap_sens and error_msg is not None
                else error_msg
            ),
        }
        if include_extracted_vars:
            preview_extract_rules: list[dict[str, Any]] = list(extract_rules)
            for dc_rule in data_check_rules:
                if not isinstance(dc_rule, dict):
                    continue
                for dc_ext in dc_rule.get("extract") or []:
                    if isinstance(dc_ext, dict):
                        preview_extract_rules.append({**dc_ext, "source": "data_check"})
            result["extracted_vars"] = _build_debug_extracted_preview(
                extracted,
                preview_extract_rules,
                snap_sensitive=snap_sens,
                secret_keys=secret_keys,
                auth_export_var=auth_export_var,
                auth_export_vars=auth_export_vars,
            )
        return result

    if auth_registry is not None:
        resolved_auth_manager, profile_err, is_named_profile = auth_registry.resolve_for_case(
            case_payload.get("auth_profile")
        )
        if profile_err is not None:
            return _build_error_result(profile_err, mask_keys=True)
    auth_manager = resolved_auth_manager

    # 单次原子快照读取认证 epoch/token/header，消除渲染与 401 判重之间的并发双读竞态
    if auth_manager is not None:
        seen_auth_epoch, seen_auth_token, active_auth_header = auth_manager.get_auth_snapshot()
        if seen_auth_token:
            # 仅合并入本用例私有上下文副本，严禁覆盖全局共享 context_vars
            effective_context[auth_manager.export_var] = seen_auth_token
    else:
        seen_auth_epoch, seen_auth_token, active_auth_header = 0, None, None

    rendered_default_headers: dict[str, str] = {}
    if default_headers:
        raw_def_rendered = render_template(
            default_headers,
            context_vars=effective_context,
            global_vars=effective_global_vars,
        )
        if isinstance(raw_def_rendered, dict):
            rendered_default_headers = {
                str(k): str(v) for k, v in raw_def_rendered.items() if v is not None
            }

    effective_coverage_points: list[str] = []
    if isinstance(row_vars, dict) and isinstance(row_vars.get("probe_point"), str):
        effective_coverage_points = [row_vars["probe_point"]]
    elif isinstance(case_payload.get("coverage_points"), list):
        effective_coverage_points = [
            str(pt) for pt in case_payload["coverage_points"] if isinstance(pt, str) and pt
        ]

    if isinstance(load_profile, dict) and load_profile:
        lp_auth_header = (
            None
            if (
                not is_named_profile
                and auth_manager is not None
                and auth_manager.is_auth_endpoint_request(
                    raw_request,
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                )
            )
            else active_auth_header
        )
        load_metrics, actual_request, sample_resp, duration_ms = asyncio.run(
            _run_concurrent_load(
                base_url,
                raw_request,
                effective_context,
                effective_global_vars,
                load_profile,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                verify_tls=verify_tls,
                service_urls=service_urls,
                rendered_default_headers=rendered_default_headers,
                auth_header=lp_auth_header,
            )
        )
        return _evaluate_and_pack_response(
            resp_obj=sample_resp,
            actual_req=actual_request,
            duration_ms=duration_ms,
            unresolved=list(actual_request.get("unresolved_vars") or []),
            attempts=1,
            cov_points=effective_coverage_points,
            load_metrics=load_metrics,
        )

    render_errors: list[str] = []
    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=effective_global_vars,
        render_errors=render_errors,
    )
    unresolved_vars = find_unresolved_placeholders(rendered_request)
    effective_auth_header = (
        None
        if (
            not is_named_profile
            and auth_manager is not None
            and auth_manager.is_auth_endpoint_request(rendered_request)
        )
        else active_auth_header
    )
    try:
        request_kwargs, actual_request = _prepare_request_kwargs(
            base_url,
            rendered_request,
            unresolved_vars,
            service_urls=service_urls,
            rendered_default_headers=rendered_default_headers,
            auth_header=effective_auth_header,
        )
    except ValueError as prep_exc:
        return _build_error_result(
            f"Invalid request specification: {prep_exc}",
            actual_req=dict(rendered_request),
            cov_points=effective_coverage_points,
        )
    delay_before_ms = rendered_request.get("delay_before_ms")
    if isinstance(delay_before_ms, (int, float)) and delay_before_ms > 0:
        time.sleep(float(delay_before_ms) / 1000.0)

    retry_cfg = rendered_request.get("retry")
    poll_cfg = rendered_request.get("poll_until")
    repeat_count = max(1, int(rendered_request.get("repeat") or 1))
    repeat_rerender = bool(rendered_request.get("repeat_rerender", False))
    rendered_assertions_for_auth: list[dict[str, Any]] = []
    for rule in assertions:
        if isinstance(rule, dict) and rule.get("type") == "status_code":
            rendered_exp = render_template(
                rule.get("expected"),
                context_vars=effective_context,
                global_vars=effective_global_vars,
            )
            rendered_assertions_for_auth.append({**rule, "expected": rendered_exp})
        else:
            rendered_assertions_for_auth.append(rule)
    allow_401_refresh = (
        auth_manager is not None
        and auth_manager.should_refresh_for_case(
            raw_request,
            rendered_assertions_for_auth,
            poll_cfg if isinstance(poll_cfg, dict) else None,
            rendered_request=rendered_request,
            used_token=seen_auth_token,
        )
    )

    def _send_once_with_401_refresh(
        cur_kwargs: dict[str, Any],
        cur_actual_req: dict[str, Any],
        used_epoch: int,
    ) -> tuple[
        httpx.Response | None,
        Exception | None,
        int,
        list[dict[str, Any]],
        str | None,
        dict[str, Any],
        dict[str, Any],
        int,
    ]:
        nonlocal unresolved_vars
        resp, send_exc, tries, hist, blocked = _send_with_safe_retry(
            client,
            cur_kwargs,
            retry_cfg,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            persist_cookies=persist_cookies,
        )
        if (
            resp is not None
            and resp.status_code == 401
            and allow_401_refresh
            and auth_manager is not None
            and auth_manager.refresh_if_needed(used_epoch)
        ):
            # 原子读取刷新后新 Token 与新 epoch 并重渲染请求，失败直接报错绝不重放旧凭据
            new_epoch, new_tok, refreshed_header = auth_manager.get_auth_snapshot()
            if new_tok is not None:
                effective_context[auth_manager.export_var] = new_tok
            rerendered_def_headers: dict[str, str] = {}
            if default_headers:
                raw_def = render_template(
                    default_headers,
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                )
                if isinstance(raw_def, dict):
                    rerendered_def_headers = {
                        str(k): str(v) for k, v in raw_def.items() if v is not None
                    }
            rerendered_req = render_request_spec(
                raw_request,
                context_vars=effective_context,
                global_vars=effective_global_vars,
                render_errors=render_errors,
            )
            new_unresolved = find_unresolved_placeholders(rerendered_req)
            unresolved_vars = new_unresolved
            if (
                not is_named_profile
                and auth_manager is not None
                and auth_manager.is_auth_endpoint_request(rerendered_req)
            ):
                refreshed_header = None
            try:
                cur_kwargs, cur_actual_req = _prepare_request_kwargs(
                    base_url,
                    rerendered_req,
                    new_unresolved,
                    service_urls=service_urls,
                    rendered_default_headers=rerendered_def_headers,
                    auth_header=refreshed_header,
                )
            except ValueError as prep_exc:
                return None, prep_exc, tries, hist, blocked, cur_kwargs, cur_actual_req, new_epoch
            resp2, exc2, tries2, hist2, blocked2 = _send_with_safe_retry(
                client,
                cur_kwargs,
                retry_cfg,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                persist_cookies=persist_cookies,
            )
            return (
                resp2,
                exc2,
                tries + tries2,
                [*hist, *hist2],
                blocked2 or blocked,
                cur_kwargs,
                cur_actual_req,
                new_epoch,
            )
        return resp, send_exc, tries, hist, blocked, cur_kwargs, cur_actual_req, used_epoch

    repeat_statuses: list[int] = []
    repeat_responses_json: list[Any] = []
    attempt_history: list[dict[str, Any]] = []
    retry_blocked_reason: str | None = None
    poll_timed_out = False
    total_attempts = 0
    response: httpx.Response | None = None
    req_exc: Exception | None = None

    started = time.perf_counter()
    if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        interval_s = max(0.05, float(poll_cfg.get("interval_ms", 500)) / 1000.0)
        timeout_s = max(0.2, float(poll_cfg.get("timeout_ms", 15_000)) / 1000.0)
        until_rules = list(poll_cfg.get("until_assertions") or [])
        deadline = time.monotonic() + timeout_s
        while True:
            (
                resp,
                send_exc,
                tries,
                hist,
                blocked,
                request_kwargs,
                actual_request,
                seen_auth_epoch,
            ) = _send_once_with_401_refresh(request_kwargs, actual_request, seen_auth_epoch)
            total_attempts += tries
            attempt_history.extend(hist)
            if blocked:
                retry_blocked_reason = blocked
            response = resp
            req_exc = send_exc
            if isinstance(send_exc, (ValueError, SSRFBlockedError)):
                break
            if resp is not None:
                poll_json: Any = None
                try:
                    poll_json = resp.json()
                except ValueError:
                    poll_json = None
                poll_elapsed = max(0, int(round((time.perf_counter() - started) * 1000)))
                poll_checks = evaluate_assertions(
                    until_rules,
                    status_code=resp.status_code,
                    response_json=poll_json,
                    duration_ms=poll_elapsed,
                    response_headers=dict(resp.headers),
                    endpoint_response_schema=(
                        endpoint_response_schema
                        if isinstance(endpoint_response_schema, dict)
                        else None
                    ),
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                )
                if poll_checks and all(bool(item.get("passed")) for item in poll_checks):
                    break
            if time.monotonic() >= deadline:
                poll_timed_out = True
                break
            sleep_for = min(interval_s, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                time.sleep(sleep_for)
    else:
        for rep_idx in range(repeat_count):
            if rep_idx > 0 and repeat_rerender:
                if auth_manager is not None:
                    seen_auth_epoch, seen_auth_token, rep_auth_header = (
                        auth_manager.get_auth_snapshot()
                    )
                    if seen_auth_token is not None:
                        effective_context[auth_manager.export_var] = seen_auth_token
                    if default_headers:
                        raw_def_rep = render_template(
                            default_headers,
                            context_vars=effective_context,
                            global_vars=effective_global_vars,
                        )
                        if isinstance(raw_def_rep, dict):
                            rendered_default_headers = {
                                str(k): str(v) for k, v in raw_def_rep.items() if v is not None
                            }
                else:
                    seen_auth_epoch, seen_auth_token, rep_auth_header = 0, None, None
                rendered_request = render_request_spec(
                    raw_request,
                    context_vars=effective_context,
                    global_vars=effective_global_vars,
                    render_errors=render_errors,
                )
                if (
                    not is_named_profile
                    and auth_manager is not None
                    and auth_manager.is_auth_endpoint_request(rendered_request)
                ):
                    rep_auth_header = None
                unresolved_vars = find_unresolved_placeholders(rendered_request)
                try:
                    request_kwargs, actual_request = _prepare_request_kwargs(
                        base_url,
                        rendered_request,
                        unresolved_vars,
                        service_urls=service_urls,
                        rendered_default_headers=rendered_default_headers,
                        auth_header=rep_auth_header,
                    )
                except ValueError as prep_exc:
                    req_exc = prep_exc
                    break
            (
                resp,
                send_exc,
                tries,
                hist,
                blocked,
                request_kwargs,
                actual_request,
                seen_auth_epoch,
            ) = _send_once_with_401_refresh(request_kwargs, actual_request, seen_auth_epoch)
            total_attempts += tries
            attempt_history.extend(hist)
            if blocked:
                retry_blocked_reason = blocked
            response = resp
            req_exc = send_exc
            if send_exc is not None or resp is None:
                break
            repeat_statuses.append(resp.status_code)
            if len(repeat_responses_json) < _MAX_REPEAT_RESPONSES_STORED:
                try:
                    repeat_responses_json.append(resp.json())
                except ValueError:
                    repeat_responses_json.append(None)

    duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))

    if req_exc is not None or response is None:
        raw_err_response = (
            {"attempts": total_attempts or 1, "attempt_history": attempt_history}
            if total_attempts > 1 or retry_blocked_reason
            else {}
        )
        return _build_error_result(
            f"HTTP request failed: {req_exc}",
            duration_ms=duration_ms,
            actual_req=actual_request,
            actual_resp=raw_err_response,
            attempts=total_attempts or 1,
            cov_points=effective_coverage_points,
        )

    extra_resp_fields: dict[str, Any] = {}
    if repeat_count > 1:
        extra_resp_fields.update({"repeat_count": repeat_count, "repeat_statuses": repeat_statuses})
    if total_attempts > 1:
        extra_resp_fields.update({"attempts": total_attempts, "attempt_history": attempt_history})
    if retry_blocked_reason:
        extra_resp_fields["retry_blocked_reason"] = retry_blocked_reason
    if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        extra_resp_fields.update(
            {"poll_attempts": total_attempts, "poll_timed_out": poll_timed_out}
        )

    base_errors = list(render_errors)
    if poll_timed_out and isinstance(poll_cfg, dict):
        base_errors.append(
            f"poll_until timed out after {poll_cfg.get('timeout_ms')}ms ({total_attempts} attempts)"
        )

    return _evaluate_and_pack_response(
        resp_obj=response,
        actual_req=actual_request,
        duration_ms=duration_ms,
        unresolved=unresolved_vars,
        attempts=total_attempts or 1,
        cov_points=effective_coverage_points,
        base_errors=base_errors,
        extra_resp_fields=extra_resp_fields,
        repeat_statuses_val=repeat_statuses,
        repeat_json_val=repeat_responses_json,
    )


def execute_single_case(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    *,
    row_vars: dict[str, Any] | None = None,
    case_name_override: str | None = None,
    mask_request_headers: bool = True,
    sensitive_values: list[str] | None = None,
    dataset_row_index: int | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    auth_registry: _MultiProfileAuthRegistry | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
    auth_export_vars: frozenset[str] = frozenset(),
    data_sources: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one standardized test case, evaluating skip_if and aggregating for_each."""
    case_name = case_name_override or str(case_payload.get("name", ""))
    effective_ctx = {**context_vars, **(row_vars or {})}
    skip_reason = _evaluate_skip_if(case_payload.get("skip_if"), effective_ctx, global_vars)
    if skip_reason is not None:
        return _make_skipped_result(
            case_payload,
            reason=skip_reason,
            case_name_override=case_name,
            dataset_row_index=dataset_row_index,
        )

    for_each_cfg = case_payload.get("for_each")
    if not isinstance(for_each_cfg, dict) or not for_each_cfg.get("items_var"):
        return _execute_single_request_core(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=row_vars,
            case_name_override=case_name_override,
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=dataset_row_index,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            auth_registry=auth_registry,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
            data_sources=data_sources,
        )

    lp_cfg = case_payload.get("load_profile")
    if isinstance(lp_cfg, dict) and lp_cfg:
        return {
            "case_id": case_payload.get("case_id"),
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": "for_each cannot be combined with load_profile",
        }

    items_var = str(for_each_cfg["items_var"]).strip()
    item_alias = str(for_each_cfg.get("item_alias") or "item").strip()
    index_alias = str(for_each_cfg.get("index_alias") or "loop_index").strip()
    max_iter = max(1, min(50, int(for_each_cfg.get("max_iterations") or 20)))

    merged_lookup = {**global_vars, **effective_ctx}
    found, items_val = _resolve_var_path(merged_lookup, items_var)
    if not found or items_val is None or items_val == []:
        return _make_skipped_result(
            case_payload,
            reason=f"Skipped: for_each list '{items_var}' is empty",
            case_name_override=case_name,
            dataset_row_index=dataset_row_index,
        )
    if not isinstance(items_val, list):
        return {
            "case_id": case_payload.get("case_id"),
            "case_name": case_name,
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": dataset_row_index,
            "error_msg": f"for_each items_var '{items_var}' must resolve to a list",
        }

    bounded_items = items_val[:max_iter]
    iterations_summary: list[dict[str, Any]] = []
    merged_extracted_vars: dict[str, Any] = {}
    last_res: dict[str, Any] | None = None
    first_fail_res: dict[str, Any] | None = None
    total_duration = 0
    total_attempts = 0
    all_errors: list[str] = []

    def _preview_loop_item(val: Any) -> Any:
        if isinstance(val, (int, float, bool)) or val is None:
            return val
        if isinstance(val, str):
            return val if len(val) <= 512 else f"{val[:509]}..."
        try:
            encoded = json.dumps(val, ensure_ascii=False)
        except (TypeError, ValueError):
            raw_str = str(val)
            return raw_str if len(raw_str) <= 512 else f"{raw_str[:509]}..."
        return val if len(encoded) <= 512 else f"{encoded[:509]}..."

    for idx, item_val in enumerate(bounded_items):
        iter_row = {**(row_vars or {}), item_alias: item_val, index_alias: idx}
        res = _execute_single_request_core(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=iter_row,
            case_name_override=f"{case_name} [#{idx}]",
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=dataset_row_index,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            auth_registry=auth_registry,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
            data_sources=data_sources,
        )
        if include_extracted_vars and isinstance(res.get("extracted_vars"), dict):
            merged_extracted_vars.update(res["extracted_vars"])
        last_res = res
        total_duration += int(res.get("duration_ms") or 0)
        total_attempts += int(res.get("attempts") or 1)
        resp_obj = res.get("actual_response") or {}
        iterations_summary.append(
            {
                "index": idx,
                "item": _preview_loop_item(item_val),
                "status": res["status"],
                "status_code": resp_obj.get("status_code"),
                "duration_ms": res.get("duration_ms", 0),
                "error_msg": res.get("error_msg"),
            }
        )
        if res["status"] != "passed":
            if first_fail_res is None:
                first_fail_res = res
            if res.get("error_msg"):
                all_errors.append(f"[#{idx}] {res['error_msg']}")

    anchor = first_fail_res or last_res
    assert anchor is not None
    agg_response = dict(anchor.get("actual_response") or {})
    agg_response["for_each_total"] = len(items_val)
    agg_response["for_each_executed"] = len(bounded_items)
    agg_response["for_each_iterations"] = iterations_summary
    active_sensitive = sensitive_values if sensitive_values is not None else []
    if active_sensitive:
        with (sensitive_lock or nullcontext()):
            snap_sensitive = tuple(active_sensitive)
        agg_response = redact_sensitive_payload(agg_response, snap_sensitive)

    overall_status = "passed"
    if first_fail_res is not None:
        overall_status = "error" if first_fail_res["status"] == "error" else "failed"

    agg_result: dict[str, Any] = {
        "case_id": case_payload.get("case_id"),
        "case_name": case_name,
        "status": overall_status,
        "duration_ms": total_duration,
        "actual_request": anchor.get("actual_request") or {},
        "actual_response": agg_response,
        "assertion_results": anchor.get("assertion_results") or [],
        "coverage_points": list(case_payload.get("coverage_points") or []),
        "attempts": total_attempts or 1,
        "dataset_row_index": dataset_row_index,
        "error_msg": "; ".join(all_errors) if all_errors else None,
    }
    if include_extracted_vars:
        agg_result["extracted_vars"] = merged_extracted_vars
    return agg_result


def _execute_case_entry(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    case_results: list[dict[str, Any]],
    *,
    mask_request_headers: bool = True,
    sensitive_values: list[str] | None = None,
    skip_reason: str | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    persist_cookies: bool = False,
    service_urls: dict[str, Any] | None = None,
    default_headers: dict[str, Any] | None = None,
    auth_manager: _EnvAuthManager | None = None,
    auth_registry: _MultiProfileAuthRegistry | None = None,
    on_result: Callable[[dict[str, Any]], None] | None = None,
    init_error_reason: str | None = None,
    sensitive_lock: threading.Lock | None = None,
    include_extracted_vars: bool = False,
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
    auth_export_vars: frozenset[str] = frozenset(),
    data_sources: dict[str, Any] | None = None,
) -> str:
    """Execute or skip a single case (or expand its DDT rows) and return aggregate status."""
    pre_skip = case_payload.get("pre_skip_reason")
    effective_skip = skip_reason or (
        str(pre_skip) if isinstance(pre_skip, str) and pre_skip.strip() else None
    )
    raw_rows = case_payload.get("dataset_rows")
    dataset_rows = (
        [row for row in raw_rows if isinstance(row, dict)]
        if isinstance(raw_rows, list)
        else []
    )
    if init_error_reason is not None:
        base_case_id = (
            case_payload.get("case_id")
            if case_payload.get("case_id") is not None
            else case_payload.get("id")
        )
        base_name = str(case_payload.get("name", ""))
        if not dataset_rows:
            init_err_item: dict[str, Any] = {
                "case_id": base_case_id,
                "case_name": base_name,
                "status": "error",
                "duration_ms": 0,
                "actual_request": {},
                "actual_response": {},
                "assertion_results": [],
                "coverage_points": list(case_payload.get("coverage_points") or []),
                "attempts": 1,
                "dataset_row_index": None,
                "error_msg": init_error_reason,
            }
            case_results.append(init_err_item)
            if on_result is not None:
                on_result(init_err_item)
            return "error"
        for idx, row in enumerate(dataset_rows):
            row_label = str(
                row.get("row_name")
                or row.get("case_title")
                or row.get("name")
                or f"row#{idx + 1}"
            )
            pts = (
                [str(row["probe_point"])]
                if isinstance(row.get("probe_point"), str)
                else list(case_payload.get("coverage_points") or [])
            )
            if idx == 0:
                row_item: dict[str, Any] = {
                    "case_id": base_case_id,
                    "case_name": f"{base_name} [{row_label}]",
                    "status": "error",
                    "duration_ms": 0,
                    "actual_request": {},
                    "actual_response": {},
                    "assertion_results": [],
                    "coverage_points": pts,
                    "attempts": 1,
                    "dataset_row_index": idx,
                    "error_msg": init_error_reason,
                }
            else:
                row_item = _make_skipped_result(
                    case_payload,
                    reason=f"Skipped due to setup failure: {init_error_reason}",
                    case_name_override=f"{base_name} [{row_label}]",
                    dataset_row_index=idx,
                    coverage_points=pts,
                )
            case_results.append(row_item)
            if on_result is not None:
                on_result(row_item)
        return "error"
    if len(dataset_rows) > _MAX_DDT_ROWS:
        err_item: dict[str, Any] = {
            "case_id": (
                case_payload.get("case_id")
                if case_payload.get("case_id") is not None
                else case_payload.get("id")
            ),
            "case_name": str(case_payload.get("name", "")),
            "status": "error",
            "duration_ms": 0,
            "actual_request": {},
            "actual_response": {},
            "assertion_results": [],
            "coverage_points": list(case_payload.get("coverage_points") or []),
            "attempts": 1,
            "dataset_row_index": None,
            "error_msg": (
                f"DDT dataset_rows count ({len(dataset_rows)}) exceeds limit ({_MAX_DDT_ROWS})"
            ),
        }
        case_results.append(err_item)
        if on_result is not None:
            on_result(err_item)
        return "failed"

    lp_cfg = case_payload.get("load_profile")
    if isinstance(lp_cfg, dict) and len(dataset_rows) > _MAX_DDT_LOAD_ROWS:
        effective_reqs = int(lp_cfg.get("total_requests", 10) or 10)
        if effective_reqs > 1:
            err_item = {
                "case_id": (
                    case_payload.get("case_id")
                    if case_payload.get("case_id") is not None
                    else case_payload.get("id")
                ),
                "case_name": str(case_payload.get("name", "")),
                "status": "error",
                "duration_ms": 0,
                "actual_request": {},
                "actual_response": {},
                "assertion_results": [],
                "coverage_points": list(case_payload.get("coverage_points") or []),
                "attempts": 1,
                "dataset_row_index": None,
                "error_msg": (
                    f"Combined load_profile with > {_MAX_DDT_LOAD_ROWS} DDT rows "
                    f"({len(dataset_rows)}) is blocked to prevent amplification"
                ),
            }
            case_results.append(err_item)
            if on_result is not None:
                on_result(err_item)
            return "failed"

    if not dataset_rows:
        if effective_skip is not None:
            res = _make_skipped_result(case_payload, reason=effective_skip)
            case_results.append(res)
            if on_result is not None:
                on_result(res)
            return "skipped"
        result = execute_single_case(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            auth_registry=auth_registry,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
            data_sources=data_sources,
        )
        case_results.append(result)
        if on_result is not None:
            on_result(result)
        return str(result["status"])

    base_name = str(case_payload.get("name", ""))
    case_profile_name = str(case_payload.get("auth_profile") or "").strip()
    is_named_case_profile = bool(case_profile_name and case_profile_name.lower() != "none")
    named_profile_init_err: str | None = None
    statuses: list[str] = []
    for idx, row in enumerate(dataset_rows):
        row_label = str(
            row.get("row_name")
            or row.get("case_title")
            or row.get("name")
            or f"row#{idx + 1}"
        )
        pts = (
            [str(row["probe_point"])]
            if isinstance(row.get("probe_point"), str)
            else list(case_payload.get("coverage_points") or [])
        )
        row_skip_reason = effective_skip or (
            f"Skipped due to auth_profile '{case_profile_name}' failure: {named_profile_init_err}"
            if named_profile_init_err is not None
            else None
        )
        if row_skip_reason is not None:
            res = _make_skipped_result(
                case_payload,
                reason=row_skip_reason,
                case_name_override=f"{base_name} [{row_label}]",
                dataset_row_index=idx,
                coverage_points=pts,
            )
            case_results.append(res)
            if on_result is not None:
                on_result(res)
            statuses.append("skipped")
            continue

        if is_named_case_profile and auth_registry is not None and idx == 0:
            _mgr, prof_err, _is_named = auth_registry.resolve_for_case(case_profile_name)
            if prof_err is not None:
                named_profile_init_err = prof_err

        result = execute_single_case(
            client=client,
            base_url=base_url,
            case_payload=case_payload,
            global_vars=global_vars,
            context_vars=context_vars,
            row_vars=row,
            case_name_override=f"{base_name} [{row_label}]",
            mask_request_headers=mask_request_headers,
            sensitive_values=sensitive_values,
            dataset_row_index=idx,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            persist_cookies=persist_cookies,
            service_urls=service_urls,
            default_headers=default_headers,
            auth_manager=auth_manager,
            auth_registry=auth_registry,
            sensitive_lock=sensitive_lock,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
            data_sources=data_sources,
        )
        case_results.append(result)
        if on_result is not None:
            on_result(result)
        statuses.append(str(result["status"]))

    if any(s in {"failed", "error"} for s in statuses):
        return "failed"
    if all(s == "skipped" for s in statuses):
        return "skipped"
    return "passed"


_REF_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\.[^}]*)?\s*\}\}")
_REF_PATH_BRACE_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _extract_referenced_vars(case_payload: dict[str, Any]) -> set[str]:
    """精准提取用例引用的上下文根变量名（杜绝 json.dumps 子串匹配误杀短变量名）。"""
    found: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            for m in _REF_TEMPLATE_VAR_RE.findall(node):
                found.add(m)
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    req = case_payload.get("request") or {}
    _walk(req)
    _walk(case_payload.get("assertions") or [])
    _walk(case_payload.get("dataset_rows") or [])
    _walk(case_payload.get("data_checks") or [])

    if isinstance(req, dict) and isinstance(req.get("path"), str):
        for m in _REF_PATH_BRACE_RE.findall(req["path"]):
            found.add(m)

    for_each = case_payload.get("for_each")
    if isinstance(for_each, dict):
        items_var = str(for_each.get("items_var") or "").strip()
        if items_var:
            root = items_var.split(".", 1)[0].strip()
            if root and root.isidentifier():
                found.add(root)

    skip_if = case_payload.get("skip_if")
    if isinstance(skip_if, dict):
        left_val = skip_if.get("left")
        if isinstance(left_val, str):
            cleaned_left = left_val.strip()
            if "{{" in cleaned_left:
                _walk(cleaned_left)
            else:
                root = cleaned_left.split(".", 1)[0].strip()
                if root and root.isidentifier():
                    found.add(root)

    return found


def _extract_case_declared_vars(case_payload: dict[str, Any]) -> set[str]:
    declared: set[str] = set()
    for er in case_payload.get("extract") or []:
        if isinstance(er, dict):
            vname = str(er.get("var_name") or "").strip()
            if vname:
                declared.add(vname)
    for dc in case_payload.get("data_checks") or []:
        if isinstance(dc, dict):
            for er in dc.get("extract") or []:
                if isinstance(er, dict):
                    vname = str(er.get("var_name") or "").strip()
                    if vname:
                        declared.add(vname)
    return declared


def _is_stateless_independent(
    case_payload: dict[str, Any],
    extracted_vars: set[str],
) -> bool:
    """判定用例是否满足批次内并发安全条件：无上游依赖、不产出变量、无流控且不消费上游提取变量。"""
    if case_payload.get("depends_on"):
        return False
    if case_payload.get("extract"):
        return False
    if case_payload.get("for_each") or case_payload.get("skip_if"):
        return False
    data_checks = case_payload.get("data_checks") or []
    if isinstance(data_checks, list):
        for dc in data_checks:
            if isinstance(dc, dict) and dc.get("extract"):
                return False
    if not extracted_vars:
        return True
    referenced = _extract_referenced_vars(case_payload)
    return not (referenced & extracted_vars)


def execute_run(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Execute an ordered batch of cases with isolated data_check runtime context."""
    dc_token = _DATA_CHECK_RUNTIME_VAR.set(
        {
            "enabled": bool(input_payload.get("run_data_checks", True)),
            "sqlite_root": str(input_payload.get("data_source_sqlite_root") or ""),
            "platform_db_path": input_payload.get("platform_db_path"),
            "platform_redis_url": input_payload.get("platform_redis_url"),
        }
    )
    try:
        return _execute_run_inner(input_payload, stream_path=stream_path)
    finally:
        _DATA_CHECK_RUNTIME_VAR.reset(dc_token)


def _execute_run_inner(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Execute an ordered batch of cases (setup Fail-Fast -> main depends_on -> teardown)."""
    run_id = input_payload.get("run_id")
    base_url = str(input_payload.get("base_url", ""))
    global_vars = dict(input_payload.get("global_vars") or {})
    cases = list(input_payload.get("cases") or [])
    mask_request_headers = bool(input_payload.get("mask_request_headers", True))
    allow_private_networks = bool(input_payload.get("allow_private_network_urls", True))
    verify_tls = bool(input_payload.get("verify_tls", True))
    persist_cookies = bool(input_payload.get("persist_cookies", False))
    default_headers = dict(input_payload.get("default_headers") or {})
    service_urls = dict(input_payload.get("service_urls") or {})
    auth_config = input_payload.get("auth_config")
    auth_profiles = input_payload.get("auth_profiles")
    data_sources = input_payload.get("data_sources")
    raw_allowed = input_payload.get("allowed_target_hosts")
    allowed_target_hosts = (
        tuple(str(h).strip() for h in raw_allowed if isinstance(h, str) and h.strip())
        if isinstance(raw_allowed, list)
        else ()
    )
    max_response_bytes = max(
        1024,
        int(input_payload.get("max_response_bytes") or _DEFAULT_MAX_RESPONSE_BYTES),
    )
    include_extracted_vars = bool(input_payload.get("include_extracted_vars", False))
    secret_keys_set = frozenset(str(k) for k in (input_payload.get("secret_keys") or []))
    auth_export_var = (
        str(auth_config.get("export_var") or "access_token").strip()
        if isinstance(auth_config, dict) and auth_config.get("type")
        else ""
    )

    if input_payload.get("mode") == "test_auth":
        auth_sens_values: list[str] = [
            str(v)
            for v in (input_payload.get("sensitive_values") or [])
            if isinstance(v, str) and v
        ]
        auth_sens_lock = threading.Lock()
        auth_ctx: dict[str, Any] = {}
        auth_started = time.perf_counter()
        with create_ssrf_safe_httpx_client(
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
            verify=verify_tls,
            timeout=20.0,
        ) as auth_test_client:
            _disable_cookie_persistence(auth_test_client)
            probe_auth = _EnvAuthManager(
                auth_config if isinstance(auth_config, dict) else None,
                client=auth_test_client,
                base_url=base_url,
                service_urls=service_urls,
                global_vars=global_vars,
                context_vars=auth_ctx,
                sensitive_values=auth_sens_values,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                sensitive_lock=auth_sens_lock,
            )
            if not probe_auth.enabled:
                return {
                    "mode": "test_auth",
                    "ok": False,
                    "auth_type": None,
                    "status_code": None,
                    "duration_ms": 0,
                    "inject_header": None,
                    "export_var": None,
                    "token_preview": None,
                    "error_msg": "未配置 auth_config",
                }
            init_err = probe_auth.ensure_initial()
            auth_elapsed = max(0, int(round((time.perf_counter() - auth_started) * 1000)))
            auth_type_str = str(probe_auth.cfg.get("type") or "")
            tok = probe_auth.current_token
            if init_err is None and tok:
                return {
                    "mode": "test_auth",
                    "ok": True,
                    "auth_type": auth_type_str,
                    "status_code": probe_auth.last_status_code,
                    "duration_ms": auth_elapsed,
                    "inject_header": probe_auth.inject_header,
                    "export_var": probe_auth.export_var,
                    "token_preview": f"*** (len={len(tok)})",
                    "error_msg": None,
                }
            raw_fail_msg = init_err or "未能获取到有效 Token"
            with auth_sens_lock:
                snap_auth_sens = tuple(auth_sens_values)
            safe_fail_msg = redact_sensitive_payload(
                raw_fail_msg,
                snap_auth_sens,
                mask_sensitive_keys=True,
            )
            return {
                "mode": "test_auth",
                "ok": False,
                "auth_type": auth_type_str or None,
                "status_code": probe_auth.last_status_code,
                "duration_ms": auth_elapsed,
                "inject_header": probe_auth.inject_header,
                "export_var": probe_auth.export_var,
                "token_preview": None,
                "error_msg": str(safe_fail_msg),
            }

    parallelism = max(1, min(20, int(input_payload.get("parallelism") or 1)))
    if persist_cookies:
        parallelism = 1

    stream_lock = threading.Lock()
    stream_fh: TextIOWrapper | None = None
    if stream_path is not None:
        stream_path.parent.mkdir(parents=True, exist_ok=True)
        stream_path.write_text("", encoding="utf-8")

    def _emit_stream_result(item: dict[str, Any]) -> None:
        if stream_fh is None:
            return
        line = json.dumps(item, ensure_ascii=False) + "\n"
        with stream_lock:
            stream_fh.write(line)
            stream_fh.flush()

    setup_cases = [c for c in cases if str(c.get("phase") or "main") == "setup"]
    main_cases = [c for c in cases if str(c.get("phase") or "main") not in {"setup", "teardown"}]
    teardown_cases = [c for c in cases if str(c.get("phase") or "main") == "teardown"]

    extracted_vars: set[str] = set()
    for c_item in cases:
        extracted_vars.update(_extract_case_declared_vars(c_item))
    if isinstance(auth_config, dict) and auth_config.get("type"):
        exp_var = str(auth_config.get("export_var") or "access_token").strip()
        if exp_var:
            extracted_vars.add(exp_var)

    context_vars: dict[str, Any] = {}
    sensitive_values: list[str] = [
        str(v)
        for v in (input_payload.get("sensitive_values") or [])
        if isinstance(v, str) and v
    ]
    sensitive_lock = threading.Lock()
    max_load_concurrency = max(1, int(input_payload.get("max_load_concurrency_limit", 200)))
    max_load_requests = max(1, int(input_payload.get("max_load_requests_limit", 5000)))
    per_case_concurrency_cap = max(1, max_load_concurrency // max(1, parallelism))
    for case_item in cases:
        lp = case_item.get("load_profile")
        if isinstance(lp, dict):
            raw_conc = int(lp.get("concurrency", 5) or 5)
            lp["concurrency"] = min(per_case_concurrency_cap, max(1, raw_conc))
            raw_reqs = int(lp.get("total_requests", 10) or 10)
            lp["total_requests"] = min(max_load_requests, max(1, raw_reqs))
    raw_policy = str(input_payload.get("setup_failure_policy") or "fail_fast").strip()
    setup_failure_policy = (
        raw_policy if raw_policy in {"fail_fast", "dependents_only"} else "fail_fast"
    )
    case_results: list[dict[str, Any]] = []
    status_by_code: dict[str, str] = {}
    failed_or_skipped_codes: dict[str, str] = {}
    missing_extracted_vars: dict[str, str] = {}
    setup_failed_name: str | None = None
    default_auth_init_err: str | None = None
    default_auth_err_reported = False
    suite_started = time.perf_counter()

    client_limits = httpx.Limits(
        max_connections=max(20, parallelism * 4),
        max_keepalive_connections=max(10, parallelism * 2),
    )
    with (
        (
            stream_path.open("a", encoding="utf-8")
            if stream_path is not None
            else nullcontext(None)
        ) as opened_stream_fh,
        create_ssrf_safe_httpx_client(
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
            verify=verify_tls,
            timeout=30.0,
            limits=client_limits,
        ) as client,
    ):
        stream_fh = opened_stream_fh
        if not persist_cookies:
            _disable_cookie_persistence(client)

        auth_registry = _MultiProfileAuthRegistry(
            auth_config if isinstance(auth_config, dict) else None,
            auth_profiles if isinstance(auth_profiles, dict) else None,
            client=client,
            base_url=base_url,
            service_urls=service_urls,
            global_vars=global_vars,
            context_vars=context_vars,
            sensitive_values=sensitive_values,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            sensitive_lock=sensitive_lock,
        )
        auth_manager = auth_registry.default_manager
        auth_export_vars_set = auth_registry.all_export_vars
        default_auth_init_err = auth_registry.ensure_default_if_needed(cases)
        active_data_sources = data_sources if isinstance(data_sources, dict) else None

        def _resolve_default_auth_failure(
            case_payload: dict[str, Any],
            existing_skip_reason: str | None,
        ) -> tuple[str | None, str | None]:
            nonlocal default_auth_err_reported
            if (
                default_auth_init_err is None
                or existing_skip_reason is not None
                or str(case_payload.get("pre_skip_reason") or "").strip()
                or not auth_registry.uses_default_profile(case_payload)
            ):
                return None, None
            if not default_auth_err_reported:
                default_auth_err_reported = True
                return default_auth_init_err, None
            return None, f"Skipped due to default auth failure: {default_auth_init_err}"

        def _record_case_outcome(case_payload: dict[str, Any], agg_status: str) -> None:
            code = str(case_payload.get("case_code") or "").strip()
            if code:
                status_by_code[code] = agg_status
            declared_vars = _extract_case_declared_vars(case_payload)
            if agg_status in {"failed", "error", "skipped"}:
                if code:
                    failed_or_skipped_codes[code] = agg_status
                owner_label = code or str(case_payload.get("name") or "upstream")
                for vname in declared_vars:
                    if vname not in context_vars and vname not in global_vars:
                        missing_extracted_vars.setdefault(vname, owner_label)
            else:
                for vname in declared_vars:
                    if vname in context_vars:
                        missing_extracted_vars.pop(vname, None)

        def _find_dependency_skip_reason(case_payload: dict[str, Any]) -> str | None:
            raw_deps = case_payload.get("depends_on") or []
            if isinstance(raw_deps, list):
                for dep in raw_deps:
                    dep_code = str(dep).strip()
                    if not dep_code:
                        continue
                    dep_status = status_by_code.get(dep_code)
                    if dep_status in {"failed", "error", "skipped"}:
                        return f"Skipped due to dependency '{dep_code}' ({dep_status})"
            if setup_failure_policy == "dependents_only" and missing_extracted_vars:
                referenced = _extract_referenced_vars(case_payload)
                unresolved_missing = sorted(
                    v
                    for v in (referenced & set(missing_extracted_vars.keys()))
                    if v not in context_vars and v not in global_vars
                )
                if unresolved_missing:
                    first_var = unresolved_missing[0]
                    src_code = missing_extracted_vars[first_var]
                    return (
                        f"Skipped due to missing extracted var '{first_var}' "
                        f"from failed/skipped '{src_code}'"
                    )
            return None

        def _flush_parallel_batch(batch: list[dict[str, Any]]) -> None:
            if not batch:
                return
            if len(batch) == 1 or parallelism <= 1:
                for item in batch:
                    agg = _execute_case_entry(
                        client,
                        base_url,
                        item,
                        global_vars,
                        context_vars,
                        case_results,
                        mask_request_headers=mask_request_headers,
                        sensitive_values=sensitive_values,
                        allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                        max_response_bytes=max_response_bytes,
                        verify_tls=verify_tls,
                        persist_cookies=persist_cookies,
                        service_urls=service_urls,
                        default_headers=default_headers,
                        auth_manager=auth_manager,
                        auth_registry=auth_registry,
                        on_result=_emit_stream_result,
                        sensitive_lock=sensitive_lock,
                        include_extracted_vars=include_extracted_vars,
                        secret_keys=secret_keys_set,
                        auth_export_var=auth_export_var,
                        auth_export_vars=auth_export_vars_set,
                        data_sources=active_data_sources,
                    )
                    _record_case_outcome(item, agg)
                return

            frozen_ctx = dict(context_vars)

            def _worker_exec(item: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
                local_results: list[dict[str, Any]] = []
                agg = _execute_case_entry(
                    client,
                    base_url,
                    item,
                    global_vars,
                    dict(frozen_ctx),
                    local_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    auth_registry=auth_registry,
                    on_result=_emit_stream_result,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
                    auth_export_vars=auth_export_vars_set,
                    data_sources=active_data_sources,
                )
                return agg, local_results

            with ThreadPoolExecutor(max_workers=min(parallelism, len(batch))) as pool:
                futures = [pool.submit(copy_context().run, _worker_exec, item) for item in batch]
                for item, fut in zip(batch, futures, strict=True):
                    agg, local_results = fut.result()
                    case_results.extend(local_results)
                    _record_case_outcome(item, agg)

        try:
            # 1. Setup phase (fail_fast vs dependents_only)
            for case_payload in setup_cases:
                skip_reason: str | None = None
                if setup_failure_policy == "fail_fast" and setup_failed_name is not None:
                    skip_reason = f"Skipped due to setup failure: {setup_failed_name}"
                elif setup_failure_policy == "dependents_only":
                    skip_reason = _find_dependency_skip_reason(case_payload)

                init_err_arg, auth_skip_arg = _resolve_default_auth_failure(
                    case_payload, skip_reason
                )
                effective_skip_arg = skip_reason or auth_skip_arg

                agg_status = _execute_case_entry(
                    client,
                    base_url,
                    case_payload,
                    global_vars,
                    context_vars,
                    case_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    skip_reason=effective_skip_arg,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    auth_registry=auth_registry,
                    on_result=_emit_stream_result,
                    init_error_reason=init_err_arg,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
                    auth_export_vars=auth_export_vars_set,
                    data_sources=active_data_sources,
                )
                _record_case_outcome(case_payload, agg_status)
                if (
                    setup_failure_policy == "fail_fast"
                    and setup_failed_name is None
                    and agg_status in {"failed", "error"}
                ):
                    code = str(case_payload.get("case_code") or "").strip()
                    setup_failed_name = str(case_payload.get("name") or code or "setup")

            # 2. Main phase (respect policy, isolated auth failure, depends_on & parallelism)
            parallel_batch: list[dict[str, Any]] = []
            for case_payload in main_cases:
                uses_failed_default_auth = (
                    default_auth_init_err is not None
                    and auth_registry.uses_default_profile(case_payload)
                )
                dep_skip_preview = (
                    _find_dependency_skip_reason(case_payload)
                    if setup_failure_policy == "dependents_only"
                    else None
                )
                if (
                    parallelism > 1
                    and setup_failed_name is None
                    and not uses_failed_default_auth
                    and dep_skip_preview is None
                    and not str(case_payload.get("pre_skip_reason") or "").strip()
                    and _is_stateless_independent(case_payload, extracted_vars)
                ):
                    parallel_batch.append(case_payload)
                    continue

                if parallel_batch:
                    _flush_parallel_batch(parallel_batch)
                    parallel_batch.clear()

                skip_reason = None
                if setup_failure_policy == "fail_fast" and setup_failed_name is not None:
                    skip_reason = f"Skipped due to setup failure: {setup_failed_name}"
                else:
                    skip_reason = _find_dependency_skip_reason(case_payload)

                init_err_arg, auth_skip_arg = _resolve_default_auth_failure(
                    case_payload, skip_reason
                )
                effective_skip_arg = skip_reason or auth_skip_arg

                agg_status = _execute_case_entry(
                    client,
                    base_url,
                    case_payload,
                    global_vars,
                    context_vars,
                    case_results,
                    mask_request_headers=mask_request_headers,
                    sensitive_values=sensitive_values,
                    skip_reason=effective_skip_arg,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    verify_tls=verify_tls,
                    persist_cookies=persist_cookies,
                    service_urls=service_urls,
                    default_headers=default_headers,
                    auth_manager=auth_manager,
                    auth_registry=auth_registry,
                    on_result=_emit_stream_result,
                    init_error_reason=init_err_arg,
                    sensitive_lock=sensitive_lock,
                    include_extracted_vars=include_extracted_vars,
                    secret_keys=secret_keys_set,
                    auth_export_var=auth_export_var,
                    auth_export_vars=auth_export_vars_set,
                    data_sources=active_data_sources,
                )
                _record_case_outcome(case_payload, agg_status)

            if parallel_batch:
                _flush_parallel_batch(parallel_batch)
                parallel_batch.clear()
        finally:
            # 3. Teardown phase ALWAYS runs regardless of setup/main failures
            for case_payload in teardown_cases:
                try:
                    td_init_err, td_auth_skip = _resolve_default_auth_failure(case_payload, None)
                    _execute_case_entry(
                        client,
                        base_url,
                        case_payload,
                        global_vars,
                        context_vars,
                        case_results,
                        mask_request_headers=mask_request_headers,
                        sensitive_values=sensitive_values,
                        skip_reason=td_auth_skip,
                        allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                        max_response_bytes=max_response_bytes,
                        verify_tls=verify_tls,
                        persist_cookies=persist_cookies,
                        service_urls=service_urls,
                        default_headers=default_headers,
                        auth_manager=auth_manager,
                        auth_registry=auth_registry,
                        on_result=_emit_stream_result,
                        init_error_reason=td_init_err,
                        sensitive_lock=sensitive_lock,
                        include_extracted_vars=include_extracted_vars,
                        secret_keys=secret_keys_set,
                        auth_export_var=auth_export_var,
                        auth_export_vars=auth_export_vars_set,
                        data_sources=active_data_sources,
                    )
                except Exception as exc:
                    with sensitive_lock:
                        snap_td_sens = tuple(sensitive_values)
                    safe_td_err = redact_sensitive_payload(
                        f"Teardown execution failed: {exc}",
                        snap_td_sens,
                        mask_sensitive_keys=True,
                    )
                    err_item = {
                        "case_id": case_payload.get("case_id"),
                        "case_name": str(case_payload.get("name", "")),
                        "status": "error",
                        "duration_ms": 0,
                        "actual_request": {},
                        "actual_response": {},
                        "assertion_results": [],
                        "coverage_points": list(case_payload.get("coverage_points") or []),
                        "attempts": 1,
                        "dataset_row_index": None,
                        "error_msg": str(safe_td_err),
                    }
                    case_results.append(err_item)
                    _emit_stream_result(err_item)

            if default_auth_init_err is not None and not default_auth_err_reported:
                # 兜底：当套件无任何可执行默认槽位用例时仍记录明确 error
                fallback_err_item: dict[str, Any] = {
                    "case_id": None,
                    "case_name": "[Environment Auth Setup]",
                    "status": "error",
                    "duration_ms": 0,
                    "actual_request": {},
                    "actual_response": {},
                    "assertion_results": [],
                    "coverage_points": [],
                    "attempts": 1,
                    "dataset_row_index": None,
                    "error_msg": default_auth_init_err,
                }
                case_results.append(fallback_err_item)
                _emit_stream_result(fallback_err_item)
                default_auth_err_reported = True

    total_duration_ms = max(0, int(round((time.perf_counter() - suite_started) * 1000)))
    passed_count = sum(1 for item in case_results if item["status"] == "passed")
    skipped_count = sum(1 for item in case_results if item["status"] == "skipped")
    failed_count = sum(1 for item in case_results if item["status"] in {"failed", "error"})

    return {
        "run_id": run_id,
        "total": len(case_results),
        "passed": passed_count,
        "failed": failed_count,
        "skipped": skipped_count,
        "duration_ms": total_duration_ms,
        "case_results": case_results,
    }


def execute_run_from_files(
    input_path: Path | None,
    output_path: Path,
    *,
    input_payload: dict[str, Any] | None = None,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Read input JSON (from file or memory), stream per-case NDJSON, and persist result JSON."""
    if input_payload is None:
        if input_path is None:
            raise ValueError("Either input_path or input_payload must be provided")
        loaded_payload = json.loads(input_path.read_text(encoding="utf-8"))
    else:
        loaded_payload = input_payload
    result_payload = execute_run(loaded_payload, stream_path=stream_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.with_suffix(".json.tmp")
    tmp_out.write_text(
        json.dumps(result_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    tmp_out.replace(output_path)
    return result_payload


def _apply_subprocess_rlimits_from_env() -> None:
    """在隔离子进程入口按白名单环境变量施加 POSIX 资源软上限（严禁在主进程调用）。"""
    if os.name == "nt":
        return
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return

    import logging  # noqa: PLC0415

    rlimit_logger = logging.getLogger(__name__)
    getrlimit_fn = getattr(resource, "getrlimit", None)
    setrlimit_fn = getattr(resource, "setrlimit", None)
    rlim_infinity = getattr(resource, "RLIM_INFINITY", -1)
    if not callable(getrlimit_fn) or not callable(setrlimit_fn):
        return
    specs: tuple[tuple[str, str, int, int], ...] = (
        ("APIPILOT_SUBPROCESS_CPU_SECONDS", "RLIMIT_CPU", 1, 1),
        ("APIPILOT_SUBPROCESS_MAX_MEMORY_MB", "RLIMIT_AS", 1024 * 1024, 256),
        ("APIPILOT_SUBPROCESS_MAX_NOFILE", "RLIMIT_NOFILE", 1, 1),
    )
    for env_key, res_name, multiplier, min_raw in specs:
        raw_val = (os.environ.get(env_key) or "").strip()
        if not raw_val:
            continue
        res_id = getattr(resource, res_name, None)
        if res_id is None:
            continue
        try:
            parsed = int(raw_val)
            if parsed < min_raw:
                continue
            target = parsed * multiplier
            _soft, hard = getrlimit_fn(res_id)
            if hard != rlim_infinity:
                target = min(target, hard)
            setrlimit_fn(res_id, (target, hard))
        except (OSError, ValueError) as exc:
            rlimit_logger.warning("Failed to apply %s from %s: %s", res_name, env_key, exc)


def test_execute_suite() -> None:
    """Pytest entrypoint invoked by runner/worker in an isolated subprocess."""
    _apply_subprocess_rlimits_from_env()
    input_env = os.environ.get("APIPILOT_RUN_INPUT")
    output_env = os.environ.get("APIPILOT_RUN_OUTPUT")
    stream_env = os.environ.get("APIPILOT_RUN_STREAM")
    assert input_env, "APIPILOT_RUN_INPUT environment variable is required"
    assert output_env, "APIPILOT_RUN_OUTPUT environment variable is required"

    stream_path = Path(stream_env) if stream_env else None
    if input_env == "-":
        stdin_stream = sys.__stdin__ if sys.__stdin__ is not None else sys.stdin
        raw_stdin = stdin_stream.buffer.read().decode("utf-8")
        payload = json.loads(raw_stdin)
        execute_run_from_files(
            None,
            Path(output_env),
            input_payload=payload,
            stream_path=stream_path,
        )
        return

    execute_run_from_files(Path(input_env), Path(output_env), stream_path=stream_path)


if __name__ == "__main__":
    import sys

    _apply_subprocess_rlimits_from_env()
    if len(sys.argv) != 3:
        raise SystemExit(2)
    if sys.argv[1] == "-":
        raw_in = sys.stdin.buffer.read().decode("utf-8")
        execute_run_from_files(None, Path(sys.argv[2]), input_payload=json.loads(raw_in))
    else:
        execute_run_from_files(Path(sys.argv[1]), Path(sys.argv[2]))
