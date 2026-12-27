"""单用例核心请求执行与迭代编排（DDT / for_each / repeat / poll_until / load_profile）。

严禁使用相对导入，确保同时兼容 ``pytest src/api_pilot/engine/test_executor.py``
与 ``python -B -m api_pilot.engine.test_executor`` 双入口及只读容器运行。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext
from contextvars import ContextVar
from typing import Any

import httpx

from api_pilot.core.security import (
    SSRFBlockedError,
    _is_sensitive_key_name,
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
    redact_sensitive_payload,
    sanitize_request_snapshot,
    sanitize_response_headers_snapshot,
)
from api_pilot.engine.data_checker import run_data_checks
from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry
from api_pilot.engine.extractor import (
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)
from api_pilot.engine.http_transport import (
    _DEFAULT_SSE_MAX_EVENTS,
    _async_send_bounded_request,
    _bound_persisted_json,
    _disable_cookie_persistence,
    _parse_response_cookies,
    _prepare_request_kwargs,
    _send_sse_with_safe_retry,
    _send_with_safe_retry,
)
from api_pilot.engine.load_runner import run_concurrent_load
from api_pilot.engine.pre_vars import evaluate_pre_vars_pipeline

_MAX_TEXT_PREVIEW = 4000
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_DATA_CHECK_RUNTIME_VAR: ContextVar[dict[str, Any] | None] = ContextVar(
    "apipilot_data_check_runtime",
    default=None,
)
_MAX_DDT_ROWS = 1000
_MAX_DDT_LOAD_ROWS = 5
_MAX_REPEAT_RESPONSES_STORED = 20
# 兜底脱敏 SSE 文本/截断 JSON 片段中未解析为 dict 的内联敏感键值对
_SSE_JSON_SECRET_PAIR_RE = re.compile(
    r'("(?P<key>[^"]*(?:token|password|secret|api_?key|authorization|'
    r'cookie|private_?key|credential)[^"]*)"\s*:\s*")(?P<val>(?:\\.|[^"\\])*)(")',
    re.IGNORECASE,
)


def _collect_sensitive_values_from_obj(node: Any, out: list[str]) -> None:
    """从可解析的 JSON 对象中递归收集敏感键对应的非空字符串明文值。"""
    if isinstance(node, dict):
        for k, v in node.items():
            if _is_sensitive_key_name(str(k)) and isinstance(v, str) and len(v) >= 4:
                out.append(v)
            else:
                _collect_sensitive_values_from_obj(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_sensitive_values_from_obj(item, out)


def _redact_sse_text_field(text: str, sensitive_values: tuple[str, ...]) -> str:
    masked = str(
        redact_sensitive_payload(text, sensitive_values, mask_sensitive_keys=False)
        if sensitive_values
        else text
    )
    return _SSE_JSON_SECRET_PAIR_RE.sub(r'\1***\4', masked)


def _redact_sse_response_fields(
    actual_resp: dict[str, Any],
    base_sensitive: tuple[str, ...],
) -> tuple[str, ...]:
    """对 SSE 响应快照（含内嵌 JSON 字符串帧、concat_text 与 text 预览）执行全链路脱敏。"""
    sse_snap = actual_resp.get("sse")
    if not isinstance(sse_snap, dict):
        return base_sensitive
    local_sens: list[str] = list(base_sensitive)
    raw_events = sse_snap.get("events")
    if isinstance(raw_events, list):
        for ev in raw_events:
            if not isinstance(ev, dict):
                continue
            raw_data = ev.get("data")
            if isinstance(raw_data, str) and raw_data.strip().startswith(("{", "[")):
                try:
                    parsed = json.loads(raw_data)
                except ValueError:
                    continue
                _collect_sensitive_values_from_obj(parsed, local_sens)
    if "last_event_json" in sse_snap:
        _collect_sensitive_values_from_obj(sse_snap["last_event_json"], local_sens)
    if "json" in actual_resp:
        _collect_sensitive_values_from_obj(actual_resp["json"], local_sens)

    sens_tuple = tuple(dict.fromkeys(v for v in local_sens if isinstance(v, str) and v))
    redacted_sse = redact_sensitive_payload(sse_snap, sens_tuple, mask_sensitive_keys=True)
    if isinstance(redacted_sse, dict):
        events_out = redacted_sse.get("events")
        if isinstance(events_out, list):
            for ev in events_out:
                if not isinstance(ev, dict):
                    continue
                ev_data = ev.get("data")
                if isinstance(ev_data, str):
                    stripped = ev_data.strip()
                    if stripped.startswith(("{", "[")):
                        try:
                            parsed = json.loads(stripped)
                            masked_obj = redact_sensitive_payload(
                                parsed, sens_tuple, mask_sensitive_keys=True
                            )
                            ev["data"] = json.dumps(masked_obj, ensure_ascii=False)
                            continue
                        except ValueError:
                            pass
                    ev["data"] = _redact_sse_text_field(ev_data, sens_tuple)
        if isinstance(redacted_sse.get("concat_text"), str):
            redacted_sse["concat_text"] = _redact_sse_text_field(
                redacted_sse["concat_text"], sens_tuple
            )
        actual_resp["sse"] = redacted_sse
    if isinstance(actual_resp.get("text"), str):
        actual_resp["text"] = _redact_sse_text_field(actual_resp["text"], sens_tuple)
    if actual_resp.get("json") is not None:
        actual_resp["json"] = redact_sensitive_payload(
            actual_resp["json"], sens_tuple, mask_sensitive_keys=True
        )
    return sens_tuple
_DEBUG_MAX_EXTRACTED_VARS = 100
_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS = 4096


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


async def _default_load_runner(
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
    pre_var_presets: dict[str, Any] | None = None,
    helper_hooks: dict[str, Any] | None = None,
    sync_client_factory: Callable[..., httpx.Client] | None = None,
    load_runner_fn: Callable[..., Any] | None = None,
    run_data_checks_fn: Callable[..., Any] | None = None,
    prepare_request_kwargs_fn: Callable[..., Any] | None = None,
    send_with_safe_retry_fn: Callable[..., Any] | None = None,
    send_sse_with_safe_retry_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Execute one standardized test case (single or load_profile), handling 401 auto-refresh."""
    active_load_runner = load_runner_fn or _default_load_runner
    active_run_data_checks = run_data_checks_fn or run_data_checks
    active_prepare_kwargs = prepare_request_kwargs_fn or _prepare_request_kwargs
    active_send_with_retry = send_with_safe_retry_fn or _send_with_safe_retry
    active_send_sse_with_retry = send_sse_with_safe_retry_fn or _send_sse_with_safe_retry
    active_sync_client_factory = sync_client_factory or create_ssrf_safe_httpx_client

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
    pre_var_computed_meta: dict[str, dict[str, Any]] = {}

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
        sse_runtime: dict[str, Any] | None = None,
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
            if (
                sse_runtime is not None
                and 200 <= resp_status < 300
                and sse_runtime.get("last_event_json") is not None
            ):
                resp_json = sse_runtime["last_event_json"]
            else:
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
            sse_concat_text=(
                str(sse_runtime.get("full_concat_text") or "")
                if sse_runtime is not None
                else None
            ),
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
        if sse_runtime is not None and isinstance(sse_runtime.get("snapshot"), dict):
            actual_resp["sse"] = sse_runtime["snapshot"]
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
            sse_metrics=sse_runtime,
        )
        extra_errs = [*(base_errors or ()), *extraction_errors]
        data_check_rules = list(case_payload.get("data_checks") or [])
        dc_runtime = _DATA_CHECK_RUNTIME_VAR.get() or {}
        if data_check_rules and dc_runtime.get("enabled", True):
            dc_extracted_vars: dict[str, Any] = {}
            dc_local_sens: list[str] = []
            dc_assertions, dc_errs = active_run_data_checks(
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
        if "sse" in actual_resp:
            # SSE 事件样本快照、内嵌 JSON 帧、聚合文本与 text 预览强制全链路脱敏
            snap_sens = _redact_sse_response_fields(actual_resp, snap_sens)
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
            preview_values: dict[str, Any] = {}
            preview_extract_rules: list[dict[str, Any]] = []
            for pv_name, pv_info in pre_var_computed_meta.items():
                preview_values[pv_name] = pv_info.get("value")
                preview_extract_rules.append(
                    {
                        "var_name": pv_name,
                        "source": str(pv_info.get("source") or "pre_var"),
                        "sensitive": bool(pv_info.get("sensitive", False)),
                    }
                )
            preview_values.update(extracted)
            preview_extract_rules.extend(extract_rules)
            for dc_rule in data_check_rules:
                if not isinstance(dc_rule, dict):
                    continue
                for dc_ext in dc_rule.get("extract") or []:
                    if isinstance(dc_ext, dict):
                        preview_extract_rules.append({**dc_ext, "source": "data_check"})
            result["extracted_vars"] = _build_debug_extracted_preview(
                preview_values,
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

    effective_coverage_points: list[str] = []
    if isinstance(row_vars, dict) and isinstance(row_vars.get("probe_point"), str):
        effective_coverage_points = [row_vars["probe_point"]]
    elif isinstance(case_payload.get("coverage_points"), list):
        effective_coverage_points = [
            str(pt) for pt in case_payload["coverage_points"] if isinstance(pt, str) and pt
        ]

    def _run_case_pre_vars() -> str | None:
        nonlocal pre_var_computed_meta
        computed, pre_err = evaluate_pre_vars_pipeline(
            case_payload.get("pre_vars"),
            env_pre_var_presets=pre_var_presets,
            env_helper_hooks=helper_hooks,
            context_vars=effective_context,
            global_vars=effective_global_vars,
            request_meta=raw_request,
            sensitive_snapshot_fn=_snapshot_sensitive,
            record_sensitive_fn=_record_sensitive,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            default_verify_tls=verify_tls,
            sync_client_factory=active_sync_client_factory,
            secret_keys=secret_keys,
        )
        pre_var_computed_meta = computed
        return pre_err

    pre_var_err = _run_case_pre_vars()
    if pre_var_err is not None:
        return _build_error_result(
            pre_var_err,
            cov_points=effective_coverage_points,
            mask_keys=True,
        )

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
            active_load_runner(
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
        request_kwargs, actual_request = active_prepare_kwargs(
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
    is_sse_stream = str(rendered_request.get("stream_mode") or "").strip().lower() == "sse"
    sse_max_events = int(rendered_request.get("max_events") or _DEFAULT_SSE_MAX_EVENTS)
    sse_stream_timeout_ms = (
        int(rendered_request["stream_timeout_ms"])
        if rendered_request.get("stream_timeout_ms") is not None
        else None
    )
    sse_stop_on_data = (
        str(rendered_request["stop_on_data"])
        if rendered_request.get("stop_on_data") is not None
        else None
    )
    if is_sse_stream:
        if isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
            return _build_error_result(
                "stream_mode='sse' cannot be combined with poll_until",
                actual_req=actual_request,
                cov_points=effective_coverage_points,
            )
        if repeat_count > 1:
            return _build_error_result(
                "stream_mode='sse' cannot be combined with repeat > 1",
                actual_req=actual_request,
                cov_points=effective_coverage_points,
            )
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

    def _dispatch_transport(
        cur_kwargs: dict[str, Any],
    ) -> tuple[
        httpx.Response | None,
        dict[str, Any] | None,
        Exception | None,
        int,
        list[dict[str, Any]],
        str | None,
    ]:
        if is_sse_stream:
            return active_send_sse_with_retry(
                client,
                cur_kwargs,
                retry_cfg,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_response_bytes,
                max_events=sse_max_events,
                stream_timeout_ms=sse_stream_timeout_ms,
                stop_on_data=sse_stop_on_data,
                persist_cookies=persist_cookies,
            )
        resp, send_exc, tries, hist, blocked = active_send_with_retry(
            client,
            cur_kwargs,
            retry_cfg,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            persist_cookies=persist_cookies,
        )
        return resp, None, send_exc, tries, hist, blocked

    def _send_once_with_401_refresh(
        cur_kwargs: dict[str, Any],
        cur_actual_req: dict[str, Any],
        used_epoch: int,
    ) -> tuple[
        httpx.Response | None,
        dict[str, Any] | None,
        Exception | None,
        int,
        list[dict[str, Any]],
        str | None,
        dict[str, Any],
        dict[str, Any],
        int,
    ]:
        nonlocal unresolved_vars
        resp, sse_rt, send_exc, tries, hist, blocked = _dispatch_transport(cur_kwargs)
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
            pre_refresh_err = _run_case_pre_vars()
            if pre_refresh_err is not None:
                return (
                    None,
                    None,
                    ValueError(pre_refresh_err),
                    tries,
                    hist,
                    blocked,
                    cur_kwargs,
                    cur_actual_req,
                    new_epoch,
                )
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
                cur_kwargs, cur_actual_req = active_prepare_kwargs(
                    base_url,
                    rerendered_req,
                    new_unresolved,
                    service_urls=service_urls,
                    rendered_default_headers=rerendered_def_headers,
                    auth_header=refreshed_header,
                )
            except ValueError as prep_exc:
                return (
                    None,
                    None,
                    prep_exc,
                    tries,
                    hist,
                    blocked,
                    cur_kwargs,
                    cur_actual_req,
                    new_epoch,
                )
            resp2, sse_rt2, exc2, tries2, hist2, blocked2 = _dispatch_transport(cur_kwargs)
            return (
                resp2,
                sse_rt2,
                exc2,
                tries + tries2,
                [*hist, *hist2],
                blocked2 or blocked,
                cur_kwargs,
                cur_actual_req,
                new_epoch,
            )
        return resp, sse_rt, send_exc, tries, hist, blocked, cur_kwargs, cur_actual_req, used_epoch

    repeat_statuses: list[int] = []
    repeat_responses_json: list[Any] = []
    attempt_history: list[dict[str, Any]] = []
    retry_blocked_reason: str | None = None
    poll_timed_out = False
    total_attempts = 0
    response: httpx.Response | None = None
    sse_runtime: dict[str, Any] | None = None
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
                _sse_rt,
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
                pre_rep_err = _run_case_pre_vars()
                if pre_rep_err is not None:
                    req_exc = ValueError(pre_rep_err)
                    break
                if default_headers:
                    raw_def_rep2 = render_template(
                        default_headers,
                        context_vars=effective_context,
                        global_vars=effective_global_vars,
                    )
                    if isinstance(raw_def_rep2, dict):
                        rendered_default_headers = {
                            str(k): str(v) for k, v in raw_def_rep2.items() if v is not None
                        }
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
                    request_kwargs, actual_request = active_prepare_kwargs(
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
                sse_rt,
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
            sse_runtime = sse_rt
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
        sse_runtime=sse_runtime,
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
    pre_var_presets: dict[str, Any] | None = None,
    helper_hooks: dict[str, Any] | None = None,
    sync_client_factory: Callable[..., httpx.Client] | None = None,
    execute_request_core_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one standardized test case, evaluating skip_if and aggregating for_each."""
    active_core = execute_request_core_fn or _execute_single_request_core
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
        return active_core(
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
            pre_var_presets=pre_var_presets,
            helper_hooks=helper_hooks,
            sync_client_factory=sync_client_factory,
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
    req_cfg_fe = case_payload.get("request") or {}
    if isinstance(req_cfg_fe, dict) and str(req_cfg_fe.get("stream_mode") or "").lower() == "sse":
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
            "error_msg": "for_each cannot be combined with stream_mode='sse'",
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
        res = active_core(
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
            pre_var_presets=pre_var_presets,
            helper_hooks=helper_hooks,
            sync_client_factory=sync_client_factory,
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
    pre_var_presets: dict[str, Any] | None = None,
    helper_hooks: dict[str, Any] | None = None,
    sync_client_factory: Callable[..., httpx.Client] | None = None,
    execute_single_case_fn: Callable[..., dict[str, Any]] | None = None,
) -> str:
    """Execute or skip a single case (or expand its DDT rows) and return aggregate status."""
    active_single = execute_single_case_fn or execute_single_case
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
        result = active_single(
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
            pre_var_presets=pre_var_presets,
            helper_hooks=helper_hooks,
            sync_client_factory=sync_client_factory,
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

        result = active_single(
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
            pre_var_presets=pre_var_presets,
            helper_hooks=helper_hooks,
            sync_client_factory=sync_client_factory,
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
