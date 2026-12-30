"""单用例迭代编排（skip_if / for_each）与 DDT 条目展开编排。

严禁使用相对导入，确保同时兼容 ``pytest src/api_pilot/engine/test_executor.py``
与 ``python -B -m api_pilot.engine.test_executor`` 双入口及只读容器运行。
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any

import httpx

from api_pilot.core.security import redact_sensitive_payload
from api_pilot.engine.case_helpers import (
    _DEFAULT_MAX_RESPONSE_BYTES,
    _MAX_DDT_LOAD_ROWS,
    _MAX_DDT_ROWS,
    _evaluate_skip_if,
    _make_skipped_result,
    _resolve_var_path,
)
from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry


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
    """执行单个标准化用例：先求值 skip_if，再编排 for_each 逐项聚合。"""
    active_core = execute_request_core_fn
    if active_core is None:
        # 运行期惰性解析，避免与 case_runner 模块级重导出形成循环导入
        from api_pilot.engine.case_runner import _execute_single_request_core

        active_core = _execute_single_request_core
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


def _make_unexpected_case_error_result(
    *,
    case_payload: dict[str, Any],
    case_name: str,
    dataset_row_index: int | None,
    coverage_points: list[str],
    exc: Exception,
    sensitive_values: list[str] | None,
    sensitive_lock: threading.Lock | None,
) -> dict[str, Any]:
    """构造单用例未预期异常隔离结果（错误文本先脱敏，避免泄露凭据）。"""
    active_sensitive = sensitive_values if sensitive_values is not None else []
    if active_sensitive:
        with (sensitive_lock or nullcontext()):
            snap_sensitive = tuple(active_sensitive)
    else:
        snap_sensitive = ()
    phase_name = str(case_payload.get("phase") or "main").strip().lower()
    if phase_name == "teardown":
        raw_msg = f"Teardown execution failed: {type(exc).__name__}: {exc}"
    else:
        raw_msg = f"Unexpected case execution error: {type(exc).__name__}: {exc}"
    safe_msg = str(
        redact_sensitive_payload(raw_msg, snap_sensitive, mask_sensitive_keys=True)
    )
    case_id = case_payload.get("case_id")
    if case_id is None:
        case_id = case_payload.get("id")
    return {
        "case_id": case_id,
        "case_name": case_name,
        "status": "error",
        "duration_ms": 0,
        "actual_request": {},
        "actual_response": {},
        "assertion_results": [],
        "coverage_points": list(coverage_points),
        "attempts": 1,
        "dataset_row_index": dataset_row_index,
        "error_msg": safe_msg,
    }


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
    """执行或跳过单个用例（或展开其 DDT 数据行），并返回聚合状态。"""
    active_single = execute_single_case_fn
    if active_single is None:
        # 运行期惰性解析，保留 case_runner 模块级 monkeypatch 穿透语义
        from api_pilot.engine.case_runner import (
            execute_single_case as _default_execute_single_case,
        )

        active_single = _default_execute_single_case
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
        try:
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
        except Exception as exc:
            result = _make_unexpected_case_error_result(
                case_payload=case_payload,
                case_name=str(case_payload.get("name", "")),
                dataset_row_index=None,
                coverage_points=list(case_payload.get("coverage_points") or []),
                exc=exc,
                sensitive_values=sensitive_values,
                sensitive_lock=sensitive_lock,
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

        try:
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
        except Exception as exc:
            result = _make_unexpected_case_error_result(
                case_payload=case_payload,
                case_name=f"{base_name} [{row_label}]",
                dataset_row_index=idx,
                coverage_points=pts,
                exc=exc,
                sensitive_values=sensitive_values,
                sensitive_lock=sensitive_lock,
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
