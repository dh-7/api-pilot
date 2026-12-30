"""单用例核心请求执行（repeat / poll_until / SSE / load_profile / 401 自动刷新）。

DDT / for_each / skip_if 迭代编排位于 ``api_pilot.engine.case_loops``，
常量、脱敏、跳过条件与响应收口辅助位于 ``api_pilot.engine.case_helpers``；
本模块保留核心 ``_execute_single_request_core`` 并重导出全部既有符号。

严禁使用相对导入，确保同时兼容 ``pytest src/api_pilot/engine/test_executor.py``
与 ``python -B -m api_pilot.engine.test_executor`` 双入口及只读容器运行。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any

import httpx

from api_pilot.core.sec.redact import bounded_json_loads
from api_pilot.core.security import SSRFBlockedError, create_ssrf_safe_httpx_client
from api_pilot.engine.case_helpers import (  # noqa: F401
    _DATA_CHECK_RUNTIME_VAR,
    _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS,
    _DEBUG_MAX_EXTRACTED_VARS,
    _DEFAULT_MAX_RESPONSE_BYTES,
    _MAX_DDT_LOAD_ROWS,
    _MAX_DDT_ROWS,
    _MAX_REPEAT_RESPONSES_STORED,
    _MAX_TEXT_PREVIEW,
    _SSE_JSON_SECRET_PAIR_RE,
    _build_case_response_result,
    _build_debug_extracted_preview,
    _collect_sensitive_values_from_obj,
    _default_load_runner,
    _evaluate_skip_if,
    _finalize_case_outcome,
    _make_case_error_result,
    _make_skipped_result,
    _redact_sse_response_fields,
    _redact_sse_text_field,
    _resolve_var_path,
    _run_case_load_profile,
)
from api_pilot.engine.case_loops import (  # noqa: F401
    _execute_case_entry,
    execute_single_case,
)
from api_pilot.engine.data_checker import run_data_checks
from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry
from api_pilot.engine.extractor import (
    evaluate_assertions,
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)
from api_pilot.engine.http_transport import (
    _DEFAULT_SSE_MAX_EVENTS,
    _prepare_request_kwargs,
    _send_sse_with_safe_retry,
    _send_with_safe_retry,
)
from api_pilot.engine.pre_vars import evaluate_pre_vars_pipeline
from api_pilot.engine.ws_transport import _run_websocket_case_branch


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
    """执行单个标准化用例（单次或 load_profile），并处理 401 自动刷新。"""
    active_load_runner = load_runner_fn or _default_load_runner
    active_run_data_checks = run_data_checks_fn or run_data_checks
    active_prepare_kwargs = prepare_request_kwargs_fn or _prepare_request_kwargs
    active_send_with_retry = send_with_safe_retry_fn or _send_with_safe_retry
    active_send_sse_with_retry = send_sse_with_safe_retry_fn or _send_sse_with_safe_retry
    active_sync_client_factory = sync_client_factory or create_ssrf_safe_httpx_client

    case_id = case_payload.get("case_id")
    case_name = case_name_override or str(case_payload.get("name", ""))
    raw_request = dict(case_payload.get("request") or {})
    raw_ws_value = raw_request.get("websocket")
    raw_ws_config: dict[str, Any] | None = None
    if isinstance(raw_ws_value, dict):
        raw_ws_config = dict(raw_ws_value)
    elif raw_ws_value is not None:
        ws_dump = getattr(raw_ws_value, "model_dump", None)
        if callable(ws_dump):
            dumped_ws = ws_dump(exclude_none=True)
            if isinstance(dumped_ws, dict):
                raw_ws_config = dumped_ws
    is_websocket_request = raw_ws_config is not None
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
        return _make_case_error_result(
            err_msg,
            case_id=case_id,
            case_name=case_name,
            case_payload=case_payload,
            dataset_row_index=dataset_row_index,
            mask_request_headers=mask_request_headers,
            snapshot_sensitive=_snapshot_sensitive,
            duration_ms=duration_ms,
            actual_req=actual_req,
            actual_resp=actual_resp,
            attempts=attempts,
            cov_points=cov_points,
            mask_keys=mask_keys,
        )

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
        ws_result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _build_case_response_result(
            resp_obj=resp_obj,
            actual_req=actual_req,
            duration_ms=duration_ms,
            unresolved=unresolved,
            attempts=attempts,
            cov_points=cov_points,
            case_id=case_id,
            case_name=case_name,
            case_payload=case_payload,
            assertions=assertions,
            extract_rules=extract_rules,
            endpoint_response_schema=endpoint_response_schema,
            extract_context_vars=context_vars,
            effective_context=effective_context,
            effective_global_vars=effective_global_vars,
            data_sources=data_sources,
            data_checks_fn=active_run_data_checks,
            snapshot_sensitive=_snapshot_sensitive,
            record_sensitive=_record_sensitive,
            mask_request_headers=mask_request_headers,
            dataset_row_index=dataset_row_index,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            include_extracted_vars=include_extracted_vars,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
            pre_var_computed_meta=pre_var_computed_meta,
            post_var_runtime={
                "pre_var_presets": pre_var_presets,
                "helper_hooks": helper_hooks,
                "verify_tls": verify_tls,
                "sync_client_factory": active_sync_client_factory,
            },
            base_errors=base_errors,
            load_metrics=load_metrics,
            extra_resp_fields=extra_resp_fields,
            repeat_statuses_val=repeat_statuses_val,
            repeat_json_val=repeat_json_val,
            sse_runtime=sse_runtime,
            ws_result=ws_result,
        )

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
        load_metrics, actual_request, sample_resp, duration_ms = _run_case_load_profile(
            base_url=base_url,
            raw_request=raw_request,
            effective_context=effective_context,
            effective_global_vars=effective_global_vars,
            load_profile=load_profile,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            service_urls=service_urls,
            rendered_default_headers=rendered_default_headers,
            active_load_runner=active_load_runner,
            is_named_profile=is_named_profile,
            auth_manager=auth_manager,
            active_auth_header=active_auth_header,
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
    rendered_ws_config: dict[str, Any] | None = None
    if is_websocket_request and raw_ws_config is not None:
        rendered_ws_raw = render_template(
            raw_ws_config,
            context_vars=effective_context,
            global_vars=effective_global_vars,
            render_errors=render_errors,
        )
        rendered_ws_config = (
            rendered_ws_raw if isinstance(rendered_ws_raw, dict) else dict(raw_ws_config)
        )
        for token in find_unresolved_placeholders(rendered_ws_config):
            if token not in unresolved_vars:
                unresolved_vars.append(token)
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

    if is_websocket_request and rendered_ws_config is not None:
        return _run_websocket_case_branch(
            base_url=base_url,
            raw_ws_config=raw_ws_config or {},
            rendered_ws_config=rendered_ws_config,
            raw_request=raw_request,
            rendered_request=rendered_request,
            request_kwargs=request_kwargs,
            actual_request=actual_request,
            unresolved_vars=unresolved_vars,
            render_errors=render_errors,
            service_urls=service_urls,
            default_headers=default_headers,
            effective_context=effective_context,
            effective_global_vars=effective_global_vars,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            verify_tls=verify_tls, max_response_bytes=max_response_bytes,
            is_named_profile=is_named_profile,
            auth_manager=auth_manager,
            seen_auth_epoch=seen_auth_epoch,
            allow_401_refresh=allow_401_refresh,
            effective_coverage_points=effective_coverage_points,
            rerun_pre_vars=_run_case_pre_vars,
            prepare_request_kwargs_fn=active_prepare_kwargs,
            build_error_result_fn=_build_error_result,
            evaluate_and_pack_response_fn=_evaluate_and_pack_response,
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
                    poll_json = bounded_json_loads(resp.text, max_depth=64)
                except (ValueError, RecursionError):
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
                    repeat_responses_json.append(bounded_json_loads(resp.text, max_depth=64))
                except (ValueError, RecursionError):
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
