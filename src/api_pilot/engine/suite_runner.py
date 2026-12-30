"""套件阶段编排、依赖分析、鉴权故障隔离与无状态并发执行循环。

通过参数接收客户端工厂与单用例入口，确保外部测试对 ``test_executor`` 模块的
``monkeypatch`` 100% 穿透生效且无相对导入依赖。
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from contextvars import copy_context
from io import TextIOWrapper
from pathlib import Path
from typing import Any

import httpx

from api_pilot.core.security import (
    create_ssrf_safe_httpx_client,
    redact_sensitive_payload,
)
from api_pilot.engine.case_runner import (
    _DEFAULT_MAX_RESPONSE_BYTES,
    _execute_case_entry,
)
from api_pilot.engine.env_auth import _EnvAuthManager, _MultiProfileAuthRegistry
from api_pilot.engine.http_transport import _disable_cookie_persistence
from api_pilot.engine.pre_vars import (
    case_uses_helper_hook,
    expand_case_post_var_steps,
    expand_case_pre_var_steps,
    run_test_helper_probe,
)

_REF_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\.[^}]*)?\s*\}\}")
_REF_PATH_BRACE_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _extract_referenced_vars(
    case_payload: dict[str, Any],
    *,
    env_pre_var_presets: dict[str, Any] | None = None,
) -> set[str]:
    """精准提取用例引用的外部上下文根变量名（按序排除本用例前序 pre_vars 自产变量）。"""
    found: set[str] = set()
    produced_by_pre_vars: set[str] = set()

    def _walk(node: Any, *, exclude: set[str] | None = None) -> None:
        if isinstance(node, str):
            for m in _REF_TEMPLATE_VAR_RE.findall(node):
                if not exclude or m not in exclude:
                    found.add(m)
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v, exclude=exclude)
        elif isinstance(node, list):
            for item in node:
                _walk(item, exclude=exclude)

    def _walk_condition(cond: Any, *, exclude: set[str]) -> None:
        if not isinstance(cond, dict):
            return
        left_val = cond.get("left")
        if isinstance(left_val, str):
            cleaned_left = left_val.strip()
            if "{{" in cleaned_left:
                _walk(cleaned_left, exclude=exclude)
            else:
                root = cleaned_left.split(".", 1)[0].strip()
                if root and root.isidentifier() and root not in exclude:
                    found.add(root)
        _walk(cond.get("right"), exclude=exclude)

    # 先按执行顺序扫描展开后的 pre_vars（前序产出变量不计作外部依赖）
    expanded_pre, _err = expand_case_pre_var_steps(
        case_payload.get("pre_vars"),
        env_pre_var_presets,
    )
    for step in expanded_pre:
        when = step.get("when")
        has_condition = isinstance(when, dict)
        if has_condition:
            _walk_condition(when, exclude=produced_by_pre_vars)
        kind = str(step.get("kind") or "expr").strip().lower()
        if kind == "expr":
            _walk(step.get("expr"), exclude=produced_by_pre_vars)
            vname = str(step.get("name") or "").strip()
            if vname and not has_condition:
                produced_by_pre_vars.add(vname)
        elif kind == "helper":
            _walk(step.get("query"), exclude=produced_by_pre_vars)
            _walk(step.get("json_body"), exclude=produced_by_pre_vars)
            for ext in step.get("extract") or []:
                if isinstance(ext, dict):
                    vname = str(ext.get("var_name") or "").strip()
                    if vname and not has_condition:
                        produced_by_pre_vars.add(vname)

    req = case_payload.get("request") or {}
    _walk(req, exclude=produced_by_pre_vars)
    expanded_post, _post_err = expand_case_post_var_steps(
        case_payload.get("post_vars"),
        env_pre_var_presets,
    )
    for step in expanded_post:
        when = step.get("when")
        has_condition = isinstance(when, dict)
        if has_condition:
            _walk_condition(when, exclude=produced_by_pre_vars)
        kind = str(step.get("kind") or "expr").strip().lower()
        if kind == "expr":
            _walk(step.get("expr"), exclude=produced_by_pre_vars)
            vname = str(step.get("name") or "").strip()
            if vname and not has_condition:
                produced_by_pre_vars.add(vname)
        elif kind == "helper":
            _walk(step.get("query"), exclude=produced_by_pre_vars)
            _walk(step.get("json_body"), exclude=produced_by_pre_vars)
            for ext in step.get("extract") or []:
                if isinstance(ext, dict):
                    vname = str(ext.get("var_name") or "").strip()
                    if vname and not has_condition:
                        produced_by_pre_vars.add(vname)
    _walk(case_payload.get("assertions") or [], exclude=produced_by_pre_vars)
    for rule in case_payload.get("assertions") or []:
        if not isinstance(rule, dict):
            continue
        rule_type = str(rule.get("type") or "").strip()
        if rule_type not in {"var_eq", "var_contains", "var_jsonpath_eq"}:
            continue
        target = str(rule.get("target") or "").strip()
        if not target:
            continue
        if rule_type == "var_jsonpath_eq" and ":" in target:
            var_part, _ = target.split(":", 1)
            var_part = var_part.strip()
        else:
            var_part = target.strip()
        if not var_part or "{{" in var_part or "}}" in var_part:
            continue
        candidates = [var_part]
        if "." in var_part:
            head = var_part.split(".", 1)[0].strip()
            if head and head != var_part:
                candidates.append(head)
        for candidate in candidates:
            if (
                candidate
                and "{{" not in candidate
                and "}}" not in candidate
                and not candidate.startswith("_resp_")
                and candidate not in produced_by_pre_vars
            ):
                found.add(candidate)
    _walk(case_payload.get("dataset_rows") or [], exclude=produced_by_pre_vars)
    _walk(case_payload.get("data_checks") or [], exclude=produced_by_pre_vars)

    if isinstance(req, dict) and isinstance(req.get("path"), str):
        for m in _REF_PATH_BRACE_RE.findall(req["path"]):
            if m not in produced_by_pre_vars:
                found.add(m)

    for_each = case_payload.get("for_each")
    if isinstance(for_each, dict):
        items_var = str(for_each.get("items_var") or "").strip()
        if items_var:
            root = items_var.split(".", 1)[0].strip()
            if root and root.isidentifier() and root not in produced_by_pre_vars:
                found.add(root)

    skip_if = case_payload.get("skip_if")
    if isinstance(skip_if, dict):
        _walk_condition(skip_if, exclude=produced_by_pre_vars)

    # 剥离引擎内置只读请求/响应元变量
    for meta_var in (
        "_req_method",
        "_req_path",
        "_resp_status",
        "_resp_text",
        "_resp_headers_json",
    ):
        found.discard(meta_var)
    return found


def _extract_case_declared_vars(
    case_payload: dict[str, Any],
    env_pre_var_presets: dict[str, Any] | None = None,
) -> set[str]:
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
    post_steps, _post_err = expand_case_post_var_steps(
        case_payload.get("post_vars"),
        env_pre_var_presets,
    )
    for step in post_steps:
        kind = str(step.get("kind") or "expr").strip().lower()
        if kind == "expr":
            vname = str(step.get("name") or "").strip()
            if vname:
                declared.add(vname)
        elif kind == "helper":
            for ext in step.get("extract") or []:
                if isinstance(ext, dict):
                    vname = str(ext.get("var_name") or "").strip()
                    if vname:
                        declared.add(vname)
    return declared


def _is_stateless_independent(
    case_payload: dict[str, Any],
    extracted_vars: set[str],
    *,
    env_pre_var_presets: dict[str, Any] | None = None,
) -> bool:
    """判定用例是否并发安全：无上游依赖、不产出变量、无 Helper 副作用且不消费上游变量。"""
    if case_payload.get("depends_on"):
        return False
    if case_payload.get("extract"):
        return False
    if case_payload.get("for_each") or case_payload.get("skip_if"):
        return False
    if _extract_case_declared_vars(case_payload, env_pre_var_presets):
        return False
    if case_uses_helper_hook(case_payload, env_pre_var_presets):
        return False
    data_checks = case_payload.get("data_checks") or []
    if isinstance(data_checks, list):
        for dc in data_checks:
            if isinstance(dc, dict) and dc.get("extract"):
                return False
    if not extracted_vars:
        return True
    referenced = _extract_referenced_vars(
        case_payload,
        env_pre_var_presets=env_pre_var_presets,
    )
    return not (referenced & extracted_vars)


def _run_test_auth_probe(
    input_payload: dict[str, Any],
    *,
    base_url: str,
    global_vars: dict[str, Any],
    service_urls: dict[str, Any],
    auth_config: Any,
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    max_response_bytes: int,
    verify_tls: bool,
    sync_client_factory: Callable[..., httpx.Client],
    disable_cookie_persistence_fn: Callable[[Any], None],
    env_auth_manager_cls: type[_EnvAuthManager],
) -> dict[str, Any]:
    """执行环境鉴权自检模式（mode='test_auth'），返回脱敏 Token 长度预览。"""
    auth_sens_values: list[str] = [
        str(v)
        for v in (input_payload.get("sensitive_values") or [])
        if isinstance(v, str) and v
    ]
    auth_sens_lock = threading.Lock()
    auth_ctx: dict[str, Any] = {}
    auth_started = time.perf_counter()
    with sync_client_factory(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_target_hosts,
        verify=verify_tls,
        timeout=20.0,
    ) as auth_test_client:
        disable_cookie_persistence_fn(auth_test_client)
        probe_auth = env_auth_manager_cls(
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


def execute_suite_run(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
    sync_client_factory: Callable[..., httpx.Client] = create_ssrf_safe_httpx_client,
    disable_cookie_persistence_fn: Callable[[Any], None] = _disable_cookie_persistence,
    env_auth_manager_cls: type[_EnvAuthManager] = _EnvAuthManager,
    auth_registry_cls: type[_MultiProfileAuthRegistry] = _MultiProfileAuthRegistry,
    execute_case_entry_fn: Callable[..., str] = _execute_case_entry,
) -> dict[str, Any]:
    """Execute an ordered batch of cases (setup -> main depends_on/parallel -> teardown)."""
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
    pre_var_presets = input_payload.get("pre_var_presets")
    helper_hooks = input_payload.get("helper_hooks")
    active_pre_var_presets = pre_var_presets if isinstance(pre_var_presets, dict) else None
    active_helper_hooks = helper_hooks if isinstance(helper_hooks, dict) else None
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
        return _run_test_auth_probe(
            input_payload,
            base_url=base_url,
            global_vars=global_vars,
            service_urls=service_urls,
            auth_config=auth_config,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            sync_client_factory=sync_client_factory,
            disable_cookie_persistence_fn=disable_cookie_persistence_fn,
            env_auth_manager_cls=env_auth_manager_cls,
        )
    if input_payload.get("mode") == "test_helper":
        return run_test_helper_probe(
            input_payload,
            global_vars=global_vars,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            verify_tls=verify_tls,
            sync_client_factory=sync_client_factory,
        )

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
        extracted_vars.update(_extract_case_declared_vars(c_item, active_pre_var_presets))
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
        sync_client_factory(
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
            verify=verify_tls,
            timeout=30.0,
            limits=client_limits,
        ) as client,
    ):
        stream_fh = opened_stream_fh
        if not persist_cookies:
            disable_cookie_persistence_fn(client)

        auth_registry = auth_registry_cls(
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
            declared_vars = _extract_case_declared_vars(
                case_payload, active_pre_var_presets
            )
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
                referenced = _extract_referenced_vars(
                    case_payload,
                    env_pre_var_presets=active_pre_var_presets,
                )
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

        def _run_entry(
            item: dict[str, Any],
            target_ctx: dict[str, Any],
            target_results: list[dict[str, Any]],
            *,
            skip_reason_val: str | None = None,
            init_err_val: str | None = None,
        ) -> str:
            return execute_case_entry_fn(
                client,
                base_url,
                item,
                global_vars,
                target_ctx,
                target_results,
                mask_request_headers=mask_request_headers,
                sensitive_values=sensitive_values,
                skip_reason=skip_reason_val,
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
                init_error_reason=init_err_val,
                sensitive_lock=sensitive_lock,
                include_extracted_vars=include_extracted_vars,
                secret_keys=secret_keys_set,
                auth_export_var=auth_export_var,
                auth_export_vars=auth_export_vars_set,
                data_sources=active_data_sources,
                pre_var_presets=active_pre_var_presets,
                helper_hooks=active_helper_hooks,
                sync_client_factory=sync_client_factory,
            )

        def _make_entry_error_result(
            item: dict[str, Any],
            exc: Exception,
        ) -> dict[str, Any]:
            with sensitive_lock:
                snap_sens = tuple(sensitive_values)
            case_id = item.get("case_id")
            if case_id is None:
                case_id = item.get("id")
            safe_msg = redact_sensitive_payload(
                f"Unexpected case execution error: {type(exc).__name__}: {exc}",
                snap_sens,
                mask_sensitive_keys=True,
            )
            return {
                "case_id": case_id,
                "case_name": str(item.get("name", "")),
                "status": "error",
                "duration_ms": 0,
                "actual_request": {},
                "actual_response": {},
                "assertion_results": [],
                "coverage_points": list(item.get("coverage_points") or []),
                "attempts": 1,
                "dataset_row_index": None,
                "error_msg": str(safe_msg),
            }

        def _run_entry_safe(
            item: dict[str, Any],
            target_ctx: dict[str, Any],
            target_results: list[dict[str, Any]],
            *,
            skip_reason_val: str | None = None,
            init_err_val: str | None = None,
        ) -> str:
            try:
                return _run_entry(
                    item,
                    target_ctx,
                    target_results,
                    skip_reason_val=skip_reason_val,
                    init_err_val=init_err_val,
                )
            except Exception as exc:
                err_item = _make_entry_error_result(item, exc)
                target_results.append(err_item)
                _emit_stream_result(err_item)
                return "error"

        def _flush_parallel_batch(batch: list[dict[str, Any]]) -> None:
            if not batch:
                return
            if len(batch) == 1 or parallelism <= 1:
                for item in batch:
                    agg = _run_entry_safe(item, context_vars, case_results)
                    _record_case_outcome(item, agg)
                return

            frozen_ctx = dict(context_vars)

            def _worker_exec(item: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
                local_results: list[dict[str, Any]] = []
                agg = _run_entry(item, dict(frozen_ctx), local_results)
                return agg, local_results

            with ThreadPoolExecutor(max_workers=min(parallelism, len(batch))) as pool:
                futures = [pool.submit(copy_context().run, _worker_exec, item) for item in batch]
                for item, fut in zip(batch, futures, strict=True):
                    try:
                        agg, local_results = fut.result()
                    except Exception as exc:
                        err_item = _make_entry_error_result(item, exc)
                        case_results.append(err_item)
                        _emit_stream_result(err_item)
                        _record_case_outcome(item, "error")
                        continue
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
                agg_status = _run_entry_safe(
                    case_payload,
                    context_vars,
                    case_results,
                    skip_reason_val=effective_skip_arg,
                    init_err_val=init_err_arg,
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
                    and _is_stateless_independent(
                        case_payload,
                        extracted_vars,
                        env_pre_var_presets=active_pre_var_presets,
                    )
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
                agg_status = _run_entry_safe(
                    case_payload,
                    context_vars,
                    case_results,
                    skip_reason_val=effective_skip_arg,
                    init_err_val=init_err_arg,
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
                    _run_entry(
                        case_payload,
                        context_vars,
                        case_results,
                        skip_reason_val=td_auth_skip,
                        init_err_val=td_init_err,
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
