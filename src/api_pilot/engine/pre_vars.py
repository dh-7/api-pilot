"""声明式变量预处理管道（pre_vars / pre_var_presets）与受控外部 HTTP Helper Hook 执行器。

安全不变量：
1. 100% 零 eval/exec，表达式仅调用静态白名单函数注册表（api_pilot.engine.functions）；
2. 外部 Helper 端点 100% 走 core/sec/ssrf.py（逐跳 SSRF + IP Pinning + ALLOWED_TARGET_HOSTS），
   硬限制超时 <= 10s、响应体 <= 256 KiB、禁用环境代理与持久化 Cookie；
3. sensitive=True 步骤与环境密文全链路脱敏，任何求值/网络异常严禁回显明文凭据；
4. 扁平导入（严禁相对导入），同时兼容 pytest 与 python -B -m 双入口及只读容器。
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.security import (
    SSRFBlockedError,
    _is_sensitive_key_name,
    create_ssrf_safe_httpx_client,
    is_same_origin,
    redact_sensitive_payload,
)
from api_pilot.engine.extractor import (
    extract_variables,
    find_unresolved_placeholders,
    render_template,
)
from api_pilot.engine.http_transport import (
    _disable_cookie_persistence,
    _merge_request_headers,
    _parse_response_cookies,
    _send_bounded_request,
)

MAX_EFFECTIVE_PRE_VAR_STEPS = 40
MAX_HELPER_CALLS_PER_CASE = 5
MAX_HELPER_TIMEOUT_SECONDS = 10.0
MAX_HELPER_RESPONSE_BYTES = 262_144  # 256 KiB
MAX_PRE_VAR_VALUE_CHARS = 262_144
_MAX_ERROR_SNIPPET_CHARS = 300
_HELPER_CALLS_CONTEXT_KEY = "_apipilot_helper_calls_used"


def _step_kind(step: dict[str, Any]) -> str:
    raw = str(step.get("kind") or "").strip().lower()
    if raw in {"expr", "preset", "helper"}:
        return raw
    if "preset" in step and "expr" not in step and "helper" not in step:
        return "preset"
    if "helper" in step and "expr" not in step:
        return "helper"
    return "expr"


def _preset_steps_list(preset_obj: Any) -> list[dict[str, Any]]:
    if isinstance(preset_obj, list):
        return [dict(item) for item in preset_obj if isinstance(item, dict)]
    if isinstance(preset_obj, dict):
        raw_steps = preset_obj.get("steps")
        if isinstance(raw_steps, list):
            return [dict(item) for item in raw_steps if isinstance(item, dict)]
    return []


def _is_preset_auto_apply(preset_obj: Any) -> bool:
    return isinstance(preset_obj, dict) and bool(preset_obj.get("auto_apply", False))


def expand_case_pre_var_steps(
    case_pre_vars: Sequence[Any] | None,
    env_pre_var_presets: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], str | None]:
    """按确定顺序展开环境 auto_apply 预设与用例 pre_vars（禁止嵌套 preset 并校验步数上限）。"""
    presets = env_pre_var_presets if isinstance(env_pre_var_presets, dict) else {}
    expanded: list[dict[str, Any]] = []

    # 1. 先按名称升序展开环境 auto_apply=True 预设
    for preset_name in sorted(presets.keys()):
        preset_cfg = presets[preset_name]
        if not _is_preset_auto_apply(preset_cfg):
            continue
        for step in _preset_steps_list(preset_cfg):
            if _step_kind(step) == "preset":
                return (
                    [],
                    f"Environment preset '{preset_name}' cannot nest another preset step",
                )
            expanded.append(step)
            if len(expanded) > MAX_EFFECTIVE_PRE_VAR_STEPS:
                return (
                    [],
                    f"Total pre_vars steps exceeded maximum limit ({MAX_EFFECTIVE_PRE_VAR_STEPS})",
                )

    # 2. 按序展开用例自身 pre_vars
    for raw_item in case_pre_vars or ():
        if not isinstance(raw_item, dict):
            continue
        kind = _step_kind(raw_item)
        if kind == "preset":
            target_name = str(raw_item.get("preset") or "").strip()
            if not target_name or target_name not in presets:
                return [], f"Unknown environment pre_var preset: '{target_name}'"
            for sub_step in _preset_steps_list(presets[target_name]):
                if _step_kind(sub_step) == "preset":
                    return (
                        [],
                        f"Environment preset '{target_name}' cannot nest another preset step",
                    )
                if raw_item.get("when") is not None and sub_step.get("when") is None:
                    sub_step = {**sub_step, "when": raw_item["when"]}
                expanded.append(sub_step)
                if len(expanded) > MAX_EFFECTIVE_PRE_VAR_STEPS:
                    return (
                        [],
                        "Total pre_vars steps exceeded maximum limit "
                        f"({MAX_EFFECTIVE_PRE_VAR_STEPS})",
                    )
        else:
            expanded.append(dict(raw_item))
            if len(expanded) > MAX_EFFECTIVE_PRE_VAR_STEPS:
                return (
                    [],
                    f"Total pre_vars steps exceeded maximum limit ({MAX_EFFECTIVE_PRE_VAR_STEPS})",
                )

    helper_calls = sum(1 for item in expanded if _step_kind(item) == "helper")
    if helper_calls > MAX_HELPER_CALLS_PER_CASE:
        return (
            [],
            f"Total helper hook calls ({helper_calls}) exceeded maximum limit "
            f"({MAX_HELPER_CALLS_PER_CASE})",
        )
    return expanded, None


def extract_pre_var_declared_names(
    case_pre_vars: Sequence[Any] | None,
    env_pre_var_presets: dict[str, Any] | None = None,
) -> set[str]:
    """收集用例 pre_vars（含展开预设与 Helper extract）会产出的全部变量名。"""
    steps, _err = expand_case_pre_var_steps(case_pre_vars, env_pre_var_presets)
    names: set[str] = set()
    for step in steps:
        kind = _step_kind(step)
        if kind == "expr":
            vname = str(step.get("name") or "").strip()
            if vname:
                names.add(vname)
        elif kind == "helper":
            for rule in step.get("extract") or []:
                if isinstance(rule, dict):
                    vname = str(rule.get("var_name") or "").strip()
                    if vname:
                        names.add(vname)
    return names


def expand_case_post_var_steps(
    case_post_vars: Sequence[Any] | None,
    env_pre_var_presets: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], str | None]:
    """展开用例 post_vars（不自动注入环境 auto_apply 预设，禁止嵌套 preset）。"""
    presets = env_pre_var_presets if isinstance(env_pre_var_presets, dict) else {}
    expanded: list[dict[str, Any]] = []
    for raw_item in case_post_vars or ():
        if not isinstance(raw_item, dict):
            continue
        kind = _step_kind(raw_item)
        if kind == "preset":
            target_name = str(raw_item.get("preset") or "").strip()
            if not target_name or target_name not in presets:
                return [], f"Unknown environment pre_var preset: '{target_name}'"
            for sub_step in _preset_steps_list(presets[target_name]):
                if _step_kind(sub_step) == "preset":
                    return (
                        [],
                        f"Environment preset '{target_name}' cannot nest another preset step",
                    )
                if raw_item.get("when") is not None and sub_step.get("when") is None:
                    sub_step = {**sub_step, "when": raw_item["when"]}
                expanded.append(sub_step)
                if len(expanded) > MAX_EFFECTIVE_PRE_VAR_STEPS:
                    return (
                        [],
                        "Total post_vars steps exceeded maximum limit "
                        f"({MAX_EFFECTIVE_PRE_VAR_STEPS})",
                    )
        else:
            expanded.append(dict(raw_item))
            if len(expanded) > MAX_EFFECTIVE_PRE_VAR_STEPS:
                return (
                    [],
                    f"Total post_vars steps exceeded maximum limit ({MAX_EFFECTIVE_PRE_VAR_STEPS})",
                )

    helper_calls = sum(1 for item in expanded if _step_kind(item) == "helper")
    if helper_calls > MAX_HELPER_CALLS_PER_CASE:
        return (
            [],
            f"Total helper hook calls ({helper_calls}) exceeded maximum limit "
            f"({MAX_HELPER_CALLS_PER_CASE})",
        )
    return expanded, None


def case_uses_helper_hook(
    case_payload: dict[str, Any],
    env_pre_var_presets: dict[str, Any] | None = None,
) -> bool:
    """判断用例（含自动预设、post_vars 与显式 preset 引用）是否会发起 Helper 请求。"""
    steps, err = expand_case_pre_var_steps(
        case_payload.get("pre_vars"),
        env_pre_var_presets,
    )
    if err is not None or any(_step_kind(step) == "helper" for step in steps):
        return True
    post_steps, post_err = expand_case_post_var_steps(
        case_payload.get("post_vars"),
        env_pre_var_presets,
    )
    if post_err is not None:
        return True
    return any(_step_kind(step) == "helper" for step in post_steps)


def _join_helper_url(base_hook_url: str, rel_path: str | None) -> str:
    base = str(base_hook_url or "").strip()
    if not base.startswith(("http://", "https://")):
        raise ValueError("Helper hook URL must start with http:// or https://")
    if not rel_path:
        return base
    cleaned = str(rel_path).strip()
    if not cleaned:
        return base
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://", "//", "@")) or "://" in lowered:
        raise ValueError("Helper step path cannot override scheme or host")
    if "\\" in cleaned or ".." in cleaned.split("/"):
        raise ValueError("Helper step path cannot contain '..' traversal")
    if cleaned.startswith("/"):
        parsed = urlsplit(base)
        joined = f"{parsed.scheme}://{parsed.netloc}{cleaned}"
    else:
        base_with_slash = base if base.endswith("/") else f"{base}/"
        joined = urljoin(base_with_slash, cleaned)
    if not is_same_origin(base, joined):
        raise ValueError("Helper step path must remain same-origin with configured hook URL")
    return joined


def _safe_redact_error(
    message: str,
    sensitive_snapshot: tuple[str, ...],
) -> str:
    redacted = str(
        redact_sensitive_payload(
            message,
            sensitive_snapshot,
            mask_sensitive_keys=True,
        )
    )
    if len(redacted) > _MAX_ERROR_SNIPPET_CHARS:
        return f"{redacted[: _MAX_ERROR_SNIPPET_CHARS - 3]}..."
    return redacted


def _invoke_single_helper_hook(
    *,
    helper_name: str,
    hook_cfg: dict[str, Any],
    rel_path: str | None,
    raw_query: Any,
    raw_json_body: Any,
    extract_rules: list[dict[str, Any]],
    step_sensitive: bool,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
    sensitive_snapshot_fn: Callable[[], tuple[str, ...]],
    record_sensitive_fn: Callable[[list[str]], None],
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    default_verify_tls: bool,
    sync_client_factory: Callable[..., httpx.Client],
    secret_keys: frozenset[str],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], int, int, str | None]:
    """执行单次受控外部 HTTP Helper 调用（强制 SSRF + IP Pinning + <=10s + <=256 KiB）。"""
    # 先把配置中的 secret_headers 纳入敏感脱敏集，确保任何报错前都不会泄露
    raw_secret_headers = hook_cfg.get("secret_headers")
    secret_headers: dict[str, str] = {}
    if isinstance(raw_secret_headers, dict):
        sec_vals: list[str] = []
        for hk, hv in raw_secret_headers.items():
            if hv is None:
                continue
            hk_s = str(hk).strip()
            hv_s = str(hv)
            if hk_s and hv_s:
                secret_headers[hk_s] = hv_s
                sec_vals.append(hv_s)
        if sec_vals:
            record_sensitive_fn(sec_vals)

    try:
        target_url = _join_helper_url(str(hook_cfg.get("url") or ""), rel_path)
    except ValueError as exc:
        return {}, {}, 0, 0, f"Helper hook '{helper_name}' invalid URL: {exc}"

    method = str(hook_cfg.get("method") or "POST").strip().upper()
    if method not in {"GET", "POST"}:
        return {}, {}, 0, 0, f"Helper hook '{helper_name}' unsupported method '{method}'"

    timeout_raw = hook_cfg.get("timeout_seconds", 5.0)
    try:
        timeout_s = max(0.5, min(MAX_HELPER_TIMEOUT_SECONDS, float(timeout_raw)))
    except (TypeError, ValueError):
        timeout_s = 5.0

    max_bytes_raw = hook_cfg.get("max_response_bytes", MAX_HELPER_RESPONSE_BYTES)
    try:
        max_resp_bytes = max(1024, min(MAX_HELPER_RESPONSE_BYTES, int(max_bytes_raw)))
    except (TypeError, ValueError):
        max_resp_bytes = MAX_HELPER_RESPONSE_BYTES

    verify_tls = (
        default_verify_tls
        if hook_cfg.get("verify_tls") is None
        else bool(hook_cfg.get("verify_tls"))
    )

    render_errors: list[str] = []
    raw_plain_headers = hook_cfg.get("headers") or {}
    rendered_plain_headers = render_template(
        raw_plain_headers,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    rendered_query = (
        render_template(
            raw_query,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        if raw_query
        else {}
    )
    rendered_body = (
        render_template(
            raw_json_body,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        if raw_json_body is not None
        else None
    )
    if render_errors:
        safe_reason = _safe_redact_error("; ".join(render_errors), sensitive_snapshot_fn())
        return {}, {}, 0, 0, f"Helper hook '{helper_name}' render failed: {safe_reason}"

    unresolved = find_unresolved_placeholders(
        {
            "headers": rendered_plain_headers,
            "query": rendered_query,
            "json_body": rendered_body,
        }
    )
    if unresolved:
        safe_unresolved = [
            tok for tok in unresolved if tok not in secret_keys and not tok.startswith("<")
        ]
        label = ", ".join(safe_unresolved[:6]) if safe_unresolved else "unresolved placeholder"
        return (
            {},
            {},
            0,
            0,
            f"Helper hook '{helper_name}' has unresolved variable(s): {label}",
        )

    merged_headers = _merge_request_headers(
        rendered_plain_headers if isinstance(rendered_plain_headers, dict) else {},
        secret_headers,
    )
    request_kwargs: dict[str, Any] = {
        "method": method,
        "url": target_url,
        "headers": merged_headers or None,
        "params": rendered_query if isinstance(rendered_query, dict) and rendered_query else None,
        "timeout": timeout_s,
    }
    if method == "POST" and rendered_body is not None:
        request_kwargs["json"] = rendered_body

    try:
        with sync_client_factory(
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
            verify=verify_tls,
            timeout=timeout_s,
        ) as helper_client:
            _disable_cookie_persistence(helper_client)
            resp = _send_bounded_request(
                helper_client,
                request_kwargs,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                max_response_bytes=max_resp_bytes,
            )
    except SSRFBlockedError as exc:
        safe_msg = _safe_redact_error(str(exc), sensitive_snapshot_fn())
        return {}, {}, 0, 0, f"Helper hook '{helper_name}' blocked by SSRF guard: {safe_msg}"
    except httpx.TimeoutException:
        return (
            {},
            {},
            0,
            0,
            f"Helper hook '{helper_name}' timed out after {timeout_s:.1f}s",
        )
    except Exception as exc:
        safe_msg = _safe_redact_error(str(exc), sensitive_snapshot_fn())
        return {}, {}, 0, 0, f"Helper hook '{helper_name}' request failed: {safe_msg}"

    resp_bytes = resp.content
    resp_len = len(resp_bytes)
    if not (200 <= resp.status_code < 300):
        # 先对完整响应体脱敏再截断，避免跨 200 字符边界的密钥残留明文前缀
        redacted_full = _safe_redact_error(resp.text, sensitive_snapshot_fn())
        snippet = (
            f"{redacted_full[:197]}..." if len(redacted_full) > 200 else redacted_full
        )
        return (
            {},
            {},
            resp.status_code,
            resp_len,
            f"Helper hook '{helper_name}' returned HTTP {resp.status_code}: {snippet}",
        )

    resp_json: Any = None
    if resp.text:
        try:
            resp_json = bounded_json_loads(resp.text, max_depth=64)
        except (JsonDepthLimitError, ValueError, RecursionError):
            resp_json = None

    effective_rules: list[dict[str, Any]] = []
    for raw_rule in extract_rules:
        if not isinstance(raw_rule, dict):
            continue
        r_copy = dict(raw_rule)
        vname = str(r_copy.get("var_name") or "").strip()
        if step_sensitive or _is_sensitive_key_name(vname) or vname in secret_keys:
            r_copy["sensitive"] = True
        effective_rules.append(r_copy)

    extraction_errors: list[str] = []
    local_sens: list[str] = []
    extracted_step_vars: dict[str, Any] = {}
    if effective_rules:
        extracted_step_vars = extract_variables(
            resp_json,
            effective_rules,
            context_vars,
            response_headers=dict(resp.headers),
            response_cookies=_parse_response_cookies(resp),
            response_text=resp.text,
            response_bytes=resp_bytes,
            response_sha256=hashlib.sha256(resp_bytes).hexdigest(),
            response_byte_length=resp_len,
            extraction_errors=extraction_errors,
            sensitive_values=local_sens,
        )
    if local_sens:
        record_sensitive_fn(local_sens)
    if extraction_errors:
        safe_ext_err = _safe_redact_error("; ".join(extraction_errors), sensitive_snapshot_fn())
        return (
            {},
            {},
            resp.status_code,
            resp_len,
            f"Helper hook '{helper_name}' extraction failed: {safe_ext_err}",
        )

    meta_out: dict[str, dict[str, Any]] = {}
    sens_map = {
        str(r.get("var_name") or "").strip(): bool(r.get("sensitive", False))
        for r in effective_rules
    }
    for vname, val in extracted_step_vars.items():
        meta_out[vname] = {
            "value": val,
            "sensitive": bool(step_sensitive or sens_map.get(vname, False)),
            "source": "helper_hook",
        }
    return extracted_step_vars, meta_out, resp.status_code, resp_len, None


def _lookup_nested_var(merged_vars: dict[str, Any], raw_expr: str) -> tuple[bool, Any]:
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


def _evaluate_when_condition(
    when: Any,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
) -> tuple[bool, str | None]:
    """求值复用的 SkipCondition 结构条件开关：满足条件返回 True 才执行步骤。"""
    if when is None:
        return True, None
    if not isinstance(when, dict):
        return False, "when condition must be a mapping"
    raw_left = when.get("left")
    if not isinstance(raw_left, str) or not raw_left.strip():
        return False, "when condition requires non-empty 'left'"
    merged_vars = {**global_vars, **context_vars}
    left_text = raw_left.strip()
    if "{{" not in left_text:
        found, direct_val = _lookup_nested_var(merged_vars, left_text)
        left_val: Any = direct_val if found else None
    else:
        left_val = render_template(
            left_text,
            context_vars=context_vars,
            global_vars=global_vars,
        )
        if isinstance(left_val, str) and find_unresolved_placeholders(left_val):
            left_val = None
    right_val = render_template(
        when.get("right", ""),
        context_vars=context_vars,
        global_vars=global_vars,
    )
    op = str(when.get("operator") or "eq").strip().lower()

    def _is_empty(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, str):
            return val.strip() == ""
        if isinstance(val, (list, dict, set, tuple)):
            return len(val) == 0
        return False

    def _eq(a: Any, b: Any) -> bool:
        return a == b if type(a) is type(b) else str(a) == str(b)

    if op == "empty":
        return _is_empty(left_val), None
    if op == "not_empty":
        return not _is_empty(left_val), None
    if op == "eq":
        return _eq(left_val, right_val), None
    if op == "ne":
        return not _eq(left_val, right_val), None
    if op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val in left_val, None
        if isinstance(left_val, dict):
            return str(right_val) in left_val, None
        if left_val is not None:
            return str(right_val) in str(left_val), None
        return False, None
    if op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val not in left_val, None
        if isinstance(left_val, dict):
            return str(right_val) not in left_val, None
        return left_val is None or str(right_val) not in str(left_val), None
    return False, f"Unsupported when condition operator: '{op}'"


def _run_expanded_steps(
    steps: list[dict[str, Any]],
    *,
    phase_label: str,
    source_label: str,
    env_helper_hooks: dict[str, Any] | None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
    meta_ctx: dict[str, Any],
    meta_in_context: bool,
    sensitive_snapshot_fn: Callable[[], tuple[str, ...]],
    record_sensitive_fn: Callable[[list[str]], None],
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    default_verify_tls: bool,
    sync_client_factory: Callable[..., httpx.Client],
    secret_keys: frozenset[str],
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """按序求值 pre_vars/post_vars 展开步骤；只读元变量仅注入本步骤作用域。"""
    hooks = env_helper_hooks if isinstance(env_helper_hooks, dict) else {}
    step_global_vars = dict(global_vars)
    if meta_in_context:
        step_context_vars = {**context_vars, **meta_ctx}
    else:
        for meta_key, meta_val in meta_ctx.items():
            step_global_vars.setdefault(meta_key, meta_val)
        step_context_vars = context_vars

    computed_meta: dict[str, dict[str, Any]] = {}
    for step in steps:
        when = step.get("when")
        if when is not None:
            condition_met, when_err = _evaluate_when_condition(
                when,
                step_context_vars,
                step_global_vars,
            )
            if when_err is not None:
                return computed_meta, f"{phase_label} step condition failed: {when_err}"
            if not condition_met:
                continue
        kind = _step_kind(step)
        if kind == "expr":
            var_name = str(step.get("name") or "").strip()
            raw_expr = step.get("expr")
            if phase_label == "post_vars" and var_name.startswith("_resp_"):
                return (
                    computed_meta,
                    f"{phase_label} step '{var_name}' uses reserved prefix '_resp_'",
                )
            step_sensitive = (
                bool(step.get("sensitive", False))
                or _is_sensitive_key_name(var_name)
                or var_name in secret_keys
            )
            if not var_name or not isinstance(raw_expr, str):
                return (
                    computed_meta,
                    f"Invalid {phase_label} expr step: missing name or expr",
                )

            render_errors: list[str] = []
            rendered = render_template(
                raw_expr,
                context_vars=step_context_vars,
                global_vars=step_global_vars,
                render_errors=render_errors,
            )
            if render_errors:
                safe_reason = _safe_redact_error(
                    "; ".join(render_errors),
                    sensitive_snapshot_fn(),
                )
                return (
                    computed_meta,
                    f"{phase_label} step '{var_name}' evaluation failed: {safe_reason}",
                )

            unresolved = find_unresolved_placeholders(rendered)
            if unresolved:
                safe_unresolved = [
                    tok
                    for tok in unresolved
                    if tok not in secret_keys and not tok.startswith("<")
                ]
                if step_sensitive or not safe_unresolved:
                    return (
                        computed_meta,
                        f"{phase_label} step '{var_name}' failed: "
                        "unresolved template placeholder",
                    )
                return (
                    computed_meta,
                    f"{phase_label} step '{var_name}' has unresolved variable(s): "
                    f"{', '.join(safe_unresolved[:6])}",
                )

            if isinstance(rendered, str) and len(rendered) > MAX_PRE_VAR_VALUE_CHARS:
                return (
                    computed_meta,
                    f"{phase_label} step '{var_name}' output exceeded max length "
                    f"({MAX_PRE_VAR_VALUE_CHARS} chars)",
                )

            context_vars[var_name] = rendered
            step_context_vars[var_name] = rendered
            if step_sensitive and rendered is not None:
                val_str = str(rendered)
                if val_str:
                    record_sensitive_fn([val_str])
            computed_meta[var_name] = {
                "value": rendered,
                "sensitive": step_sensitive,
                "source": source_label,
            }
            continue

        if kind == "helper":
            helper_name = str(step.get("helper") or "").strip()
            hook_cfg = hooks.get(helper_name)
            if not isinstance(hook_cfg, dict):
                return (
                    computed_meta,
                    f"Unknown environment helper_hook: '{helper_name}'",
                )
            extract_rules = [
                dict(r) for r in (step.get("extract") or []) if isinstance(r, dict)
            ]
            if not extract_rules:
                return (
                    computed_meta,
                    f"Helper hook step '{helper_name}' requires at least one extract rule",
                )
            _ext_vars, step_meta, _sc, _blen, err = _invoke_single_helper_hook(
                helper_name=helper_name,
                hook_cfg=hook_cfg,
                rel_path=step.get("path"),
                raw_query=step.get("query"),
                raw_json_body=step.get("json_body"),
                extract_rules=extract_rules,
                step_sensitive=bool(step.get("sensitive", False)),
                context_vars=step_context_vars,
                global_vars=step_global_vars,
                sensitive_snapshot_fn=sensitive_snapshot_fn,
                record_sensitive_fn=record_sensitive_fn,
                allow_private_networks=allow_private_networks,
                allowed_target_hosts=allowed_target_hosts,
                default_verify_tls=default_verify_tls,
                sync_client_factory=sync_client_factory,
                secret_keys=secret_keys,
            )
            if err is not None:
                return computed_meta, err
            for meta_name, meta_info in step_meta.items():
                if phase_label == "post_vars" and meta_name.startswith("_resp_"):
                    return (
                        computed_meta,
                        f"{phase_label} step '{meta_name}' uses reserved prefix '_resp_'",
                    )
                if meta_name in step_context_vars:
                    context_vars[meta_name] = step_context_vars[meta_name]
                else:
                    context_vars[meta_name] = meta_info.get("value")
                step_context_vars[meta_name] = context_vars[meta_name]
            computed_meta.update(step_meta)
            continue

        return computed_meta, f"Unsupported {phase_label} step kind: '{kind}'"

    return computed_meta, None


def evaluate_pre_vars_pipeline(
    case_pre_vars: Sequence[Any] | None,
    *,
    env_pre_var_presets: dict[str, Any] | None,
    env_helper_hooks: dict[str, Any] | None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
    request_meta: dict[str, Any] | None = None,
    sensitive_snapshot_fn: Callable[[], tuple[str, ...]],
    record_sensitive_fn: Callable[[list[str]], None],
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    default_verify_tls: bool = True,
    sync_client_factory: Callable[..., httpx.Client] = create_ssrf_safe_httpx_client,
    secret_keys: frozenset[str] = frozenset(),
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """按序求值声明式 pre_vars 管道并写入 context_vars；出错立即返回安全脱敏报错。"""
    steps, expand_err = expand_case_pre_var_steps(case_pre_vars, env_pre_var_presets)
    if expand_err is not None:
        context_vars.pop(_HELPER_CALLS_CONTEXT_KEY, None)
        return {}, expand_err
    if not steps:
        context_vars.pop(_HELPER_CALLS_CONTEXT_KEY, None)
        return {}, None
    request_meta_ctx: dict[str, Any] = {}
    if isinstance(request_meta, dict):
        if request_meta.get("method"):
            request_meta_ctx["_req_method"] = str(request_meta["method"]).upper()
        if request_meta.get("path") is not None:
            request_meta_ctx["_req_path"] = str(request_meta["path"])
    computed_meta, run_err = _run_expanded_steps(
        steps,
        phase_label="pre_vars",
        source_label="pre_var",
        env_helper_hooks=env_helper_hooks,
        context_vars=context_vars,
        global_vars=global_vars,
        meta_ctx=request_meta_ctx,
        meta_in_context=False,
        sensitive_snapshot_fn=sensitive_snapshot_fn,
        record_sensitive_fn=record_sensitive_fn,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        default_verify_tls=default_verify_tls,
        sync_client_factory=sync_client_factory,
        secret_keys=secret_keys,
    )
    if run_err is not None:
        context_vars.pop(_HELPER_CALLS_CONTEXT_KEY, None)
        return computed_meta, run_err
    pre_helper_calls = sum(1 for item in steps if _step_kind(item) == "helper")
    if pre_helper_calls:
        context_vars[_HELPER_CALLS_CONTEXT_KEY] = pre_helper_calls
    else:
        context_vars.pop(_HELPER_CALLS_CONTEXT_KEY, None)
    return computed_meta, None


def _noop_record_sensitive(_values: list[str]) -> None:
    return None


def _empty_sensitive_snapshot() -> tuple[str, ...]:
    return ()


def evaluate_post_vars(
    case_post_vars: Sequence[Any] | None,
    *,
    env_pre_var_presets: dict[str, Any] | None = None,
    env_helper_hooks: dict[str, Any] | None = None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
    response_status: int = 0,
    response_text: str = "",
    response_headers: dict[str, Any] | None = None,
    sensitive_snapshot_fn: Callable[[], tuple[str, ...]] | None = None,
    record_sensitive_fn: Callable[[list[str]], None] | None = None,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    default_verify_tls: bool = True,
    sync_client_factory: Callable[..., httpx.Client] = create_ssrf_safe_httpx_client,
    secret_keys: frozenset[str] = frozenset(),
    status_code: int | None = None,
    headers: dict[str, Any] | None = None,
    text: str | None = None,
    response_body: str | None = None,
    resp_status: int | None = None,
    resp_text: str | None = None,
    resp_headers: dict[str, Any] | None = None,
    prior_helper_calls: int = 0,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """求值响应后置 post_vars 管道并写入 context_vars（_resp_* 绝不外泄持久化）。"""
    context_prior = context_vars.pop(_HELPER_CALLS_CONTEXT_KEY, None)
    context_prior_calls = (
        max(0, context_prior)
        if isinstance(context_prior, int) and not isinstance(context_prior, bool)
        else 0
    )
    explicit_prior_calls = (
        max(0, prior_helper_calls)
        if isinstance(prior_helper_calls, int) and not isinstance(prior_helper_calls, bool)
        else 0
    )
    effective_prior_calls = max(context_prior_calls, explicit_prior_calls)
    steps, expand_err = expand_case_post_var_steps(case_post_vars, env_pre_var_presets)
    if expand_err is not None:
        return {}, expand_err
    post_helper_calls = sum(1 for item in steps if _step_kind(item) == "helper")
    combined_helper_calls = effective_prior_calls + post_helper_calls
    if combined_helper_calls > MAX_HELPER_CALLS_PER_CASE:
        return {}, (
            f"Combined pre_vars and post_vars helper hook calls ({combined_helper_calls}) "
            f"exceeded maximum limit ({MAX_HELPER_CALLS_PER_CASE})"
        )
    if not steps:
        return {}, None
    effective_status = response_status
    if status_code is not None:
        effective_status = status_code
    if resp_status is not None:
        effective_status = resp_status
    effective_text = response_text
    if text is not None:
        effective_text = text
    if resp_text is not None:
        effective_text = resp_text
    if response_body is not None:
        effective_text = response_body
    effective_headers = response_headers
    if headers is not None:
        effective_headers = headers
    if resp_headers is not None:
        effective_headers = resp_headers
    headers_json = json.dumps(
        {str(k): str(v) for k, v in (effective_headers or {}).items()},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    meta_ctx: dict[str, Any] = {
        "_resp_status": effective_status,
        "_resp_text": "" if effective_text is None else str(effective_text),
        "_resp_headers_json": headers_json,
    }
    return _run_expanded_steps(
        steps,
        phase_label="post_vars",
        source_label="post_var",
        env_helper_hooks=env_helper_hooks,
        context_vars=context_vars,
        global_vars=global_vars,
        meta_ctx=meta_ctx,
        meta_in_context=True,
        sensitive_snapshot_fn=(
            sensitive_snapshot_fn
            if sensitive_snapshot_fn is not None
            else _empty_sensitive_snapshot
        ),
        record_sensitive_fn=(
            record_sensitive_fn if record_sensitive_fn is not None else _noop_record_sensitive
        ),
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        default_verify_tls=default_verify_tls,
        sync_client_factory=sync_client_factory,
        secret_keys=secret_keys,
    )


def run_test_helper_probe(
    input_payload: dict[str, Any],
    *,
    global_vars: dict[str, Any],
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    verify_tls: bool,
    sync_client_factory: Callable[..., httpx.Client] = create_ssrf_safe_httpx_client,
) -> dict[str, Any]:
    """执行受控外部 Helper Hook 连通性自检（mode='test_helper'），零明文回显。"""
    probe_cfg = input_payload.get("helper_probe")
    if not isinstance(probe_cfg, dict):
        return {
            "mode": "test_helper",
            "ok": False,
            "helper_name": "",
            "status_code": None,
            "duration_ms": 0,
            "response_bytes": 0,
            "extracted_vars": {},
            "error_msg": "Missing helper_probe payload",
        }
    helper_name = str(probe_cfg.get("helper_name") or "").strip()
    hook_cfg = probe_cfg.get("helper_config")
    if not isinstance(hook_cfg, dict):
        return {
            "mode": "test_helper",
            "ok": False,
            "helper_name": helper_name,
            "status_code": None,
            "duration_ms": 0,
            "response_bytes": 0,
            "extracted_vars": {},
            "error_msg": f"Helper hook '{helper_name}' is not configured",
        }

    sens_list: list[str] = [
        str(v)
        for v in (input_payload.get("sensitive_values") or [])
        if isinstance(v, str) and v
    ]
    secret_keys = frozenset(str(k) for k in (input_payload.get("secret_keys") or []))
    ctx: dict[str, Any] = {}

    def _snap() -> tuple[str, ...]:
        return tuple(sens_list)

    def _rec(new_vals: list[str]) -> None:
        for item in new_vals:
            if item and item not in sens_list:
                sens_list.append(item)

    started = time.perf_counter()
    extract_rules = [
        dict(r) for r in (probe_cfg.get("extract") or []) if isinstance(r, dict)
    ]
    _ext_vars, step_meta, status_code, resp_len, err = _invoke_single_helper_hook(
        helper_name=helper_name,
        hook_cfg=hook_cfg,
        rel_path=probe_cfg.get("path"),
        raw_query=probe_cfg.get("query"),
        raw_json_body=probe_cfg.get("json_body"),
        extract_rules=extract_rules,
        step_sensitive=False,
        context_vars=ctx,
        global_vars=global_vars,
        sensitive_snapshot_fn=_snap,
        record_sensitive_fn=_rec,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        default_verify_tls=verify_tls,
        sync_client_factory=sync_client_factory,
        secret_keys=secret_keys,
    )
    elapsed_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
    snap_sens = _snap()
    safe_preview: dict[str, dict[str, Any]] = {}
    for vname, info in step_meta.items():
        raw_val = info.get("value")
        raw_str = "" if raw_val is None else str(raw_val)
        if info.get("sensitive") or _is_sensitive_key_name(vname) or vname in secret_keys:
            safe_preview[vname] = {
                "value": "***",
                "masked": True,
                "source": "helper_hook",
                "length": len(raw_str),
            }
        else:
            redacted = redact_sensitive_payload(raw_val, snap_sens, mask_sensitive_keys=True)
            safe_preview[vname] = {
                "value": redacted,
                "masked": redacted != raw_val,
                "source": "helper_hook",
                "length": len(raw_str),
            }

    return {
        "mode": "test_helper",
        "ok": err is None,
        "helper_name": helper_name,
        "status_code": status_code or None,
        "duration_ms": elapsed_ms,
        "response_bytes": resp_len,
        "extracted_vars": safe_preview,
        "error_msg": err,
    }


__all__ = [
    "MAX_EFFECTIVE_PRE_VAR_STEPS",
    "MAX_HELPER_CALLS_PER_CASE",
    "MAX_HELPER_RESPONSE_BYTES",
    "MAX_HELPER_TIMEOUT_SECONDS",
    "MAX_PRE_VAR_VALUE_CHARS",
    "case_uses_helper_hook",
    "evaluate_post_vars",
    "evaluate_pre_vars_pipeline",
    "expand_case_post_var_steps",
    "expand_case_pre_var_steps",
    "extract_pre_var_declared_names",
    "run_test_helper_probe",
]
