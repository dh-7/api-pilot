"""测试套件用例拓扑展开、计划条目生成与执行上下文组装。"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.sec.redact import is_pure_placeholder, is_sensitive_key_name
from api_pilot.core.security import (
    mask_webhook_url,
    parse_csv_list,
    sanitize_headers_snapshot,
    strip_dsn_credentials,
)
from api_pilot.models import (
    ApiEndpoint,
    Environment,
    TestCase,
    TestSuite,
)
from api_pilot.services.case_storage import (
    CaseYamlError,
    load_case_dataset_rows,
    load_case_execution_payload,
)
from api_pilot.services.runner.finalize import (
    SuiteRunValidationError,
)

SRC_ROOT = Path(__file__).resolve().parent.parent.parent
logger = logging.getLogger(__name__)

def build_planned_items(execution_cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """展开测试集执行计划项（与 test_executor 逐条产出行一一对应），用于中断补全。"""
    planned: list[dict[str, Any]] = []
    for case_payload in execution_cases:
        base_name = str(case_payload.get("name", ""))
        case_id = case_payload.get("case_id")
        raw_rows = case_payload.get("dataset_rows")
        dataset_rows = (
            [row for row in raw_rows if isinstance(row, dict)]
            if isinstance(raw_rows, list)
            else []
        )
        if not dataset_rows:
            planned.append(
                {
                    "case_id": case_id,
                    "case_name": base_name,
                    "coverage_points": list(case_payload.get("coverage_points") or []),
                    "dataset_row_index": None,
                }
            )
            continue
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
            planned.append(
                {
                    "case_id": case_id,
                    "case_name": f"{base_name} [{row_label}]",
                    "coverage_points": pts,
                    "dataset_row_index": idx,
                }
            )
    return planned


def expand_suite_execution_cases(
    db: Session,
    suite: TestSuite,
    *,
    max_depth: int = 3,
) -> tuple[list[TestCase], dict[int, str]]:
    """递归展开 setup_suite_id 公共前置链，按 case_id 去重并返回有序用例及 phase 覆盖映射。"""
    chain_suites: list[TestSuite] = []
    visited: set[int] = set()
    curr: TestSuite | None = suite
    while curr is not None:
        if curr.id in visited:
            raise SuiteRunValidationError("Circular setup_suite_id reference detected")
        visited.add(curr.id)
        if len(chain_suites) > max_depth:
            raise SuiteRunValidationError(
                f"setup_suite_id nesting exceeds maximum depth of {max_depth}"
            )
        chain_suites.append(curr)
        setup_sid = getattr(curr, "setup_suite_id", None)
        if setup_sid is None:
            curr = None
        else:
            parent = db.get(TestSuite, setup_sid)
            if parent is None or parent.project_id != suite.project_id:
                raise SuiteRunValidationError(
                    f"Setup suite {setup_sid} not found in project {suite.project_id}"
                )
            curr = parent

    # 顶层公共前置在前，当前 suite 在最后
    ordered_suites = list(reversed(chain_suites))
    all_candidate_ids: set[int] = set()
    for s in ordered_suites:
        all_candidate_ids.update(s.case_ids or [])

    if not all_candidate_ids:
        return [], {}

    rows = list(
        db.scalars(
            select(TestCase).where(
                TestCase.project_id == suite.project_id,
                TestCase.id.in_(all_candidate_ids),
            )
        ).all()
    )
    cases_by_id = {tc.id: tc for tc in rows}
    for s in ordered_suites:
        missing = [cid for cid in (s.case_ids or []) if cid not in cases_by_id]
        if missing:
            raise SuiteRunValidationError(
                f"Test suite '{s.name}' references missing or cross-project test cases: {missing}"
            )

    pre_setup_cases: list[TestCase] = []
    pre_teardown_cases: list[TestCase] = []
    main_suite_cases: list[TestCase] = []
    phase_overrides: dict[int, str] = {}
    seen_case_ids: set[int] = set()

    for s in ordered_suites[:-1]:
        for cid in s.case_ids or []:
            if cid in seen_case_ids:
                continue
            seen_case_ids.add(cid)
            tc = cases_by_id[cid]
            if (tc.phase or "main") == "teardown":
                phase_overrides[cid] = "teardown"
                pre_teardown_cases.append(tc)
            else:
                phase_overrides[cid] = "setup"
                pre_setup_cases.append(tc)

    for cid in suite.case_ids or []:
        if cid in seen_case_ids:
            continue
        seen_case_ids.add(cid)
        main_suite_cases.append(cases_by_id[cid])

    return [*pre_setup_cases, *main_suite_cases, *pre_teardown_cases], phase_overrides


def _select_ordered_cases(
    ordered_cases: list[TestCase],
    phase_overrides: dict[int, str],
    case_id_filter: list[int] | None,
) -> list[TestCase]:
    """按显式用例过滤集裁剪有序执行用例，严格区分 None（全量）与空集合（报错）。"""
    if case_id_filter is None:
        return ordered_cases
    filter_set = set(case_id_filter)
    filtered_cases = [
        tc
        for tc in ordered_cases
        if tc.id in filter_set
        or phase_overrides.get(tc.id) == "setup"
        or (tc.phase or "main") == "setup"
        or phase_overrides.get(tc.id) == "teardown"
    ]
    if not any(tc.id in filter_set for tc in filtered_cases):
        raise SuiteRunValidationError("Selected case filter matches no cases in suite")
    return filtered_cases


def build_run_planned_items(
    db: Session,
    suite: TestSuite,
    *,
    cases_dir: Path | None = None,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
) -> list[dict[str, Any]]:
    """零密钥解密的轻量计划项构建：仅读取用例与 DDT 行元数据，供收割/取消/恢复补齐 skipped。"""
    ordered_cases, phase_overrides = expand_suite_execution_cases(db, suite)
    if not ordered_cases:
        raise SuiteRunValidationError("Test suite contains no test cases to run")
    ordered_cases = _select_ordered_cases(ordered_cases, phase_overrides, case_id_filter)

    lightweight_cases: list[dict[str, Any]] = []
    for tc in ordered_cases:
        try:
            dataset_rows = load_case_dataset_rows(tc, db=db, cases_dir=cases_dir)
        except CaseYamlError as exc:
            raise SuiteRunValidationError(str(exc)) from exc
        lightweight_cases.append(
            {
                "case_id": tc.id,
                "name": tc.name,
                "coverage_points": list(tc.coverage_points or []),
                "dataset_rows": dataset_rows,
            }
        )
    return build_planned_items(lightweight_cases)


def _collect_sensitive_override_values(
    override_vars: dict[str, Any],
    existing_secret_keys: set[str],
) -> tuple[list[str], list[str]]:
    """收集覆写变量中敏感键或既有密钥键的新明文值，防止覆盖后脱敏集合遗漏。"""
    secret_key_names: list[str] = []
    sensitive_vals: list[str] = []
    seen_values: set[str] = set()

    def _append_scalar(value: Any) -> None:
        if isinstance(value, bool) or value is None:
            return
        if isinstance(value, (str, int, float)):
            raw = str(value).strip()
        else:
            return
        if len(raw) < 4 or is_pure_placeholder(raw):
            return
        if raw not in seen_values:
            seen_values.add(raw)
            sensitive_vals.append(raw)

    def _collect_scalars(node: Any) -> None:
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            _append_scalar(node)
        elif isinstance(node, dict):
            for child in node.values():
                _collect_scalars(child)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _collect_scalars(child)

    def _walk_nested(node: Any) -> None:
        if isinstance(node, dict):
            for child_key, child_val in node.items():
                child_key_str = str(child_key)
                if (
                    child_key_str in existing_secret_keys
                    or is_sensitive_key_name(child_key_str)
                ):
                    _collect_scalars(child_val)
                else:
                    _walk_nested(child_val)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _walk_nested(child)

    for raw_key, raw_value in override_vars.items():
        key_str = str(raw_key)
        if key_str in existing_secret_keys or is_sensitive_key_name(key_str):
            if key_str not in secret_key_names:
                secret_key_names.append(key_str)
            _collect_scalars(raw_value)
        else:
            _walk_nested(raw_value)
    return secret_key_names, sensitive_vals


def build_run_execution_context(
    db: Session,
    suite: TestSuite,
    env: Environment,
    *,
    run_id: int,
    cases_dir: Path | None = None,
    mask_request_headers: bool = True,
    allow_private_network_urls: bool = True,
    allow_draft: bool = True,
    case_id_filter: list[int] | None = None,
    settings: Settings | None = None,
    base_url_override: str | None = None,
    extra_global_vars: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], tuple[str, ...]]:
    """从数据库唯一事实源构建执行载荷（内存明文载荷 + 磁盘脱敏快照 + 计划项清单）。"""
    ordered_cases, phase_overrides = expand_suite_execution_cases(db, suite)
    if not ordered_cases:
        raise SuiteRunValidationError("Test suite contains no test cases to run")

    ordered_cases = _select_ordered_cases(ordered_cases, phase_overrides, case_id_filter)

    endpoint_ids = {tc.endpoint_id for tc in ordered_cases if tc.endpoint_id is not None}
    response_schemas_by_endpoint: dict[int, dict[str, Any]] = {}
    if endpoint_ids:
        endpoints = list(
            db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(endpoint_ids))).all()
        )
        response_schemas_by_endpoint = {
            ep.id: dict(ep.response_schema or {}) for ep in endpoints if ep.response_schema
        }

    try:
        execution_cases: list[dict[str, Any]] = []
        for tc in ordered_cases:
            item = load_case_execution_payload(
                tc,
                db=db,
                cases_dir=cases_dir,
                endpoint_response_schema=(
                    response_schemas_by_endpoint.get(tc.endpoint_id)
                    if tc.endpoint_id is not None
                    else None
                ),
            )
            if tc.id in phase_overrides:
                item["phase"] = phase_overrides[tc.id]
            r_status = getattr(tc, "review_status", "approved") or "approved"
            if r_status == "rejected":
                item["pre_skip_reason"] = "Skipped: case review_status is 'rejected'"
            elif not allow_draft and r_status != "approved":
                item["pre_skip_reason"] = (
                    f"Skipped: case review_status is '{r_status}' (requires approval)"
                )
            execution_cases.append(item)
    except CaseYamlError as exc:
        raise SuiteRunValidationError(str(exc)) from exc

    runtime_settings = settings or get_settings()
    decrypted_secrets = env.decrypted_secret_vars
    secret_keys_set = set(decrypted_secrets.keys())
    effective_global = (
        {**dict(env.effective_global_vars or {}), **extra_global_vars}
        if extra_global_vars
        else env.effective_global_vars
    )
    effective_base_url = (base_url_override or env.base_url).strip()
    persist_cookies = bool(getattr(suite, "persist_cookies", False))
    parallelism = (
        1
        if persist_cookies
        else max(1, min(20, int(getattr(suite, "parallelism", 1) or 1)))
    )
    default_headers = dict(getattr(env, "default_headers", None) or {})
    verify_tls = bool(getattr(env, "verify_tls", True))
    service_urls = dict(getattr(env, "service_urls", None) or {})
    auth_config = getattr(env, "auth_config", None)
    auth_profiles = getattr(env, "auth_profiles", None)
    data_sources = getattr(env, "data_sources", None)
    pre_var_presets = getattr(env, "pre_var_presets", None)
    decrypted_helper_hooks = env.decrypted_helper_hooks
    all_sensitive_values = [v for v in decrypted_secrets.values() if v]
    for hsv in env.helper_secret_values:
        if hsv not in all_sensitive_values:
            all_sensitive_values.append(hsv)
    if extra_global_vars:
        extra_secret_keys, extra_sensitive_values = _collect_sensitive_override_values(
            extra_global_vars,
            secret_keys_set,
        )
        secret_keys_set.update(extra_secret_keys)
        for extra_value in extra_sensitive_values:
            if extra_value not in all_sensitive_values:
                all_sensitive_values.append(extra_value)
    secret_keys_tuple = tuple(sorted(secret_keys_set))

    input_payload: dict[str, Any] = {
        "run_id": run_id,
        "suite_id": suite.id,
        "env_id": env.id,
        "base_url": effective_base_url,
        "global_vars": effective_global,
        "secret_keys": list(secret_keys_tuple),
        "sensitive_values": all_sensitive_values,
        "mask_request_headers": mask_request_headers,
        "allow_private_network_urls": allow_private_network_urls,
        "allowed_target_hosts": list(parse_csv_list(runtime_settings.allowed_target_hosts)),
        "max_response_bytes": runtime_settings.max_executor_response_bytes,
        "max_load_concurrency_limit": runtime_settings.max_load_concurrency_limit,
        "max_load_requests_limit": runtime_settings.max_load_requests_limit,
        "parallelism": parallelism,
        "persist_cookies": persist_cookies,
        "setup_failure_policy": (
            getattr(suite, "setup_failure_policy", "fail_fast") or "fail_fast"
        ),
        "verify_tls": verify_tls,
        "default_headers": default_headers,
        "service_urls": service_urls,
        "auth_config": dict(auth_config) if isinstance(auth_config, dict) else None,
        "auth_profiles": dict(auth_profiles) if isinstance(auth_profiles, dict) else {},
        "data_sources": dict(data_sources) if isinstance(data_sources, dict) else {},
        "pre_var_presets": dict(pre_var_presets) if isinstance(pre_var_presets, dict) else {},
        "helper_hooks": decrypted_helper_hooks,
        "data_source_sqlite_root": runtime_settings.data_source_sqlite_root,
        "platform_db_path": strip_dsn_credentials(
            runtime_settings.database_url,
            resolve_sqlite_path=True,
        ),
        "platform_redis_url": strip_dsn_credentials(runtime_settings.redis_url),
        "run_data_checks": True,
        "cases": execution_cases,
    }

    sanitized_gvars = dict(effective_global)
    for sk in secret_keys_tuple:
        if sk in sanitized_gvars:
            sanitized_gvars[sk] = "***"
    sanitized_ds: dict[str, Any] = {}
    if isinstance(data_sources, dict):
        for ds_name, ds_cfg in data_sources.items():
            if isinstance(ds_cfg, dict):
                ds_copy = dict(ds_cfg)
                if ds_copy.get("dsn"):
                    ds_copy["dsn"] = "***"
                sanitized_ds[str(ds_name)] = ds_copy
    sanitized_hooks: dict[str, Any] = {}
    for h_name, h_cfg in decrypted_helper_hooks.items():
        if not isinstance(h_cfg, dict):
            continue
        h_copy = {k: v for k, v in h_cfg.items() if k != "secret_headers"}
        if isinstance(h_copy.get("url"), str):
            h_copy["url"] = mask_webhook_url(h_copy["url"])
        if isinstance(h_copy.get("headers"), dict):
            h_copy["headers"] = sanitize_headers_snapshot(h_copy["headers"], mask_headers=True)
        sec_h = h_cfg.get("secret_headers")
        if isinstance(sec_h, dict) and sec_h:
            h_copy["secret_headers"] = {str(k): "***" for k in sec_h}
        sanitized_hooks[str(h_name)] = h_copy
    sanitized_payload = {
        **input_payload,
        "global_vars": sanitized_gvars,
        "sensitive_values": [],
        "data_sources": sanitized_ds,
        "helper_hooks": sanitized_hooks,
        "data_source_sqlite_root": "",
        "platform_db_path": None,
        "platform_redis_url": None,
    }
    planned_items = build_planned_items(execution_cases)
    return input_payload, sanitized_payload, planned_items, secret_keys_tuple
