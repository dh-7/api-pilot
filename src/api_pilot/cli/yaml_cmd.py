"""零数据库 GitOps 模式子命令（run-yaml 与 run-bundle）。"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from api_pilot.cli.common import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
    RunTimeoutError,
    _execute_run_with_timeout,
    _parse_cli_vars,
    _write_optional_outputs,
)
from api_pilot.core.config import get_settings
from api_pilot.core.sec.redact import is_pure_placeholder, is_sensitive_key_name
from api_pilot.core.security import parse_csv_list, safe_load_yaml_bounded
from api_pilot.models.base import utc_now
from api_pilot.schemas.pre_vars import dump_pre_var_step
from api_pilot.schemas.test_case import dump_extract_rule, dump_request_spec
from api_pilot.services.case_storage import (
    CaseYamlError,
    _parse_dataset_rows,
    load_case_spec_from_yaml,
)

_NON_CASE_YAML_FILES = frozenset({"environments.yaml", "suites.yaml", "contracts.yaml"})
_TEMPLATE_VAR_RE = re.compile(r"\{\{[^{}]+\}\}")
_PATH_PARAM_RE = re.compile(r"\{[^{}]+\}")
_WINDOWS_RESERVED_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{idx}" for idx in range(1, 10)}
    | {f"LPT{idx}" for idx in range(1, 10)}
)


def _has_control_char(value: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符（含 NUL、换行与 DEL）。"""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_bundle_data_filename(raw_name: Any) -> str:
    """仅允许 bundle 的 data_files[].filename 为 data/ 下平铺的 .yaml/.yml 相对文件名。"""
    if not isinstance(raw_name, str):
        raise ValueError(f"Invalid data_file filename in bundle: {raw_name!r}")
    fname = raw_name.strip()
    if not fname:
        raise ValueError("Invalid data_file filename in bundle: filename must not be empty")
    if (
        "/" in fname
        or "\\" in fname
        or ".." in fname
        or ":" in fname
        or fname.startswith(".")
        or _has_control_char(fname)
    ):
        raise ValueError(f"Invalid data_file filename in bundle: {raw_name!r}")
    if Path(fname).suffix.lower() not in {".yaml", ".yml"}:
        raise ValueError(
            f"data_file filename in bundle must end with .yaml or .yml: {raw_name!r}"
        )
    reserved_stem = fname.split(".", 1)[0].strip().upper()
    if reserved_stem in _WINDOWS_RESERVED_STEMS:
        raise ValueError(f"Reserved Windows device name in data_file filename: {raw_name!r}")
    return fname


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        loaded = safe_load_yaml_bounded(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return loaded


def _load_dataset_from_project_dir(project_dir: Path, data_file: str) -> list[dict[str, Any]]:
    raw = data_file.strip()
    if not raw or "\\" in raw or ":" in raw or raw.startswith("/") or _has_control_char(raw):
        raise CaseYamlError(f"Invalid data_file path: {data_file!r}")
    normalized = raw[5:] if raw.startswith("data/") else raw
    if not normalized or "/" in normalized:
        raise CaseYamlError(f"data_file must reference a file inside data/: {data_file!r}")
    data_dir = (project_dir / "data").resolve()
    target = (data_dir / normalized).resolve()
    if not target.is_relative_to(data_dir) or not target.is_file():
        raise CaseYamlError(f"Data file not found in project_dir/data: {data_file!r}")
    try:
        loaded = safe_load_yaml_bounded(target.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise CaseYamlError(f"Failed to read data file '{data_file}': {exc}") from exc
    return _parse_dataset_rows(loaded, source_label=data_file)


def _load_contracts_index(
    project_dir: Path,
) -> tuple[dict[str, dict[str, Any]], list[tuple[str, re.Pattern[str], dict[str, Any]]]]:
    """加载 contracts.yaml，返回精确 key 索引与路径模板正则列表，供零库 json_schema 校验。"""
    contracts_file = project_dir / "contracts.yaml"
    if not contracts_file.is_file():
        return {}, []
    doc = _load_yaml_mapping(contracts_file)
    raw_items = doc.get("contracts") or []
    if not isinstance(raw_items, list):
        raise ValueError(f"Invalid 'contracts' list in {contracts_file}")

    exact_map: dict[str, dict[str, Any]] = {}
    template_patterns: list[tuple[str, re.Pattern[str], dict[str, Any]]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        resp_schema = item.get("response_schema")
        if not isinstance(resp_schema, dict) or not resp_schema:
            continue
        method = str(item.get("method") or "").strip().upper()
        path = str(item.get("path") or "").strip()
        key = str(item.get("key") or f"{method} {path}").strip()
        if key:
            exact_map[key] = resp_schema
        if method and path:
            exact_map[f"{method} {path}"] = resp_schema
            if "{" in path:
                # 逐段转义非参数部分，避免路径中含正则特殊字符
                parts = re.split(r"(\{[^{}]+\})", path)
                pattern_parts = [
                    r"[^/]+" if (p.startswith("{") and p.endswith("}")) else re.escape(p)
                    for p in parts
                ]
                regex_str = "^" + "".join(pattern_parts) + "$"
                template_patterns.append((method, re.compile(regex_str), resp_schema))
    return exact_map, template_patterns


def _resolve_contract_response_schema(
    spec: Any,
    exact_map: dict[str, dict[str, Any]],
    template_patterns: list[tuple[str, re.Pattern[str], dict[str, Any]]],
) -> dict[str, Any] | None:
    """按 contract_key -> 精确 METHOD PATH -> 路径模板顺序匹配契约 response_schema。"""
    if spec.contract_key and spec.contract_key in exact_map:
        return exact_map[spec.contract_key]
    method = str(spec.request.method).upper()
    path = str(spec.request.path)
    exact_key = f"{method} {path}"
    if exact_key in exact_map:
        return exact_map[exact_key]
    normalized_path = _TEMPLATE_VAR_RE.sub("PLACEHOLDER", path).split("?", 1)[0]
    for tpl_method, pattern, schema in template_patterns:
        if tpl_method == method and pattern.match(normalized_path):
            return schema
    return None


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


def _run_project_yaml_dir(
    project_dir: Path,
    *,
    suite_name: str | None,
    env_name: str | None,
    base_url_override: str | None,
    cli_vars: dict[str, Any],
    timeout_seconds: float | None,
    junit_out: str | None,
    html_out: str | None,
    json_out: str | None,
    run_label_prefix: str = "YAML Run",
    execute_run_fn: Callable[..., dict[str, Any]] | None = None,
) -> int:
    """核心零数据库目录执行引擎，供 run-yaml 与 run-bundle 共用。"""
    active_exec = execute_run_fn or _execute_run_with_timeout
    if not project_dir.is_dir():
        raise LookupError(f"Project YAML directory not found: {project_dir}")

    base_url = (base_url_override or "").strip()
    global_vars: dict[str, Any] = {}
    default_headers: dict[str, Any] = {}
    verify_tls = True
    service_urls: dict[str, Any] = {}
    auth_config: dict[str, Any] | None = None
    auth_profiles: dict[str, Any] = {}
    data_sources: dict[str, Any] = {}
    pre_var_presets: dict[str, Any] = {}
    helper_hooks: dict[str, Any] = {}
    secret_keys: list[str] = []
    sensitive_values: list[str] = []
    env_label = env_name or "cli"

    env_file = project_dir / "environments.yaml"
    if env_name:
        if not env_file.is_file():
            raise LookupError(f"environments.yaml not found in {project_dir}")
        env_doc = _load_yaml_mapping(env_file)
        matched_env = next(
            (
                item
                for item in (env_doc.get("environments") or [])
                if isinstance(item, dict) and item.get("name") == env_name
            ),
            None,
        )
        if matched_env is None:
            raise LookupError(f"Environment {env_name!r} not found in {env_file}")
        if not base_url:
            base_url = str(matched_env.get("base_url") or "").strip()
        if isinstance(matched_env.get("global_vars"), dict):
            global_vars = dict(matched_env["global_vars"])
        if isinstance(matched_env.get("default_headers"), dict):
            default_headers = dict(matched_env["default_headers"])
        if "verify_tls" in matched_env:
            verify_tls = bool(matched_env.get("verify_tls", True))
        if isinstance(matched_env.get("service_urls"), dict):
            service_urls = dict(matched_env["service_urls"])
        if isinstance(matched_env.get("auth_config"), dict):
            auth_config = dict(matched_env["auth_config"])
        if isinstance(matched_env.get("auth_profiles"), dict):
            auth_profiles = dict(matched_env["auth_profiles"])
        if isinstance(matched_env.get("data_sources"), dict):
            data_sources = dict(matched_env["data_sources"])
        if isinstance(matched_env.get("pre_var_presets"), dict):
            pre_var_presets = dict(matched_env["pre_var_presets"])
        if isinstance(matched_env.get("helper_hooks"), dict):
            helper_hooks = {}
            for h_name, h_cfg in matched_env["helper_hooks"].items():
                if not isinstance(h_cfg, dict):
                    continue
                h_copy = dict(h_cfg)
                if isinstance(h_copy.get("secret_headers"), dict):
                    clean_sh: dict[str, str] = {}
                    for hk, hv in h_copy["secret_headers"].items():
                        hk_s = str(hk).strip()
                        hv_s = "" if hv is None else str(hv)
                        if hk_s and hv_s not in {"", "***", "****"}:
                            clean_sh[hk_s] = hv_s
                            sensitive_values.append(hv_s)
                    h_copy["secret_headers"] = clean_sh
                helper_hooks[str(h_name)] = h_copy
        if isinstance(matched_env.get("secret_vars"), dict):
            for sk, sv in matched_env["secret_vars"].items():
                sk_s = str(sk).strip()
                sv_s = "" if sv is None else str(sv)
                if not sk_s:
                    continue
                if sk_s not in secret_keys:
                    secret_keys.append(sk_s)
                if sv_s not in {"", "***", "****"}:
                    global_vars[sk_s] = sv_s
                    sensitive_values.append(sv_s)

    global_vars.update(cli_vars)
    if cli_vars:
        override_secret_keys, override_sensitive_values = _collect_sensitive_override_values(
            cli_vars,
            set(secret_keys),
        )
        for override_key in override_secret_keys:
            if override_key not in secret_keys:
                secret_keys.append(override_key)
        for override_value in override_sensitive_values:
            if override_value not in sensitive_values:
                sensitive_values.append(override_value)
    if not base_url:
        raise ValueError("Provide --base-url or --env matching environments.yaml")

    contracts_exact, contracts_patterns = _load_contracts_index(project_dir)

    specs_by_code: dict[str, tuple[Path, Any]] = {}
    all_specs: list[tuple[Path, Any]] = []
    for ypath in sorted(project_dir.iterdir()):
        if not ypath.is_file() or ypath.suffix.lower() not in {".yaml", ".yml"}:
            continue
        if ypath.name in _NON_CASE_YAML_FILES:
            continue
        spec = load_case_spec_from_yaml(ypath)
        all_specs.append((ypath, spec))
        if spec.case_code:
            specs_by_code[spec.case_code] = (ypath, spec)

    if not all_specs:
        raise LookupError(f"No test case YAML files found in {project_dir}")

    suite_label = suite_name or project_dir.name
    selected_entries: list[tuple[Any, str | None]]
    persist_cookies = False
    parallelism = 1
    setup_failure_policy = "fail_fast"
    if suite_name:
        suites_file = project_dir / "suites.yaml"
        if not suites_file.is_file():
            raise LookupError(f"suites.yaml not found in {project_dir}")
        suites_doc = _load_yaml_mapping(suites_file)
        suites_by_name = {
            str(item.get("name")): item
            for item in (suites_doc.get("suites") or [])
            if isinstance(item, dict) and item.get("name")
        }
        matched_suite = suites_by_name.get(suite_name)
        if matched_suite is None:
            raise LookupError(f"Suite {suite_name!r} not found in {suites_file}")

        persist_cookies = bool(matched_suite.get("persist_cookies", False))
        raw_policy = str(matched_suite.get("setup_failure_policy") or "fail_fast").strip()
        setup_failure_policy = (
            raw_policy if raw_policy in {"fail_fast", "dependents_only"} else "fail_fast"
        )
        parallelism = (
            1
            if persist_cookies
            else max(1, min(20, int(matched_suite.get("parallelism") or 1)))
        )

        # 展开 setup_suite_name 前置链（最多 3 层，防环路）
        chain: list[dict[str, Any]] = []
        visited_names: set[str] = set()
        curr_suite: dict[str, Any] | None = matched_suite
        while curr_suite is not None:
            cname = str(curr_suite.get("name"))
            if cname in visited_names:
                raise ValueError(f"Circular setup_suite_name reference detected at {cname!r}")
            visited_names.add(cname)
            if len(chain) > 3:
                raise ValueError("setup_suite_name nesting exceeds maximum depth of 3")
            chain.append(curr_suite)
            parent_name = curr_suite.get("setup_suite_name")
            if isinstance(parent_name, str) and parent_name.strip():
                p_clean = parent_name.strip()
                if p_clean not in suites_by_name:
                    raise LookupError(f"Suite references unknown setup_suite_name {p_clean!r}")
                curr_suite = suites_by_name[p_clean]
            else:
                curr_suite = None

        ordered_chain = list(reversed(chain))
        seen_codes: set[str] = set()
        pre_setup: list[tuple[Any, str | None]] = []
        pre_teardown: list[tuple[Any, str | None]] = []
        main_entries: list[tuple[Any, str | None]] = []

        for s_item in ordered_chain[:-1]:
            for code in s_item.get("case_codes") or []:
                code_str = str(code)
                if code_str not in specs_by_code:
                    raise LookupError(f"Suite references unknown case_code {code_str!r}")
                if code_str in seen_codes:
                    continue
                seen_codes.add(code_str)
                sp = specs_by_code[code_str][1]
                if sp.phase == "teardown":
                    pre_teardown.append((sp, "teardown"))
                else:
                    pre_setup.append((sp, "setup"))

        for code in matched_suite.get("case_codes") or []:
            code_str = str(code)
            if code_str not in specs_by_code:
                raise LookupError(f"Suite references unknown case_code {code_str!r}")
            if code_str in seen_codes:
                continue
            seen_codes.add(code_str)
            main_entries.append((specs_by_code[code_str][1], None))

        selected_entries = [*pre_setup, *main_entries, *pre_teardown]
    else:
        selected_entries = [(pair[1], None) for pair in all_specs]

    execution_cases: list[dict[str, Any]] = []
    for idx, (spec, phase_override) in enumerate(selected_entries, start=1):
        dataset_rows: list[dict[str, Any]] = []
        if spec.data_file:
            dataset_rows.extend(_load_dataset_from_project_dir(project_dir, spec.data_file))
        if spec.parameters:
            dataset_rows.extend(dict(r) for r in spec.parameters)
        case_item: dict[str, Any] = {
            "case_id": idx,
            "case_code": spec.case_code or f"YAML_{idx:03d}",
            "module": spec.module,
            "name": spec.name,
            "case_type": spec.case_type,
            "priority": spec.priority or "P1",
            "phase": phase_override or spec.phase,
            "coverage_points": list(spec.coverage_points),
            "depends_on": list(spec.depends_on),
            "dataset_rows": dataset_rows,
            "request": dump_request_spec(spec.request),
            "extract": [dump_extract_rule(r) for r in spec.extract],
            "assertions": [r.model_dump() for r in spec.assertions],
        }
        if spec.skip_if is not None:
            case_item["skip_if"] = spec.skip_if.model_dump()
        if spec.for_each is not None:
            case_item["for_each"] = spec.for_each.model_dump()
        if spec.load_profile is not None:
            case_item["load_profile"] = spec.load_profile.model_dump()
        if getattr(spec, "auth_profile", None):
            case_item["auth_profile"] = spec.auth_profile
        if getattr(spec, "data_checks", None):
            case_item["data_checks"] = [
                r.model_dump() if hasattr(r, "model_dump") else dict(r)
                for r in spec.data_checks
            ]
        if getattr(spec, "pre_vars", None):
            case_item["pre_vars"] = [
                dump_pre_var_step(s) if not isinstance(s, dict) else dict(s)
                for s in spec.pre_vars
            ]
        if getattr(spec, "post_vars", None):
            case_item["post_vars"] = [
                dump_pre_var_step(s) if not isinstance(s, dict) else dict(s)
                for s in spec.post_vars
            ]
        matched_resp_schema = _resolve_contract_response_schema(
            spec,
            contracts_exact,
            contracts_patterns,
        )
        if matched_resp_schema is not None:
            case_item["endpoint_response_schema"] = matched_resp_schema
        execution_cases.append(case_item)

    settings = get_settings()
    started_iso = utc_now().isoformat()
    result_payload = active_exec(
        {
            "run_id": 0,
            "base_url": base_url,
            "global_vars": global_vars,
            "secret_keys": secret_keys,
            "sensitive_values": sensitive_values,
            "mask_request_headers": settings.mask_request_headers,
            "allow_private_network_urls": settings.allow_private_network_urls,
            "allowed_target_hosts": list(parse_csv_list(settings.allowed_target_hosts)),
            "max_response_bytes": settings.max_executor_response_bytes,
            "max_load_concurrency_limit": settings.max_load_concurrency_limit,
            "max_load_requests_limit": settings.max_load_requests_limit,
            "parallelism": parallelism,
            "persist_cookies": persist_cookies,
            "setup_failure_policy": setup_failure_policy,
            "verify_tls": verify_tls,
            "default_headers": default_headers,
            "service_urls": service_urls,
            "auth_config": auth_config,
            "auth_profiles": auth_profiles,
            "data_sources": data_sources,
            "pre_var_presets": pre_var_presets,
            "helper_hooks": helper_hooks,
            "cases": execution_cases,
        },
        timeout_seconds=timeout_seconds,
    )
    finished_iso = utc_now().isoformat()
    summary = {
        "run_id": 0,
        "suite_id": 0,
        "suite_name": suite_label,
        "env_id": None,
        "env_name": env_label,
        "status": "completed",
        "total": result_payload["total"],
        "passed": result_payload["passed"],
        "failed": result_payload["failed"],
        "skipped": result_payload.get("skipped", 0),
        "duration_ms": result_payload["duration_ms"],
        "started_at": started_iso,
        "finished_at": finished_iso,
    }
    _write_optional_outputs(
        summary=summary,
        case_results=result_payload["case_results"],
        junit_out=junit_out,
        html_out=html_out,
        json_out=json_out,
    )
    print(
        f"{run_label_prefix} ({suite_label}): total={summary['total']}, "
        f"passed={summary['passed']}, failed={summary['failed']}, "
        f"skipped={summary['skipped']}, duration_ms={summary['duration_ms']}"
    )
    return EXIT_SUCCESS if summary["failed"] == 0 else EXIT_TEST_FAILED


def _cmd_run_yaml(
    args: argparse.Namespace,
    *,
    run_yaml_dir_fn: Callable[..., int] | None = None,
) -> int:
    active_runner = run_yaml_dir_fn or _run_project_yaml_dir
    try:
        cli_vars = _parse_cli_vars(getattr(args, "var", None))
        project_dir = Path(args.project_dir).resolve()
        return active_runner(
            project_dir,
            suite_name=args.suite,
            env_name=args.env,
            base_url_override=args.base_url,
            cli_vars=cli_vars,
            timeout_seconds=getattr(args, "timeout", None),
            junit_out=args.junit_out,
            html_out=args.html_out,
            json_out=args.json_out,
            run_label_prefix="YAML Run",
        )
    except RunTimeoutError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TIMEOUT_OR_CANCELLED
    except (ValueError, LookupError, CaseYamlError, OSError, yaml.YAMLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TEST_FAILED


def _cmd_run_bundle(
    args: argparse.Namespace,
    *,
    run_yaml_dir_fn: Callable[..., int] | None = None,
) -> int:
    """将单文件 YAML Bundle（v1.0/v2.0）解包至临时目录并在零数据库模式下直接执行。"""
    active_runner = run_yaml_dir_fn or _run_project_yaml_dir
    try:
        cli_vars = _parse_cli_vars(getattr(args, "var", None))
        bundle_path = Path(args.bundle).resolve()
        if not bundle_path.is_file():
            raise LookupError(f"Bundle YAML file not found: {bundle_path}")
        bundle_doc = _load_yaml_mapping(bundle_path)
        raw_cases = bundle_doc.get("cases")
        if not isinstance(raw_cases, list) or not raw_cases:
            raise LookupError(f"Bundle YAML contains no test cases: {bundle_path}")

        with tempfile.TemporaryDirectory(prefix="apipilot_bundle_") as tmp_dir:
            work_dir = Path(tmp_dir)
            if isinstance(bundle_doc.get("contracts"), list):
                (work_dir / "contracts.yaml").write_text(
                    yaml.safe_dump(
                        {
                            "version": str(bundle_doc.get("version") or "2.0"),
                            "contracts": bundle_doc["contracts"],
                        },
                        allow_unicode=True,
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )
            if isinstance(bundle_doc.get("environments"), list):
                (work_dir / "environments.yaml").write_text(
                    yaml.safe_dump(
                        {"environments": bundle_doc["environments"]},
                        allow_unicode=True,
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )
            if isinstance(bundle_doc.get("suites"), list):
                (work_dir / "suites.yaml").write_text(
                    yaml.safe_dump(
                        {"suites": bundle_doc["suites"]},
                        allow_unicode=True,
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )
            raw_data_files = bundle_doc.get("data_files") or []
            if isinstance(raw_data_files, list) and raw_data_files:
                data_dir = (work_dir / "data").resolve()
                data_dir.mkdir(parents=True, exist_ok=True)
                for df_item in raw_data_files:
                    if not isinstance(df_item, dict):
                        continue
                    fname = _validate_bundle_data_filename(df_item.get("filename"))
                    rows = df_item.get("rows")
                    if not isinstance(rows, list):
                        raise ValueError(f"Invalid data_file entry in bundle: {fname!r}")
                    target = (data_dir / fname).resolve()
                    if not target.is_relative_to(data_dir) or target.parent != data_dir:
                        raise ValueError(
                            f"Bundle data_file escapes data directory: {fname!r}"
                        )
                    target.write_text(
                        yaml.safe_dump({"rows": rows}, allow_unicode=True, sort_keys=False),
                        encoding="utf-8",
                    )

            for idx, item in enumerate(raw_cases, start=1):
                if not isinstance(item, dict):
                    raise ValueError(f"Bundle cases[{idx - 1}] must be a mapping")
                (work_dir / f"case_{idx:04d}.yaml").write_text(
                    yaml.safe_dump(item, allow_unicode=True, sort_keys=False),
                    encoding="utf-8",
                )

            return active_runner(
                work_dir,
                suite_name=args.suite,
                env_name=args.env,
                base_url_override=args.base_url,
                cli_vars=cli_vars,
                timeout_seconds=getattr(args, "timeout", None),
                junit_out=args.junit_out,
                html_out=args.html_out,
                json_out=args.json_out,
                run_label_prefix="Bundle Run",
            )
    except RunTimeoutError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TIMEOUT_OR_CANCELLED
    except (ValueError, LookupError, CaseYamlError, OSError, yaml.YAMLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TEST_FAILED
