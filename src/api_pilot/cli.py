"""Headless CLI runner for CI/CD pipelines (DB mode, zero-DB YAML/Bundle mode, remote trigger)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.migrations import MIGRATIONS, get_migration_status
from api_pilot.core.observability import configure_logging
from api_pilot.core.security import parse_csv_list, safe_load_yaml_bounded
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import ApiEndpoint, CaseResult, Environment, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import dump_extract_rule, dump_request_spec
from api_pilot.services.ai_diagnoser import diagnose_run_failed_cases
from api_pilot.services.case_storage import (
    CaseYamlError,
    _parse_dataset_rows,
    import_legacy_cases_directory,
    load_case_execution_payload,
    load_case_spec_from_yaml,
)
from api_pilot.services.llm_eval_service import (
    render_eval_markdown_report,
    run_llm_golden_evaluation,
)
from api_pilot.services.maintenance_service import (
    _resolve_sqlite_db_path,
    create_online_backup,
    restore_from_backup,
    rotate_encrypted_secrets,
)
from api_pilot.services.report_exporter import (
    build_report_payload_from_run,
    export_run_html_report,
    export_run_junit_xml,
)
from api_pilot.services.runner_service import expand_suite_execution_cases
from api_pilot.services.worker_service import resolve_worker_health_file, run_worker_loop

# 统一退出码规范：0 全通过 | 1 用例失败/异常 | 2 参数/配置/文件错误 | 3 超时/中止
EXIT_SUCCESS = 0
EXIT_TEST_FAILED = 1
EXIT_CONFIG_ERROR = 2
EXIT_TIMEOUT_OR_CANCELLED = 3

_NON_CASE_YAML_FILES = frozenset({"environments.yaml", "suites.yaml", "contracts.yaml"})
_TEMPLATE_VAR_RE = re.compile(r"\{\{[^{}]+\}\}")
_PATH_PARAM_RE = re.compile(r"\{[^{}]+\}")


class RunTimeoutError(TimeoutError):
    """CLI 本地执行超过 --timeout 时限。"""


def _parse_cli_vars(raw_vars: list[str] | None) -> dict[str, Any]:
    """解析重复的 --var key=value 参数，非法格式抛出 ValueError（退出码 2）。"""
    overrides: dict[str, Any] = {}
    if not raw_vars:
        return overrides
    for entry in raw_vars:
        if "=" not in entry:
            raise ValueError(f"Invalid --var entry {entry!r}; expected 'key=value'")
        key, val = entry.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            raise ValueError(f"Invalid --var entry {entry!r}; variable name cannot be empty")
        overrides[clean_key] = val
    return overrides


def _execute_run_with_timeout(
    payload: dict[str, Any],
    *,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """执行测试套件；当指定 --timeout 时在隔离子进程中运行并强杀超时任务。"""
    if timeout_seconds is None:
        return execute_run(payload)
    if timeout_seconds <= 0:
        raise ValueError("--timeout must be greater than 0")

    with tempfile.TemporaryDirectory(prefix="apipilot_cli_run_") as tmp_dir:
        out_path = Path(tmp_dir) / "output.json"
        stdin_payload = json.dumps(payload, ensure_ascii=False)
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "api_pilot.engine.test_executor",
                    "-",
                    str(out_path),
                ],
                input=stdin_payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RunTimeoutError(
                f"Execution timed out after {timeout_seconds}s"
            ) from exc

        if proc.returncode != 0 or not out_path.is_file():
            err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
            raise RuntimeError(
                f"Executor subprocess failed (code={proc.returncode}): {err_tail}"
            )
        loaded = json.loads(out_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise RuntimeError("Executor subprocess produced invalid result JSON")
        return loaded


def _write_optional_outputs(
    *,
    summary: dict[str, Any],
    case_results: list[dict[str, Any]],
    junit_out: str | None,
    html_out: str | None,
    json_out: str | None,
) -> None:
    if junit_out:
        junit_path = Path(junit_out)
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        junit_path.write_text(export_run_junit_xml(summary, case_results), encoding="utf-8")
    if html_out:
        html_path = Path(html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(export_run_html_report(summary, case_results), encoding="utf-8")
    if json_out:
        json_path = Path(json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(
                {**summary, "case_results": case_results},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )


def _resolve_suite_and_env_db(
    db: Session,
    args: argparse.Namespace,
) -> tuple[TestSuite, Environment]:
    suite: TestSuite | None = None
    if args.suite_id is not None:
        suite = db.get(TestSuite, args.suite_id)
    elif args.project_id is not None and args.suite_name:
        suite = db.scalars(
            select(TestSuite).where(
                TestSuite.project_id == args.project_id,
                TestSuite.name == args.suite_name,
            )
        ).first()
    else:
        raise ValueError("Specify --suite-id or (--project-id and --suite-name)")

    if suite is None:
        raise LookupError("Target test suite not found")

    env: Environment | None = None
    if args.env_id is not None:
        env = db.get(Environment, args.env_id)
    elif args.env_name:
        env = db.scalars(
            select(Environment).where(
                Environment.project_id == suite.project_id,
                Environment.name == args.env_name,
            )
        ).first()
    else:
        raise ValueError("Specify --env-id or --env-name")

    if env is None or env.project_id != suite.project_id:
        raise LookupError(f"Target environment not found in project {suite.project_id}")

    return suite, env


def _cmd_run_db(args: argparse.Namespace) -> int:
    get_settings.cache_clear()
    settings: Settings = get_settings()
    db_url = args.database_url or os.environ.get("DATABASE_URL") or settings.database_url
    cases_dir = Path(args.cases_dir or os.environ.get("CASES_DIR") or settings.cases_dir)

    try:
        cli_vars = _parse_cli_vars(getattr(args, "var", None))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    engine = create_db_engine(db_url)
    init_db(engine)
    session_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    try:
        with session_factory() as db:
            suite, env = _resolve_suite_and_env_db(db, args)
            ordered_cases, phase_overrides = expand_suite_execution_cases(db, suite)
            if not ordered_cases:
                print("Error: suite contains no test cases", file=sys.stderr)
                return EXIT_CONFIG_ERROR

            ep_ids = {tc.endpoint_id for tc in ordered_cases if tc.endpoint_id is not None}
            schemas_by_ep: dict[int, dict[str, Any]] = {}
            if ep_ids:
                eps = list(db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(ep_ids))).all())
                schemas_by_ep = {
                    ep.id: dict(ep.response_schema or {}) for ep in eps if ep.response_schema
                }

            include_draft = bool(getattr(args, "include_draft", False))
            execution_cases = []
            for tc in ordered_cases:
                item = load_case_execution_payload(
                    tc,
                    db=db,
                    cases_dir=cases_dir,
                    endpoint_response_schema=(
                        schemas_by_ep.get(tc.endpoint_id) if tc.endpoint_id is not None else None
                    ),
                )
                if tc.id in phase_overrides:
                    item["phase"] = phase_overrides[tc.id]
                r_status = getattr(tc, "review_status", "approved") or "approved"
                if r_status == "rejected":
                    item["pre_skip_reason"] = "Skipped: case review_status is 'rejected'"
                elif not include_draft and r_status != "approved":
                    item["pre_skip_reason"] = (
                        f"Skipped: case review_status is '{r_status}' (requires approval)"
                    )
                execution_cases.append(item)

            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="running",
                total=sum(max(1, len(item.get("dataset_rows") or [])) for item in execution_cases),
                passed=0,
                failed=0,
                skipped=0,
                duration_ms=0,
                started_at=utc_now(),
            )
            db.add(run)
            db.commit()
            db.refresh(run)

            effective_base_url = (args.base_url or env.base_url).strip()
            decrypted_secrets = env.decrypted_secret_vars
            secret_keys = sorted(decrypted_secrets.keys())
            merged_global_vars = {**dict(env.effective_global_vars or {}), **cli_vars}
            persist_cookies = bool(getattr(suite, "persist_cookies", False))
            parallelism = (
                1
                if persist_cookies
                else max(1, min(20, int(getattr(suite, "parallelism", 1) or 1)))
            )
            auth_cfg = getattr(env, "auth_config", None)
            auth_profiles = getattr(env, "auth_profiles", None)
            data_sources = getattr(env, "data_sources", None)
            try:
                result_payload = _execute_run_with_timeout(
                    {
                        "run_id": run.id,
                        "base_url": effective_base_url,
                        "global_vars": merged_global_vars,
                        "secret_keys": secret_keys,
                        "sensitive_values": [v for v in decrypted_secrets.values() if v],
                        "mask_request_headers": settings.mask_request_headers,
                        "allow_private_network_urls": settings.allow_private_network_urls,
                        "allowed_target_hosts": list(
                            parse_csv_list(settings.allowed_target_hosts)
                        ),
                        "max_response_bytes": settings.max_executor_response_bytes,
                        "parallelism": parallelism,
                        "persist_cookies": persist_cookies,
                        "verify_tls": bool(getattr(env, "verify_tls", True)),
                        "default_headers": dict(getattr(env, "default_headers", None) or {}),
                        "service_urls": dict(getattr(env, "service_urls", None) or {}),
                        "auth_config": dict(auth_cfg) if isinstance(auth_cfg, dict) else None,
                        "auth_profiles": (
                            dict(auth_profiles) if isinstance(auth_profiles, dict) else {}
                        ),
                        "data_sources": (
                            dict(data_sources) if isinstance(data_sources, dict) else {}
                        ),
                        "cases": execution_cases,
                    },
                    timeout_seconds=getattr(args, "timeout", None),
                )
            except RunTimeoutError as exc:
                run.status = "timed_out"
                run.finished_at = utc_now()
                db.commit()
                print(f"Error: {exc}", file=sys.stderr)
                return EXIT_TIMEOUT_OR_CANCELLED

            for item in result_payload["case_results"]:
                db.add(
                    CaseResult(
                        run_id=run.id,
                        case_id=item.get("case_id"),
                        case_name=str(item.get("case_name", "")),
                        status=str(item.get("status", "error")),
                        duration_ms=int(item.get("duration_ms", 0)),
                        actual_request=dict(item.get("actual_request") or {}),
                        actual_response=dict(item.get("actual_response") or {}),
                        assertion_results=list(item.get("assertion_results") or []),
                        coverage_points=list(item.get("coverage_points") or []),
                        attempts=int(item.get("attempts", 1)),
                        dataset_row_index=item.get("dataset_row_index"),
                        error_msg=item.get("error_msg"),
                    )
                )

            run.status = "completed"
            run.total = int(result_payload["total"])
            run.passed = int(result_payload["passed"])
            run.failed = int(result_payload["failed"])
            run.skipped = int(result_payload.get("skipped", 0))
            run.duration_ms = int(result_payload["duration_ms"])
            run.finished_at = utc_now()
            db.commit()
            db.refresh(run)

            if args.diagnose_failed and run.failed > 0:
                asyncio.run(
                    diagnose_run_failed_cases(
                        db,
                        run.id,
                        llm_config_id=args.llm_config_id,
                    )
                )
                db.refresh(run)

            summary, report_cases = build_report_payload_from_run(
                run,
                suite_name=suite.name,
                env_name=env.name,
            )
            _write_optional_outputs(
                summary=summary,
                case_results=report_cases,
                junit_out=args.junit_out,
                html_out=args.html_out,
                json_out=args.json_out,
            )
            print(
                f"Run #{run.id} ({suite.name}): total={run.total}, "
                f"passed={run.passed}, failed={run.failed}, skipped={run.skipped}, "
                f"duration_ms={run.duration_ms}"
            )
            return EXIT_SUCCESS if run.failed == 0 else EXIT_TEST_FAILED
    except (ValueError, LookupError, CaseYamlError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_TEST_FAILED
    finally:
        engine.dispose()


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
    if not raw or "\\" in raw or ":" in raw or raw.startswith("/"):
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
) -> int:
    """核心零数据库目录执行引擎，供 run-yaml 与 run-bundle 共用。"""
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
        if isinstance(matched_env.get("secret_vars"), dict):
            for sk, sv in matched_env["secret_vars"].items():
                sk_s = str(sk).strip()
                sv_s = "" if sv is None else str(sv)
                if sk_s and sv_s not in {"", "***", "****"}:
                    global_vars[sk_s] = sv_s
                    secret_keys.append(sk_s)
                    sensitive_values.append(sv_s)

    global_vars.update(cli_vars)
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
    result_payload = _execute_run_with_timeout(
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
            "parallelism": parallelism,
            "persist_cookies": persist_cookies,
            "verify_tls": verify_tls,
            "default_headers": default_headers,
            "service_urls": service_urls,
            "auth_config": auth_config,
            "auth_profiles": auth_profiles,
            "data_sources": data_sources,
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


def _cmd_run_yaml(args: argparse.Namespace) -> int:
    try:
        cli_vars = _parse_cli_vars(getattr(args, "var", None))
        project_dir = Path(args.project_dir).resolve()
        return _run_project_yaml_dir(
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


def _cmd_run_bundle(args: argparse.Namespace) -> int:
    """将单文件 YAML Bundle（v1.0/v2.0）解包至临时目录并在零数据库模式下直接执行。"""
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
                data_dir = work_dir / "data"
                data_dir.mkdir(parents=True, exist_ok=True)
                for df_item in raw_data_files:
                    if not isinstance(df_item, dict):
                        continue
                    fname = str(df_item.get("filename") or "").strip()
                    rows = df_item.get("rows")
                    if (
                        not fname
                        or "/" in fname
                        or "\\" in fname
                        or ".." in fname
                        or not isinstance(rows, list)
                    ):
                        raise ValueError(f"Invalid data_file entry in bundle: {fname!r}")
                    (data_dir / fname).write_text(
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

            return _run_project_yaml_dir(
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


def _cmd_trigger_remote(args: argparse.Namespace) -> int:
    server = args.server.rstrip("/")
    headers: dict[str, str] = {}
    api_token = getattr(args, "api_token", None) or os.environ.get("APIPILOT_API_TOKEN")
    if api_token:
        headers["Authorization"] = f"Bearer {api_token.strip()}"
    if args.token:
        if args.token.strip().startswith("ap_live_") and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {args.token.strip()}"
        else:
            headers["X-Webhook-Token"] = args.token

    payload: dict[str, Any] = {
        "wait": False,
        "trigger_source": args.trigger_source,
    }
    if args.suite_id is not None:
        payload["suite_id"] = args.suite_id
    if args.env_id is not None:
        payload["env_id"] = args.env_id
    if args.project_id is not None:
        payload["project_id"] = args.project_id
    if args.suite_name:
        payload["suite_name"] = args.suite_name
    if args.env_name:
        payload["env_name"] = args.env_name

    try:
        with httpx.Client(timeout=30.0) as client:
            trig = client.post(f"{server}/api/v1/webhooks/trigger", json=payload, headers=headers)
            if trig.status_code >= 400:
                print(f"Trigger failed ({trig.status_code}): {trig.text}", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            run_id = int(trig.json()["run_id"])

            deadline = time.monotonic() + float(args.timeout)
            detail: dict[str, Any] = {}
            while time.monotonic() < deadline:
                resp = client.get(f"{server}/api/v1/runs/{run_id}", headers=headers)
                if resp.status_code >= 400:
                    print(f"Poll failed ({resp.status_code}): {resp.text}", file=sys.stderr)
                    return EXIT_CONFIG_ERROR
                detail = resp.json()
                if detail["status"] in {
                    "completed",
                    "failed",
                    "cancelled",
                    "timed_out",
                    "interrupted",
                }:
                    break
                time.sleep(0.5)
            else:
                print(f"Error: Run #{run_id} timed out after {args.timeout}s", file=sys.stderr)
                return EXIT_TIMEOUT_OR_CANCELLED

            if args.junit_out:
                j_resp = client.get(f"{server}/api/v1/runs/{run_id}/report/junit", headers=headers)
                j_resp.raise_for_status()
                Path(args.junit_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.junit_out).write_text(j_resp.text, encoding="utf-8")
            if args.html_out:
                h_resp = client.get(f"{server}/api/v1/runs/{run_id}/report/html", headers=headers)
                h_resp.raise_for_status()
                Path(args.html_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.html_out).write_text(h_resp.text, encoding="utf-8")
            if args.json_out:
                Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.json_out).write_text(
                    json.dumps(detail, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

            print(
                f"Remote Run #{run_id}: status={detail['status']}, "
                f"passed={detail['passed']}/{detail['total']}, failed={detail['failed']}"
            )
            if detail["status"] in {"cancelled", "timed_out", "interrupted"}:
                return EXIT_TIMEOUT_OR_CANCELLED
            return (
                EXIT_SUCCESS
                if detail["status"] == "completed" and detail["failed"] == 0
                else EXIT_TEST_FAILED
            )
    except httpx.HTTPError as exc:
        print(f"HTTP error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


def _cmd_restore_backup(args: argparse.Namespace) -> int:
    settings = get_settings()
    archive_path = Path(args.archive)
    db_url = args.database_url or settings.database_url
    cases_dir = Path(args.cases_dir) if args.cases_dir else Path(settings.cases_dir)
    try:
        report = restore_from_backup(
            archive_path,
            database_url=db_url,
            cases_dir=cases_dir,
            dry_run=bool(args.dry_run),
            settings=settings,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


def _cmd_rotate_key(args: argparse.Namespace) -> int:
    settings = get_settings()
    db_url = args.database_url or settings.database_url
    engine = create_db_engine(db_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        with factory() as db:
            summary = rotate_encrypted_secrets(
                db,
                old_key=str(args.old_key),
                new_key=str(args.new_key),
            )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        engine.dispose()
    print(json.dumps({"rotated": True, **summary}, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


def _cmd_import_legacy_cases(args: argparse.Namespace) -> int:
    settings = get_settings()
    db_url = args.database_url or settings.database_url
    cases_dir = Path(args.cases_dir or settings.cases_dir).resolve()
    engine = create_db_engine(db_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        with factory() as db:
            summary = import_legacy_cases_directory(
                db,
                cases_dir=cases_dir,
                project_id=args.project_id,
            )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        engine.dispose()
    print(json.dumps({"imported": True, **summary}, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


def _cmd_worker(args: argparse.Namespace) -> int:
    import signal

    base_settings = get_settings()
    update_fields: dict[str, Any] = {}
    if args.database_url:
        update_fields["database_url"] = str(args.database_url)
    if args.redis_url:
        update_fields["redis_url"] = str(args.redis_url)
    if args.enable_scheduler:
        update_fields["enable_scheduler"] = True
    active_settings = (
        base_settings.model_copy(update=update_fields) if update_fields else base_settings
    )
    configure_logging(app_env=active_settings.app_env)

    engine = create_db_engine(active_settings.database_url)
    if active_settings.auto_migrate_on_startup:
        init_db(engine)
    else:
        import api_pilot.models  # noqa: F401
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    async def _run() -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                signal.signal(sig, lambda *_a: loop.call_soon_threadsafe(stop_event.set))
        await run_worker_loop(
            factory,
            concurrency=int(args.concurrency),
            ai_concurrency=args.ai_concurrency,
            poll_interval=float(args.poll_interval),
            settings=active_settings,
            stop_event=stop_event,
        )

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    finally:
        engine.dispose()
    return EXIT_SUCCESS


def _cmd_worker_health(args: argparse.Namespace) -> int:
    from sqlalchemy import text

    from api_pilot.core.redis_coord import get_coordinator

    base_settings = get_settings()
    update_fields: dict[str, Any] = {}
    if getattr(args, "database_url", None):
        update_fields["database_url"] = str(args.database_url)
    if getattr(args, "redis_url", None):
        update_fields["redis_url"] = str(args.redis_url)
    if getattr(args, "health_file", None):
        update_fields["worker_health_file"] = str(args.health_file)
    active_settings = (
        base_settings.model_copy(update=update_fields) if update_fields else base_settings
    )
    max_age = max(1.0, float(args.max_age_seconds))
    checks: dict[str, Any] = {}
    healthy = True

    if not args.skip_heartbeat_file:
        health_path = resolve_worker_health_file(active_settings)
        if not health_path.is_file():
            checks["heartbeat_file"] = {
                "ok": False,
                "path": str(health_path),
                "error": "heartbeat_file_missing",
            }
            healthy = False
        else:
            try:
                raw = json.loads(health_path.read_text(encoding="utf-8"))
                updated_at = float(raw.get("updated_at", 0.0))
                age_s = max(0.0, time.time() - updated_at)
                fresh = age_s <= max_age
                checks["heartbeat_file"] = {
                    "ok": fresh,
                    "path": str(health_path),
                    "age_seconds": round(age_s, 3),
                    "worker_id": raw.get("worker_id"),
                }
                if not fresh:
                    healthy = False
            except Exception as exc:
                checks["heartbeat_file"] = {
                    "ok": False,
                    "path": str(health_path),
                    "error": f"invalid_heartbeat_file: {exc}",
                }
                healthy = False

    engine = create_db_engine(active_settings.database_url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = {"ok": True}
    except Exception as exc:
        checks["database"] = {"ok": False, "error": str(exc)}
        healthy = False
    finally:
        engine.dispose()

    if active_settings.redis_url.strip():
        try:
            ping_ok, latency_ms = get_coordinator(active_settings).ping()
            checks["redis"] = {"ok": bool(ping_ok), "latency_ms": latency_ms}
            if not ping_ok:
                healthy = False
        except Exception as exc:
            checks["redis"] = {"ok": False, "error": str(exc)}
            healthy = False

    print(json.dumps({"healthy": healthy, "checks": checks}, ensure_ascii=False))
    return EXIT_SUCCESS if healthy else EXIT_TEST_FAILED


def _cmd_migrate(args: argparse.Namespace) -> int:
    """检查或执行数据库版本化迁移（默认迁移前自动备份已有数据库）。"""
    settings = get_settings()
    db_url = (args.database_url or settings.database_url).strip()
    engine = create_db_engine(db_url)
    try:
        if args.status:
            status = get_migration_status(engine)
            applied_set = {item["version"] for item in status["applied"]}
            pending = [spec.version for spec in MIGRATIONS if spec.version not in applied_set]
            payload = {**status, "pending_versions": pending}
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return EXIT_SUCCESS

        backup_filename: str | None = None
        if not args.no_backup:
            should_backup = True
            if db_url.lower().startswith("sqlite"):
                try:
                    db_path = _resolve_sqlite_db_path(db_url)
                    should_backup = db_path.is_file()
                except Exception:
                    should_backup = False
            if should_backup:
                backup_record = create_online_backup(
                    database_url=db_url,
                    settings=settings,
                )
                backup_filename = backup_record.filename

        before_status = get_migration_status(engine)
        before_set = {item["version"] for item in before_status["applied"]}
        init_db(engine)
        after_status = get_migration_status(engine)
        newly_applied = [
            item["version"]
            for item in after_status["applied"]
            if item["version"] not in before_set
        ]
        result_payload = {
            "migrated": True,
            "backup_filename": backup_filename,
            "newly_applied": newly_applied,
            **after_status,
        }
        print(json.dumps(result_payload, ensure_ascii=False, indent=2))
        return EXIT_SUCCESS
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        engine.dispose()


def _cmd_eval_llm(args: argparse.Namespace) -> int:
    settings = get_settings()
    report = asyncio.run(
        run_llm_golden_evaluation(
            llm_mode=args.llm_mode,
            llm_config_id=args.llm_config_id,
            llm_timeout_seconds=args.timeout,
            scenario=args.scenario,
            settings=settings,
        )
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    if args.report_md:
        md_path = Path(args.report_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_eval_markdown_report(report), encoding="utf-8")
    print(rendered)
    min_score = float(args.min_score)
    if float(report["overall_score"]) < min_score:
        return EXIT_TEST_FAILED
    return EXIT_SUCCESS


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser for api-pilot headless CLI."""
    parser = argparse.ArgumentParser(
        prog="api-pilot",
        description="ApiPilot headless test runner and CI/CD integration CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run a DB test suite headlessly and export reports")
    run_p.add_argument("--suite-id", type=int, default=None)
    run_p.add_argument("--env-id", type=int, default=None)
    run_p.add_argument("--project-id", type=int, default=None)
    run_p.add_argument("--suite-name", type=str, default=None)
    run_p.add_argument("--env-name", type=str, default=None)
    run_p.add_argument("--base-url", type=str, default=None)
    run_p.add_argument("--database-url", type=str, default=None)
    run_p.add_argument("--cases-dir", type=str, default=None)
    run_p.add_argument("--var", action="append", default=[], help="Override global var (k=v)")
    run_p.add_argument("--timeout", type=float, default=None, help="Max execution timeout (s)")
    run_p.add_argument("--junit-out", type=str, default=None)
    run_p.add_argument("--html-out", type=str, default=None)
    run_p.add_argument("--json-out", type=str, default=None)
    run_p.add_argument("--diagnose-failed", action="store_true")
    run_p.add_argument("--llm-config-id", type=int, default=None)
    run_p.add_argument("--include-draft", action="store_true")

    yaml_p = sub.add_parser(
        "run-yaml",
        help="Run a project YAML directory directly without a database (GitOps CI mode)",
    )
    yaml_p.add_argument("--project-dir", required=True, type=str)
    yaml_p.add_argument("--suite", type=str, default=None)
    yaml_p.add_argument("--env", type=str, default=None)
    yaml_p.add_argument("--base-url", type=str, default=None)
    yaml_p.add_argument("--var", action="append", default=[], help="Override global var (k=v)")
    yaml_p.add_argument("--timeout", type=float, default=None, help="Max execution timeout (s)")
    yaml_p.add_argument("--junit-out", type=str, default=None)
    yaml_p.add_argument("--html-out", type=str, default=None)
    yaml_p.add_argument("--json-out", type=str, default=None)

    bundle_p = sub.add_parser(
        "run-bundle",
        help="Run a self-contained YAML Bundle (v1.0/v2.0) directly without a database",
    )
    bundle_p.add_argument("--bundle", required=True, type=str)
    bundle_p.add_argument("--suite", type=str, default=None)
    bundle_p.add_argument("--env", type=str, default=None)
    bundle_p.add_argument("--base-url", type=str, default=None)
    bundle_p.add_argument("--var", action="append", default=[], help="Override global var (k=v)")
    bundle_p.add_argument("--timeout", type=float, default=None, help="Max execution timeout (s)")
    bundle_p.add_argument("--junit-out", type=str, default=None)
    bundle_p.add_argument("--html-out", type=str, default=None)
    bundle_p.add_argument("--json-out", type=str, default=None)

    trig_p = sub.add_parser(
        "trigger",
        help="Trigger a remote ApiPilot server run via webhook, wait, and download reports",
    )
    trig_p.add_argument("--server", required=True, type=str)
    trig_p.add_argument("--suite-id", type=int, default=None)
    trig_p.add_argument("--env-id", type=int, default=None)
    trig_p.add_argument("--project-id", type=int, default=None)
    trig_p.add_argument("--suite-name", type=str, default=None)
    trig_p.add_argument("--env-name", type=str, default=None)
    trig_p.add_argument("--token", type=str, default=None)
    trig_p.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="Bearer CI API token (or APIPILOT_API_TOKEN env)",
    )
    trig_p.add_argument("--trigger-source", type=str, default="cli")
    trig_p.add_argument("--timeout", type=float, default=120.0)
    trig_p.add_argument("--junit-out", type=str, default=None)
    trig_p.add_argument("--html-out", type=str, default=None)
    trig_p.add_argument("--json-out", type=str, default=None)

    restore_p = sub.add_parser(
        "restore-backup",
        help="Verify and restore SQLite DB and cases/ from a hot-backup .tar.gz archive",
    )
    restore_p.add_argument("archive", type=str, help="Path to backup .tar.gz archive")
    restore_p.add_argument("--dry-run", action="store_true", help="Verify only without writing")
    restore_p.add_argument("--database-url", type=str, default=None)
    restore_p.add_argument("--cases-dir", type=str, default=None)

    rotate_p = sub.add_parser(
        "rotate-key",
        help="Re-encrypt all DB secrets (llm_configs & environments) to a new key",
    )
    rotate_p.add_argument("--old-key", required=True, type=str)
    rotate_p.add_argument("--new-key", required=True, type=str)
    rotate_p.add_argument("--database-url", type=str, default=None)

    imp_legacy_p = sub.add_parser(
        "import-legacy-cases",
        help="Import legacy disk cases/ and data/ YAML files into DB single source of truth",
    )
    imp_legacy_p.add_argument("--cases-dir", type=str, default=None)
    imp_legacy_p.add_argument("--project-id", type=int, default=None)
    imp_legacy_p.add_argument("--database-url", type=str, default=None)

    worker_p = sub.add_parser(
        "worker",
        help="Start a distributed ApiPilot execution & scheduler worker process",
    )
    worker_p.add_argument("--concurrency", type=int, default=4)
    worker_p.add_argument("--ai-concurrency", type=int, default=None)
    worker_p.add_argument("--poll-interval", type=float, default=0.5)
    worker_p.add_argument("--database-url", type=str, default=None)
    worker_p.add_argument("--redis-url", type=str, default=None)
    worker_p.add_argument("--enable-scheduler", action="store_true")

    wh_p = sub.add_parser(
        "worker-health",
        help="Probe worker heartbeat freshness, database connectivity, and Redis health",
    )
    wh_p.add_argument("--max-age-seconds", type=float, default=60.0)
    wh_p.add_argument("--skip-heartbeat-file", action="store_true")
    wh_p.add_argument("--health-file", type=str, default=None)
    wh_p.add_argument("--database-url", type=str, default=None)
    wh_p.add_argument("--redis-url", type=str, default=None)

    eval_p = sub.add_parser(
        "eval-llm",
        help="Run golden benchmark evaluation for AI case generation and diagnosis quality",
    )
    eval_p.add_argument("--llm-mode", choices=["mock", "openai_compatible"], default=None)
    eval_p.add_argument("--llm-config-id", type=int, default=None)
    eval_p.add_argument(
        "--scenario",
        choices=["ecommerce", "ticketing", "rbac", "all"],
        default="ecommerce",
        help="Golden evaluation scenario suite to run (default: ecommerce)",
    )
    eval_p.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Override LLM request timeout in seconds (e.g. 180 for reasoning models)",
    )
    eval_p.add_argument("--min-score", type=float, default=0.8)
    eval_p.add_argument("--report-out", type=str, default=None)
    eval_p.add_argument(
        "--report-md",
        type=str,
        default=None,
        help="Export Chinese Markdown differential evaluation report to this path",
    )

    mig_p = sub.add_parser(
        "migrate",
        help="Inspect migration status or upgrade database schema (with automatic online backup)",
    )
    mig_p.add_argument("--status", action="store_true", help="Show current and pending migrations")
    mig_p.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip automatic pre-migration online backup",
    )
    mig_p.add_argument("--database-url", type=str, default=None)

    exp_p = sub.add_parser(
        "export-pytest",
        help="Export a test suite as a standalone pytest + httpx ZIP bundle",
    )
    exp_p.add_argument("--suite-id", required=True, type=int)
    exp_p.add_argument("--env-id", type=int, default=None)
    exp_p.add_argument("--out", required=True, type=str, help="Output .zip file path")
    exp_p.add_argument("--database-url", type=str, default=None)

    return parser


def _cmd_export_pytest(args: argparse.Namespace) -> int:
    """将指定测试套件导出为脱离平台可独立运行的 pytest + httpx ZIP 包。"""
    from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip

    settings = get_settings()
    db_url = args.database_url or settings.database_url
    engine = create_db_engine(db_url)
    session_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    try:
        with session_factory() as db:
            suite = db.get(TestSuite, args.suite_id)
            if suite is None:
                print(f"Error: Suite {args.suite_id} not found", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            env_obj: Environment | None = None
            if args.env_id is not None:
                env_obj = db.get(Environment, args.env_id)
                if env_obj is None or env_obj.project_id != suite.project_id:
                    print(
                        f"Error: Environment {args.env_id} not found in project {suite.project_id}",
                        file=sys.stderr,
                    )
                    return EXIT_CONFIG_ERROR
            zip_bytes, _name = export_suite_as_pytest_zip(db, suite, env=env_obj)
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(zip_bytes)
            print(f"Exported pytest bundle to {out_path} ({len(zip_bytes)} bytes)")
            return EXIT_SUCCESS
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `api-pilot` CLI and `python -m api_pilot.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run_db(args)
    if args.command == "run-yaml":
        return _cmd_run_yaml(args)
    if args.command == "run-bundle":
        return _cmd_run_bundle(args)
    if args.command == "trigger":
        return _cmd_trigger_remote(args)
    if args.command == "restore-backup":
        return _cmd_restore_backup(args)
    if args.command == "rotate-key":
        return _cmd_rotate_key(args)
    if args.command == "import-legacy-cases":
        return _cmd_import_legacy_cases(args)
    if args.command == "worker":
        return _cmd_worker(args)
    if args.command == "worker-health":
        return _cmd_worker_health(args)
    if args.command == "eval-llm":
        return _cmd_eval_llm(args)
    if args.command == "migrate":
        return _cmd_migrate(args)
    if args.command == "export-pytest":
        return _cmd_export_pytest(args)
    return EXIT_CONFIG_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
