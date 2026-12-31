"""Headless CLI runner package (DB mode, zero-DB YAML/Bundle mode, remote trigger & ops).

原单文件 ``api_pilot.cli`` 按子命令领域拆分为 ``common`` / ``run_cmd`` / ``yaml_cmd`` /
``ops_cmd``，本包入口保留全部既有公开与测试符号重导出，并通过薄包装透传
``_execute_run_with_timeout`` 以保障 ``monkeypatch`` 100% 穿透兼容。
"""

from __future__ import annotations

import argparse
import json
import sys
import tarfile
from typing import Any

import httpx
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from api_pilot import __version__
from api_pilot.cli.common import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    EXIT_TIMEOUT_OR_CANCELLED,
    RunTimeoutError,
    _execute_run_with_timeout,
    _format_cli_error,
    _parse_cli_vars,
    _write_optional_outputs,
    _write_text_file,
)
from api_pilot.cli.context_cmd import _cmd_sync_context, register_context_subparser
from api_pilot.cli.helper_cmd import _cmd_init_helper, register_helper_subparser
from api_pilot.cli.mcp_cmd import _cmd_mcp, register_mcp_subparser
from api_pilot.cli.ops_cmd import (
    _cmd_backup,
    _cmd_eval_llm,
    _cmd_export_pytest,
    _cmd_import_legacy_cases,
    _cmd_migrate,
    _cmd_restore_backup,
    _cmd_rotate_key,
    _cmd_worker,
    _cmd_worker_health,
)
from api_pilot.cli.record_cmd import _cmd_record, register_record_subparser
from api_pilot.cli.run_cmd import (
    _cmd_run_db as _raw_cmd_run_db,
    _cmd_trigger_remote,
    _resolve_suite_and_env_db,
)
from api_pilot.cli.yaml_cmd import (
    _NON_CASE_YAML_FILES,
    _PATH_PARAM_RE,
    _TEMPLATE_VAR_RE,
    _cmd_run_bundle as _raw_cmd_run_bundle,
    _cmd_run_yaml as _raw_cmd_run_yaml,
    _load_contracts_index,
    _load_dataset_from_project_dir,
    _load_yaml_mapping,
    _resolve_contract_response_schema,
    _run_project_yaml_dir as _raw_run_project_yaml_dir,
)
from api_pilot.mcp_server.config import McpConfigError


def _cmd_run_db(args: argparse.Namespace) -> int:
    return _raw_cmd_run_db(args, execute_run_fn=_execute_run_with_timeout)


def _run_project_yaml_dir(*args: Any, **kwargs: Any) -> int:
    kwargs.setdefault("execute_run_fn", _execute_run_with_timeout)
    return _raw_run_project_yaml_dir(*args, **kwargs)


def _cmd_run_yaml(args: argparse.Namespace) -> int:
    return _raw_cmd_run_yaml(args, run_yaml_dir_fn=_run_project_yaml_dir)


def _cmd_run_bundle(args: argparse.Namespace) -> int:
    return _raw_cmd_run_bundle(args, run_yaml_dir_fn=_run_project_yaml_dir)


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser for api-pilot headless CLI."""
    parser = argparse.ArgumentParser(
        prog="api-pilot",
        description="ApiPilot headless test runner and CI/CD integration CLI",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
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

    backup_p = sub.add_parser(
        "backup",
        help="Create a zero-downtime online DB (SQLite/PostgreSQL) and cases/ .tar.gz backup",
    )
    backup_p.add_argument("--database-url", type=str, default=None)
    backup_p.add_argument("--backups-dir", type=str, default=None)
    backup_p.add_argument("--cases-dir", type=str, default=None)
    backup_p.add_argument("--keep-count", type=int, default=None)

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
    rotate_p.add_argument(
        "--old-key",
        type=str,
        default=None,
        help="Previous encryption key (prefer --stdin or APIPILOT_OLD_ENCRYPTION_KEY)",
    )
    rotate_p.add_argument(
        "--new-key",
        type=str,
        default=None,
        help="New encryption key (prefer --stdin or APIPILOT_NEW_ENCRYPTION_KEY)",
    )
    rotate_p.add_argument(
        "--stdin",
        action="store_true",
        help="Read old and new encryption keys from the first two lines of stdin",
    )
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
    wh_p.add_argument(
        "--heartbeat-only",
        action="store_true",
        help="Only check worker heartbeat file freshness (recommended for K8s livenessProbe)",
    )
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
        "--domain-context-mode",
        choices=["none", "persisted", "compare"],
        default="none",
        help="Evaluate persisted domain context injection (none | persisted | compare)",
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

    register_mcp_subparser(sub)
    register_record_subparser(sub)
    register_helper_subparser(sub)
    register_context_subparser(sub)

    return parser


def _dispatch_command(args: argparse.Namespace) -> int:
    """按子命令分发处理器，异常统一由 main 收敛为脱敏错误与退出码。"""
    if args.command == "run":
        return _cmd_run_db(args)
    if args.command == "run-yaml":
        return _cmd_run_yaml(args)
    if args.command == "run-bundle":
        return _cmd_run_bundle(args)
    if args.command == "trigger":
        return _cmd_trigger_remote(args)
    if args.command == "backup":
        return _cmd_backup(args)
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
    if args.command == "mcp":
        return _cmd_mcp(args)
    if args.command == "record":
        return _cmd_record(args)
    if args.command == "init-helper":
        return _cmd_init_helper(args)
    if args.command == "sync-context":
        return _cmd_sync_context(args)
    return EXIT_CONFIG_ERROR


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `api-pilot` CLI and `python -m api_pilot.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _dispatch_command(args)
    except KeyboardInterrupt:
        print("Error: interrupted by user", file=sys.stderr)
        return 130
    except (
        ValueError,
        json.JSONDecodeError,
        OSError,
        LookupError,
        SQLAlchemyError,
        tarfile.TarError,
        httpx.HTTPError,
        ValidationError,
        McpConfigError,
    ) as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except Exception as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


__all__ = [
    "EXIT_CONFIG_ERROR",
    "EXIT_SUCCESS",
    "EXIT_TEST_FAILED",
    "EXIT_TIMEOUT_OR_CANCELLED",
    "RunTimeoutError",
    "_NON_CASE_YAML_FILES",
    "_PATH_PARAM_RE",
    "_TEMPLATE_VAR_RE",
    "_cmd_backup",
    "_cmd_eval_llm",
    "_cmd_export_pytest",
    "_cmd_import_legacy_cases",
    "_cmd_init_helper",
    "_cmd_mcp",
    "_cmd_migrate",
    "_cmd_record",
    "_cmd_restore_backup",
    "_cmd_rotate_key",
    "_cmd_run_bundle",
    "_cmd_run_db",
    "_cmd_run_yaml",
    "_cmd_sync_context",
    "_cmd_trigger_remote",
    "_cmd_worker",
    "_cmd_worker_health",
    "_execute_run_with_timeout",
    "_load_contracts_index",
    "_load_dataset_from_project_dir",
    "_load_yaml_mapping",
    "_parse_cli_vars",
    "_resolve_contract_response_schema",
    "_resolve_suite_and_env_db",
    "_run_project_yaml_dir",
    "_write_optional_outputs",
    "_write_text_file",
    "build_parser",
    "main",
]
