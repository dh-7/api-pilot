"""Headless CLI runner for CI/CD pipelines (DB mode, zero-DB YAML mode, and remote trigger)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import ApiEndpoint, CaseResult, Environment, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import dump_request_spec
from api_pilot.services.ai_diagnoser import diagnose_run_failed_cases
from api_pilot.services.case_storage import (
    CaseYamlError,
    _parse_dataset_rows,
    load_case_execution_payload,
    load_case_spec_from_yaml,
)
from api_pilot.services.report_exporter import (
    build_report_payload_from_run,
    export_run_html_report,
    export_run_junit_xml,
)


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
            if not suite.case_ids:
                print("Error: suite contains no test cases", file=sys.stderr)
                return 2

            rows = list(
                db.scalars(
                    select(TestCase).where(
                        TestCase.project_id == suite.project_id,
                        TestCase.id.in_(set(suite.case_ids)),
                    )
                ).all()
            )
            cases_by_id = {tc.id: tc for tc in rows}
            ordered_cases = [cases_by_id[cid] for cid in suite.case_ids if cid in cases_by_id]
            if len(ordered_cases) != len(suite.case_ids):
                print("Error: suite references missing test case IDs", file=sys.stderr)
                return 2

            ep_ids = {tc.endpoint_id for tc in ordered_cases if tc.endpoint_id is not None}
            schemas_by_ep: dict[int, dict[str, Any]] = {}
            if ep_ids:
                eps = list(db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(ep_ids))).all())
                schemas_by_ep = {
                    ep.id: dict(ep.response_schema or {}) for ep in eps if ep.response_schema
                }

            execution_cases = [
                load_case_execution_payload(
                    tc,
                    cases_dir=cases_dir,
                    endpoint_response_schema=(
                        schemas_by_ep.get(tc.endpoint_id) if tc.endpoint_id is not None else None
                    ),
                )
                for tc in ordered_cases
            ]

            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="running",
                total=sum(max(1, len(item.get("dataset_rows") or [])) for item in execution_cases),
                passed=0,
                failed=0,
                duration_ms=0,
                started_at=utc_now(),
            )
            db.add(run)
            db.commit()
            db.refresh(run)

            effective_base_url = (args.base_url or env.base_url).strip()
            result_payload = execute_run(
                {
                    "run_id": run.id,
                    "base_url": effective_base_url,
                    "global_vars": env.global_vars,
                    "cases": execution_cases,
                }
            )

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
                        error_msg=item.get("error_msg"),
                    )
                )

            run.status = "completed"
            run.total = int(result_payload["total"])
            run.passed = int(result_payload["passed"])
            run.failed = int(result_payload["failed"])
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
                f"passed={run.passed}, failed={run.failed}, duration_ms={run.duration_ms}"
            )
            return 0 if run.failed == 0 else 1
    except (ValueError, LookupError, CaseYamlError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        engine.dispose()


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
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
    loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
    return _parse_dataset_rows(loaded, source_label=data_file)


def _cmd_run_yaml(args: argparse.Namespace) -> int:
    try:
        project_dir = Path(args.project_dir).resolve()
        if not project_dir.is_dir():
            raise LookupError(f"Project YAML directory not found: {project_dir}")

        base_url = (args.base_url or "").strip()
        global_vars: dict[str, Any] = {}
        env_label = args.env or "cli"

        env_file = project_dir / "environments.yaml"
        if args.env:
            if not env_file.is_file():
                raise LookupError(f"environments.yaml not found in {project_dir}")
            env_doc = _load_yaml_mapping(env_file)
            matched_env = next(
                (
                    item
                    for item in (env_doc.get("environments") or [])
                    if isinstance(item, dict) and item.get("name") == args.env
                ),
                None,
            )
            if matched_env is None:
                raise LookupError(f"Environment {args.env!r} not found in {env_file}")
            if not base_url:
                base_url = str(matched_env.get("base_url") or "").strip()
            if isinstance(matched_env.get("global_vars"), dict):
                global_vars = dict(matched_env["global_vars"])

        if not base_url:
            raise ValueError("Provide --base-url or --env matching environments.yaml")

        specs_by_code: dict[str, tuple[Path, Any]] = {}
        all_specs: list[tuple[Path, Any]] = []
        for ypath in sorted(project_dir.iterdir()):
            if not ypath.is_file() or ypath.suffix.lower() not in {".yaml", ".yml"}:
                continue
            if ypath.name in {"environments.yaml", "suites.yaml"}:
                continue
            spec = load_case_spec_from_yaml(ypath)
            all_specs.append((ypath, spec))
            if spec.case_code:
                specs_by_code[spec.case_code] = (ypath, spec)

        if not all_specs:
            raise LookupError(f"No test case YAML files found in {project_dir}")

        suite_label = args.suite or project_dir.name
        selected_specs: list[Any]
        if args.suite:
            suites_file = project_dir / "suites.yaml"
            if not suites_file.is_file():
                raise LookupError(f"suites.yaml not found in {project_dir}")
            suites_doc = _load_yaml_mapping(suites_file)
            matched_suite = next(
                (
                    item
                    for item in (suites_doc.get("suites") or [])
                    if isinstance(item, dict) and item.get("name") == args.suite
                ),
                None,
            )
            if matched_suite is None:
                raise LookupError(f"Suite {args.suite!r} not found in {suites_file}")
            raw_codes = matched_suite.get("case_codes") or []
            selected_specs = []
            for code in raw_codes:
                code_str = str(code)
                if code_str not in specs_by_code:
                    raise LookupError(f"Suite references unknown case_code {code_str!r}")
                selected_specs.append(specs_by_code[code_str][1])
        else:
            selected_specs = [pair[1] for pair in all_specs]

        execution_cases: list[dict[str, Any]] = []
        for idx, spec in enumerate(selected_specs, start=1):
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
                "phase": spec.phase,
                "dataset_rows": dataset_rows,
                "request": dump_request_spec(spec.request),
                "extract": [r.model_dump() for r in spec.extract],
                "assertions": [r.model_dump() for r in spec.assertions],
            }
            if spec.load_profile is not None:
                case_item["load_profile"] = spec.load_profile.model_dump()
            execution_cases.append(case_item)

        started_iso = utc_now().isoformat()
        result_payload = execute_run(
            {
                "run_id": 0,
                "base_url": base_url,
                "global_vars": global_vars,
                "cases": execution_cases,
            }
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
            "duration_ms": result_payload["duration_ms"],
            "started_at": started_iso,
            "finished_at": finished_iso,
        }
        _write_optional_outputs(
            summary=summary,
            case_results=result_payload["case_results"],
            junit_out=args.junit_out,
            html_out=args.html_out,
            json_out=args.json_out,
        )
        print(
            f"YAML Run ({suite_label}): total={summary['total']}, "
            f"passed={summary['passed']}, failed={summary['failed']}, "
            f"duration_ms={summary['duration_ms']}"
        )
        return 0 if summary["failed"] == 0 else 1
    except (ValueError, LookupError, CaseYamlError, OSError, yaml.YAMLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_trigger_remote(args: argparse.Namespace) -> int:
    server = args.server.rstrip("/")
    headers: dict[str, str] = {}
    if args.token:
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
                return 2
            run_id = int(trig.json()["run_id"])

            deadline = time.monotonic() + float(args.timeout)
            detail: dict[str, Any] = {}
            while time.monotonic() < deadline:
                resp = client.get(f"{server}/api/v1/runs/{run_id}", headers=headers)
                if resp.status_code >= 400:
                    print(f"Poll failed ({resp.status_code}): {resp.text}", file=sys.stderr)
                    return 2
                detail = resp.json()
                if detail["status"] in {"completed", "failed", "cancelled"}:
                    break
                time.sleep(0.5)
            else:
                print(f"Error: Run #{run_id} timed out after {args.timeout}s", file=sys.stderr)
                return 1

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
            return 0 if detail["status"] == "completed" and detail["failed"] == 0 else 1
    except httpx.HTTPError as exc:
        print(f"HTTP error: {exc}", file=sys.stderr)
        return 2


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
    run_p.add_argument("--junit-out", type=str, default=None)
    run_p.add_argument("--html-out", type=str, default=None)
    run_p.add_argument("--json-out", type=str, default=None)
    run_p.add_argument("--diagnose-failed", action="store_true")
    run_p.add_argument("--llm-config-id", type=int, default=None)

    yaml_p = sub.add_parser(
        "run-yaml",
        help="Run a project YAML directory directly without a database (GitOps CI mode)",
    )
    yaml_p.add_argument("--project-dir", required=True, type=str)
    yaml_p.add_argument("--suite", type=str, default=None)
    yaml_p.add_argument("--env", type=str, default=None)
    yaml_p.add_argument("--base-url", type=str, default=None)
    yaml_p.add_argument("--junit-out", type=str, default=None)
    yaml_p.add_argument("--html-out", type=str, default=None)
    yaml_p.add_argument("--json-out", type=str, default=None)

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
    trig_p.add_argument("--trigger-source", type=str, default="cli")
    trig_p.add_argument("--timeout", type=float, default=120.0)
    trig_p.add_argument("--junit-out", type=str, default=None)
    trig_p.add_argument("--html-out", type=str, default=None)
    trig_p.add_argument("--json-out", type=str, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `api-pilot` CLI and `python -m api_pilot.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run_db(args)
    if args.command == "run-yaml":
        return _cmd_run_yaml(args)
    if args.command == "trigger":
        return _cmd_trigger_remote(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
