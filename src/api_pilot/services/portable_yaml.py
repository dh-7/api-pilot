"""Portable YAML export/import and directory sync for environments, suites, and bundles."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import Environment, Project, TestCase, TestSuite
from api_pilot.schemas.environment import EnvironmentCreate
from api_pilot.schemas.project import ProjectCreate
from api_pilot.schemas.test_case import TestCaseCreate
from api_pilot.services.case_storage import (
    CaseYamlError,
    apply_spec_to_case,
    build_yaml_payload,
    delete_project_cases_dir,
    ensure_case_code,
    hydrate_case_from_yaml,
    list_project_data_files,
    read_project_data_file,
    resolve_cases_dir,
    save_cases_yaml_batch,
    save_project_data_file,
)

_SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api_key|apikey|auth)", re.IGNORECASE)


class PortableYamlError(ValueError):
    """Raised when a portable environment/suite/bundle YAML document is invalid."""


def _dump_yaml(data: dict[str, Any]) -> str:
    return str(
        yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    )


def _load_yaml_mapping(raw_bytes: bytes, *, label: str) -> dict[str, Any]:
    if not raw_bytes or not raw_bytes.strip():
        raise PortableYamlError(f"Uploaded {label} YAML file is empty")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PortableYamlError(f"{label} YAML file must be valid UTF-8 text") from exc
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PortableYamlError(f"Invalid {label} YAML syntax: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PortableYamlError(f"{label} YAML root must be a mapping object")
    return parsed


def _mask_global_vars(global_vars: dict[str, Any], *, mask_secrets: bool) -> dict[str, Any]:
    if not mask_secrets:
        return dict(global_vars)
    return {
        key: ("***" if _SECRET_KEY_RE.search(str(key)) else val)
        for key, val in global_vars.items()
    }


def _project_yaml_dir(project_id: int, *, cases_dir: Path | None = None) -> Path:
    root_dir = cases_dir or resolve_cases_dir()
    project_dir = root_dir / f"project_{project_id}"
    project_dir.mkdir(parents=True, exist_ok=True)
    return project_dir


def build_environments_yaml_payload(
    environments: Sequence[Environment],
    *,
    mask_secrets: bool = False,
) -> dict[str, Any]:
    """Serialize environments into a portable dictionary."""
    return {
        "environments": [
            {
                "name": env.name,
                "base_url": env.base_url,
                "global_vars": _mask_global_vars(
                    dict(env.global_vars or {}),
                    mask_secrets=mask_secrets,
                ),
            }
            for env in environments
        ]
    }


def export_environments_yaml(
    db: Session,
    project_id: int,
    *,
    mask_secrets: bool = False,
) -> str:
    """Export all environments of a project to UTF-8 YAML."""
    envs = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.id)
        ).all()
    )
    return _dump_yaml(build_environments_yaml_payload(envs, mask_secrets=mask_secrets))


def sync_project_environments_yaml(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """Write the latest project environments snapshot to environments.yaml."""
    target = _project_yaml_dir(project_id, cases_dir=cases_dir) / "environments.yaml"
    target.write_text(
        export_environments_yaml(db, project_id, mask_secrets=False),
        encoding="utf-8",
    )
    return target


def _upsert_environments_from_items(
    db: Session,
    project_id: int,
    raw_items: Any,
) -> tuple[int, int, list[Environment]]:
    if not isinstance(raw_items, list):
        raise PortableYamlError("'environments' field must be a list")

    existing_rows = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.id)
        ).all()
    )
    existing_by_name = {row.name: row for row in existing_rows}

    created = 0
    updated = 0
    touched: list[Environment] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise PortableYamlError(f"environments[{idx}] must be a mapping object")
        try:
            spec = EnvironmentCreate.model_validate(item)
        except ValidationError as exc:
            raise PortableYamlError(f"environments[{idx}] invalid: {exc}") from exc

        existing = existing_by_name.get(spec.name)
        if existing is not None:
            existing.base_url = spec.base_url
            existing.global_vars = dict(spec.global_vars)
            updated += 1
            touched.append(existing)
        else:
            env = Environment(
                project_id=project_id,
                name=spec.name,
                base_url=spec.base_url,
                global_vars=dict(spec.global_vars),
            )
            db.add(env)
            existing_by_name[spec.name] = env
            created += 1
            touched.append(env)

    db.commit()
    for env in touched:
        db.refresh(env)
    return created, updated, touched


def import_environments_yaml(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> tuple[int, int, list[Environment]]:
    """Import environments from YAML (upsert by name) and sync environments.yaml."""
    parsed = _load_yaml_mapping(raw_bytes, label="environments")
    if "environments" not in parsed:
        raise PortableYamlError("Environments YAML must contain an 'environments' list")
    created, updated, envs = _upsert_environments_from_items(
        db,
        project_id,
        parsed["environments"],
    )
    sync_project_environments_yaml(db, project_id, cases_dir=cases_dir)
    return created, updated, envs


def build_suites_yaml_payload(
    db: Session,
    project_id: int,
    suites: Sequence[TestSuite],
) -> dict[str, Any]:
    """Serialize test suites using portable case_code references instead of DB IDs."""
    cases = list(
        db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
    )
    code_by_id: dict[int, str] = {}
    for tc in cases:
        hydrated = hydrate_case_from_yaml(tc)
        code_by_id[tc.id] = ensure_case_code(hydrated)

    serialized: list[dict[str, Any]] = []
    for suite in suites:
        case_codes = [
            code_by_id[cid] for cid in (suite.case_ids or []) if cid in code_by_id
        ]
        serialized.append(
            {
                "name": suite.name,
                "case_codes": case_codes,
            }
        )
    return {"suites": serialized}


def export_suites_yaml(db: Session, project_id: int) -> str:
    """Export all test suites of a project using portable case_code references."""
    suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project_id)
            .order_by(TestSuite.id)
        ).all()
    )
    return _dump_yaml(build_suites_yaml_payload(db, project_id, suites))


def sync_project_suites_yaml(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """Write the latest project suites snapshot to suites.yaml."""
    target = _project_yaml_dir(project_id, cases_dir=cases_dir) / "suites.yaml"
    target.write_text(export_suites_yaml(db, project_id), encoding="utf-8")
    return target


def _upsert_suites_from_items(
    db: Session,
    project_id: int,
    raw_items: Any,
) -> tuple[int, int, list[TestSuite]]:
    if not isinstance(raw_items, list):
        raise PortableYamlError("'suites' field must be a list")

    project_cases = list(
        db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
    )
    id_by_code: dict[str, int] = {}
    valid_ids: set[int] = set()
    for tc in project_cases:
        hydrated = hydrate_case_from_yaml(tc)
        code = ensure_case_code(hydrated)
        id_by_code[code] = tc.id
        valid_ids.add(tc.id)

    existing_suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project_id)
            .order_by(TestSuite.id)
        ).all()
    )
    suites_by_name = {suite.name: suite for suite in existing_suites}

    created = 0
    updated = 0
    touched: list[TestSuite] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise PortableYamlError(f"suites[{idx}] must be a mapping object")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise PortableYamlError(f"suites[{idx}].name must be a non-empty string")
        clean_name = name.strip()[:200]

        resolved_case_ids: list[int] = []
        if "case_codes" in item:
            raw_codes = item.get("case_codes")
            if not isinstance(raw_codes, list):
                raise PortableYamlError(f"suites[{idx}].case_codes must be a list")
            for code in raw_codes:
                code_str = str(code).strip()
                if code_str not in id_by_code:
                    raise PortableYamlError(
                        f"suites[{idx}] references unknown case_code '{code_str}' "
                        f"in project {project_id}"
                    )
                resolved_case_ids.append(id_by_code[code_str])
        elif "case_ids" in item:
            raw_ids = item.get("case_ids")
            if not isinstance(raw_ids, list):
                raise PortableYamlError(f"suites[{idx}].case_ids must be a list")
            for cid in raw_ids:
                if not isinstance(cid, int) or cid not in valid_ids:
                    raise PortableYamlError(
                        f"suites[{idx}] references unknown case_id {cid!r} "
                        f"in project {project_id}"
                    )
                resolved_case_ids.append(cid)

        existing = suites_by_name.get(clean_name)
        if existing is not None:
            existing.case_ids = resolved_case_ids
            updated += 1
            touched.append(existing)
        else:
            suite = TestSuite(
                project_id=project_id,
                name=clean_name,
                case_ids=resolved_case_ids,
            )
            db.add(suite)
            suites_by_name[clean_name] = suite
            created += 1
            touched.append(suite)

    db.commit()
    for suite in touched:
        db.refresh(suite)
    return created, updated, touched


def import_suites_yaml(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> tuple[int, int, list[TestSuite]]:
    """Import test suites from YAML (resolving case_codes -> case_ids) and sync suites.yaml."""
    parsed = _load_yaml_mapping(raw_bytes, label="suites")
    if "suites" not in parsed:
        raise PortableYamlError("Suites YAML must contain a 'suites' list")
    created, updated, suites = _upsert_suites_from_items(db, project_id, parsed["suites"])
    sync_project_suites_yaml(db, project_id, cases_dir=cases_dir)
    return created, updated, suites


def export_project_bundle_yaml(
    db: Session,
    project: Project,
    *,
    cases_dir: Path | None = None,
    mask_secrets: bool = False,
) -> str:
    """Export an entire project (environments, data files, cases, suites) to YAML."""
    envs = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project.id)
            .order_by(Environment.id)
        ).all()
    )
    cases = list(
        db.scalars(
            select(TestCase).where(TestCase.project_id == project.id).order_by(TestCase.id)
        ).all()
    )
    suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project.id)
            .order_by(TestSuite.id)
        ).all()
    )

    data_files_payload: list[dict[str, Any]] = []
    for summary in list_project_data_files(project.id, cases_dir=cases_dir):
        rows = read_project_data_file(project.id, summary["filename"], cases_dir=cases_dir)
        data_files_payload.append({"filename": summary["filename"], "rows": rows})

    portable_cases: list[dict[str, Any]] = []
    for tc in cases:
        payload = build_yaml_payload(hydrate_case_from_yaml(tc))
        payload.pop("id", None)
        payload.pop("project_id", None)
        payload.pop("endpoint_id", None)
        portable_cases.append(payload)

    bundle: dict[str, Any] = {
        "version": "1.0",
        "project": {
            "name": project.name,
            "description": project.description,
        },
        "environments": build_environments_yaml_payload(
            envs,
            mask_secrets=mask_secrets,
        )["environments"],
        "data_files": data_files_payload,
        "cases": portable_cases,
        "suites": build_suites_yaml_payload(db, project.id, suites)["suites"],
    }
    return _dump_yaml(bundle)


def import_project_bundle_yaml(
    db: Session,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """Import a complete portable project YAML bundle into a new project."""
    parsed = _load_yaml_mapping(raw_bytes, label="project bundle")
    raw_project = parsed.get("project")
    if not isinstance(raw_project, dict):
        raise PortableYamlError("Project bundle YAML must contain a 'project' mapping")
    try:
        proj_spec = ProjectCreate.model_validate(raw_project)
    except ValidationError as exc:
        raise PortableYamlError(f"Invalid 'project' in bundle YAML: {exc}") from exc

    project = Project(name=proj_spec.name, description=proj_spec.description)
    db.add(project)
    db.commit()
    db.refresh(project)

    try:
        raw_data_files = parsed.get("data_files") or []
        if not isinstance(raw_data_files, list):
            raise PortableYamlError("'data_files' in bundle YAML must be a list")
        data_files_count = 0
        for idx, df_item in enumerate(raw_data_files):
            if not isinstance(df_item, dict):
                raise PortableYamlError(f"data_files[{idx}] must be a mapping")
            filename = df_item.get("filename")
            rows = df_item.get("rows")
            if not isinstance(filename, str) or not isinstance(rows, list):
                raise PortableYamlError(
                    f"data_files[{idx}] requires 'filename' and 'rows' list"
                )
            try:
                save_project_data_file(project.id, filename, rows, cases_dir=cases_dir)
            except CaseYamlError as exc:
                raise PortableYamlError(f"data_files[{idx}] invalid: {exc}") from exc
            data_files_count += 1

        raw_cases = parsed.get("cases") or []
        if not isinstance(raw_cases, list):
            raise PortableYamlError("'cases' in bundle YAML must be a list")
        case_rows: list[TestCase] = []
        for idx, item in enumerate(raw_cases):
            if not isinstance(item, dict):
                raise PortableYamlError(f"cases[{idx}] must be a mapping")
            clean_item = dict(item)
            clean_item.pop("endpoint_id", None)
            try:
                spec = TestCaseCreate.model_validate(clean_item)
            except ValidationError as exc:
                raise PortableYamlError(f"cases[{idx}] invalid: {exc}") from exc
            tc = TestCase(project_id=project.id, endpoint_id=None)
            apply_spec_to_case(tc, spec, is_ai_generated=spec.is_ai_generated)
            case_rows.append(tc)
        save_cases_yaml_batch(db, case_rows, cases_dir=cases_dir)

        raw_envs = parsed.get("environments") or []
        _env_c, _env_u, envs = _upsert_environments_from_items(db, project.id, raw_envs)
        sync_project_environments_yaml(db, project.id, cases_dir=cases_dir)

        raw_suites = parsed.get("suites") or []
        _suite_c, _suite_u, suites = _upsert_suites_from_items(db, project.id, raw_suites)
        sync_project_suites_yaml(db, project.id, cases_dir=cases_dir)
    except Exception:
        db.rollback()
        orphan = db.get(Project, project.id)
        if orphan is not None:
            db.delete(orphan)
            db.commit()
        delete_project_cases_dir(project.id, cases_dir=cases_dir)
        raise

    return {
        "project_id": project.id,
        "project_name": project.name,
        "environments_imported": len(envs),
        "data_files_imported": data_files_count,
        "cases_imported": len(case_rows),
        "suites_imported": len(suites),
    }
