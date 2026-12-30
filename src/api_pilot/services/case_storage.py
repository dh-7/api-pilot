"""YAML file storage layer for standardized 8-element TestCaseSpec persistence."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, object_session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.security import safe_load_yaml_bounded
from api_pilot.models import ProjectDataFile, TestCase, TestSuite
from api_pilot.schemas.pre_vars import dump_pre_var_step
from api_pilot.schemas.test_case import (
    CasePriority,
    TestCaseCreate,
    TestCaseSpec,
    dump_extract_rule,
    dump_request_spec,
    is_default_test_data,
)

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_DATASET_ROWS = 500
_MAX_DATASET_BYTES = 2 * 1024 * 1024
_MAX_DATASET_DEPTH = 64
logger = logging.getLogger(__name__)


def atomic_write_text(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    """Atomically write UTF-8 text via a same-directory temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(content)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        last_err: OSError | None = None
        for attempt in range(3):
            try:
                os.replace(tmp_path, path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def validate_suite_setup_chain(
    db: Session,
    *,
    project_id: int,
    suite_id: int | None,
    setup_suite_id: int | None,
    max_depth: int = 3,
) -> None:
    """校验测试集公共前置引用属于同一项目、无环路且链深不超过上限。"""
    if setup_suite_id is None:
        return
    if suite_id is not None and setup_suite_id == suite_id:
        raise ValueError("Test suite cannot reference itself as setup_suite_id")

    visited: set[int] = set()
    if suite_id is not None:
        visited.add(suite_id)

    curr_id: int | None = setup_suite_id
    depth = 0
    while curr_id is not None:
        if curr_id in visited:
            raise ValueError("Circular setup_suite_id reference detected")
        visited.add(curr_id)
        depth += 1
        if depth > max_depth:
            raise ValueError(f"setup_suite_id nesting exceeds maximum depth of {max_depth}")
        curr_suite = db.get(TestSuite, curr_id)
        if curr_suite is None or curr_suite.project_id != project_id:
            raise ValueError(
                f"Setup suite {curr_id} not found in project {project_id}"
            )
        curr_id = getattr(curr_suite, "setup_suite_id", None)


class CaseYamlError(ValueError):
    """Raised when a test case YAML document cannot be parsed or validated."""


def resolve_cases_dir(settings: Settings | None = None) -> Path:
    """Resolve the root directory for persisted test case YAML files."""
    active_settings = settings or get_settings()
    if active_settings.cases_dir != "./cases":
        return Path(active_settings.cases_dir)
    return Path(os.environ.get("CASES_DIR") or active_settings.cases_dir)


def _sanitize_slug(raw: str, *, fallback: str = "CASE") -> str:
    cleaned = _SAFE_NAME_RE.sub("_", raw.strip()).strip("_.")
    return cleaned[:64] if cleaned else fallback


def ensure_case_code(case: TestCase) -> str:
    """Return existing case_code or synthesize a deterministic business code."""
    existing = (case.case_code or "").strip()
    if existing:
        return existing[:64]
    mod_slug = _sanitize_slug((case.module or "API").upper(), fallback="API")[:16]
    return f"TC_{mod_slug}_{case.id:03d}"


def build_yaml_payload(
    case: TestCase,
    *,
    omit_default_test_data: bool = False,
) -> dict[str, Any]:
    """Build an ordered dictionary representing the 8-element YAML test case document."""
    case_code = ensure_case_code(case)
    updated_at_iso = case.updated_at.isoformat() if case.updated_at else None
    req_dict = dict(case.request_data or {})
    td_dict = dict(case.test_data or {})
    payload: dict[str, Any] = {
        "id": case.id,
        "project_id": case.project_id,
        "endpoint_id": case.endpoint_id,
        "case_code": case_code,
        "module": case.module,
        "name": case.name,
        "case_type": case.case_type,
        "priority": case.priority,
        "phase": case.phase or "main",
        "preconditions": list(case.preconditions or []),
        "steps": list(case.steps or []),
    }
    if not (omit_default_test_data and is_default_test_data(td_dict, req_dict)):
        payload["test_data"] = td_dict
    payload.update(
        {
            "expected_result": case.expected_result,
            "parameters": list(case.parameters or []),
            "data_file": case.data_file,
            "is_ai_generated": bool(case.is_ai_generated),
            "updated_at": updated_at_iso,
            "request": req_dict,
            "extract": list(case.extract_rules or []),
            "assertions": list(case.assertions or []),
        }
    )
    if case.load_profile:
        payload["load_profile"] = dict(case.load_profile)
    if case.coverage_points:
        payload["coverage_points"] = list(case.coverage_points)
    if case.depends_on:
        payload["depends_on"] = list(case.depends_on)
    if getattr(case, "skip_if", None):
        payload["skip_if"] = dict(case.skip_if or {})
    if getattr(case, "for_each", None):
        payload["for_each"] = dict(case.for_each or {})
    if getattr(case, "auth_profile", None):
        payload["auth_profile"] = str(case.auth_profile).strip()
    if getattr(case, "data_checks", None):
        payload["data_checks"] = [dict(r) for r in (case.data_checks or [])]
    if getattr(case, "pre_vars", None):
        payload["pre_vars"] = [dict(s) for s in (case.pre_vars or [])]
    if getattr(case, "post_vars", None):
        payload["post_vars"] = [dict(s) for s in (case.post_vars or [])]
    return payload


def dump_case_yaml(case: TestCase) -> str:
    """Serialize a TestCase ORM record to human-readable UTF-8 YAML."""
    payload = build_yaml_payload(case)
    return str(
        yaml.safe_dump(
            payload,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    )


def _ensure_unique_case_code(
    db: Session,
    case: TestCase,
    *,
    reserved_codes: set[str] | None = None,
) -> str:
    """Resolve a project-unique case_code, appending _2/_3 suffixes on collision."""
    base_code = ensure_case_code(case)
    if reserved_codes is None:
        stmt = select(TestCase.case_code).where(TestCase.project_id == case.project_id)
        if case.id is not None:
            stmt = stmt.where(TestCase.id != case.id)
        # 禁止查询触发 autoflush，避免待消歧的新记录提前 INSERT 撞唯一索引
        with db.no_autoflush:
            existing_codes = {
                code.strip()
                for code in db.scalars(stmt).all()
                if isinstance(code, str) and code.strip()
            }
    else:
        existing_codes = reserved_codes

    if base_code not in existing_codes:
        if reserved_codes is not None:
            reserved_codes.add(base_code)
        return base_code

    suffix_num = 2
    while True:
        suffix = f"_{suffix_num}"
        candidate = f"{base_code[: 64 - len(suffix)]}{suffix}"
        if candidate not in existing_codes:
            if reserved_codes is not None:
                reserved_codes.add(candidate)
            return candidate
        suffix_num += 1


def _write_case_yaml_file(
    case: TestCase,
    *,
    root_dir: Path,
) -> Path:
    """Write a single TestCase's YAML file and update case_code/yaml_path without committing."""
    case.case_code = ensure_case_code(case)
    project_dir = root_dir / f"project_{case.project_id}"
    project_dir.mkdir(parents=True, exist_ok=True)

    safe_code = _sanitize_slug(case.case_code, fallback=f"CASE_{case.id}")
    target_path = project_dir / f"{safe_code}_{case.id}.yaml"

    if case.yaml_path:
        old_path = Path(case.yaml_path)
        if old_path != target_path and old_path.is_file():
            old_path.unlink()

    case.yaml_path = target_path.as_posix()
    atomic_write_text(target_path, dump_case_yaml(case))
    return target_path


def save_case_yaml(
    db: Session,
    case: TestCase,
    *,
    cases_dir: Path | None = None,
    write_yaml_mirror: bool | None = None,
    commit: bool = True,
) -> Path | tuple[Path, str, Path | None]:
    """将用例持久化到数据库（唯一事实源），并按配置同步写入本地 YAML 镜像。

    commit=False 时仅 flush 不提交，并返回延迟落盘元组，由调用方在事务提交后统一写入。
    """
    raw_code = (case.case_code or "").strip()
    if case.id is None and raw_code:
        # 非空码必须在首次 INSERT 前消歧，避免撞 V018 部分唯一索引
        case.case_code = _ensure_unique_case_code(db, case)
        db.add(case)
        db.flush()
    elif case.id is None:
        # 空码受部分唯一索引豁免，先落库拿到自增 id 再生成 TC_{id:03d}
        case.case_code = ""
        db.add(case)
        db.flush()
        case.case_code = _ensure_unique_case_code(db, case)
    else:
        case.case_code = _ensure_unique_case_code(db, case)

    root_dir = cases_dir or resolve_cases_dir()
    mirror_enabled = (
        get_settings().yaml_mirror_enabled if write_yaml_mirror is None else write_yaml_mirror
    )
    if not commit:
        # 延迟提交模式下 write_yaml_mirror=False 表示“延迟写盘”，仍按全局配置返回待写元组
        mirror_enabled = (
            get_settings().yaml_mirror_enabled
            if write_yaml_mirror in (None, False)
            else bool(write_yaml_mirror)
        )
        safe_code = _sanitize_slug(case.case_code, fallback=f"CASE_{case.id}")
        target_path = root_dir / f"project_{case.project_id}" / f"{safe_code}_{case.id}.yaml"
        old_path = Path(case.yaml_path) if case.yaml_path else None
        if mirror_enabled:
            case.yaml_path = target_path.as_posix()
            content = dump_case_yaml(case)
        else:
            case.yaml_path = None
            content = ""
        db.add(case)
        db.flush()
        if mirror_enabled:
            return target_path, content, old_path
        return target_path

    if mirror_enabled:
        target_path = _write_case_yaml_file(case, root_dir=root_dir)
    else:
        safe_code = _sanitize_slug(case.case_code, fallback=f"CASE_{case.id}")
        target_path = root_dir / f"project_{case.project_id}" / f"{safe_code}_{case.id}.yaml"
        case.yaml_path = None
    db.add(case)
    db.commit()
    db.refresh(case)
    return target_path


def write_yaml_mirrors_sync(writes: Sequence[tuple[Path, str, Path | None]]) -> None:
    """在独立工作线程中批量执行 YAML 原子落盘与旧文件清理（不含任何 DB 操作）。"""
    for target_path, content, old_path in writes:
        if old_path is not None and old_path != target_path and old_path.is_file():
            old_path.unlink(missing_ok=True)
        atomic_write_text(target_path, content)


def prepare_cases_yaml_batch(
    db: Session,
    cases: Sequence[TestCase],
    *,
    cases_dir: Path | None = None,
    write_yaml_mirror: bool | None = None,
    commit: bool = True,
) -> tuple[list[Path], list[tuple[Path, str, Path | None]]]:
    """在一个事务内批量持久化用例到数据库，并返回待落盘的纯路径/内容清单。

    commit=False 时仅 flush 分配主键并保留当前事务，由调用方完成锁校验后统一提交。
    """
    if not cases:
        return [], []
    project_ids = {c.project_id for c in cases}
    existing_batch_ids = {c.id for c in cases if c.id is not None}
    reserved_by_project: dict[int, set[str]] = {}
    with db.no_autoflush:
        for pid in project_ids:
            stmt = select(TestCase.case_code).where(TestCase.project_id == pid)
            if existing_batch_ids:
                stmt = stmt.where(TestCase.id.not_in(existing_batch_ids))
            reserved_by_project[pid] = {
                code.strip()
                for code in db.scalars(stmt).all()
                if isinstance(code, str) and code.strip()
            }

    root_dir = cases_dir or resolve_cases_dir()
    mirror_enabled = (
        get_settings().yaml_mirror_enabled if write_yaml_mirror is None else write_yaml_mirror
    )
    paths: list[Path] = []
    pending_writes: list[tuple[Path, str, Path | None]] = []
    renamed_by_project: dict[int, dict[str, str]] = {pid: {} for pid in project_ids}

    # 第一遍：在 flush 前为所有非空 case_code 预分配项目内与批次内唯一码并记录改名映射
    empty_code_cases: list[TestCase] = []
    for case in cases:
        old_code = (case.case_code or "").strip()
        if not old_code:
            case.case_code = ""
            empty_code_cases.append(case)
            continue
        new_code = _ensure_unique_case_code(
            db,
            case,
            reserved_codes=reserved_by_project[case.project_id],
        )
        case.case_code = new_code
        if old_code != new_code:
            renamed_by_project[case.project_id].setdefault(old_code, new_code)

    db.add_all(cases)
    db.flush()

    # 空码用例受部分唯一索引豁免，flush 拿到自增 id 后再生成唯一 TC_{id:03d}
    for case in empty_code_cases:
        new_code = _ensure_unique_case_code(
            db,
            case,
            reserved_codes=reserved_by_project[case.project_id],
        )
        case.case_code = new_code

    # 第二遍：同步改写同批用例 depends_on 中的撞码引用，再序列化 YAML 镜像
    for case in cases:
        rename_map = renamed_by_project.get(case.project_id) or {}
        if rename_map and case.depends_on:
            remapped = [rename_map.get(str(dep).strip(), dep) for dep in case.depends_on]
            if remapped != list(case.depends_on):
                case.depends_on = remapped
        safe_code = _sanitize_slug(case.case_code, fallback=f"CASE_{case.id}")
        target_path = root_dir / f"project_{case.project_id}" / f"{safe_code}_{case.id}.yaml"
        if mirror_enabled:
            case.case_code = ensure_case_code(case)
            old_path = Path(case.yaml_path) if case.yaml_path else None
            case.yaml_path = target_path.as_posix()
            pending_writes.append((target_path, dump_case_yaml(case), old_path))
        else:
            case.yaml_path = None
        paths.append(target_path)
    if commit:
        db.commit()
        for case in cases:
            db.refresh(case)
    else:
        db.flush()
    return paths, pending_writes


def save_cases_yaml_batch(
    db: Session,
    cases: Sequence[TestCase],
    *,
    cases_dir: Path | None = None,
    write_yaml_mirror: bool | None = None,
) -> list[Path]:
    """在一个事务内批量持久化用例到数据库，并按配置同步写入本地 YAML 镜像。"""
    paths, pending_writes = prepare_cases_yaml_batch(
        db,
        cases,
        cases_dir=cases_dir,
        write_yaml_mirror=write_yaml_mirror,
    )
    if pending_writes:
        write_yaml_mirrors_sync(pending_writes)
    return paths


def load_case_spec_from_yaml(yaml_path: str | Path) -> TestCaseSpec:
    """Load and validate a TestCaseSpec from a YAML file on disk."""
    path = Path(yaml_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
        loaded = safe_load_yaml_bounded(raw_text)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise CaseYamlError(f"Failed to read YAML file '{path}': {exc}") from exc

    if not isinstance(loaded, dict):
        raise CaseYamlError(f"YAML file '{path}' must contain a mapping object")

    try:
        return TestCaseSpec.model_validate(loaded)
    except ValidationError as exc:
        raise CaseYamlError(f"Invalid TestCaseSpec in YAML '{path}': {exc}") from exc


def resolve_project_data_dir(
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """Return the sandboxed data directory for a project's DDT YAML files."""
    root_dir = cases_dir or resolve_cases_dir()
    return root_dir / f"project_{project_id}" / "data"


def resolve_project_data_file_path(
    project_id: int,
    filename_or_relpath: str,
    *,
    cases_dir: Path | None = None,
) -> tuple[str, Path]:
    """Validate and resolve a DDT YAML path strictly within project_{pid}/data/."""
    raw = (filename_or_relpath or "").strip()
    if not raw or "\\" in raw or ":" in raw or raw.startswith("/"):
        raise CaseYamlError(f"Unsafe or invalid data_file path: {filename_or_relpath!r}")
    normalized = raw[5:] if raw.startswith("data/") else raw
    if not normalized or "/" in normalized or normalized in {".", ".."}:
        raise CaseYamlError(
            f"data_file must reference a single filename inside data/: {filename_or_relpath!r}"
        )
    if Path(normalized).suffix.lower() not in {".yaml", ".yml"}:
        raise CaseYamlError(f"data_file must have .yaml or .yml extension: {filename_or_relpath!r}")

    data_dir = resolve_project_data_dir(project_id, cases_dir=cases_dir)
    resolved_dir = data_dir.resolve()
    candidate = (data_dir / normalized).resolve()
    if not candidate.is_relative_to(resolved_dir):
        raise CaseYamlError(f"Path traversal rejected for data_file: {filename_or_relpath!r}")
    return normalized, candidate


def _validate_dataset_payload_limits(
    rows: list[dict[str, Any]], *, source_label: str
) -> None:
    """校验数据集 JSON 深度与序列化字节上限，封堵导入/写入旁路。"""
    stack: list[tuple[Any, int]] = [(rows, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list, tuple)):
            next_depth = depth + 1
            if next_depth > _MAX_DATASET_DEPTH:
                raise CaseYamlError(
                    f"Dataset '{source_label}' JSON nesting depth exceeds "
                    f"maximum limit of {_MAX_DATASET_DEPTH}"
                )
            children = node.values() if isinstance(node, dict) else node
            for child in children:
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, next_depth))
    try:
        serialized = json.dumps(rows, ensure_ascii=False, default=str)
    except (RecursionError, ValueError, TypeError) as exc:
        raise CaseYamlError(
            f"Dataset '{source_label}' must be JSON serializable without recursion overflow"
        ) from exc
    if len(serialized.encode("utf-8")) > _MAX_DATASET_BYTES:
        raise CaseYamlError(
            f"Dataset '{source_label}' serialized size exceeds maximum limit of "
            f"{_MAX_DATASET_BYTES} bytes"
        )


def _parse_dataset_rows(loaded: Any, *, source_label: str) -> list[dict[str, Any]]:
    """Normalize loaded YAML dataset content into a non-empty list of dict rows."""
    raw_rows: Any
    if isinstance(loaded, dict):
        if "rows" not in loaded:
            raise CaseYamlError(f"Dataset '{source_label}' object must contain a 'rows' list")
        raw_rows = loaded["rows"]
    elif isinstance(loaded, list):
        raw_rows = loaded
    else:
        raise CaseYamlError(f"Dataset '{source_label}' must be a YAML list or {{'rows': [...]}}")

    if not isinstance(raw_rows, list) or not raw_rows:
        raise CaseYamlError(f"Dataset '{source_label}' must contain at least one row")
    if len(raw_rows) > _MAX_DATASET_ROWS:
        raise CaseYamlError("Dataset rows exceed maximum limit of 500")
    rows: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_rows):
        if not isinstance(item, dict):
            raise CaseYamlError(
                f"Dataset '{source_label}' row[{idx}] must be a key-value mapping"
            )
        rows.append(dict(item))
    _validate_dataset_payload_limits(rows, source_label=source_label)
    return rows


def list_project_data_files(
    project_id: int,
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """列出项目下的 DDT 参数化数据集（优先从数据库读取唯一事实源）。"""
    if db is not None:
        rows = list(
            db.scalars(
                select(ProjectDataFile)
                .where(ProjectDataFile.project_id == project_id)
                .order_by(ProjectDataFile.filename.asc())
            ).all()
        )
        return [
            {
                "filename": item.filename,
                "data_file": f"data/{item.filename}",
                "row_count": len(item.rows_json or []),
            }
            for item in rows
        ]

    data_dir = resolve_project_data_dir(project_id, cases_dir=cases_dir)
    if not data_dir.is_dir():
        return []
    summaries: list[dict[str, Any]] = []
    for path in sorted(data_dir.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml"}:
            continue
        rows_data = read_project_data_file(project_id, path.name, cases_dir=cases_dir)
        summaries.append(
            {
                "filename": path.name,
                "data_file": f"data/{path.name}",
                "row_count": len(rows_data),
            }
        )
    return summaries


def read_project_data_file(
    project_id: int,
    filename_or_relpath: str,
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """读取并校验项目 DDT 数据集行（传入 db 时以数据库为准）。"""
    filename, path = resolve_project_data_file_path(
        project_id,
        filename_or_relpath,
        cases_dir=cases_dir,
    )
    if db is not None:
        record = db.scalars(
            select(ProjectDataFile).where(
                ProjectDataFile.project_id == project_id,
                ProjectDataFile.filename == filename,
            )
        ).first()
        if record is None:
            raise CaseYamlError(f"Data file 'data/{filename}' not found in project {project_id}")
        return _parse_dataset_rows(list(record.rows_json or []), source_label=f"data/{filename}")

    if not path.is_file():
        raise CaseYamlError(f"Data file 'data/{filename}' not found in project {project_id}")
    try:
        loaded = safe_load_yaml_bounded(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise CaseYamlError(f"Failed to read data file 'data/{filename}': {exc}") from exc
    return _parse_dataset_rows(loaded, source_label=f"data/{filename}")


def prepare_project_data_file_write(
    project_id: int,
    filename_or_relpath: str,
    rows: Sequence[dict[str, Any]],
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
    write_yaml_mirror: bool | None = None,
    commit: bool = True,
) -> tuple[dict[str, Any], tuple[Path, str, Path | None] | None]:
    """保存 DDT 数据集到数据库并返回可选的待写磁盘镜像元组。

    commit=False 时仅 flush 留在当前事务中，磁盘镜像由调用方在提交成功后统一写入。
    """
    normalized_rows = _parse_dataset_rows(list(rows), source_label=filename_or_relpath)
    filename, path = resolve_project_data_file_path(
        project_id,
        filename_or_relpath,
        cases_dir=cases_dir,
    )
    if db is not None:
        record = db.scalars(
            select(ProjectDataFile).where(
                ProjectDataFile.project_id == project_id,
                ProjectDataFile.filename == filename,
            )
        ).first()
        if record is None:
            record = ProjectDataFile(
                project_id=project_id,
                filename=filename,
                rows_json=normalized_rows,
            )
            db.add(record)
        else:
            record.rows_json = normalized_rows
        if commit:
            try:
                db.commit()
            except IntegrityError:
                # 并发双 Worker 首次写同名数据文件撞唯一键时回滚并转为更新
                db.rollback()
                existing_rec = db.scalars(
                    select(ProjectDataFile).where(
                        ProjectDataFile.project_id == project_id,
                        ProjectDataFile.filename == filename,
                    )
                ).first()
                if existing_rec is None:
                    raise
                existing_rec.rows_json = normalized_rows
                db.commit()
        else:
            db.flush()

    mirror_enabled = (
        get_settings().yaml_mirror_enabled if write_yaml_mirror is None else write_yaml_mirror
    )
    pending_write: tuple[Path, str, Path | None] | None = None
    if mirror_enabled or db is None:
        yaml_text = str(
            yaml.safe_dump(
                {"rows": normalized_rows},
                allow_unicode=True,
                sort_keys=False,
                default_flow_style=False,
            )
        )
        pending_write = (path, yaml_text, None)

    return (
        {
            "filename": filename,
            "data_file": f"data/{filename}",
            "row_count": len(normalized_rows),
            "rows": normalized_rows,
        },
        pending_write,
    )


def save_project_data_file(
    project_id: int,
    filename_or_relpath: str,
    rows: Sequence[dict[str, Any]],
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
    write_yaml_mirror: bool | None = None,
    commit: bool = True,
) -> dict[str, Any]:
    """校验并保存 DDT 数据集到数据库，同时按配置镜像写入本地 YAML 文件。"""
    summary, pending_write = prepare_project_data_file_write(
        project_id,
        filename_or_relpath,
        rows,
        db=db,
        cases_dir=cases_dir,
        write_yaml_mirror=write_yaml_mirror,
        commit=commit,
    )
    if commit and pending_write is not None:
        write_yaml_mirrors_sync([pending_write])
    return summary


def delete_project_data_file(
    project_id: int,
    filename_or_relpath: str,
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
) -> bool:
    """删除项目 DDT 数据集（同步清理数据库记录与本地 YAML 镜像）。"""
    filename, path = resolve_project_data_file_path(
        project_id,
        filename_or_relpath,
        cases_dir=cases_dir,
    )
    deleted = False
    if db is not None:
        record = db.scalars(
            select(ProjectDataFile).where(
                ProjectDataFile.project_id == project_id,
                ProjectDataFile.filename == filename,
            )
        ).first()
        if record is not None:
            db.delete(record)
            db.commit()
            deleted = True
    if path.is_file():
        path.unlink()
        if db is None:
            deleted = True
    return deleted


def load_case_dataset_rows(
    case: TestCase,
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Combine data_file rows (if configured) and inline parameters for DDT execution."""
    active_db = db or object_session(case)
    rows: list[dict[str, Any]] = []
    if case.data_file:
        rows.extend(
            read_project_data_file(
                case.project_id,
                case.data_file,
                db=active_db,
                cases_dir=cases_dir,
            )
        )
    if case.parameters:
        for item in case.parameters:
            if isinstance(item, dict):
                rows.append(dict(item))
    return rows


def load_case_execution_payload(
    case: TestCase,
    *,
    db: Session | None = None,
    cases_dir: Path | None = None,
    endpoint_response_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """从数据库唯一事实源组装标准化可执行用例载荷。"""
    active_db = db or object_session(case)
    dataset_rows = load_case_dataset_rows(case, db=active_db, cases_dir=cases_dir)
    payload: dict[str, Any] = {
        "case_id": case.id,
        "case_code": ensure_case_code(case),
        "module": case.module,
        "name": case.name,
        "case_type": case.case_type,
        "priority": case.priority,
        "phase": case.phase or "main",
        "review_status": getattr(case, "review_status", "approved") or "approved",
        "dataset_rows": dataset_rows,
        "request": case.request_data,
        "extract": case.extract_rules,
        "assertions": case.assertions,
    }
    if case.load_profile:
        payload["load_profile"] = dict(case.load_profile)
    if case.coverage_points:
        payload["coverage_points"] = list(case.coverage_points)
    if case.depends_on:
        payload["depends_on"] = list(case.depends_on)
    if getattr(case, "skip_if", None):
        payload["skip_if"] = dict(case.skip_if or {})
    if getattr(case, "for_each", None):
        payload["for_each"] = dict(case.for_each or {})
    if getattr(case, "auth_profile", None):
        payload["auth_profile"] = str(case.auth_profile).strip()
    if getattr(case, "data_checks", None):
        payload["data_checks"] = [dict(r) for r in (case.data_checks or [])]
    if getattr(case, "pre_vars", None):
        payload["pre_vars"] = [dict(s) for s in (case.pre_vars or [])]
    if getattr(case, "post_vars", None):
        payload["post_vars"] = [dict(s) for s in (case.post_vars or [])]
    if endpoint_response_schema:
        payload["endpoint_response_schema"] = dict(endpoint_response_schema)
    return payload


def delete_case_yaml(yaml_path: str | None) -> None:
    """Remove a single test case YAML file if it exists on disk."""
    if not yaml_path:
        return
    path = Path(yaml_path)
    if path.is_file():
        path.unlink()


def delete_project_cases_dir(project_id: int, *, cases_dir: Path | None = None) -> None:
    """Remove the entire project YAML directory upon project deletion."""
    root_dir = cases_dir or resolve_cases_dir()
    project_dir = root_dir / f"project_{project_id}"
    if project_dir.is_dir():
        shutil.rmtree(project_dir, ignore_errors=True)


def export_project_cases_yaml(project_id: int, cases: Sequence[TestCase]) -> str:
    """Export all project test cases as a single multi-case YAML document."""
    serialized = [
        build_yaml_payload(case, omit_default_test_data=True)
        for case in cases
    ]
    doc = {
        "project_id": project_id,
        "total": len(serialized),
        "cases": serialized,
    }
    return str(
        yaml.safe_dump(
            doc,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    )


def parse_cases_yaml_bytes(raw_bytes: bytes) -> list[TestCaseCreate]:
    """Parse uploaded YAML bytes into validated TestCaseCreate schemas."""
    if not raw_bytes or not raw_bytes.strip():
        raise CaseYamlError("Uploaded YAML file is empty")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CaseYamlError("YAML file must be valid UTF-8 text") from exc

    try:
        parsed = safe_load_yaml_bounded(text)
    except (yaml.YAMLError, ValueError) as exc:
        raise CaseYamlError(f"Invalid YAML syntax: {exc}") from exc

    raw_items: list[Any]
    if isinstance(parsed, dict):
        if "cases" in parsed:
            if not isinstance(parsed["cases"], list):
                raise CaseYamlError("YAML field 'cases' must be a list")
            raw_items = parsed["cases"]
        else:
            raw_items = [parsed]
    elif isinstance(parsed, list):
        raw_items = parsed
    else:
        raise CaseYamlError("YAML root must be a mapping or list of test cases")

    if not raw_items:
        raise CaseYamlError("YAML document contains no test cases")

    validated: list[TestCaseCreate] = []
    errors: list[str] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            errors.append(f"cases[{idx}]: expected mapping, got {type(item).__name__}")
            continue
        try:
            validated.append(TestCaseCreate.model_validate(item))
        except ValidationError as exc:
            detail = "; ".join(
                f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            )
            errors.append(f"cases[{idx}]: {detail}")

    if errors:
        raise CaseYamlError("TestCase YAML validation failed: " + " | ".join(errors))

    return validated


def apply_spec_to_case(
    case: TestCase,
    spec: TestCaseSpec,
    *,
    is_ai_generated: bool | None = None,
) -> None:
    """Populate ORM TestCase attributes from a validated TestCaseSpec."""
    case.case_code = spec.case_code
    case.module = spec.module
    case.name = spec.name
    case.case_type = spec.case_type
    priority: CasePriority = spec.priority or "P1"
    case.priority = priority
    case.phase = spec.phase
    case.preconditions = list(spec.preconditions)
    case.steps = list(spec.steps)
    case.test_data = dict(spec.test_data)
    case.expected_result = spec.expected_result
    case.parameters = [dict(row) for row in spec.parameters]
    case.data_file = spec.data_file
    case.load_profile = spec.load_profile.model_dump() if spec.load_profile else None
    case.coverage_points = list(spec.coverage_points)
    case.depends_on = list(spec.depends_on)
    case.skip_if = spec.skip_if.model_dump() if spec.skip_if is not None else None
    case.for_each = spec.for_each.model_dump() if spec.for_each is not None else None
    case.auth_profile = (
        spec.auth_profile.strip() if spec.auth_profile and spec.auth_profile.strip() else None
    )
    case.data_checks = [rule.model_dump() for rule in spec.data_checks]
    case.pre_vars = [dump_pre_var_step(step) for step in spec.pre_vars]
    case.post_vars = [dump_pre_var_step(step) for step in spec.post_vars]
    case.request_data = dump_request_spec(spec.request)
    case.extract_rules = [dump_extract_rule(rule) for rule in spec.extract]
    case.assertions = [rule.model_dump() for rule in spec.assertions]
    if is_ai_generated is not None:
        case.is_ai_generated = is_ai_generated


def import_legacy_cases_directory(
    db: Session,
    *,
    cases_dir: Path,
    project_id: int | None = None,
) -> dict[str, int]:
    """将存量磁盘 cases/project_{pid} 下的 YAML 用例与 data/*.yaml 幂等导入数据库唯一事实源。"""
    from api_pilot.models import Project
    from api_pilot.services.case_risk import (
        assess_cases_risk_with_db,
        assess_single_case_risk_with_db,
    )

    if not cases_dir.is_dir():
        raise CaseYamlError(f"Legacy cases directory does not exist: {cases_dir}")

    dirs: list[tuple[int, Path]] = []
    if project_id is not None:
        pdir = cases_dir / f"project_{project_id}"
        if pdir.is_dir():
            dirs.append((project_id, pdir))
    else:
        for child in sorted(cases_dir.iterdir()):
            if child.is_dir() and child.name.startswith("project_"):
                raw_pid = child.name[len("project_") :]
                if raw_pid.isdigit():
                    dirs.append((int(raw_pid), child))

    data_files_imported = 0
    cases_created = 0
    cases_updated = 0
    ignored_files = {"environments.yaml", "suites.yaml", "contracts.yaml"}

    for pid, pdir in dirs:
        if db.get(Project, pid) is None:
            continue

        # 覆写 data/*.yaml 前冻结既有用例风险基线，防止 DDT 数据升级绕过审批
        existing_cases = list(
            db.scalars(select(TestCase).where(TestCase.project_id == pid)).all()
        )
        prev_risk_map = assess_cases_risk_with_db(db, existing_cases)
        prev_risk_by_id = {tc.id: prev_risk_map.get(tc.id) for tc in existing_cases}
        prev_review_by_id = {tc.id: tc.review_status for tc in existing_cases}

        data_dir = pdir / "data"
        if data_dir.is_dir():
            for df_path in sorted(data_dir.iterdir()):
                if not df_path.is_file() or df_path.suffix.lower() not in {".yaml", ".yml"}:
                    continue
                rows = read_project_data_file(pid, df_path.name, cases_dir=cases_dir)
                save_project_data_file(
                    pid,
                    df_path.name,
                    rows,
                    db=db,
                    cases_dir=cases_dir,
                    write_yaml_mirror=False,
                )
                data_files_imported += 1

        by_code = {tc.case_code: tc for tc in existing_cases if tc.case_code}
        touched_existing_ids: set[int] = set()
        for yaml_path in sorted(pdir.iterdir()):
            if (
                not yaml_path.is_file()
                or yaml_path.suffix.lower() not in {".yaml", ".yml"}
                or yaml_path.name in ignored_files
            ):
                continue
            try:
                raw_doc = safe_load_yaml_bounded(yaml_path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError, ValueError) as exc:
                raise CaseYamlError(f"Failed to read YAML file '{yaml_path}': {exc}") from exc
            if not isinstance(raw_doc, dict):
                continue
            spec = TestCaseSpec.model_validate(raw_doc)
            target = by_code.get(spec.case_code) if spec.case_code else None
            if target is None:
                raw_id = raw_doc.get("id")
                if isinstance(raw_id, int):
                    candidate = db.get(TestCase, raw_id)
                    if candidate is not None and candidate.project_id == pid:
                        target = candidate
            if target is None:
                target = TestCase(project_id=pid, endpoint_id=None)
                apply_spec_to_case(
                    target,
                    spec,
                    is_ai_generated=bool(raw_doc.get("is_ai_generated", False)),
                )
                new_risk = assess_single_case_risk_with_db(db, target)
                target.review_status = (
                    "draft" if new_risk.risk_level == "high" else "approved"
                )
                db.add(target)
                db.flush()
                if target.case_code:
                    by_code[target.case_code] = target
                cases_created += 1
            else:
                prev_risk = prev_risk_by_id.get(target.id)
                prev_review_status = prev_review_by_id.get(target.id)
                apply_spec_to_case(target, spec)
                updated_risk = assess_single_case_risk_with_db(db, target)
                if (
                    prev_risk is not None
                    and prev_risk.risk_level != "high"
                    and updated_risk.risk_level == "high"
                    and prev_review_status == "approved"
                ):
                    target.review_status = "draft"
                touched_existing_ids.add(target.id)
                cases_updated += 1

        # 仅 data/*.yaml 覆写也可能使未触碰的既有 approved 用例升级为高危
        untouched_approved_cases: list[TestCase] = []
        for tc in existing_cases:
            if tc.id in touched_existing_ids:
                continue
            if prev_review_by_id.get(tc.id) != "approved":
                continue
            prev_risk = prev_risk_by_id.get(tc.id)
            if prev_risk is not None and prev_risk.risk_level == "high":
                continue
            untouched_approved_cases.append(tc)
        if untouched_approved_cases:
            updated_risk_map = assess_cases_risk_with_db(db, untouched_approved_cases)
            for tc in untouched_approved_cases:
                risk = updated_risk_map.get(tc.id)
                if risk is not None and risk.risk_level == "high":
                    tc.review_status = "draft"
        db.commit()

    return {
        "projects_scanned": len(dirs),
        "data_files_imported": data_files_imported,
        "cases_created": cases_created,
        "cases_updated": cases_updated,
    }
