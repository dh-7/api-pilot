"""Production data lifecycle maintenance: run retention cleanup and SQLite online hot backups."""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Date, DateTime, delete, func, select, text, update
from sqlalchemy.engine.url import URL, make_url
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import (
    Base,
    create_db_engine,
    db_utc_datetime,
    normalize_database_url,
)
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.core.security import decrypt_secret_value, encrypt_secret_value
from api_pilot.models import (
    AiGenerationJob,
    AuditLog,
    CaseResult,
    Environment,
    LLMConfig,
    LLMUsageLog,
    TestRun,
)
from api_pilot.models.base import UTCDateTime
from api_pilot.schemas.auth import BackupRecordRead, RetentionCleanupResponse

_TERMINAL_STATUSES = ("completed", "failed", "cancelled", "timed_out", "interrupted")
_AI_JOB_TERMINAL_STATUSES = (
    "completed",
    "partial_completed",
    "failed",
    "cancelled",
    "interrupted",
)
MAX_BACKUP_TAR_MEMBERS = 10_000
MAX_BACKUP_SINGLE_FILE_BYTES = 512 * 1024 * 1024
MAX_BACKUP_TOTAL_EXTRACTED_BYTES = 1024 * 1024 * 1024
MAX_BACKUP_MANIFEST_BYTES = 1024 * 1024
MAX_BACKUP_LOGICAL_SNAPSHOT_BYTES = 256 * 1024 * 1024
_SCHEMA_VERSION_RE = re.compile(r"^[Vv](\d+)$")


def _resolve_sqlite_db_path(database_url: str) -> Path:
    """Extract filesystem path from a sqlite:/// URL."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        raise ValueError(f"Online backup only supports SQLite file URLs, got: {database_url!r}")
    raw_path = database_url[len(prefix) :]
    if raw_path in {"", ":memory:"} or raw_path.startswith(":memory:"):
        raise ValueError("Cannot create online file backup for in-memory SQLite database")
    return Path(raw_path).resolve()


def resolve_backups_dir(settings: Settings | None = None) -> Path:
    """Ensure and return the configured backups directory."""
    active_settings = settings or get_settings()
    path = Path(active_settings.backups_dir).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def cleanup_expired_runs(
    db: Session,
    *,
    runs_dir: Path | None = None,
    max_days: int | None = None,
    max_runs_per_suite: int | None = None,
    audit_max_days: int | None = None,
    llm_usage_max_days: int | None = None,
    settings: Settings | None = None,
) -> RetentionCleanupResponse:
    """Prune expired terminal TestRun rows, runs/{rid} dirs, and old audit/LLM logs."""
    active_settings = settings or get_settings()
    effective_max_days = (
        active_settings.retention_max_days if max_days is None else int(max_days)
    )
    effective_max_per_suite = (
        active_settings.retention_max_runs_per_suite
        if max_runs_per_suite is None
        else int(max_runs_per_suite)
    )
    effective_audit_days = (
        active_settings.audit_retention_days if audit_max_days is None else int(audit_max_days)
    )
    effective_llm_days = (
        active_settings.llm_usage_retention_days
        if llm_usage_max_days is None
        else int(llm_usage_max_days)
    )
    active_runs_dir = (runs_dir or Path(active_settings.runs_dir)).resolve()

    terminal_rows = db.execute(
        select(
            TestRun.id,
            TestRun.suite_id,
            TestRun.finished_at,
            TestRun.started_at,
        )
        .where(TestRun.status.in_(_TERMINAL_STATUSES))
        .order_by(TestRun.id.desc())
    ).all()

    now_utc = datetime.now(UTC)
    cutoff_utc = (
        now_utc - timedelta(days=effective_max_days) if effective_max_days > 0 else None
    )

    to_delete_ids: set[int] = set()
    by_suite: dict[int, list[int]] = defaultdict(list)

    for run_id, suite_id, finished_at, started_at in terminal_rows:
        ref_dt = finished_at or started_at
        ref_utc = (
            (ref_dt.replace(tzinfo=UTC) if ref_dt.tzinfo is None else ref_dt.astimezone(UTC))
            if ref_dt is not None
            else None
        )
        if cutoff_utc is not None and ref_utc is not None and ref_utc < cutoff_utc:
            to_delete_ids.add(int(run_id))
        else:
            by_suite[int(suite_id)].append(int(run_id))

    for _suite_id, suite_run_ids in by_suite.items():
        if effective_max_per_suite > 0 and len(suite_run_ids) > effective_max_per_suite:
            for overflow_run_id in suite_run_ids[effective_max_per_suite:]:
                to_delete_ids.add(overflow_run_id)

    deleted_runs = 0
    deleted_dirs = 0
    batch_size = 200
    sorted_delete_ids = sorted(to_delete_ids)

    for start in range(0, len(sorted_delete_ids), batch_size):
        batch = sorted_delete_ids[start : start + batch_size]
        db.execute(delete(CaseResult).where(CaseResult.run_id.in_(batch)))
        db.execute(
            update(TestRun)
            .where(TestRun.parent_run_id.in_(batch))
            .values(parent_run_id=None)
            .execution_options(synchronize_session=False)
        )
        res_runs = db.execute(delete(TestRun).where(TestRun.id.in_(batch)))
        deleted_runs += int(getattr(res_runs, "rowcount", 0) or 0)
        db.commit()

    # 若无过期批次删除，先释放前面 SELECT 开启的只读事务再扫描本地磁盘，避免长持事务
    if db.in_transaction():
        db.rollback()

    if active_runs_dir.exists() and active_runs_dir.is_dir():
        for run_id in sorted_delete_ids:
            run_subdir = active_runs_dir / str(run_id)
            if run_subdir.exists() and run_subdir.is_dir():
                shutil.rmtree(run_subdir, ignore_errors=True)
                deleted_dirs += 1

        deleted_dirs += prune_local_orphan_run_dirs(
            db,
            runs_dir=active_runs_dir,
            min_age_seconds=0.0,
            batch_size=batch_size,
        )

    deleted_audit_logs = 0
    if effective_audit_days > 0:
        audit_cutoff = db_utc_datetime(db, now_utc - timedelta(days=effective_audit_days))
        deleted_audit_logs = _delete_model_rows_in_batches(
            db,
            AuditLog,
            (AuditLog.created_at < audit_cutoff,),
        )

    deleted_llm_logs = 0
    if effective_llm_days > 0:
        llm_cutoff = db_utc_datetime(db, now_utc - timedelta(days=effective_llm_days))
        deleted_llm_logs = _delete_model_rows_in_batches(
            db,
            LLMUsageLog,
            (LLMUsageLog.created_at < llm_cutoff,),
        )

    deleted_ai_jobs = 0
    if cutoff_utc is not None:
        job_cutoff = db_utc_datetime(db, cutoff_utc)
        deleted_ai_jobs = _delete_model_rows_in_batches(
            db,
            AiGenerationJob,
            (
                AiGenerationJob.status.in_(_AI_JOB_TERMINAL_STATUSES),
                AiGenerationJob.finished_at.is_not(None),
                AiGenerationJob.finished_at < job_cutoff,
            ),
        )

    return RetentionCleanupResponse(
        deleted_runs=deleted_runs,
        deleted_run_dirs=deleted_dirs,
        deleted_audit_logs=deleted_audit_logs,
        deleted_llm_usage_logs=deleted_llm_logs,
        deleted_ai_jobs=deleted_ai_jobs,
        max_days=effective_max_days,
        max_runs_per_suite=effective_max_per_suite,
    )


def _delete_model_rows_in_batches(
    db: Session,
    model_cls: Any,
    where_clauses: tuple[Any, ...],
    *,
    batch_size: int = 500,
) -> int:
    """按主键分批删除过期日志/任务记录，避免大表全表 DELETE 触发语句超时与长行锁。"""
    total_deleted = 0
    while True:
        id_batch = list(
            db.scalars(
                select(model_cls.id)
                .where(*where_clauses)
                .order_by(model_cls.id.asc())
                .limit(batch_size)
            ).all()
        )
        if not id_batch:
            break
        res = db.execute(delete(model_cls).where(model_cls.id.in_(id_batch)))
        total_deleted += int(getattr(res, "rowcount", 0) or 0)
        db.commit()
    return total_deleted


def prune_local_orphan_run_dirs(
    db: Session,
    *,
    runs_dir: Path,
    skip_run_ids: set[int] | None = None,
    min_age_seconds: float = 3600.0,
    batch_size: int = 200,
) -> int:
    """清理本机 runs_dir 下对应数据库记录已删除的孤儿运行目录（无需全局排他锁）。"""
    active_runs_dir = runs_dir.resolve()
    if not active_runs_dir.exists() or not active_runs_dir.is_dir():
        return 0
    protected_ids = set(skip_run_ids or ())
    now_ts = time.time()
    numeric_dirs: list[tuple[int, Path]] = []
    for child in active_runs_dir.iterdir():
        if not (child.is_dir() and child.name.isdigit()):
            continue
        rid = int(child.name)
        if rid in protected_ids:
            continue
        if min_age_seconds > 0:
            try:
                if (now_ts - child.stat().st_mtime) < min_age_seconds:
                    continue
            except OSError:
                continue
        numeric_dirs.append((rid, child))

    deleted_dirs = 0
    for start in range(0, len(numeric_dirs), batch_size):
        chunk = numeric_dirs[start : start + batch_size]
        chunk_ids = [rid for rid, _path in chunk]
        existing_chunk_ids = set(
            db.scalars(select(TestRun.id).where(TestRun.id.in_(chunk_ids))).all()
        )
        # 释放只读事务再执行磁盘递归删除，防止慢盘/NFS 清理触发 PG idle_in_transaction 超时
        if db.in_transaction():
            db.rollback()
        for rid, child in chunk:
            if rid not in existing_chunk_ids:
                shutil.rmtree(child, ignore_errors=True)
                deleted_dirs += 1
    return deleted_dirs


def _rotate_backup_archives(target_backups_dir: Path, max_keep: int) -> None:
    """按最新时间保留前 max_keep 份归档，清理过期备份文件。"""
    archives = sorted(
        target_backups_dir.glob("apipilot-backup-*.tar.gz"),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    for stale in archives[max_keep:]:
        stale.unlink(missing_ok=True)


def _build_pg_cli_args_and_env(database_url: str) -> tuple[str, dict[str, str]]:
    """剥离连接串密码并经由 PGPASSWORD 环境变量传给 pg_dump/pg_restore，防止命令行泄露。"""
    normalized = normalize_database_url(database_url)
    url_obj = make_url(normalized)
    driver = "postgresql" if url_obj.drivername.startswith("postgresql") else url_obj.drivername
    password = url_obj.password
    safe_url = URL.create(
        drivername=driver,
        username=url_obj.username,
        password=None,
        host=url_obj.host,
        port=url_obj.port,
        database=url_obj.database,
        query=url_obj.query,
    ).render_as_string(hide_password=False)
    env = dict(os.environ)
    if password is not None:
        env["PGPASSWORD"] = str(password)
    else:
        env.pop("PGPASSWORD", None)
    return safe_url, env


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _replace_directory_contents_in_place(src_dir: Path, target_dir: Path) -> None:
    """在独立挂载点（如 Docker Volume）内原地原子替换目录内容并支持失败回滚。"""
    target_dir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(4)
    backup_name = f".pre-restore.{token}"
    backup_dir = target_dir / backup_name
    backup_dir.mkdir()
    moved_names: list[str] = []
    created_names: list[str] = []
    try:
        for child in list(target_dir.iterdir()):
            if child.name == backup_name or child.name.startswith(".pre-restore."):
                continue
            child.rename(backup_dir / child.name)
            moved_names.append(child.name)
        for item in src_dir.iterdir():
            dest = target_dir / item.name
            if item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)
            created_names.append(item.name)
    except Exception:
        for name in created_names:
            created_path = target_dir / name
            if created_path.is_dir():
                shutil.rmtree(created_path, ignore_errors=True)
            else:
                created_path.unlink(missing_ok=True)
        for name in moved_names:
            orig_path = backup_dir / name
            if orig_path.exists():
                orig_path.rename(target_dir / name)
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise
    else:
        shutil.rmtree(backup_dir, ignore_errors=True)


logger = logging.getLogger(__name__)


def _replace_directory_atomically(src_dir: Path, target_dir: Path) -> None:
    """使用同父目录暂存+原子改名替换目录；挂载点或 EBUSY/EXDEV 自动降级原地替换。"""
    if target_dir.exists() and os.path.ismount(target_dir):
        _replace_directory_contents_in_place(src_dir, target_dir)
        return
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(4)
    staging_dir = target_dir.parent / f".{target_dir.name}.restoring.{token}"
    backup_dir = target_dir.parent / f".{target_dir.name}.pre-restore.{token}"
    shutil.copytree(src_dir, staging_dir)
    moved_old = False
    try:
        if target_dir.exists():
            try:
                target_dir.rename(backup_dir)
                moved_old = True
            except OSError as exc:
                if exc.errno in {errno.EBUSY, errno.EXDEV}:
                    shutil.rmtree(staging_dir, ignore_errors=True)
                    _replace_directory_contents_in_place(src_dir, target_dir)
                    return
                raise
        staging_dir.rename(target_dir)
    except Exception:
        if moved_old and backup_dir.exists() and not target_dir.exists():
            try:
                backup_dir.rename(target_dir)
            except OSError:
                pass
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    else:
        if moved_old and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)


def _create_postgresql_pg_dump_backup(
    *,
    database_url: str,
    active_cases_dir: Path,
    target_backups_dir: Path,
    max_keep: int,
    active_settings: Settings,
) -> BackupRecordRead:
    """使用 pg_dump --format=custom 创建 PostgreSQL 在线热备包（PGPASSWORD 传密 + 超时控制）。"""
    pg_dump_bin = shutil.which("pg_dump")
    if not pg_dump_bin:
        raise ValueError(
            "pg_dump executable not found in PATH; use create_logical_snapshot_backup instead"
        )
    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    suffix = secrets.token_hex(3)
    filename = f"apipilot-backup-{stamp}-{suffix}.tar.gz"
    archive_path = target_backups_dir / filename
    safe_db_url, pg_env = _build_pg_cli_args_and_env(database_url)

    with tempfile.TemporaryDirectory(prefix="apipilot-pg-backup-") as tmp_str:
        tmp_dir = Path(tmp_str)
        dump_file = tmp_dir / "pg_dump.dump"
        try:
            subprocess.run(
                [
                    pg_dump_bin,
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    "--no-comments",
                    f"--file={dump_file}",
                    safe_db_url,
                ],
                env=pg_env,
                timeout=600,
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            err_detail = (exc.stderr or exc.stdout or "").strip()[-400:]
            raise RuntimeError(
                f"pg_dump failed with exit code {exc.returncode}: {err_detail}"
            ) from exc
        dump_sha256 = _sha256_file(dump_file)
        cases_file_count = (
            sum(1 for p in active_cases_dir.rglob("*") if p.is_file())
            if active_cases_dir.exists() and active_cases_dir.is_dir()
            else 0
        )
        manifest = {
            "app_name": active_settings.app_name,
            "backup_format": "pg_dump",
            "created_at": now.isoformat(),
            "schema_version": HEAD_MIGRATION_VERSION,
            "db_sha256": dump_sha256,
            "includes_cases": active_cases_dir.exists(),
            "cases_file_count": cases_file_count,
        }
        manifest_path = tmp_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        tmp_archive = target_backups_dir / f".{filename}.tmp"
        with tarfile.open(tmp_archive, mode="w:gz") as tar:
            tar.add(dump_file, arcname="pg_dump.dump")
            tar.add(manifest_path, arcname="manifest.json")
            if active_cases_dir.exists() and active_cases_dir.is_dir():
                tar.add(active_cases_dir, arcname="cases")
        tmp_archive.replace(archive_path)

    _rotate_backup_archives(target_backups_dir, max_keep)
    stat = archive_path.stat()
    return BackupRecordRead(
        filename=filename,
        size_bytes=int(stat.st_size),
        created_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
    )


def create_online_backup(
    *,
    db: Session | None = None,
    database_url: str | None = None,
    cases_dir: Path | None = None,
    backups_dir: Path | None = None,
    keep_count: int | None = None,
    settings: Settings | None = None,
) -> BackupRecordRead:
    """Create a zero-downtime online hot backup (SQLite backup or PG pg_dump/snapshot)."""
    active_settings = settings or get_settings()
    raw_url = (database_url or active_settings.database_url).strip()
    target_backups_dir = (
        backups_dir.resolve() if backups_dir is not None else resolve_backups_dir(active_settings)
    )
    target_backups_dir.mkdir(parents=True, exist_ok=True)
    active_cases_dir = (
        cases_dir.resolve() if cases_dir is not None else Path(active_settings.cases_dir).resolve()
    )
    max_keep = active_settings.backup_keep_count if keep_count is None else max(1, int(keep_count))

    normalized_url = normalize_database_url(raw_url)
    if normalized_url.startswith("postgresql"):
        if shutil.which("pg_dump"):
            return _create_postgresql_pg_dump_backup(
                database_url=normalized_url,
                active_cases_dir=active_cases_dir,
                target_backups_dir=target_backups_dir,
                max_keep=max_keep,
                active_settings=active_settings,
            )
        if db is not None:
            return create_logical_snapshot_backup(
                db,
                cases_dir=active_cases_dir,
                backups_dir=target_backups_dir,
                keep_count=max_keep,
                settings=active_settings,
            )
        engine = create_db_engine(normalized_url, apply_statement_timeout=False)
        try:
            with Session(engine, expire_on_commit=False) as temp_db:
                return create_logical_snapshot_backup(
                    temp_db,
                    cases_dir=active_cases_dir,
                    backups_dir=target_backups_dir,
                    keep_count=max_keep,
                    settings=active_settings,
                )
        finally:
            engine.dispose()

    db_path = _resolve_sqlite_db_path(raw_url)
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database file does not exist: {db_path}")

    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    suffix = secrets.token_hex(3)
    filename = f"apipilot-backup-{stamp}-{suffix}.tar.gz"
    archive_path = target_backups_dir / filename

    with tempfile.TemporaryDirectory(prefix="apipilot-backup-") as tmp_str:
        tmp_dir = Path(tmp_str)
        snapshot_db = tmp_dir / "api_pilot.db"
        src_conn = sqlite3.connect(str(db_path), timeout=30.0)
        dst_conn = sqlite3.connect(str(snapshot_db))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        db_sha256 = _sha256_file(snapshot_db)
        cases_file_count = (
            sum(1 for p in active_cases_dir.rglob("*") if p.is_file())
            if active_cases_dir.exists() and active_cases_dir.is_dir()
            else 0
        )
        manifest: dict[str, Any] = {
            "app_name": active_settings.app_name,
            "backup_format": "sqlite",
            "created_at": now.isoformat(),
            "schema_version": HEAD_MIGRATION_VERSION,
            "source_db": db_path.name,
            "db_sha256": db_sha256,
            "includes_cases": active_cases_dir.exists(),
            "cases_file_count": cases_file_count,
            "encryption_key_hint": (
                "Restore requires matching APIPILOT_ENCRYPTION_KEY (or APIPILOT_SECRET_KEY)"
            ),
        }
        manifest_path = tmp_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        tmp_archive = target_backups_dir / f".{filename}.tmp"
        with tarfile.open(tmp_archive, mode="w:gz") as tar:
            tar.add(snapshot_db, arcname="api_pilot.db")
            tar.add(manifest_path, arcname="manifest.json")
            if active_cases_dir.exists() and active_cases_dir.is_dir():
                tar.add(active_cases_dir, arcname="cases")
        tmp_archive.replace(archive_path)

    _rotate_backup_archives(target_backups_dir, max_keep)

    stat = archive_path.stat()
    return BackupRecordRead(
        filename=filename,
        size_bytes=int(stat.st_size),
        created_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
    )


def list_backups(
    *,
    backups_dir: Path | None = None,
    settings: Settings | None = None,
) -> list[BackupRecordRead]:
    """List available hot-backup archives sorted newest first."""
    active_settings = settings or get_settings()
    target_dir = (
        backups_dir.resolve() if backups_dir is not None else resolve_backups_dir(active_settings)
    )
    if not target_dir.exists():
        return []
    archives = sorted(
        target_dir.glob("apipilot-backup-*.tar.gz"),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    items: list[BackupRecordRead] = []
    for path in archives:
        stat = path.stat()
        items.append(
            BackupRecordRead(
                filename=path.name,
                size_bytes=int(stat.st_size),
                created_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
            )
        )
    return items


def resolve_backup_file_path(
    filename: str,
    *,
    backups_dir: Path | None = None,
    settings: Settings | None = None,
) -> Path:
    """Safely resolve a backup filename inside backups_dir, blocking path traversal."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError("Invalid backup filename")
    if not filename.endswith(".tar.gz"):
        raise ValueError("Invalid backup file extension")
    active_settings = settings or get_settings()
    target_dir = (
        backups_dir.resolve() if backups_dir is not None else resolve_backups_dir(active_settings)
    )
    candidate = (target_dir / filename).resolve()
    if not candidate.is_relative_to(target_dir) or not candidate.is_file():
        raise FileNotFoundError(f"Backup archive {filename!r} not found")
    return candidate


def _ensure_file_size_bounded(path: Path, *, max_bytes: int, label: str) -> None:
    """在加载 JSON 前校验文件字节上限，防止超大归档文件拖垮进程内存。"""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ValueError(f"Unable to inspect {label}: {exc}") from exc
    if size > max_bytes:
        raise ValueError(f"{label} exceeds size limit ({max_bytes} bytes): got {size} bytes")


def _load_json_file_bounded(path: Path, *, max_bytes: int, label: str) -> Any:
    """校验字节上限后解析 JSON 文件。"""
    _ensure_file_size_bounded(path, max_bytes=max_bytes, label=label)
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _parse_schema_version(raw_version: Any) -> int | None:
    if not isinstance(raw_version, str):
        return None
    match = _SCHEMA_VERSION_RE.match(raw_version.strip())
    if match is None:
        return None
    return int(match.group(1))


def _validate_backup_schema_version(
    schema_version: Any,
    *,
    allow_schema_mismatch: bool = False,
) -> None:
    """拒绝高于当前代码支持版本或格式不兼容的备份恢复，防止跨版本静默损坏。"""
    if schema_version is None:
        return
    if isinstance(schema_version, str) and not schema_version.strip():
        return
    if allow_schema_mismatch:
        return
    backup_num = _parse_schema_version(schema_version)
    head_num = _parse_schema_version(HEAD_MIGRATION_VERSION)
    if backup_num is None or head_num is None:
        raise ValueError(
            f"Backup schema_version {schema_version!r} is incompatible with current "
            f"HEAD_MIGRATION_VERSION {HEAD_MIGRATION_VERSION!r}: unsupported version format"
        )
    if backup_num > head_num:
        raise ValueError(
            f"Backup schema_version {schema_version!r} is incompatible with current "
            f"HEAD_MIGRATION_VERSION {HEAD_MIGRATION_VERSION!r}: backup schema is newer"
        )


def _validate_tar_members_safe(
    tar: tarfile.TarFile,
    *,
    max_members: int | None = None,
    max_single_file_bytes: int | None = None,
    max_total_extracted_bytes: int | None = None,
) -> list[tarfile.TarInfo]:
    """校验 tar 归档路径安全与解压体积配额，阻断路径穿越、链接及解压炸弹。"""
    member_limit = MAX_BACKUP_TAR_MEMBERS if max_members is None else int(max_members)
    single_limit = (
        MAX_BACKUP_SINGLE_FILE_BYTES
        if max_single_file_bytes is None
        else int(max_single_file_bytes)
    )
    total_limit = (
        MAX_BACKUP_TOTAL_EXTRACTED_BYTES
        if max_total_extracted_bytes is None
        else int(max_total_extracted_bytes)
    )
    members: list[tarfile.TarInfo] = []
    total_bytes = 0
    for member in tar:
        if len(members) >= member_limit:
            raise ValueError(f"Backup archive contains too many entries (limit {member_limit})")
        if member.issym() or member.islnk():
            raise ValueError(f"Unsafe link entry in backup archive: {member.name!r}")
        raw_name = member.name.replace("\\", "/")
        if raw_name.startswith("/") or ":" in raw_name:
            raise ValueError(f"Unsafe absolute path in backup archive: {member.name!r}")
        parts = [p for p in raw_name.split("/") if p not in {"", "."}]
        if ".." in parts:
            raise ValueError(f"Path traversal detected in backup archive: {member.name!r}")
        entry_size = max(0, int(member.size or 0))
        if not member.isdir():
            if entry_size > single_limit:
                raise ValueError(
                    f"Backup archive entry {member.name!r} exceeds single-file size limit "
                    f"({single_limit} bytes): got {entry_size} bytes"
                )
            total_bytes += entry_size
            if total_bytes > total_limit:
                raise ValueError(
                    f"Backup archive extracted size exceeds limit ({total_limit} bytes)"
                )
        members.append(member)
    return members


def verify_backup_archive(archive_path: Path) -> dict[str, Any]:
    """校验备份归档完整性（支持 SQLite、PostgreSQL pg_dump 与跨方言 logical_snapshot）。"""
    resolved = archive_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Backup archive not found: {resolved}")

    with tempfile.TemporaryDirectory(prefix="apipilot-verify-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(resolved, "r:gz") as tar:
            members = _validate_tar_members_safe(tar)
            names = {m.name for m in members}
            if "manifest.json" not in names:
                raise ValueError("Backup archive missing required 'manifest.json'")
            has_sqlite = "api_pilot.db" in names
            has_pg = "pg_dump.dump" in names
            has_logical = "logical_snapshot.json" in names
            if not (has_sqlite or has_pg or has_logical):
                raise ValueError(
                    "Backup archive missing database payload "
                    "('api_pilot.db', 'pg_dump.dump', or 'logical_snapshot.json')"
                )
            tar.extractall(path=tmp_dir, members=members, filter="data")

        manifest = _load_json_file_bounded(
            tmp_dir / "manifest.json",
            max_bytes=MAX_BACKUP_MANIFEST_BYTES,
            label="manifest.json",
        )
        if not isinstance(manifest, dict):
            raise ValueError("Invalid manifest.json in backup archive")

        backup_format = str(
            manifest.get("backup_format")
            or ("sqlite" if has_sqlite else ("pg_dump" if has_pg else "logical_snapshot"))
        )
        integrity = "ok"
        if has_sqlite:
            payload_file = tmp_dir / "api_pilot.db"
            actual_sha256 = _sha256_file(payload_file)
            expected_sha256 = manifest.get("db_sha256")
            if expected_sha256 and actual_sha256 != str(expected_sha256):
                raise ValueError(
                    f"Backup DB checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
                )
            conn = sqlite3.connect(str(payload_file))
            try:
                row = conn.execute("PRAGMA integrity_check;").fetchone()
                integrity = str(row[0]) if row else "failed"
            finally:
                conn.close()
            if integrity.lower() != "ok":
                raise ValueError(f"SQLite integrity_check failed: {integrity}")
        elif has_pg:
            payload_file = tmp_dir / "pg_dump.dump"
            actual_sha256 = _sha256_file(payload_file)
            expected_sha256 = manifest.get("db_sha256")
            if expected_sha256 and actual_sha256 != str(expected_sha256):
                raise ValueError(
                    f"Backup DB checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
                )
        else:
            payload_file = tmp_dir / "logical_snapshot.json"
            actual_sha256 = _sha256_file(payload_file)
            expected_sha256 = manifest.get("db_sha256")
            if expected_sha256 and actual_sha256 != str(expected_sha256):
                raise ValueError(
                    f"Backup DB checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
                )
            snap_obj = _load_json_file_bounded(
                payload_file,
                max_bytes=MAX_BACKUP_LOGICAL_SNAPSHOT_BYTES,
                label="logical_snapshot.json",
            )
            if not isinstance(snap_obj, dict) or not isinstance(snap_obj.get("tables"), dict):
                raise ValueError("Invalid logical_snapshot.json payload")

        cases_dir_in_bak = tmp_dir / "cases"
        restored_cases_count = (
            sum(1 for p in cases_dir_in_bak.rglob("*") if p.is_file())
            if cases_dir_in_bak.is_dir()
            else 0
        )

    return {
        "ok": True,
        "archive": str(resolved),
        "backup_format": backup_format,
        "schema_version": manifest.get("schema_version"),
        "created_at": manifest.get("created_at"),
        "db_sha256": actual_sha256,
        "cases_file_count": restored_cases_count,
        "integrity_check": integrity,
    }


def _json_safe_cell(val: Any) -> Any:
    """将数据库列值转换为 JSON 可序列化的基础类型。"""
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, date):
        return val.isoformat()
    return val


def create_logical_snapshot_backup(
    db: Session,
    *,
    cases_dir: Path | None = None,
    backups_dir: Path | None = None,
    keep_count: int | None = None,
    settings: Settings | None = None,
) -> BackupRecordRead:
    """创建跨数据库方言（SQLite / PostgreSQL REPEATABLE READ 一致性流式）逻辑快照备份包。"""
    active_settings = settings or get_settings()
    target_backups_dir = (
        backups_dir.resolve() if backups_dir is not None else resolve_backups_dir(active_settings)
    )
    target_backups_dir.mkdir(parents=True, exist_ok=True)
    active_cases_dir = (
        cases_dir.resolve() if cases_dir is not None else Path(active_settings.cases_dir).resolve()
    )
    max_keep = active_settings.backup_keep_count if keep_count is None else max(1, int(keep_count))

    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    suffix = secrets.token_hex(3)
    filename = f"apipilot-backup-{stamp}-{suffix}.tar.gz"
    archive_path = target_backups_dir / filename
    dialect_name = db.get_bind().dialect.name
    table_counts: dict[str, int] = {}

    pg_tx_open = False
    if dialect_name == "postgresql":
        if db.in_transaction():
            db.commit()
        db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        db.execute(text("SET LOCAL statement_timeout = 0"))
        db.execute(text("SET LOCAL idle_in_transaction_session_timeout = 0"))
        pg_tx_open = True

    try:
        with tempfile.TemporaryDirectory(prefix="apipilot-logical-backup-") as tmp_str:
            tmp_dir = Path(tmp_str)
            snapshot_path = tmp_dir / "logical_snapshot.json"
            all_tables = list(Base.metadata.sorted_tables)
            with snapshot_path.open("w", encoding="utf-8") as fh:
                fh.write("{\n")
                fh.write('  "format": "logical_snapshot",\n')
                fh.write(f'  "schema_version": {json.dumps(HEAD_MIGRATION_VERSION)},\n')
                fh.write(f'  "dialect": {json.dumps(dialect_name)},\n')
                fh.write(f'  "created_at": {json.dumps(now.isoformat())},\n')
                fh.write('  "tables": {\n')
                for t_idx, table in enumerate(all_tables):
                    fh.write(f"    {json.dumps(table.name)}: [")
                    row_count = 0
                    first_row = True
                    result_stream = db.execute(select(table).execution_options(yield_per=1000))
                    for row in result_stream.mappings():
                        serialized = {
                            col_name: _json_safe_cell(col_val)
                            for col_name, col_val in dict(row).items()
                        }
                        prefix = "\n      " if first_row else ",\n      "
                        fh.write(prefix + json.dumps(serialized, ensure_ascii=False))
                        first_row = False
                        row_count += 1
                    if row_count > 0:
                        fh.write("\n    ")
                    comma = "," if t_idx < len(all_tables) - 1 else ""
                    fh.write(f"]{comma}\n")
                    table_counts[table.name] = row_count
                fh.write("  }\n}\n")

            # 全表流式读完后立刻释放只读事务，禁止在 tar.gz 压缩阶段长持数据库事务
            if pg_tx_open:
                db.rollback()
                pg_tx_open = False

            snap_sha256 = _sha256_file(snapshot_path)
            cases_file_count = (
                sum(1 for p in active_cases_dir.rglob("*") if p.is_file())
                if active_cases_dir.exists() and active_cases_dir.is_dir()
                else 0
            )
            manifest = {
                "app_name": active_settings.app_name,
                "backup_format": "logical_snapshot",
                "created_at": now.isoformat(),
                "schema_version": HEAD_MIGRATION_VERSION,
                "dialect": dialect_name,
                "db_sha256": snap_sha256,
                "table_counts": table_counts,
                "includes_cases": active_cases_dir.exists(),
                "cases_file_count": cases_file_count,
            }
            manifest_path = tmp_dir / "manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

            tmp_archive = target_backups_dir / f".{filename}.tmp"
            with tarfile.open(tmp_archive, mode="w:gz") as tar:
                tar.add(snapshot_path, arcname="logical_snapshot.json")
                tar.add(manifest_path, arcname="manifest.json")
                if active_cases_dir.exists() and active_cases_dir.is_dir():
                    tar.add(active_cases_dir, arcname="cases")
            tmp_archive.replace(archive_path)
    finally:
        if pg_tx_open:
            db.rollback()

    _rotate_backup_archives(target_backups_dir, max_keep)
    stat = archive_path.stat()
    return BackupRecordRead(
        filename=filename,
        size_bytes=int(stat.st_size),
        created_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
    )


def restore_logical_snapshot_backup(
    db: Session,
    archive_path: Path,
    *,
    cases_dir: Path | None = None,
    dry_run: bool = False,
    allow_schema_mismatch: bool = False,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """从跨方言 logical_snapshot.tar.gz 恢复全部数据表并自动对齐自增序列。"""
    active_settings = settings or get_settings()
    report = verify_backup_archive(archive_path)
    _validate_backup_schema_version(
        report.get("schema_version"),
        allow_schema_mismatch=allow_schema_mismatch,
    )
    if report.get("backup_format") != "logical_snapshot":
        raise ValueError(
            f"Archive is {report.get('backup_format')}, not logical_snapshot"
        )
    target_cases_dir = (
        cases_dir.resolve() if cases_dir is not None else Path(active_settings.cases_dir).resolve()
    )
    if dry_run:
        return {
            **report,
            "dry_run": True,
            "restored": False,
            "target_cases_dir": str(target_cases_dir),
        }

    restored_rows = 0
    with tempfile.TemporaryDirectory(prefix="apipilot-logical-restore-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(archive_path.resolve(), "r:gz") as tar:
            members = _validate_tar_members_safe(tar)
            tar.extractall(path=tmp_dir, members=members, filter="data")

        snap_doc = _load_json_file_bounded(
            tmp_dir / "logical_snapshot.json",
            max_bytes=MAX_BACKUP_LOGICAL_SNAPSHOT_BYTES,
            label="logical_snapshot.json",
        )
        tables_data: dict[str, list[dict[str, Any]]] = dict(snap_doc.get("tables") or {})

        for table in reversed(Base.metadata.sorted_tables):
            db.execute(table.delete())

        for table in Base.metadata.sorted_tables:
            raw_rows = tables_data.get(table.name) or []
            if not raw_rows:
                continue
            self_ref_cols = [
                fk.parent.name
                for fk in table.foreign_keys
                if fk.column.table.name == table.name
            ]
            has_pk_id = "id" in table.c
            pending_self_refs: list[tuple[Any, dict[str, Any]]] = []
            typed_rows: list[dict[str, Any]] = []
            for raw_row in raw_rows:
                parsed_row: dict[str, Any] = {}
                for col in table.columns:
                    if col.name not in raw_row:
                        continue
                    val = raw_row[col.name]
                    if (
                        val is not None
                        and isinstance(col.type, (DateTime, UTCDateTime))
                        and isinstance(val, str)
                    ):
                        dt = datetime.fromisoformat(val)
                        if db.get_bind().dialect.name == "sqlite" and dt.tzinfo is not None:
                            dt = dt.astimezone(UTC).replace(tzinfo=None)
                        val = dt
                    elif val is not None and isinstance(col.type, Date) and isinstance(val, str):
                        val = date.fromisoformat(val)
                    parsed_row[col.name] = val
                if self_ref_cols and has_pk_id and parsed_row.get("id") is not None:
                    deferred: dict[str, Any] = {}
                    for ref_col in self_ref_cols:
                        if parsed_row.get(ref_col) is not None:
                            deferred[ref_col] = parsed_row[ref_col]
                            parsed_row[ref_col] = None
                    if deferred:
                        pending_self_refs.append((parsed_row["id"], deferred))
                typed_rows.append(parsed_row)
            if typed_rows:
                for start in range(0, len(typed_rows), 1000):
                    db.execute(table.insert(), typed_rows[start : start + 1000])
                restored_rows += len(typed_rows)
                if pending_self_refs:
                    db.flush()
                    for pk_val, refs in pending_self_refs:
                        db.execute(
                            table.update().where(table.c.id == pk_val).values(**refs)
                        )

        if db.get_bind().dialect.name == "postgresql":
            for table in Base.metadata.sorted_tables:
                if "id" in table.c and table.c.id.autoincrement:
                    max_id = db.scalar(select(func.max(table.c.id)))
                    if max_id is None:
                        db.execute(
                            text(
                                "SELECT setval(pg_get_serial_sequence(:tname, 'id'), 1, false)"
                            ),
                            {"tname": table.name},
                        )
                    else:
                        db.execute(
                            text(
                                "SELECT setval(pg_get_serial_sequence(:tname, 'id'), :val, true)"
                            ),
                            {"tname": table.name, "val": int(max_id)},
                        )
        db.commit()

        extracted_cases = tmp_dir / "cases"
        if extracted_cases.is_dir():
            _replace_directory_atomically(extracted_cases, target_cases_dir)

    return {
        **report,
        "dry_run": False,
        "restored": True,
        "restored_rows": restored_rows,
        "target_cases_dir": str(target_cases_dir),
    }


def restore_from_backup(
    archive_path: Path,
    *,
    database_url: str | None = None,
    cases_dir: Path | None = None,
    dry_run: bool = False,
    allow_schema_mismatch: bool = False,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """校验并从在线热备份归档恢复数据库（SQLite/PG）与 cases/ 目录。"""
    active_settings = settings or get_settings()
    report = verify_backup_archive(archive_path)
    _validate_backup_schema_version(
        report.get("schema_version"),
        allow_schema_mismatch=allow_schema_mismatch,
    )
    raw_url = (database_url or active_settings.database_url).strip()
    normalized_url = normalize_database_url(raw_url)
    target_cases_dir = (
        cases_dir.resolve() if cases_dir is not None else Path(active_settings.cases_dir).resolve()
    )

    if report.get("backup_format") == "logical_snapshot":
        engine = create_db_engine(normalized_url, apply_statement_timeout=False)
        try:
            with Session(engine, expire_on_commit=False) as restore_db:
                return restore_logical_snapshot_backup(
                    restore_db,
                    archive_path,
                    cases_dir=target_cases_dir,
                    dry_run=dry_run,
                    allow_schema_mismatch=allow_schema_mismatch,
                    settings=active_settings,
                )
        finally:
            engine.dispose()

    if report.get("backup_format") == "pg_dump":
        if not normalized_url.startswith("postgresql"):
            raise ValueError("pg_dump archive requires a PostgreSQL database_url")
        if dry_run:
            return {
                **report,
                "dry_run": True,
                "restored": False,
                "target_db": normalized_url.split("@")[-1],
                "target_cases_dir": str(target_cases_dir),
            }
        pg_restore_bin = shutil.which("pg_restore")
        if not pg_restore_bin:
            raise ValueError("pg_restore executable not found in PATH")
        with tempfile.TemporaryDirectory(prefix="apipilot-pg-restore-") as tmp_str:
            tmp_dir = Path(tmp_str)
            with tarfile.open(archive_path.resolve(), "r:gz") as tar:
                members = _validate_tar_members_safe(tar)
                tar.extractall(path=tmp_dir, members=members, filter="data")
            dump_file = tmp_dir / "pg_dump.dump"
            safe_db_url, pg_env = _build_pg_cli_args_and_env(normalized_url)
            try:
                subprocess.run(
                    [
                        pg_restore_bin,
                        "--clean",
                        "--if-exists",
                        "--no-owner",
                        "--no-privileges",
                        "--no-comments",
                        "--single-transaction",
                        "--exit-on-error",
                        f"--dbname={safe_db_url}",
                        str(dump_file),
                    ],
                    env=pg_env,
                    timeout=600,
                    check=True,
                    capture_output=True,
                    text=True,
                )
            except subprocess.CalledProcessError as exc:
                err_detail = (exc.stderr or exc.stdout or "").strip()[-400:]
                raise RuntimeError(
                    f"pg_restore failed with exit code {exc.returncode}: {err_detail}"
                ) from exc
            extracted_cases = tmp_dir / "cases"
            if extracted_cases.is_dir():
                _replace_directory_atomically(extracted_cases, target_cases_dir)
        return {
            **report,
            "dry_run": False,
            "restored": True,
            "target_db": normalized_url.split("@")[-1],
            "target_cases_dir": str(target_cases_dir),
        }

    target_db_path = _resolve_sqlite_db_path(raw_url)

    if dry_run:
        return {
            **report,
            "dry_run": True,
            "restored": False,
            "target_db": str(target_db_path),
            "target_cases_dir": str(target_cases_dir),
        }

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    pre_restore_db: str | None = None
    pre_restore_cases: str | None = None

    with tempfile.TemporaryDirectory(prefix="apipilot-restore-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(archive_path.resolve(), "r:gz") as tar:
            members = _validate_tar_members_safe(tar)
            tar.extractall(path=tmp_dir, members=members, filter="data")

        target_db_path.parent.mkdir(parents=True, exist_ok=True)
        if target_db_path.is_file():
            rollback_db = target_db_path.with_name(f"{target_db_path.name}.pre-restore-{stamp}")
            src_cur = sqlite3.connect(str(target_db_path), timeout=30.0)
            dst_cur = sqlite3.connect(str(rollback_db))
            try:
                src_cur.backup(dst_cur)
            finally:
                dst_cur.close()
                src_cur.close()
            pre_restore_db = str(rollback_db)

        restored_src_db = tmp_dir / "api_pilot.db"
        staged_db = target_db_path.with_name(f".{target_db_path.name}.restore-tmp")
        src_conn = sqlite3.connect(str(restored_src_db))
        dst_conn = sqlite3.connect(str(staged_db))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        for sidecar_suffix in ("-wal", "-shm"):
            sidecar = Path(f"{target_db_path}{sidecar_suffix}")
            sidecar.unlink(missing_ok=True)
        staged_db.replace(target_db_path)

        extracted_cases = tmp_dir / "cases"
        if extracted_cases.is_dir():
            # 仅在非挂载点且父目录可写时生成外部回滚副本，兼容 readOnlyRootFilesystem 容器
            if (
                target_cases_dir.exists()
                and not os.path.ismount(target_cases_dir)
                and os.access(target_cases_dir.parent, os.W_OK)
            ):
                rollback_cases = target_cases_dir.with_name(
                    f"{target_cases_dir.name}.pre-restore-{stamp}"
                )
                try:
                    shutil.copytree(target_cases_dir, rollback_cases)
                    pre_restore_cases = str(rollback_cases)
                except OSError as exc:
                    logger.warning(
                        "Skipping external pre-restore cases snapshot (%s): %s",
                        rollback_cases,
                        exc,
                    )
                    pre_restore_cases = None
            elif target_cases_dir.exists():
                logger.warning(
                    "Target cases dir %s is a mount point or parent is read-only; "
                    "delegating rollback directly to in-place atomic replacement",
                    target_cases_dir,
                )
            _replace_directory_atomically(extracted_cases, target_cases_dir)

    return {
        **report,
        "dry_run": False,
        "restored": True,
        "target_db": str(target_db_path),
        "target_cases_dir": str(target_cases_dir),
        "pre_restore_db": pre_restore_db,
        "pre_restore_cases_dir": pre_restore_cases,
    }


def rotate_encrypted_secrets(
    db: Session,
    *,
    old_key: str,
    new_key: str,
) -> dict[str, int]:
    """在单事务内将全部 LLMConfig 与 Environment 密文从 old_key 轮转重加密至 new_key。"""
    if not old_key or not new_key:
        raise ValueError("Both old_key and new_key must be non-empty")
    if len(new_key.strip()) < 32:
        raise ValueError("new_key must be at least 32 characters long")

    rotated_llm_configs = 0
    rotated_environments = 0
    rotated_secret_entries = 0

    try:
        llm_rows = list(db.scalars(select(LLMConfig)).all())
        for cfg in llm_rows:
            if cfg.api_key:
                plain = decrypt_secret_value(cfg.api_key, secret_key=old_key, strict=True)
                cfg.api_key = encrypt_secret_value(plain, secret_key=new_key, force=True)
                rotated_llm_configs += 1

        env_rows = list(db.scalars(select(Environment)).all())
        for env in env_rows:
            env_touched = False
            if isinstance(env.secret_vars, dict) and env.secret_vars:
                next_secrets: dict[str, str] = {}
                for k, v in env.secret_vars.items():
                    if v is None:
                        continue
                    plain = decrypt_secret_value(str(v), secret_key=old_key, strict=True)
                    next_secrets[str(k)] = encrypt_secret_value(
                        plain, secret_key=new_key, force=True
                    )
                    rotated_secret_entries += 1
                env.secret_vars = next_secrets
                env_touched = True
            if isinstance(env.helper_hooks, dict) and env.helper_hooks:
                next_hooks: dict[str, Any] = {}
                hooks_changed = False
                for h_name, h_cfg in env.helper_hooks.items():
                    if not isinstance(h_cfg, dict):
                        next_hooks[h_name] = h_cfg
                        continue
                    h_copy = dict(h_cfg)
                    sec_hdrs = h_copy.get("secret_headers")
                    if isinstance(sec_hdrs, dict) and sec_hdrs:
                        next_sec_hdrs: dict[str, str] = {}
                        for hk, hv in sec_hdrs.items():
                            if hv is None:
                                continue
                            plain = decrypt_secret_value(
                                str(hv), secret_key=old_key, strict=True
                            )
                            next_sec_hdrs[str(hk)] = encrypt_secret_value(
                                plain, secret_key=new_key, force=True
                            )
                            rotated_secret_entries += 1
                        h_copy["secret_headers"] = next_sec_hdrs
                        hooks_changed = True
                    next_hooks[h_name] = h_copy
                if hooks_changed:
                    env.helper_hooks = next_hooks
                    env_touched = True
            if env_touched:
                rotated_environments += 1

        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "llm_configs": rotated_llm_configs,
        "environments": rotated_environments,
        "secret_entries": rotated_secret_entries,
    }