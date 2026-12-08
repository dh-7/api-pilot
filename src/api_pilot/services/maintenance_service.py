"""Production data lifecycle maintenance: run retention cleanup and SQLite online hot backups."""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import sqlite3
import tarfile
import tempfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.core.security import decrypt_secret_value, encrypt_secret_value
from api_pilot.models import AuditLog, Environment, LLMConfig, LLMUsageLog, TestRun
from api_pilot.schemas.auth import BackupRecordRead, RetentionCleanupResponse

_TERMINAL_STATUSES = ("completed", "failed", "cancelled")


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

    terminal_runs = list(
        db.scalars(
            select(TestRun)
            .where(TestRun.status.in_(_TERMINAL_STATUSES))
            .order_by(TestRun.id.desc())
        ).all()
    )

    now_utc = datetime.now(UTC)
    cutoff_utc = (
        now_utc - timedelta(days=effective_max_days) if effective_max_days > 0 else None
    )

    to_delete_ids: set[int] = set()
    by_suite: dict[int, list[TestRun]] = defaultdict(list)

    for run in terminal_runs:
        ref_dt = run.finished_at or run.started_at
        ref_utc = (
            (ref_dt.replace(tzinfo=UTC) if ref_dt.tzinfo is None else ref_dt.astimezone(UTC))
            if ref_dt is not None
            else None
        )
        if cutoff_utc is not None and ref_utc is not None and ref_utc < cutoff_utc:
            to_delete_ids.add(run.id)
        else:
            by_suite[run.suite_id].append(run)

    for _suite_id, suite_runs in by_suite.items():
        if effective_max_per_suite > 0 and len(suite_runs) > effective_max_per_suite:
            for overflow_run in suite_runs[effective_max_per_suite:]:
                to_delete_ids.add(overflow_run.id)

    deleted_runs = 0
    deleted_dirs = 0

    for run in terminal_runs:
        if run.id in to_delete_ids:
            db.delete(run)
            deleted_runs += 1
    if deleted_runs > 0:
        db.commit()

    if active_runs_dir.exists() and active_runs_dir.is_dir():
        for run_id in to_delete_ids:
            run_subdir = active_runs_dir / str(run_id)
            if run_subdir.exists() and run_subdir.is_dir():
                shutil.rmtree(run_subdir, ignore_errors=True)
                deleted_dirs += 1

        # Prune orphan numeric run directories not present in DB
        existing_db_ids = {str(rid) for rid in db.scalars(select(TestRun.id)).all()}
        for child in active_runs_dir.iterdir():
            if child.is_dir() and child.name.isdigit() and child.name not in existing_db_ids:
                shutil.rmtree(child, ignore_errors=True)
                deleted_dirs += 1

    deleted_audit_logs = 0
    if effective_audit_days > 0:
        audit_cutoff = (now_utc - timedelta(days=effective_audit_days)).replace(tzinfo=None)
        res_audit = db.execute(delete(AuditLog).where(AuditLog.created_at < audit_cutoff))
        deleted_audit_logs = int(getattr(res_audit, "rowcount", 0) or 0)

    deleted_llm_logs = 0
    if effective_llm_days > 0:
        llm_cutoff = (now_utc - timedelta(days=effective_llm_days)).replace(tzinfo=None)
        res_llm = db.execute(delete(LLMUsageLog).where(LLMUsageLog.created_at < llm_cutoff))
        deleted_llm_logs = int(getattr(res_llm, "rowcount", 0) or 0)

    if deleted_audit_logs > 0 or deleted_llm_logs > 0:
        db.commit()

    return RetentionCleanupResponse(
        deleted_runs=deleted_runs,
        deleted_run_dirs=deleted_dirs,
        deleted_audit_logs=deleted_audit_logs,
        deleted_llm_usage_logs=deleted_llm_logs,
        max_days=effective_max_days,
        max_runs_per_suite=effective_max_per_suite,
    )


def create_online_backup(
    *,
    database_url: str | None = None,
    cases_dir: Path | None = None,
    backups_dir: Path | None = None,
    keep_count: int | None = None,
    settings: Settings | None = None,
) -> BackupRecordRead:
    """Create a zero-downtime SQLite online hot backup + cases/ snapshot tarball."""
    active_settings = settings or get_settings()
    db_path = _resolve_sqlite_db_path(database_url or active_settings.database_url)
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database file does not exist: {db_path}")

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

        db_sha256 = hashlib.sha256(snapshot_db.read_bytes()).hexdigest()
        cases_file_count = (
            sum(1 for p in active_cases_dir.rglob("*") if p.is_file())
            if active_cases_dir.exists() and active_cases_dir.is_dir()
            else 0
        )
        manifest: dict[str, Any] = {
            "app_name": active_settings.app_name,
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

    # Rotate older archives beyond keep_count
    archives = sorted(
        target_backups_dir.glob("apipilot-backup-*.tar.gz"),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    for stale in archives[max_keep:]:
        stale.unlink(missing_ok=True)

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


def _validate_tar_members_safe(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    """校验 tar 归档所有成员路径安全，阻断绝对路径、.. 路径穿越及符号/硬链接。"""
    members = tar.getmembers()
    for member in members:
        if member.issym() or member.islnk():
            raise ValueError(f"Unsafe link entry in backup archive: {member.name!r}")
        raw_name = member.name.replace("\\", "/")
        if raw_name.startswith("/") or ":" in raw_name:
            raise ValueError(f"Unsafe absolute path in backup archive: {member.name!r}")
        parts = [p for p in raw_name.split("/") if p not in {"", "."}]
        if ".." in parts:
            raise ValueError(f"Path traversal detected in backup archive: {member.name!r}")
    return members


def verify_backup_archive(archive_path: Path) -> dict[str, Any]:
    """校验备份归档完整性（tar 安全路径、manifest、DB SHA-256 与 SQLite integrity_check）。"""
    resolved = archive_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Backup archive not found: {resolved}")

    with tempfile.TemporaryDirectory(prefix="apipilot-verify-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(resolved, "r:gz") as tar:
            members = _validate_tar_members_safe(tar)
            names = {m.name for m in members}
            if "api_pilot.db" not in names or "manifest.json" not in names:
                raise ValueError(
                    "Backup archive missing required 'api_pilot.db' or 'manifest.json'"
                )
            tar.extractall(path=tmp_dir, members=members, filter="data")

        manifest = json.loads((tmp_dir / "manifest.json").read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Invalid manifest.json in backup archive")

        db_file = tmp_dir / "api_pilot.db"
        actual_sha256 = hashlib.sha256(db_file.read_bytes()).hexdigest()
        expected_sha256 = manifest.get("db_sha256")
        if expected_sha256 and actual_sha256 != str(expected_sha256):
            raise ValueError(
                f"Backup DB checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
            )

        conn = sqlite3.connect(str(db_file))
        try:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            integrity = str(row[0]) if row else "failed"
        finally:
            conn.close()
        if integrity.lower() != "ok":
            raise ValueError(f"SQLite integrity_check failed: {integrity}")

        cases_dir_in_bak = tmp_dir / "cases"
        restored_cases_count = (
            sum(1 for p in cases_dir_in_bak.rglob("*") if p.is_file())
            if cases_dir_in_bak.is_dir()
            else 0
        )

    return {
        "ok": True,
        "archive": str(resolved),
        "schema_version": manifest.get("schema_version"),
        "created_at": manifest.get("created_at"),
        "db_sha256": actual_sha256,
        "cases_file_count": restored_cases_count,
        "integrity_check": integrity,
    }


def restore_from_backup(
    archive_path: Path,
    *,
    database_url: str | None = None,
    cases_dir: Path | None = None,
    dry_run: bool = False,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """校验并从在线热备份归档恢复 SQLite 数据库与 cases/ 目录（自动生成 .pre-restore 回滚点）。"""
    active_settings = settings or get_settings()
    report = verify_backup_archive(archive_path)
    target_db_path = _resolve_sqlite_db_path(database_url or active_settings.database_url)
    target_cases_dir = (
        cases_dir.resolve() if cases_dir is not None else Path(active_settings.cases_dir).resolve()
    )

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
            if target_cases_dir.exists():
                rollback_cases = target_cases_dir.with_name(
                    f"{target_cases_dir.name}.pre-restore-{stamp}"
                )
                shutil.move(str(target_cases_dir), str(rollback_cases))
                pre_restore_cases = str(rollback_cases)
            target_cases_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(extracted_cases, target_cases_dir)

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
                cfg.api_key = encrypt_secret_value(plain, secret_key=new_key)
                rotated_llm_configs += 1

        env_rows = list(db.scalars(select(Environment)).all())
        for env in env_rows:
            if isinstance(env.secret_vars, dict) and env.secret_vars:
                next_secrets: dict[str, str] = {}
                for k, v in env.secret_vars.items():
                    if v is None:
                        continue
                    plain = decrypt_secret_value(str(v), secret_key=old_key, strict=True)
                    next_secrets[str(k)] = encrypt_secret_value(plain, secret_key=new_key)
                    rotated_secret_entries += 1
                env.secret_vars = next_secrets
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