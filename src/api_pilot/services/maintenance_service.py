"""Production data lifecycle maintenance: run retention cleanup and SQLite online hot backups."""

from __future__ import annotations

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

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.models import TestRun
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
    settings: Settings | None = None,
) -> RetentionCleanupResponse:
    """Prune expired terminal TestRun rows and their runs/{rid} directories."""
    active_settings = settings or get_settings()
    effective_max_days = (
        active_settings.retention_max_days if max_days is None else int(max_days)
    )
    effective_max_per_suite = (
        active_settings.retention_max_runs_per_suite
        if max_runs_per_suite is None
        else int(max_runs_per_suite)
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

    return RetentionCleanupResponse(
        deleted_runs=deleted_runs,
        deleted_run_dirs=deleted_dirs,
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

        manifest: dict[str, Any] = {
            "app_name": active_settings.app_name,
            "created_at": now.isoformat(),
            "schema_version": HEAD_MIGRATION_VERSION,
            "source_db": db_path.name,
            "includes_cases": active_cases_dir.exists(),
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