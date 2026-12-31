"""运维、分布式 Worker、迁移、评测与 Pytest 导出子命令。"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from api_pilot.cli.common import (
    EXIT_CONFIG_ERROR,
    EXIT_SUCCESS,
    EXIT_TEST_FAILED,
    _format_cli_error,
)
from api_pilot.core.config import get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.migrations import MIGRATIONS, get_migration_status
from api_pilot.core.observability import configure_logging
from api_pilot.models import Environment, TestSuite
from api_pilot.services.case_storage import import_legacy_cases_directory
from api_pilot.services.llm_eval_service import (
    render_eval_markdown_report,
    run_llm_golden_evaluation,
)
from api_pilot.services.maintenance_service import (
    _resolve_sqlite_db_path,
    _sha256_file,
    create_online_backup,
    resolve_backup_file_path,
    restore_from_backup,
    rotate_encrypted_secrets,
)
from api_pilot.services.worker_service import resolve_worker_health_file, run_worker_loop


def _cmd_backup(args: argparse.Namespace) -> int:
    """执行一次零停机在线数据库与 cases/ 备份并输出归档信息与 SHA-256。"""
    settings = get_settings()
    db_url = (args.database_url or settings.database_url).strip()
    backups_dir = Path(args.backups_dir) if args.backups_dir else None
    cases_dir = Path(args.cases_dir) if args.cases_dir else None
    keep_count = int(args.keep_count) if args.keep_count is not None else None
    try:
        record = create_online_backup(
            database_url=db_url,
            backups_dir=backups_dir,
            cases_dir=cases_dir,
            keep_count=keep_count,
            settings=settings,
        )
        effective_settings = (
            settings.model_copy(update={"backups_dir": str(backups_dir)})
            if backups_dir is not None
            else settings
        )
        archive_path = resolve_backup_file_path(record.filename, settings=effective_settings)
        payload = {
            "filename": record.filename,
            "path": str(archive_path),
            "size_bytes": record.size_bytes,
            "created_at": record.created_at,
            "archive_sha256": _sha256_file(archive_path),
        }
    except (
        FileNotFoundError,
        ValueError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        SQLAlchemyError,
        tarfile.TarError,
    ) as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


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
    except (
        FileNotFoundError,
        ValueError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        SQLAlchemyError,
        tarfile.TarError,
    ) as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


_ROTATE_OLD_KEY_ENV = "APIPILOT_OLD_ENCRYPTION_KEY"
_ROTATE_NEW_KEY_ENV = "APIPILOT_NEW_ENCRYPTION_KEY"


def _clean_rotate_key(value: Any) -> str | None:
    """将密钥输入收敛为非空原始字符串，保持密钥内容不被静默改写。"""
    if not isinstance(value, str):
        return None
    return value if value.strip() else None


def _stdin_is_interactive() -> bool:
    stdin = getattr(sys, "stdin", None)
    isatty = getattr(stdin, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except (OSError, ValueError):
        return False


def _read_stdin_key_pair() -> tuple[str | None, str | None]:
    stdin = getattr(sys, "stdin", None)
    readline = getattr(stdin, "readline", None)
    if not callable(readline):
        return None, None
    raw_old = readline()
    raw_new = readline()
    old_line = raw_old.rstrip("\r\n") if isinstance(raw_old, str) else ""
    new_line = raw_new.rstrip("\r\n") if isinstance(raw_new, str) else ""
    return _clean_rotate_key(old_line), _clean_rotate_key(new_line)


def _resolve_rotate_key_pair(args: argparse.Namespace) -> tuple[str, str]:
    """按 argv > --stdin > 环境变量 > 交互式 getpass 顺序解析轮转密钥。"""
    raw_old_arg = getattr(args, "old_key", None)
    raw_new_arg = getattr(args, "new_key", None)
    old_key = _clean_rotate_key(raw_old_arg)
    new_key = _clean_rotate_key(raw_new_arg)
    if raw_old_arg is not None or raw_new_arg is not None:
        print(
            "Security notice: passing encryption keys via command-line arguments is "
            "discouraged; prefer --stdin or APIPILOT_OLD_ENCRYPTION_KEY / "
            "APIPILOT_NEW_ENCRYPTION_KEY environment variables.",
            file=sys.stderr,
        )

    if getattr(args, "stdin", False):
        stdin_old, stdin_new = _read_stdin_key_pair()
        if old_key is None:
            old_key = stdin_old
        if new_key is None:
            new_key = stdin_new

    if old_key is None:
        old_key = _clean_rotate_key(os.environ.get(_ROTATE_OLD_KEY_ENV))
    if new_key is None:
        new_key = _clean_rotate_key(os.environ.get(_ROTATE_NEW_KEY_ENV))

    if (old_key is None or new_key is None) and _stdin_is_interactive():
        if old_key is None:
            old_key = _clean_rotate_key(getpass.getpass("Old encryption key: "))
        if new_key is None:
            new_key = _clean_rotate_key(getpass.getpass("New encryption key: "))

    if old_key is None or new_key is None:
        raise ValueError(
            "Both old and new encryption keys are required via --old-key/--new-key, "
            "--stdin, APIPILOT_OLD_ENCRYPTION_KEY/APIPILOT_NEW_ENCRYPTION_KEY, "
            "or an interactive prompt"
        )
    return old_key, new_key


def _cmd_rotate_key(args: argparse.Namespace) -> int:
    settings = get_settings()
    db_url = args.database_url or settings.database_url
    try:
        old_key, new_key = _resolve_rotate_key_pair(args)
    except (ValueError, OSError) as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    key_secrets = (old_key, new_key)
    engine: Engine | None = None
    try:
        engine = create_db_engine(db_url)
        init_db(engine)
        factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        with factory() as db:
            summary = rotate_encrypted_secrets(
                db,
                old_key=old_key,
                new_key=new_key,
            )
    except Exception as exc:
        print(f"Error: {_format_cli_error(exc, secrets=key_secrets)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        if engine is not None:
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
    # 独立 Worker 强制按 worker 模式校验与运行，防止漏配 RUN_DISPATCH_MODE 绕过门禁
    update_fields: dict[str, Any] = {"run_dispatch_mode": "worker"}
    if args.database_url:
        update_fields["database_url"] = str(args.database_url)
    if args.redis_url:
        update_fields["redis_url"] = str(args.redis_url)
    if args.enable_scheduler:
        update_fields["enable_scheduler"] = True
    active_settings = base_settings.model_copy(update=update_fields)
    configure_logging(app_env=active_settings.app_env)

    # 独立 Worker 启动同样强制执行生产基线校验（Fail-Fast 拦截缺密钥/Redis/SQLite 误配）
    from api_pilot.main import validate_production_baseline

    try:
        validate_production_baseline(active_settings, db_has_superadmin=True)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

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

    if not getattr(args, "heartbeat_only", False):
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
    engine: Engine | None = None
    try:
        engine = create_db_engine(db_url, apply_statement_timeout=False)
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
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        if engine is not None:
            engine.dispose()


def _cmd_eval_llm(args: argparse.Namespace) -> int:
    try:
        settings = get_settings()
        report = asyncio.run(
            run_llm_golden_evaluation(
                llm_mode=args.llm_mode,
                llm_config_id=args.llm_config_id,
                llm_timeout_seconds=args.timeout,
                scenario=args.scenario,
                domain_context_mode=getattr(args, "domain_context_mode", "none"),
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
    except Exception as exc:
        print(f"Error: {_format_cli_error(exc)}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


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
