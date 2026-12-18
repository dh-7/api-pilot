"""M1 专项测试：Alembic 双方言迁移、V007 存量库平滑升级与数据库唯一事实源。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import yaml
from sqlalchemy import inspect, text
from sqlalchemy.orm import sessionmaker

from api_pilot import cli
from api_pilot.core.db import create_db_engine, init_db, normalize_database_url
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status
from api_pilot.models import Project, ProjectDataFile, TestCase
from api_pilot.services.case_storage import (
    hydrate_case_from_yaml,
    load_case_execution_payload,
    read_project_data_file,
    save_case_yaml,
    save_project_data_file,
)


def test_normalize_database_url_for_postgresql_and_sqlite() -> None:
    """验证 postgresql:// 与 postgres:// 连接串自动规范化为 psycopg v3 前缀。"""
    assert normalize_database_url("postgresql://u:p@db:5432/app") == (
        "postgresql+psycopg://u:p@db:5432/app"
    )
    assert normalize_database_url("postgres://u:p@db:5432/app") == (
        "postgresql+psycopg://u:p@db:5432/app"
    )
    assert normalize_database_url("sqlite:///./api_pilot.db") == "sqlite:///./api_pilot.db"


def test_init_db_upgrades_v007_database_to_v008_and_syncs_alembic(tmp_path: Path) -> None:
    """模拟仅迁移至 V007 的存量数据库，验证平滑升级到 V008 且保留现有用例默认已审批。"""
    db_file = tmp_path / "legacy_v007.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY, name VARCHAR(200) NOT NULL)")
    conn.execute("INSERT INTO projects (id, name) VALUES (1, 'Legacy V007')")
    conn.execute(
        """
        CREATE TABLE test_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            name VARCHAR(255) NOT NULL,
            case_type VARCHAR(32) NOT NULL DEFAULT 'positive',
            request_data JSON NOT NULL DEFAULT '{}',
            extract_rules JSON NOT NULL DEFAULT '[]',
            assertions JSON NOT NULL DEFAULT '[]',
            is_ai_generated BOOLEAN NOT NULL DEFAULT 0,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute("INSERT INTO test_cases (project_id, name) VALUES (1, '旧版已有用例')")
    conn.execute(
        """
        CREATE TABLE schema_migrations (
            version VARCHAR(32) PRIMARY KEY,
            name VARCHAR(200) NOT NULL,
            checksum VARCHAR(64) NOT NULL,
            applied_at VARCHAR(64) NOT NULL
        )
        """
    )
    for ver in ("V001", "V002", "V003", "V004", "V005", "V006", "V007"):
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) "
            "VALUES (?, ?, 'deadbeef', '2026-01-01T00:00:00Z')",
            (ver, f"mig_{ver}"),
        )
    conn.commit()
    conn.close()

    engine = create_db_engine(f"sqlite:///{db_file}")
    try:
        init_db(engine)
        status_info = get_migration_status(engine)
        assert status_info["head_version"] == HEAD_MIGRATION_VERSION == "V011"
        assert status_info["current_version"] == "V011"
        assert status_info["up_to_date"] is True

        insp = inspect(engine)
        assert insp.has_table("project_data_files")
        assert insp.has_table("ai_generation_jobs")
        assert insp.has_table("mock_stubs")
        assert insp.has_table("alembic_version")
        case_cols = {c["name"] for c in insp.get_columns("test_cases")}
        assert {"review_status", "reviewed_by", "reviewed_at"}.issubset(case_cols)
        run_cols = {c["name"] for c in insp.get_columns("test_runs")}
        assert {"worker_id", "lease_expires_at", "timeout_seconds", "allow_draft"}.issubset(
            run_cols
        )

        with engine.connect() as sa_conn:
            alembic_rev = sa_conn.execute(
                text("SELECT version_num FROM alembic_version LIMIT 1")
            ).scalar()
            assert alembic_rev == "V011"
            review_status = sa_conn.execute(
                text("SELECT review_status FROM test_cases WHERE id = 1")
            ).scalar()
            assert review_status == "approved"
    finally:
        engine.dispose()


def test_db_ssot_data_files_and_import_legacy_cases_cli(
    tmp_path: Path,
    capsys: object,
) -> None:
    """验证 DB 唯一事实源（忽略磁盘篡改）及 import-legacy-cases 幂等迁移 CLI。"""
    db_file = tmp_path / "ssot.db"
    db_url = f"sqlite:///{db_file}"
    cases_dir = tmp_path / "cases"
    engine = create_db_engine(db_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        with factory() as db:
            proj = Project(name="SSOT Proj")
            db.add(proj)
            db.commit()
            db.refresh(proj)
            pid = proj.id

            # 1) DDT 数据文件以 DB 为唯一事实源，即使删除本地镜像文件仍可执行读取
            save_project_data_file(
                pid,
                "users.yaml",
                [{"username": "alice", "expected": 200}],
                db=db,
                cases_dir=cases_dir,
                write_yaml_mirror=False,
            )
            assert not (cases_dir / f"project_{pid}" / "data" / "users.yaml").exists()
            rows = read_project_data_file(pid, "data/users.yaml", db=db, cases_dir=cases_dir)
            assert rows == [{"username": "alice", "expected": 200}]

            # 2) 用例不依赖本地磁盘 YAML，hydrate_case_from_yaml 不再被磁盘文件覆盖
            tc = TestCase(
                project_id=pid,
                case_code="TC_SSOT_001",
                name="数据库真值用例",
                case_type="positive",
                data_file="data/users.yaml",
                request_data={"method": "GET", "path": "/health"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add(tc)
            save_case_yaml(db, tc, cases_dir=cases_dir, write_yaml_mirror=True)
            assert tc.yaml_path is not None
            Path(tc.yaml_path).write_text(
                yaml.safe_dump(
                    {"name": "磁盘篡改标题", "request": {"method": "GET", "path": "/x"}}
                ),
                encoding="utf-8",
            )
            hydrated = hydrate_case_from_yaml(tc)
            assert hydrated.name == "数据库真值用例"
            exec_payload = load_case_execution_payload(tc, db=db, cases_dir=cases_dir)
            assert exec_payload["name"] == "数据库真值用例"
            assert exec_payload["dataset_rows"] == [{"username": "alice", "expected": 200}]

        # 3) 构造存量磁盘项目并调用 import-legacy-cases CLI 导入
        with factory() as db:
            legacy_proj = Project(name="Legacy Disk Proj")
            db.add(legacy_proj)
            db.commit()
            db.refresh(legacy_proj)
            lpid = legacy_proj.id

        l_dir = cases_dir / f"project_{lpid}"
        (l_dir / "data").mkdir(parents=True, exist_ok=True)
        (l_dir / "data" / "matrix.yaml").write_text(
            yaml.safe_dump({"rows": [{"id": 10}, {"id": 20}]}, allow_unicode=True),
            encoding="utf-8",
        )
        (l_dir / "TC_LEGACY_001_1.yaml").write_text(
            yaml.safe_dump(
                {
                    "case_code": "TC_LEGACY_001",
                    "module": "orders",
                    "name": "存量磁盘用例",
                    "case_type": "positive",
                    "priority": "P1",
                    "request": {"method": "GET", "path": "/orders"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    "data_file": "data/matrix.yaml",
                },
                allow_unicode=True,
                sort_keys=False,
            ),
            encoding="utf-8",
        )

        exit_code = cli.main(
            [
                "import-legacy-cases",
                "--cases-dir",
                str(cases_dir),
                "--project-id",
                str(lpid),
                "--database-url",
                db_url,
            ]
        )
        assert exit_code == 0
        captured = capsys.readouterr()  # type: ignore[attr-defined]
        summary = json.loads(captured.out)
        assert summary["imported"] is True
        assert summary["data_files_imported"] == 1
        assert summary["cases_created"] == 1

        with factory() as db:
            df = (
                db.query(ProjectDataFile)
                .filter_by(project_id=lpid, filename="matrix.yaml")
                .first()
            )
            assert df is not None and len(df.rows_json) == 2
            imported_tc = (
                db.query(TestCase)
                .filter_by(project_id=lpid, case_code="TC_LEGACY_001")
                .first()
            )
            assert imported_tc is not None
            assert imported_tc.review_status == "approved"
    finally:
        engine.dispose()
