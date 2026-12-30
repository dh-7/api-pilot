"""R1-WP01b 回归：V018 ORM 对齐、脏库在线升级、双库离线 SQL 与 JsonVariant NULL 语义。"""

from __future__ import annotations

import io
import re
import sqlite3
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from alembic.config import Config as AlembicConfig
from sqlalchemy import Engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from alembic import command as alembic_command
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status
from api_pilot.models import (
    AuditLog,
    CaseRevision,
    Environment,
    LLMConfig,
    MockStub,
    Project,
    TestCase,
    TestRun,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_V018_INDEX_NAMES = (
    "uq_case_revisions_case_id_version",
    "uq_test_cases_project_case_code",
    "uq_llm_configs_single_default",
)
_INSERT_PROJECT_SQL = """
INSERT INTO projects (id, name, auto_approve_on_trial_pass, created_at)
VALUES (1, 'V018 Dirty Project', 0, '2026-01-01 00:00:00')
"""
_INSERT_TEST_CASE_SQL = """
INSERT INTO test_cases (
    id, project_id, case_code, module, name, case_type, priority, phase,
    preconditions, steps, test_data, expected_result, parameters,
    coverage_points, depends_on, data_checks, pre_vars, post_vars,
    version, request_data, extract_rules, assertions, is_ai_generated,
    review_status, updated_at
) VALUES (
    :id, 1, :case_code, 'default', :name, 'positive', 'P1', 'main',
    :preconditions, '[]', '{}', '', '[]',
    '[]', '[]', '[]', '[]', '[]',
    1, '{}', '[]', '[]', 0,
    'approved', '2026-01-01 00:00:00'
)
"""
_INSERT_ENVIRONMENT_SQL = """
INSERT INTO environments (
    id, project_id, name, base_url, global_vars, secret_vars, default_headers,
    verify_tls, service_urls, auth_config, auth_profiles, data_sources,
    pre_var_presets, helper_hooks, created_at
) VALUES (
    1, 1, 'dirty env', 'http://127.0.0.1:8001', 'null', '{}', '{}',
    1, '{}', 'null', '{}', '{}',
    '{}', '{}', '2026-01-01 00:00:00'
)
"""
_INSERT_CASE_REVISION_SQL = """
INSERT INTO case_revisions (
    id, case_id, version, snapshot_json, change_summary, source, created_at
) VALUES (:id, 1, 1, '{}', '', 'manual', '2026-01-01 00:00:00')
"""
_INSERT_LLM_CONFIG_SQL = """
INSERT INTO llm_configs (
    id, name, provider, base_url, api_key, model, is_default, created_at
) VALUES (
    :id, :name, 'openai', 'http://127.0.0.1:9', 'sk-dirty-test-key',
    'test-model', 1, '2026-01-01 00:00:00'
)
"""


def _alembic_config(db_url: str) -> AlembicConfig:
    cfg = AlembicConfig(str(_PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_PROJECT_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_logging_config"] = True
    return cfg


def _session_factory(db_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def _make_llm_config(name: str, *, is_default: bool) -> LLMConfig:
    return LLMConfig(
        name=name,
        provider="openai",
        base_url="http://127.0.0.1:9/v1",
        api_key=f"sk-{name}-1234567890",
        model="test-model",
        is_default=is_default,
    )


def _assert_v018_indexes(db_engine: Engine) -> None:
    inspector = inspect(db_engine)
    table_indexes = {
        "case_revisions": "uq_case_revisions_case_id_version",
        "test_cases": "uq_test_cases_project_case_code",
        "llm_configs": "uq_llm_configs_single_default",
    }
    for table_name, index_name in table_indexes.items():
        indexes = {idx["name"]: idx for idx in inspector.get_indexes(table_name)}
        assert index_name in indexes
        assert bool(indexes[index_name]["unique"]) is True


def _capture_offline_sql(db_url: str) -> str:
    cfg = _alembic_config(db_url)
    buf = io.StringIO()
    with redirect_stdout(buf):
        alembic_command.upgrade(cfg, "head", sql=True)
    return buf.getvalue()


def test_v018_init_db_idempotent_indexes_and_orm_lengths(tmp_path: Path) -> None:
    """路径 1：空 SQLite 文件库连续两次 init_db 幂等并完成 V018 索引/列宽对齐。"""
    assert HEAD_MIGRATION_VERSION == "V018"
    db_file = tmp_path / "v018_init.db"
    db_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        init_db(db_engine)
        init_db(db_engine)
        status = get_migration_status(db_engine)
        assert status["head_version"] == "V018"
        assert status["current_version"] == "V018"
        assert status["alembic_version"] == "V018"
        assert status["up_to_date"] is True
        _assert_v018_indexes(db_engine)
        assert AuditLog.__table__.c.resource_id.type.length == 512
        assert LLMConfig.__table__.c.api_key.type.length == 1024
        assert TestRun.__table__.c.callback_url.type.length == 2000
    finally:
        db_engine.dispose()


def test_v018_alembic_head_empty_db_indexes_and_constraints(tmp_path: Path) -> None:
    """路径 2：空库纯 Alembic upgrade head 到 V018，并验证三大唯一约束生效。"""
    db_file = tmp_path / "v018_alembic_empty.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    alembic_command.upgrade(_alembic_config(db_url), "head")

    raw = sqlite3.connect(str(db_file))
    try:
        alembic_row = raw.execute("SELECT version_num FROM alembic_version").fetchone()
        assert alembic_row is not None and alembic_row[0] == "V018"
        ledger = {
            row[0] for row in raw.execute("SELECT version FROM schema_migrations").fetchall()
        }
        assert "V018" in ledger
        index_names = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert set(_V018_INDEX_NAMES) <= index_names
    finally:
        raw.close()

    db_engine = create_db_engine(db_url)
    factory = _session_factory(db_engine)
    try:
        _assert_v018_indexes(db_engine)
        with factory() as db:
            project = Project(name="V018 Constraint Project")
            db.add(project)
            db.commit()
            db.refresh(project)
            pid = project.id
            base_case = TestCase(
                project_id=pid,
                case_code="DUP_CASE_CODE",
                name="dup base",
            )
            db.add(base_case)
            db.commit()
            db.refresh(base_case)
            base_case_id = base_case.id
            db.add_all(
                [
                    TestCase(project_id=pid, case_code="", name="empty code 1"),
                    TestCase(project_id=pid, case_code="", name="empty code 2"),
                ]
            )
            db.commit()

        with factory() as db:
            db.add(TestCase(project_id=pid, case_code="DUP_CASE_CODE", name="dup conflict"))
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

        with factory() as db:
            db.add(CaseRevision(case_id=base_case_id, version=1))
            db.commit()
        with factory() as db:
            db.add(CaseRevision(case_id=base_case_id, version=1))
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

        with factory() as db:
            db.add(_make_llm_config("primary", is_default=True))
            db.commit()
        with factory() as db:
            db.add(_make_llm_config("secondary", is_default=True))
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        db_engine.dispose()


def test_v018_dirty_v017_online_upgrade_dedup_and_json_null(tmp_path: Path) -> None:
    """路径 3：V017 脏库在线升级 V018，验证三类去重与 JSON 'null' 清洗。"""
    db_file = tmp_path / "v018_dirty_v017.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    alembic_command.upgrade(_alembic_config(db_url), "V017")

    duplicate_code = "A" * 64
    second_case_id = 2
    dup_suffix = f"__dup_{second_case_id}"
    collision_code = "A" * (64 - len(dup_suffix)) + dup_suffix

    raw = sqlite3.connect(str(db_file))
    try:
        raw.execute("PRAGMA foreign_keys = ON")
        for index_name in _V018_INDEX_NAMES:
            raw.execute(f"DROP INDEX IF EXISTS {index_name}")
        raw.execute(_INSERT_PROJECT_SQL)
        for case_id, case_code, name, preconditions in (
            (1, duplicate_code, "dup first", "null"),
            (second_case_id, duplicate_code, "dup second", "[]"),
            (3, collision_code, "dup collision", "[]"),
        ):
            raw.execute(
                _INSERT_TEST_CASE_SQL,
                {
                    "id": case_id,
                    "case_code": case_code,
                    "name": name,
                    "preconditions": preconditions,
                },
            )
        raw.execute(_INSERT_ENVIRONMENT_SQL)
        for revision_id in (10, 11):
            raw.execute(_INSERT_CASE_REVISION_SQL, {"id": revision_id})
        for config_id, config_name in ((20, "dirty default a"), (21, "dirty default b")):
            raw.execute(_INSERT_LLM_CONFIG_SQL, {"id": config_id, "name": config_name})
        raw.commit()
    finally:
        raw.close()

    alembic_command.upgrade(_alembic_config(db_url), "head")

    raw = sqlite3.connect(str(db_file))
    try:
        alembic_row = raw.execute("SELECT version_num FROM alembic_version").fetchone()
        assert alembic_row is not None and alembic_row[0] == "V018"
        ledger = {row[0] for row in raw.execute("SELECT version FROM schema_migrations")}
        assert "V018" in ledger
        codes = [row[0] for row in raw.execute("SELECT case_code FROM test_cases ORDER BY id")]
        assert len(codes) == 3
        assert all(len(code) <= 64 for code in codes)
        assert len(set(codes)) == 3
        revision_ids = [row[0] for row in raw.execute("SELECT id FROM case_revisions")]
        assert revision_ids == [11]
        defaults = raw.execute("SELECT id, is_default FROM llm_configs ORDER BY id").fetchall()
        assert defaults == [(20, 0), (21, 1)]
        env_row = raw.execute(
            "SELECT global_vars, auth_config FROM environments WHERE id = 1"
        ).fetchone()
        assert env_row is not None
        assert env_row[0] == "{}"
        assert env_row[1] is None
        pre_row = raw.execute("SELECT preconditions FROM test_cases WHERE id = 1").fetchone()
        assert pre_row is not None
        assert pre_row[0] == "[]"
        index_names = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert set(_V018_INDEX_NAMES) <= index_names
    finally:
        raw.close()


def test_v018_offline_sql_sqlite_and_postgresql(tmp_path: Path) -> None:
    """路径 4：双库离线 --sql 输出校验，且 SQLite 全链脚本可在内存库真实执行。"""
    sqlite_sql = _capture_offline_sql(
        f"sqlite:///{(tmp_path / 'offline_v018.db').as_posix()}"
    )
    pg_sql = _capture_offline_sql(
        "postgresql+psycopg://apipilot:apipilot@127.0.0.1:5432/apipilot"
    )

    assert "ALTER COLUMN" not in sqlite_sql.upper()
    assert "VALUES (NULL" not in sqlite_sql
    assert "'V018'" in sqlite_sql
    for index_name in _V018_INDEX_NAMES:
        assert re.search(
            rf"CREATE UNIQUE INDEX[^\n]*{re.escape(index_name)}",
            sqlite_sql,
        )

    mem_conn = sqlite3.connect(":memory:")
    try:
        mem_conn.executescript(sqlite_sql)
        index_names = {
            row[0]
            for row in mem_conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert set(_V018_INDEX_NAMES) <= index_names
        ledger = {
            row[0]
            for row in mem_conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        assert "V018" in ledger
    finally:
        mem_conn.close()

    assert "'V018'" in pg_sql
    alter_specs = (
        ("audit_logs", "resource_id", 512),
        ("llm_configs", "api_key", 1024),
        ("test_runs", "callback_url", 2000),
    )
    for table_name, column_name, length in alter_specs:
        pattern = (
            rf"ALTER TABLE\s+\"?{table_name}\"?\s+ALTER COLUMN\s+"
            rf"\"?{column_name}\"?\s+TYPE\s+VARCHAR\({length}\)"
        )
        assert re.search(pattern, pg_sql, re.IGNORECASE), (table_name, column_name)
    for index_name in _V018_INDEX_NAMES:
        assert re.search(
            rf"CREATE UNIQUE INDEX[^\n]*{re.escape(index_name)}",
            pg_sql,
        )
    assert "is_default IS TRUE" in pg_sql
    assert "case_code != ''" in pg_sql


def test_v018_json_variant_none_as_null_storage(tmp_path: Path) -> None:
    """路径 5：ORM 写入 None 落为真实 SQL NULL，而非文本 'null'。"""
    db_file = tmp_path / "v018_json_null.db"
    db_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    factory = _session_factory(db_engine)
    try:
        init_db(db_engine)
        with factory() as db:
            project = Project(name="V018 JsonNull Project")
            db.add(project)
            db.commit()
            db.refresh(project)
            env = Environment(
                project_id=project.id,
                name="null env",
                base_url="http://127.0.0.1:8001",
                auth_config=None,
            )
            stub = MockStub(
                project_id=project.id,
                name="null stub",
                method="GET",
                path_pattern="/null",
                response_body=None,
            )
            db.add_all([env, stub])
            db.commit()
            db.refresh(env)
            db.refresh(stub)
            env_id = env.id
            stub_id = stub.id

        raw = sqlite3.connect(str(db_file))
        try:
            env_row = raw.execute(
                "SELECT auth_config, auth_config IS NULL FROM environments WHERE id = ?",
                (env_id,),
            ).fetchone()
            stub_row = raw.execute(
                "SELECT response_body, response_body IS NULL FROM mock_stubs WHERE id = ?",
                (stub_id,),
            ).fetchone()
        finally:
            raw.close()
        assert env_row is not None
        assert env_row[0] is None
        assert env_row[1] == 1
        assert stub_row is not None
        assert stub_row[0] is None
        assert stub_row[1] == 1
    finally:
        db_engine.dispose()
