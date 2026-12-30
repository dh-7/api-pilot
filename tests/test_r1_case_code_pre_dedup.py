"""R1-WP01c 回归测试：V018 部分唯一索引下的 case_code 预去重与非空/空码批处理。"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from api_pilot.models import Project, TestCase
from api_pilot.services.case_storage import save_case_yaml, save_cases_yaml_batch

_PARTIAL_UNIQUE_INDEX_DDL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_test_cases_project_case_code "
    "ON test_cases (project_id, case_code) WHERE case_code != ''"
)


@pytest.fixture
def indexed_db_session(db_engine: Engine, db_session: Session) -> Session:
    """在隔离 SQLite 库上补齐 V018 部分唯一索引，复现真实落库约束。"""
    with db_engine.begin() as conn:
        conn.execute(text(_PARTIAL_UNIQUE_INDEX_DDL))
    return db_session


def _seed_project(db: Session, name: str) -> Project:
    proj = Project(name=name)
    db.add(proj)
    db.commit()
    db.refresh(proj)
    return proj


def _mk_case(
    project_id: int,
    case_code: str,
    name: str,
    *,
    depends_on: list[str] | None = None,
) -> TestCase:
    return TestCase(
        project_id=project_id,
        case_code=case_code,
        module="demo",
        name=name,
        case_type="positive",
        request_data={"method": "GET", "path": "/health"},
        extract_rules=[],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        depends_on=list(depends_on or []),
    )


def test_save_case_yaml_pre_dedups_duplicate_and_long_codes(
    indexed_db_session: Session,
    tmp_path: Path,
) -> None:
    db = indexed_db_session
    proj = _seed_project(db, "pre_dedup_single")

    first = _mk_case(proj.id, "TC_DUP_001", "First")
    second = _mk_case(proj.id, "TC_DUP_001", "Second")
    save_case_yaml(db, first, cases_dir=tmp_path, write_yaml_mirror=False)
    save_case_yaml(db, second, cases_dir=tmp_path, write_yaml_mirror=False)
    assert first.case_code == "TC_DUP_001"
    assert second.case_code == "TC_DUP_001_2"

    long_code = "A" * 64
    long_first = _mk_case(proj.id, long_code, "Long First")
    long_second = _mk_case(proj.id, long_code, "Long Second")
    save_case_yaml(db, long_first, cases_dir=tmp_path, write_yaml_mirror=False)
    save_case_yaml(db, long_second, cases_dir=tmp_path, write_yaml_mirror=False)
    assert long_first.case_code == long_code
    assert long_second.case_code == f"{long_code[:62]}_2"
    assert len(long_second.case_code) == 64

    codes = set(
        db.scalars(select(TestCase.case_code).where(TestCase.project_id == proj.id)).all()
    )
    assert len(codes) == 4
    assert all(len(code) <= 64 for code in codes)


def test_save_case_yaml_synthesizes_unique_codes_for_empty_codes(
    indexed_db_session: Session,
    tmp_path: Path,
) -> None:
    db = indexed_db_session
    proj = _seed_project(db, "pre_dedup_empty")

    first = _mk_case(proj.id, "", "Empty First")
    second = _mk_case(proj.id, "", "Empty Second")
    save_case_yaml(db, first, cases_dir=tmp_path, write_yaml_mirror=False)
    save_case_yaml(db, second, cases_dir=tmp_path, write_yaml_mirror=False)
    assert first.case_code == f"TC_DEMO_{first.id:03d}"
    assert second.case_code == f"TC_DEMO_{second.id:03d}"
    assert first.case_code != second.case_code
    assert all(len(code) <= 64 for code in (first.case_code, second.case_code))


def test_batch_pre_dedup_handles_duplicates_empty_and_existing_collisions(
    indexed_db_session: Session,
    tmp_path: Path,
) -> None:
    db = indexed_db_session
    proj = _seed_project(db, "pre_dedup_batch")
    existing = _mk_case(proj.id, "TC_X_001", "已有用例")
    db.add(existing)
    db.commit()

    producer = _mk_case(proj.id, "TC_X_001", "新生产者")
    consumer_a = _mk_case(
        proj.id,
        "TC_X_002",
        "新消费者A",
        depends_on=["TC_X_001", "TC_EXT_999"],
    )
    consumer_b = _mk_case(proj.id, "TC_X_002", "新消费者B", depends_on=["TC_X_001"])
    empty_a = _mk_case(proj.id, "", "空码A")
    empty_b = _mk_case(proj.id, "", "空码B")
    batch = [producer, consumer_a, consumer_b, empty_a, empty_b]

    paths = save_cases_yaml_batch(
        db,
        batch,
        cases_dir=tmp_path,
        write_yaml_mirror=True,
    )

    assert len(paths) == len(batch)
    assert producer.case_code == "TC_X_001_2"
    assert consumer_a.case_code == "TC_X_002"
    assert consumer_b.case_code == "TC_X_002_2"
    assert consumer_a.depends_on == ["TC_X_001_2", "TC_EXT_999"]
    assert consumer_b.depends_on == ["TC_X_001_2"]
    for empty_case in (empty_a, empty_b):
        assert empty_case.case_code.startswith("TC_DEMO_")
        assert len(empty_case.case_code) <= 64
    assert empty_a.case_code != empty_b.case_code

    rows = list(db.scalars(select(TestCase).where(TestCase.project_id == proj.id)).all())
    codes = [row.case_code for row in rows]
    assert len(codes) == len(batch) + 1
    assert len(codes) == len(set(codes))
    assert all(len(code) <= 64 for code in codes)

    consumer_a_yaml = yaml.safe_load(Path(paths[1]).read_text(encoding="utf-8"))
    assert consumer_a_yaml["case_code"] == "TC_X_002"
    assert consumer_a_yaml["depends_on"] == ["TC_X_001_2", "TC_EXT_999"]
