"""R2-C1a 回归：跨方言 UTC 时间、JsonVariant NULL、LLM 默认配置锁与 SPEC 契约对齐。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, get_args

import httpx
from sqlalchemy import Integer, create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from api_pilot.api.llm_configs import (
    _DEFAULT_LLM_CONFIG_ADVISORY_LOCK_KEY,
    _acquire_default_llm_config_lock,
)
from api_pilot.models import LLMConfig, Project, TestRun, TestSuite
from api_pilot.models.base import JsonVariant, UTCDateTime, ensure_utc_datetime
from api_pilot.schemas.repair import RepairProposalStatus, RepairTargetScope
from api_pilot.schemas.test_case import RequestSpec
from api_pilot.schemas.test_suite import TestRunStatus

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SPEC_PATH = _REPO_ROOT / "docs" / "SPEC.md"


class _TestBase(DeclarativeBase):
    pass


class _JsonVariantRow(_TestBase):
    __tablename__ = "r2_c1a_json_variant_rows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    payload: Mapped[dict[str, Any] | None] = mapped_column(JsonVariant, nullable=True)


class _UTCDateTimeRow(_TestBase):
    __tablename__ = "r2_c1a_utc_datetime_rows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    happened_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


def _memory_engine() -> Engine:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    _TestBase.metadata.create_all(engine)
    return engine


def test_p2_011_json_variant_none_persists_as_sql_null() -> None:
    """使用 JsonVariant 写入 None 必须落为真实 SQL NULL，而非 JSON 字面量 'null'。"""
    engine = _memory_engine()
    try:
        with Session(engine) as db:
            db.add(_JsonVariantRow(id=1, payload=None))
            db.commit()
            raw = db.execute(
                text(
                    "SELECT payload, payload IS NULL "
                    "FROM r2_c1a_json_variant_rows WHERE id = 1"
                )
            ).one()
            assert raw[0] is None
            assert raw[1] == 1

            db.expire_all()
            loaded = db.get(_JsonVariantRow, 1)
            assert loaded is not None
            assert loaded.payload is None
    finally:
        engine.dispose()


def test_p2_010_utc_datetime_normalizes_and_reads_back_aware_utc() -> None:
    """UTCDateTime 将 naive 视作 UTC、带偏移换算为 UTC，SQLite 读回始终带 UTC 时区。"""
    engine = _memory_engine()
    try:
        naive = datetime(2026, 1, 2, 3, 4, 5)
        aware_utc = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        aware_plus8 = datetime(2026, 1, 2, 11, 4, 5, tzinfo=timezone(timedelta(hours=8)))
        expected_instant = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        with Session(engine) as db:
            db.add_all(
                [
                    _UTCDateTimeRow(id=1, happened_at=naive),
                    _UTCDateTimeRow(id=2, happened_at=aware_utc),
                    _UTCDateTimeRow(id=3, happened_at=aware_plus8),
                ]
            )
            db.commit()
            db.expire_all()
            for row_id in (1, 2, 3):
                loaded = db.get(_UTCDateTimeRow, row_id)
                assert loaded is not None
                assert loaded.happened_at.tzinfo == UTC
                assert loaded.happened_at == expected_instant

            raw_value = db.execute(
                text("SELECT happened_at FROM r2_c1a_utc_datetime_rows WHERE id = 1")
            ).scalar_one()
            assert isinstance(raw_value, str)
            assert raw_value.startswith("2026-01-02 03:04:05")
        assert ensure_utc_datetime(naive) == expected_instant
        assert ensure_utc_datetime(aware_plus8) == expected_instant
    finally:
        engine.dispose()


async def test_p2_010_production_models_read_back_utc_and_api_serializes_timezone(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """生产模型经 UTCDateTime 读回 UTC aware，真实 REST 响应时间串携带时区标识。"""
    project = Project(name="R2C1a UTC Prod Models")
    db_session.add(project)
    db_session.flush()
    suite = TestSuite(project_id=project.id, name="UTC Suite", case_ids=[])
    db_session.add(suite)
    db_session.flush()
    aware_moment = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    run = TestRun(
        suite_id=suite.id,
        status="completed",
        total=1,
        passed=1,
        failed=0,
        skipped=0,
        started_at=aware_moment,
    )
    cfg = LLMConfig(
        name="UTC Config",
        provider="deepseek",
        base_url="http://127.0.0.1:11434/v1",
        api_key="test-r2c1a-utc-mock-1234",
        model="deepseek-chat",
        is_default=False,
        created_at=aware_moment,
    )
    db_session.add_all([run, cfg])
    db_session.commit()
    run_id = run.id
    cfg_id = cfg.id

    db_session.expire_all()
    reloaded_run = db_session.get(TestRun, run_id)
    reloaded_cfg = db_session.get(LLMConfig, cfg_id)
    assert reloaded_run is not None
    assert reloaded_run.started_at is not None
    assert reloaded_cfg is not None
    assert reloaded_run.started_at.tzinfo == UTC
    assert reloaded_cfg.created_at.tzinfo == UTC
    assert reloaded_run.started_at == aware_moment
    assert reloaded_cfg.created_at == aware_moment

    run_resp = await client.get(f"/api/v1/runs/{run_id}")
    assert run_resp.status_code == 200
    run_started_at = run_resp.json()["started_at"]
    assert isinstance(run_started_at, str)
    assert run_started_at.endswith(("Z", "+00:00"))

    cfg_resp = await client.get(f"/api/v1/llm-configs/{cfg_id}")
    assert cfg_resp.status_code == 200
    cfg_created_at = cfg_resp.json()["created_at"]
    assert isinstance(cfg_created_at, str)
    assert cfg_created_at.endswith(("Z", "+00:00"))


class _FakePgDialect:
    name = "postgresql"


class _FakePgBind:
    dialect = _FakePgDialect()


class _RecordingPgSession:
    def __init__(self) -> None:
        self.executed: list[tuple[str, Any]] = []

    def get_bind(self) -> _FakePgBind:
        return _FakePgBind()

    def execute(self, statement: Any, params: Any = None) -> None:
        self.executed.append((str(statement), params))


def test_p2_012_pg_advisory_xact_lock_is_acquired_with_fixed_key() -> None:
    """PG 方言下切换默认 LLM 配置前必须获取固定 key 的事务级咨询锁。"""
    fake_db: Any = _RecordingPgSession()
    with _acquire_default_llm_config_lock(fake_db):
        pass
    assert len(fake_db.executed) == 1
    sql, params = fake_db.executed[0]
    assert "pg_advisory_xact_lock" in sql
    assert params == {"lock_key": _DEFAULT_LLM_CONFIG_ADVISORY_LOCK_KEY}
    assert _DEFAULT_LLM_CONFIG_ADVISORY_LOCK_KEY == 741852963


async def test_p2_012_default_llm_config_switch_keeps_single_default(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """连续创建/更新默认 LLM 配置后全表仅保留唯一一条 is_default=True。"""

    def _payload(name: str, *, is_default: bool) -> dict[str, Any]:
        return {
            "name": name,
            "provider": "deepseek",
            "base_url": "http://127.0.0.1:11434/v1",
            "api_key": "test-r2c1a-mock-1234",
            "model": "deepseek-chat",
            "is_default": is_default,
        }

    first = await client.post("/api/v1/llm-configs", json=_payload("first", is_default=True))
    assert first.status_code == 201
    first_id = int(first.json()["id"])

    second = await client.post("/api/v1/llm-configs", json=_payload("second", is_default=True))
    assert second.status_code == 201
    second_id = int(second.json()["id"])

    third = await client.post("/api/v1/llm-configs", json=_payload("third", is_default=False))
    assert third.status_code == 201
    third_id = int(third.json()["id"])

    switch = await client.put(f"/api/v1/llm-configs/{first_id}", json={"is_default": True})
    assert switch.status_code == 200
    assert switch.json()["is_default"] is True

    db_session.expire_all()
    rows = list(db_session.scalars(select(LLMConfig)).all())
    assert [row.id for row in rows if row.is_default] == [first_id]
    assert {row.id for row in rows} == {first_id, second_id, third_id}


def _field_bounds(model: type[Any], field_name: str) -> tuple[int, int]:
    metadata = model.model_fields[field_name].metadata
    low = next(
        int(item.ge)
        for item in metadata
        if getattr(item, "ge", None) is not None
    )
    high = next(
        int(item.le)
        for item in metadata
        if getattr(item, "le", None) is not None
    )
    return low, high


def test_p2_013_spec_contract_matches_schemas() -> None:
    """SPEC.md 的枚举与数值边界必须与 Pydantic Schema 单一事实源一致。"""
    spec_text = _SPEC_PATH.read_text(encoding="utf-8")

    run_statuses = "|".join(get_args(TestRunStatus))
    assert run_statuses == "pending|running|completed|failed|cancelled|timed_out|interrupted"
    assert f"status`(`{run_statuses}`)" in spec_text

    repair_statuses = "|".join(get_args(RepairProposalStatus))
    assert repair_statuses == "draft|verified|verification_failed|applied|rejected"
    assert f"status`(`{repair_statuses}`)" in spec_text

    target_scopes = "|".join(get_args(RepairTargetScope))
    assert target_scopes == "case_spec|data_file"
    assert f"target_scope`(`{target_scopes}`)" in spec_text
    assert "ddt_row" not in spec_text

    max_low, max_high = _field_bounds(RequestSpec, "max_events")
    timeout_low, timeout_high = _field_bounds(RequestSpec, "stream_timeout_ms")
    assert (max_low, max_high) == (1, 500)
    assert (timeout_low, timeout_high) == (200, 300_000)
    assert f"`max_events`（{max_low}~{max_high}，" in spec_text
    assert f"`stream_timeout_ms`（{timeout_low}~{timeout_high}，" in spec_text
