"""R1-WP10 回归：AI 诊断护栏、自愈复核/CAS/延迟提交与全量 DDT 风险识别。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.models import (
    CaseRepairProposal,
    CaseResult,
    CaseRevision,
    Environment,
    Project,
    ProjectDataFile,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services import ai_repairer
from api_pilot.services.ai_diagnoser import _normalize_diagnosis_output
from api_pilot.services.ai_repairer import (
    HighRiskRepairApprovalRequiredError,
    RepairNotAllowedError,
    _case_to_spec_dict,
    apply_repair_proposal,
    rollback_case_to_version,
    verify_repair_proposal,
)
from api_pilot.services.case_risk import assess_case_risk, assess_cases_risk_with_db
from api_pilot.services.case_storage import (
    read_project_data_file,
    save_project_data_file,
)


def _diag_payload(category: str, *, repairable: bool = True) -> str:
    return json.dumps(
        {
            "category": category,
            "confidence": 0.86,
            "is_repairable_by_case_update": repairable,
            "root_cause": "测试归因",
            "evidence": ["HTTP 200"],
            "suggestion": "人工核实",
        },
        ensure_ascii=False,
    )


@pytest.mark.parametrize(
    "category",
    ["contract_change", "env_issue", "network_error", "outdated_case", "indeterminate"],
)
def test_p1_15_non_positive_id_guard_covers_all_non_real_bug_categories(
    category: str,
) -> None:
    text, normalized = _normalize_diagnosis_output(
        _diag_payload(category),
        non_positive_id_anomaly="real_bug",
    )
    parsed = json.loads(text)
    assert normalized == "real_bug"
    assert parsed["category"] == "real_bug"
    assert parsed["is_repairable_by_case_update"] is False
    assert "[系统护栏改判]" in parsed["root_cause"]


def test_p1_15_indeterminate_guard_covers_contract_change() -> None:
    text, normalized = _normalize_diagnosis_output(
        _diag_payload("contract_change"),
        non_positive_id_anomaly="indeterminate",
    )
    parsed = json.loads(text)
    assert normalized == "indeterminate"
    assert parsed["is_repairable_by_case_update"] is False
    assert "contract_change" in parsed["root_cause"]


@pytest.mark.parametrize(
    "category",
    ["contract_change", "env_issue", "network_error", "outdated_case", "indeterminate"],
)
def test_p1_15_forbidden_transition_guard_covers_all_non_real_bug_categories(
    category: str,
) -> None:
    text, normalized = _normalize_diagnosis_output(
        _diag_payload(category),
        forbidden_transition_hit="order: closed -> open",
    )
    parsed = json.loads(text)
    assert normalized == "real_bug"
    assert parsed["is_repairable_by_case_update"] is False
    assert "领域规则护栏改判" in parsed["root_cause"]


def _seed_case_bundle(
    db: Session,
    *,
    case_code: str,
    request: dict[str, Any],
    name: str | None = None,
    case_type: str = "positive",
    assertions: list[dict[str, Any]] | None = None,
    parameters: list[dict[str, Any]] | None = None,
    data_file: str | None = None,
    review_status: str = "approved",
    version: int = 1,
    contract_fingerprint: str | None = None,
) -> dict[str, Any]:
    project = Project(name=f"R1_WP10_{case_code}")
    db.add(project)
    db.flush()
    test_case = TestCase(
        project_id=project.id,
        case_code=case_code,
        module="items",
        name=name or f"{request['method']} {request['path']}",
        case_type=case_type,
        priority="P1",
        phase="main",
        request_data=request,
        assertions=assertions
        or [{"type": "status_code", "target": "", "expected": 200}],
        parameters=list(parameters or []),
        data_file=data_file,
        review_status=review_status,
        version=version,
        contract_fingerprint=contract_fingerprint,
    )
    db.add(test_case)
    db.flush()
    suite = TestSuite(
        project_id=project.id,
        name=f"suite-{case_code}",
        case_ids=[test_case.id],
    )
    db.add(suite)
    db.flush()
    run = TestRun(suite_id=suite.id, env_id=None, status="completed")
    db.add(run)
    db.flush()
    case_result = CaseResult(
        run_id=run.id,
        case_id=test_case.id,
        case_name=test_case.name,
        status="failed",
        diagnosis_category="outdated_case",
    )
    db.add(case_result)
    db.flush()
    env = Environment(
        project_id=project.id,
        name="env",
        base_url="http://127.0.0.1:9",
    )
    db.add(env)
    db.flush()
    return {
        "project_id": int(project.id),
        "case_id": int(test_case.id),
        "case_result_id": int(case_result.id),
        "suite_id": int(suite.id),
        "env_id": int(env.id),
        "case_result": case_result,
        "test_case": test_case,
    }


def _add_proposal(
    db: Session,
    ids: dict[str, Any],
    *,
    patch_json: dict[str, Any],
    status: str = "verified",
    target_scope: str = "case_spec",
    dataset_row_index: int | None = None,
    diagnosis_category: str = "outdated_case",
) -> int:
    proposal = CaseRepairProposal(
        case_result_id=ids["case_result_id"],
        case_id=ids["case_id"],
        diagnosis_category=diagnosis_category,
        status=status,
        target_scope=target_scope,
        dataset_row_index=dataset_row_index,
        summary="R1-WP10 补丁",
        patch_json=patch_json,
        unified_diff="",
        audit_log=[],
    )
    db.add(proposal)
    db.flush()
    return int(proposal.id)


def _verify_settings(tmp_path: Path) -> Settings:
    return Settings(
        llm_mode="mock",
        cases_dir=str(tmp_path / "cases"),
        allow_private_network_urls=True,
    )


@pytest.mark.asyncio
async def test_p1_16_verify_rejects_live_real_bug_before_subprocess(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_LIVE_BUG",
        request={"method": "GET", "path": "/api/orders"},
    )
    base = _case_to_spec_dict(ids["test_case"])
    proposal_id = _add_proposal(
        db_session,
        ids,
        patch_json={"patched_case": {**base, "name": "GET /api/orders repaired"}},
    )
    ids["case_result"].diagnosis_category = "real_bug"
    db_session.commit()

    called = {"count": 0}

    async def _fake_exec(_payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        called["count"] += 1
        return {"total": 1, "passed": 1, "failed": 0, "case_results": []}

    monkeypatch.setattr(ai_repairer, "_run_isolated_executor_subprocess", _fake_exec)
    with pytest.raises(RepairNotAllowedError, match="real_bug"):
        await verify_repair_proposal(
            db_session,
            proposal_id,
            env_id=ids["env_id"],
            cases_dir=tmp_path / "cases",
            settings=_verify_settings(tmp_path),
        )
    assert called["count"] == 0


@pytest.mark.asyncio
async def test_p1_16_verify_blocks_high_risk_escalation_before_subprocess(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_ESCALATE",
        request={"method": "POST", "path": "/api/items"},
    )
    base = _case_to_spec_dict(ids["test_case"])
    patched = {
        **base,
        "name": "POST /api/admin/users/1/reset-password",
        "request": {
            "method": "POST",
            "path": "/api/admin/users/1/reset-password",
        },
    }
    proposal_id = _add_proposal(
        db_session,
        ids,
        patch_json={"patched_case": patched},
    )
    db_session.commit()

    called = {"count": 0}

    async def _fake_exec(_payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        called["count"] += 1
        return {"total": 1, "passed": 1, "failed": 0, "case_results": []}

    monkeypatch.setattr(ai_repairer, "_run_isolated_executor_subprocess", _fake_exec)
    with pytest.raises(HighRiskRepairApprovalRequiredError, match="high risk"):
        await verify_repair_proposal(
            db_session,
            proposal_id,
            env_id=ids["env_id"],
            cases_dir=tmp_path / "cases",
            settings=_verify_settings(tmp_path),
        )
    assert called["count"] == 0


@pytest.mark.asyncio
async def test_p1_61_verify_rebuilds_dataset_rows_from_patched_parameters(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_DDT_REBUILD",
        request={"method": "GET", "path": "/api/items"},
        parameters=[{"row_name": "old_row", "req_path": "/api/items/1"}],
    )
    base = _case_to_spec_dict(ids["test_case"])
    patched = {
        **base,
        "parameters": [{"row_name": "new_row", "req_path": "/api/items/2"}],
        "test_data": {"case_marker": "patched"},
    }
    proposal_id = _add_proposal(
        db_session,
        ids,
        patch_json={"patched_case": patched},
    )
    db_session.commit()

    captured: list[dict[str, Any]] = []

    async def _fake_exec(payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        captured.append(payload)
        return {
            "total": 1,
            "passed": 1,
            "failed": 0,
            "duration_ms": 1,
            "case_results": [{"case_id": ids["case_id"], "status": "passed"}],
        }

    monkeypatch.setattr(ai_repairer, "_run_isolated_executor_subprocess", _fake_exec)
    verified = await verify_repair_proposal(
        db_session,
        proposal_id,
        env_id=ids["env_id"],
        cases_dir=tmp_path / "cases",
        settings=_verify_settings(tmp_path),
    )
    assert verified.status == "verified"
    assert captured
    target = captured[0]["cases"][-1]
    assert target["dataset_rows"] == [
        {"row_name": "new_row", "req_path": "/api/items/2"}
    ]
    assert target["test_data"] == {"case_marker": "patched"}


def test_p1_52_apply_rejects_duplicate_and_writes_single_revision(
    db_session: Session,
    tmp_path: Path,
) -> None:
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_APPLY_ONCE",
        request={"method": "GET", "path": "/api/items"},
    )
    base = _case_to_spec_dict(ids["test_case"])
    proposal_id = _add_proposal(
        db_session,
        ids,
        patch_json={"patched_case": {**base, "name": "GET /api/items renamed"}},
    )
    db_session.commit()
    cases_dir = tmp_path / "cases"

    applied = apply_repair_proposal(
        db_session,
        proposal_id,
        operator="tester",
        cases_dir=cases_dir,
    )
    assert applied.status == "applied"
    revisions = list(
        db_session.scalars(
            select(CaseRevision).where(CaseRevision.case_id == ids["case_id"])
        ).all()
    )
    assert len(revisions) == 2

    with pytest.raises(RepairNotAllowedError, match="already been applied"):
        apply_repair_proposal(
            db_session,
            proposal_id,
            operator="tester",
            cases_dir=cases_dir,
        )
    revisions_after = list(
        db_session.scalars(
            select(CaseRevision).where(CaseRevision.case_id == ids["case_id"])
        ).all()
    )
    assert len(revisions_after) == 2


def test_p1_52_apply_rolls_back_whole_transaction_on_revision_failure(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases_dir = tmp_path / "cases"
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_ATOMIC",
        request={"method": "GET", "path": "{{req_path}}"},
        data_file="data/atomic.yaml",
    )
    save_project_data_file(
        ids["project_id"],
        "atomic.yaml",
        [{"req_path": "/api/items"}],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )
    proposal_id = _add_proposal(
        db_session,
        ids,
        target_scope="data_file",
        dataset_row_index=0,
        patch_json={"dataset_row_patch": {"req_path": "/api/items/2"}},
    )
    db_session.commit()

    original_snapshot = ai_repairer._create_revision_snapshot
    calls = {"count": 0}

    def _fail_on_second_call(*args: Any, **kwargs: Any) -> CaseRevision:
        calls["count"] += 1
        if calls["count"] >= 2:
            raise RuntimeError("simulated revision failure")
        return original_snapshot(*args, **kwargs)

    monkeypatch.setattr(
        ai_repairer,
        "_create_revision_snapshot",
        _fail_on_second_call,
    )
    with pytest.raises(RuntimeError, match="simulated revision failure"):
        apply_repair_proposal(
            db_session,
            proposal_id,
            operator="tester",
            cases_dir=cases_dir,
        )

    db_session.expire_all()
    reloaded = db_session.get(TestCase, ids["case_id"])
    assert reloaded is not None
    assert reloaded.version == 1
    rows = read_project_data_file(
        ids["project_id"],
        "atomic.yaml",
        db=db_session,
        cases_dir=cases_dir,
    )
    assert rows[0]["req_path"] == "/api/items"
    proposal = db_session.get(CaseRepairProposal, proposal_id)
    assert proposal is not None
    assert proposal.status == "verified"
    revisions = list(
        db_session.scalars(
            select(CaseRevision).where(CaseRevision.case_id == ids["case_id"])
        ).all()
    )
    assert revisions == []


def test_p1_52_data_file_repair_backfills_legacy_revision_and_restores_fingerprint(
    db_session: Session,
    tmp_path: Path,
) -> None:
    cases_dir = tmp_path / "cases"
    ids = _seed_case_bundle(
        db_session,
        case_code="TC_R1_HISTORY",
        request={"method": "GET", "path": "{{req_path}}"},
        data_file="data/history.yaml",
        version=2,
        contract_fingerprint="fp-live-002",
    )
    save_project_data_file(
        ids["project_id"],
        "history.yaml",
        [{"req_path": "/api/items"}],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )
    legacy_spec = _case_to_spec_dict(ids["test_case"])
    db_session.add(
        CaseRevision(
            case_id=ids["case_id"],
            version=2,
            snapshot_json={
                "case_spec": legacy_spec,
                "endpoint_id": None,
                "contract_fingerprint": "fp-hist-001",
            },
            change_summary="legacy baseline",
            source="manual",
        )
    )
    proposal_id = _add_proposal(
        db_session,
        ids,
        target_scope="data_file",
        dataset_row_index=0,
        patch_json={"dataset_row_patch": {"req_path": "/api/items/9"}},
    )
    db_session.commit()

    apply_repair_proposal(db_session, proposal_id, cases_dir=cases_dir)
    db_session.expire_all()
    patched_rows = read_project_data_file(
        ids["project_id"],
        "history.yaml",
        db=db_session,
        cases_dir=cases_dir,
    )
    assert patched_rows[0]["req_path"] == "/api/items/9"

    restored, new_rev = rollback_case_to_version(
        db_session,
        ids["case_id"],
        2,
        cases_dir=cases_dir,
    )
    assert restored.version == 4
    assert restored.contract_fingerprint == "fp-hist-001"
    assert new_rev.version == 4
    restored_rows = read_project_data_file(
        ids["project_id"],
        "history.yaml",
        db=db_session,
        cases_dir=cases_dir,
    )
    assert restored_rows[0]["req_path"] == "/api/items"


def test_p1_17_risk_scans_all_ddt_rows_beyond_thirty(
    db_session: Session,
) -> None:
    project = Project(name="R1_WP10_DDT35")
    db_session.add(project)
    db_session.flush()
    rows: list[dict[str, Any]] = [{"req_path": "/orders/invalid"} for _ in range(30)]
    rows.append({"req_path": "/orders/1"})
    rows.extend({"req_path": "/orders/invalid"} for _ in range(4))
    db_session.add(
        ProjectDataFile(
            project_id=project.id,
            filename="ddt35.yaml",
            rows_json=rows,
        )
    )
    test_case = TestCase(
        project_id=project.id,
        case_code="TC_R1_DDT35",
        module="orders",
        name="DELETE matrix",
        case_type="negative",
        priority="P1",
        request_data={"method": "DELETE", "path": "{{req_path}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 404}],
        data_file="data/ddt35.yaml",
        review_status="draft",
    )
    db_session.add(test_case)
    db_session.commit()

    risk = assess_cases_risk_with_db(db_session, [test_case])[test_case.id]
    assert risk.risk_level == "high"
    assert "R3_destructive_seed_mutation" in risk.matched_rules


def test_p1_17_risk_blocks_single_brace_and_slug_but_allows_invalid_probes() -> None:
    def _case(
        method: str,
        path: str,
        *,
        name: str | None = None,
        depends_on: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": name or f"{method} {path}",
            "request": {"method": method, "path": path},
            "assertions": [
                {"type": "status_code", "target": "", "expected": 200}
            ],
        }
        if depends_on:
            payload["depends_on"] = depends_on
        return payload

    for path in (
        "/orders/ord-seed-001",
        "/items/default-config",
        "/projects/acme",
    ):
        assert assess_case_risk(_case("DELETE", path)).risk_level == "high"

    assert assess_case_risk(
        _case("DELETE", "/orders/{order_id}")
    ).risk_level == "high"

    invalid_with_template = assess_case_risk(
        _case("DELETE", "/orders/invalid"),
        endpoint_path="/orders/{order_id}",
    )
    assert invalid_with_template.risk_level == "none"
    assert invalid_with_template.matched_rules == []

    for token in (
        "nonexistent-999",
        "invalid",
        "0",
        "999999999",
        "00000000-0000-0000-0000-000000000000",
    ):
        assert assess_case_risk(
            _case("DELETE", f"/orders/{token}")
        ).risk_level == "none"

    upstream_probe = _case(
        "DELETE",
        "/orders/{{created_order_id}}",
        depends_on=["TC_CREATE_ORDER"],
    )
    assert (
        assess_case_risk(
            upstream_probe,
            upstream_extracted_vars={"created_order_id"},
        ).risk_level
        == "none"
    )
