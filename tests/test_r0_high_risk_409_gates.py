"""R0-WP07 回归：高危用例自愈/回滚/导入全链路 409 确认门禁与审计收口。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import (
    AuditLog,
    CaseRepairProposal,
    CaseResult,
    CaseRevision,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.ai_repairer import _enforce_repair_invariants
from api_pilot.services.case_storage import (
    import_legacy_cases_directory,
    read_project_data_file,
    save_project_data_file,
)


def _high_risk_spec(case_code: str) -> dict[str, Any]:
    return {
        "case_code": case_code,
        "module": "users",
        "name": "DELETE /api/admin/users/1",
        "case_type": "positive",
        "priority": "P1",
        "phase": "main",
        "request": {"method": "DELETE", "path": "/api/admin/users/1"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }


def _low_risk_spec(case_code: str) -> dict[str, Any]:
    return {
        "case_code": case_code,
        "module": "items",
        "name": "GET /api/items",
        "case_type": "positive",
        "priority": "P1",
        "phase": "main",
        "request": {"method": "GET", "path": "/api/items"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }


def _seed_repair_case(
    db: Session,
    *,
    case_code: str,
    review_status: str = "draft",
    proposal_status: str = "verified",
    spec: dict[str, Any] | None = None,
    patch_json: dict[str, Any] | None = None,
    target_scope: str = "case_spec",
    data_file: str | None = None,
    dataset_row_index: int | None = None,
) -> dict[str, int]:
    case_spec = spec if spec is not None else _high_risk_spec(case_code)
    project = Project(name=f"R0 WP07 {case_code}")
    db.add(project)
    db.flush()
    test_case = TestCase(
        project_id=project.id,
        case_code=case_spec["case_code"],
        module=case_spec["module"],
        name=case_spec["name"],
        case_type=case_spec["case_type"],
        priority=case_spec["priority"],
        phase=case_spec["phase"],
        request_data=case_spec["request"],
        assertions=case_spec["assertions"],
        data_file=data_file,
        review_status=review_status,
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
    )
    db.add(case_result)
    db.flush()
    proposal = CaseRepairProposal(
        case_result_id=case_result.id,
        case_id=test_case.id,
        diagnosis_category="outdated_case",
        status=proposal_status,
        target_scope=target_scope,
        dataset_row_index=dataset_row_index,
        summary="R0-WP07 high risk repair",
        patch_json=(
            patch_json
            if patch_json is not None
            else {"patched_case": {**case_spec, "name": f"{case_spec['name']} repaired"}}
        ),
        audit_log=[],
    )
    db.add(proposal)
    db.commit()
    return {
        "project_id": int(project.id),
        "case_id": int(test_case.id),
        "proposal_id": int(proposal.id),
    }


async def test_apply_high_risk_draft_requires_structured_409_ack(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """原用例本身已是高危且为 draft 时，apply 无 ack 必须返回结构化 409 且不改状态。"""
    ids = _seed_repair_case(
        db_session,
        case_code="TC_R0_HIGH_APPLY",
        review_status="draft",
    )
    resp = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply"
    )
    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert detail["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    assert len(detail["high_risk_cases"]) == 1
    report = detail["high_risk_cases"][0]
    assert set(report) == {"id", "case_code", "name", "risk_reasons"}
    assert report["id"] == ids["case_id"]
    assert report["case_code"] == "TC_R0_HIGH_APPLY"
    assert report["name"]
    assert report["risk_reasons"]

    db_session.expire_all()
    test_case = db_session.get(TestCase, ids["case_id"])
    assert test_case is not None
    assert test_case.review_status == "draft"
    approvals = list(
        db_session.scalars(
            select(AuditLog).where(AuditLog.action == "case.approve_high_risk")
        ).all()
    )
    assert approvals == []


async def test_apply_force_never_bypasses_high_risk_ack_and_audits(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """force=True 仅跳过验证状态检查，绝不能豁免高危确认；带 ack 成功需写双审计。"""
    ids = _seed_repair_case(
        db_session,
        case_code="TC_R0_FORCE_ACK",
        review_status="draft",
        proposal_status="draft",
    )
    blocked = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply",
        json={"force": True, "acknowledge_high_risk": False},
    )
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"

    allowed = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply",
        json={"force": True, "acknowledge_high_risk": True, "operator": "qa"},
    )
    assert allowed.status_code == 200, allowed.text
    body = allowed.json()
    assert body["status"] == "applied"
    assert body["audit_log"][-1]["high_risk_acknowledged"] is True
    assert body["audit_log"][-1]["risk_reasons"]

    db_session.expire_all()
    test_case = db_session.get(TestCase, ids["case_id"])
    assert test_case is not None
    assert test_case.review_status == "approved"
    audit_rows = list(db_session.scalars(select(AuditLog)).all())
    actions = {row.action for row in audit_rows}
    assert "repair.apply" in actions
    assert "case.approve_high_risk" in actions
    approval = next(row for row in audit_rows if row.action == "case.approve_high_risk")
    assert approval.detail["source"] == "repair.apply"
    assert approval.detail["proposal_id"] == ids["proposal_id"]
    assert approval.detail["acknowledge_high_risk"] is True


async def test_rollback_high_risk_requires_structured_409_and_audits(
    client: httpx.AsyncClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """回滚到高危历史版本需显式 ack，拦截时无磁盘脏写，放行后写双审计。"""
    project = Project(name="R0 WP07 Rollback")
    db_session.add(project)
    db_session.flush()
    current_spec = _low_risk_spec("TC_R0_ROLLBACK_HIGH")
    test_case = TestCase(
        project_id=project.id,
        case_code=current_spec["case_code"],
        module=current_spec["module"],
        name=current_spec["name"],
        case_type=current_spec["case_type"],
        priority=current_spec["priority"],
        phase=current_spec["phase"],
        request_data=current_spec["request"],
        assertions=current_spec["assertions"],
        review_status="approved",
        version=2,
    )
    db_session.add(test_case)
    db_session.flush()
    revision = CaseRevision(
        case_id=test_case.id,
        version=1,
        snapshot_json={
            "case_spec": _high_risk_spec("TC_R0_ROLLBACK_HIGH"),
            "endpoint_id": None,
        },
        change_summary="v1 high risk baseline",
        source="manual",
    )
    db_session.add(revision)
    db_session.commit()
    cid = int(test_case.id)
    pid = int(project.id)

    resp_blocked = await client.post(f"/api/v1/cases/{cid}/rollback/1")
    assert resp_blocked.status_code == 409, resp_blocked.text
    detail = resp_blocked.json()["detail"]
    assert detail["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    report = detail["high_risk_cases"][0]
    assert set(report) == {"id", "case_code", "name", "risk_reasons"}
    assert report["id"] == cid

    db_session.expire_all()
    unchanged = db_session.get(TestCase, cid)
    assert unchanged is not None
    assert unchanged.version == 2
    assert unchanged.request_data["method"] == "GET"
    assert unchanged.request_data["path"] == "/api/items"
    case_dir = tmp_path / "cases" / f"project_{pid}"
    yaml_files = list(case_dir.glob("*.yaml")) if case_dir.is_dir() else []
    assert yaml_files == []

    resp_ok = await client.post(
        f"/api/v1/cases/{cid}/rollback/1",
        json={"acknowledge_high_risk": True},
    )
    assert resp_ok.status_code == 200, resp_ok.text
    data = resp_ok.json()
    assert data["restored_from_version"] == 1
    assert data["new_version"] == 3

    db_session.expire_all()
    restored = db_session.get(TestCase, cid)
    assert restored is not None
    assert restored.version == 3
    assert restored.request_data["method"] == "DELETE"
    assert restored.request_data["path"] == "/api/admin/users/1"
    audit_rows = list(db_session.scalars(select(AuditLog)).all())
    actions = {row.action for row in audit_rows}
    assert "case.rollback" in actions
    assert "case.approve_high_risk" in actions
    approval = next(row for row in audit_rows if row.action == "case.approve_high_risk")
    assert approval.detail == {
        "source": "case.rollback",
        "restored_from_version": 1,
        "new_version": 3,
        "acknowledge_high_risk": True,
    }


def test_enforce_repair_invariants_locks_phase_and_depends_on() -> None:
    """补丁不得篡改 phase/depends_on 与 HTTP 方法，但仍允许合法修复 request.path。"""
    orig = {
        **_low_risk_spec("TC_R0_INVARIANTS"),
        "depends_on": ["TC_A"],
    }
    tampered = {
        **orig,
        "phase": "teardown",
        "depends_on": ["TC_OTHER"],
        "request": {"method": "POST", "path": "/api/items/2"},
    }
    locked = _enforce_repair_invariants(orig, tampered)
    assert locked["phase"] == "main"
    assert locked["depends_on"] == ["TC_A"]
    assert locked["request"]["method"] == "GET"
    assert locked["request"]["path"] == "/api/items/2"


async def test_import_yaml_ignores_embedded_high_risk_ack(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """上传 YAML 自带的 acknowledge_high_risk 不可信，高危用例必须降级 draft。"""
    project = Project(name="R0 WP07 YAML Import")
    db_session.add(project)
    db_session.commit()
    pid = int(project.id)
    yaml_bytes = yaml.safe_dump(
        {
            "cases": [
                {
                    "case_code": "TC_R0_YAML_HIGH",
                    "module": "users",
                    "name": "DELETE /api/admin/users/1",
                    "case_type": "positive",
                    "priority": "P1",
                    "request": {
                        "method": "DELETE",
                        "path": "/api/admin/users/1",
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200}
                    ],
                    "review_status": "approved",
                    "acknowledge_high_risk": True,
                }
            ]
        },
        allow_unicode=True,
        sort_keys=False,
    ).encode("utf-8")
    resp = await client.post(
        f"/api/v1/projects/{pid}/cases/import-yaml",
        files={"file": ("high_risk_ack.yaml", yaml_bytes, "text/yaml")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["total"] == 1
    imported = body["cases"][0]
    assert imported["case_code"] == "TC_R0_YAML_HIGH"
    assert imported["risk_level"] == "high"
    assert imported["review_status"] == "draft"

    db_session.expire_all()
    row = db_session.scalars(
        select(TestCase).where(
            TestCase.project_id == pid,
            TestCase.case_code == "TC_R0_YAML_HIGH",
        )
    ).one()
    assert row.review_status == "draft"


def test_import_legacy_cases_directory_downgrades_high_risk(
    tmp_path: Path,
    db_session: Session,
) -> None:
    """遗留目录导入：低危保持 approved，高危新增用例自动降级 draft。"""
    project = Project(name="R0 WP07 Legacy Import")
    db_session.add(project)
    db_session.commit()
    pid = int(project.id)
    cases_dir = tmp_path / "legacy_cases"
    project_dir = cases_dir / f"project_{pid}"
    project_dir.mkdir(parents=True)
    low_spec = _low_risk_spec("TC_LEGACY_LOW")
    high_spec = _high_risk_spec("TC_LEGACY_HIGH")
    (project_dir / "TC_LEGACY_LOW_1.yaml").write_text(
        yaml.safe_dump(low_spec, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    (project_dir / "TC_LEGACY_HIGH_1.yaml").write_text(
        yaml.safe_dump(high_spec, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    summary = import_legacy_cases_directory(
        db_session,
        cases_dir=cases_dir,
        project_id=pid,
    )
    assert summary["cases_created"] == 2

    db_session.expire_all()
    low_row = db_session.scalars(
        select(TestCase).where(TestCase.case_code == "TC_LEGACY_LOW")
    ).one()
    high_row = db_session.scalars(
        select(TestCase).where(TestCase.case_code == "TC_LEGACY_HIGH")
    ).one()
    assert low_row.review_status == "approved"
    assert high_row.review_status == "draft"


async def test_apply_low_risk_case_spec_escalated_to_high_risk_requires_ack(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """低危用例补丁升级为改密高危路径：无 ack 409 且用例未变，带 ack 写双审计。"""
    low_spec = {
        "case_code": "TC_R0_ESC_CASE_SPEC",
        "module": "items",
        "name": "POST /api/items",
        "case_type": "positive",
        "priority": "P1",
        "phase": "main",
        "request": {"method": "POST", "path": "/api/items"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    patched_spec = {
        **low_spec,
        "name": "POST /api/admin/users/1/reset-password",
        "request": {
            "method": "POST",
            "path": "/api/admin/users/1/reset-password",
        },
    }
    ids = _seed_repair_case(
        db_session,
        case_code=low_spec["case_code"],
        review_status="draft",
        spec=low_spec,
        patch_json={"patched_case": patched_spec},
    )
    blocked = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply"
    )
    assert blocked.status_code == 409, blocked.text
    detail = blocked.json()["detail"]
    assert detail["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    assert len(detail["high_risk_cases"]) == 1
    report = detail["high_risk_cases"][0]
    assert report["id"] == ids["case_id"]
    assert report["case_code"] == low_spec["case_code"]
    assert report["risk_reasons"]

    db_session.expire_all()
    unchanged = db_session.get(TestCase, ids["case_id"])
    assert unchanged is not None
    assert unchanged.review_status == "draft"
    assert unchanged.name == "POST /api/items"
    assert unchanged.request_data["method"] == "POST"
    assert unchanged.request_data["path"] == "/api/items"
    assert unchanged.version == 1
    prior_actions = {row.action for row in db_session.scalars(select(AuditLog)).all()}
    assert "repair.apply" not in prior_actions
    assert "case.approve_high_risk" not in prior_actions

    allowed = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply",
        json={"acknowledge_high_risk": True},
    )
    assert allowed.status_code == 200, allowed.text
    body = allowed.json()
    assert body["status"] == "applied"
    assert body["audit_log"][-1]["high_risk_acknowledged"] is True
    assert body["audit_log"][-1]["risk_reasons"]

    db_session.expire_all()
    updated = db_session.get(TestCase, ids["case_id"])
    assert updated is not None
    assert updated.review_status == "approved"
    assert updated.request_data["method"] == "POST"
    assert updated.request_data["path"] == "/api/admin/users/1/reset-password"
    assert updated.version == 2
    audit_rows = list(db_session.scalars(select(AuditLog)).all())
    actions = {row.action for row in audit_rows}
    assert "repair.apply" in actions
    assert "case.approve_high_risk" in actions
    approval = next(row for row in audit_rows if row.action == "case.approve_high_risk")
    assert approval.detail["source"] == "repair.apply"
    assert approval.detail["proposal_id"] == ids["proposal_id"]
    assert approval.detail["acknowledge_high_risk"] is True


async def test_apply_data_file_escalated_to_high_risk_requires_ack_and_no_dirty_write(
    client: httpx.AsyncClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """DDT 数据行补丁升级为高危路径：无 ack 409 且零脏写，带 ack 写双审计。"""
    ddt_spec = {
        "case_code": "TC_R0_DDT_ESC",
        "module": "items",
        "name": "DDT POST /api/items",
        "case_type": "positive",
        "priority": "P1",
        "phase": "main",
        "request": {"method": "POST", "path": "{{req_path}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    ids = _seed_repair_case(
        db_session,
        case_code=ddt_spec["case_code"],
        review_status="draft",
        spec=ddt_spec,
        target_scope="data_file",
        dataset_row_index=0,
        data_file="data/ddt_escalate.yaml",
        patch_json={
            "dataset_row_patch": {
                "row_name": "bad_row",
                "req_path": "/api/admin/users/1/reset-password",
            }
        },
    )
    cases_dir = tmp_path / "cases"
    save_project_data_file(
        ids["project_id"],
        "ddt_escalate.yaml",
        [{"row_name": "safe_row", "req_path": "/api/items"}],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=True,
    )
    data_path = cases_dir / f"project_{ids['project_id']}" / "data" / "ddt_escalate.yaml"
    before_disk = data_path.read_text(encoding="utf-8")

    blocked = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply"
    )
    assert blocked.status_code == 409, blocked.text
    detail = blocked.json()["detail"]
    assert detail["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    assert detail["high_risk_cases"]
    assert detail["high_risk_cases"][0]["id"] == ids["case_id"]

    db_session.expire_all()
    rows_after_block = read_project_data_file(
        ids["project_id"],
        "ddt_escalate.yaml",
        db=db_session,
        cases_dir=cases_dir,
    )
    assert rows_after_block[0]["row_name"] == "safe_row"
    assert rows_after_block[0]["req_path"] == "/api/items"
    assert data_path.read_text(encoding="utf-8") == before_disk
    blocked_case = db_session.get(TestCase, ids["case_id"])
    assert blocked_case is not None
    assert blocked_case.version == 1
    prior_actions = {row.action for row in db_session.scalars(select(AuditLog)).all()}
    assert "repair.apply" not in prior_actions
    assert "case.approve_high_risk" not in prior_actions

    allowed = await client.post(
        f"/api/v1/repair-proposals/{ids['proposal_id']}/apply",
        json={"acknowledge_high_risk": True},
    )
    assert allowed.status_code == 200, allowed.text
    body = allowed.json()
    assert body["status"] == "applied"
    assert body["audit_log"][-1]["high_risk_acknowledged"] is True
    assert body["audit_log"][-1]["risk_reasons"]

    db_session.expire_all()
    rows_after_ack = read_project_data_file(
        ids["project_id"],
        "ddt_escalate.yaml",
        db=db_session,
        cases_dir=cases_dir,
    )
    assert rows_after_ack[0]["row_name"] == "bad_row"
    assert rows_after_ack[0]["req_path"] == "/api/admin/users/1/reset-password"
    disk_after_ack = data_path.read_text(encoding="utf-8")
    assert disk_after_ack != before_disk
    assert "/api/admin/users/1/reset-password" in disk_after_ack
    updated_case = db_session.get(TestCase, ids["case_id"])
    assert updated_case is not None
    assert updated_case.review_status == "approved"
    assert updated_case.version == 2
    audit_rows = list(db_session.scalars(select(AuditLog)).all())
    actions = {row.action for row in audit_rows}
    assert "repair.apply" in actions
    assert "case.approve_high_risk" in actions
    approval = next(row for row in audit_rows if row.action == "case.approve_high_risk")
    assert approval.detail["source"] == "repair.apply"
    assert approval.detail["proposal_id"] == ids["proposal_id"]
    assert approval.detail["acknowledge_high_risk"] is True


def test_import_legacy_cases_directory_downgrades_existing_approved_on_escalation(
    tmp_path: Path,
    db_session: Session,
) -> None:
    """遗留目录同名 case_code 将既有 approved 低危用例升级为高危时强制降级 draft。"""
    project = Project(name="R0 WP07 Legacy Escalation")
    db_session.add(project)
    db_session.commit()
    pid = int(project.id)
    existing_spec = _low_risk_spec("TC_LEGACY_ESCALATE")
    db_session.add(
        TestCase(
            project_id=pid,
            case_code=existing_spec["case_code"],
            module=existing_spec["module"],
            name=existing_spec["name"],
            case_type=existing_spec["case_type"],
            priority=existing_spec["priority"],
            phase=existing_spec["phase"],
            request_data=existing_spec["request"],
            assertions=existing_spec["assertions"],
            review_status="approved",
        )
    )
    db_session.commit()
    cases_dir = tmp_path / "legacy_cases"
    project_dir = cases_dir / f"project_{pid}"
    project_dir.mkdir(parents=True)
    escalated = _high_risk_spec("TC_LEGACY_ESCALATE")
    (project_dir / "TC_LEGACY_ESCALATE_1.yaml").write_text(
        yaml.safe_dump(escalated, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    summary = import_legacy_cases_directory(
        db_session,
        cases_dir=cases_dir,
        project_id=pid,
    )
    assert summary["cases_created"] == 0
    assert summary["cases_updated"] == 1

    db_session.expire_all()
    rows = list(
        db_session.scalars(
            select(TestCase).where(
                TestCase.project_id == pid,
                TestCase.case_code == "TC_LEGACY_ESCALATE",
            )
        ).all()
    )
    assert len(rows) == 1
    row = rows[0]
    assert row.request_data["method"] == "DELETE"
    assert row.request_data["path"] == "/api/admin/users/1"
    assert row.review_status == "draft"


def test_import_legacy_ddt_data_escalation_downgrades_untouched_approved_case(
    tmp_path: Path,
    db_session: Session,
) -> None:
    """仅覆写 data/*.yaml 将既有 approved DDT 用例升级为高危时必须降级 draft。"""
    project = Project(name="R0 WP07 Legacy DDT Data Escalation")
    db_session.add(project)
    db_session.commit()
    pid = int(project.id)
    cases_dir = tmp_path / "legacy_ddt_cases"
    project_dir = cases_dir / f"project_{pid}"
    (project_dir / "data").mkdir(parents=True)
    save_project_data_file(
        pid,
        "ddt.yaml",
        [{"row_name": "safe_row", "req_path": "/api/items"}],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )
    escalated_rows = [
        {
            "row_name": "esc_row",
            "req_path": "/api/admin/users/1/reset-password",
        }
    ]
    (project_dir / "data" / "ddt.yaml").write_text(
        yaml.safe_dump({"rows": escalated_rows}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    ddt_case = TestCase(
        project_id=pid,
        case_code="TC_LEGACY_DDT_DATA",
        module="items",
        name="DDT POST /api/items",
        case_type="positive",
        priority="P1",
        phase="main",
        data_file="data/ddt.yaml",
        request_data={"method": "POST", "path": "{{req_path}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="approved",
    )
    db_session.add(ddt_case)
    db_session.commit()
    case_id = int(ddt_case.id)
    summary = import_legacy_cases_directory(
        db_session,
        cases_dir=cases_dir,
        project_id=pid,
    )
    assert summary["data_files_imported"] == 1
    assert summary["cases_updated"] == 0
    db_session.expire_all()
    row = db_session.get(TestCase, case_id)
    assert row is not None
    assert row.review_status == "draft"
    assert row.data_file == "data/ddt.yaml"


def test_import_legacy_ddt_data_escalation_with_case_yaml_downgrades_approved_case(
    tmp_path: Path,
    db_session: Session,
) -> None:
    """data/*.yaml 升危且同目录用例 YAML 更新既有 approved DDT 用例时同样降级 draft。"""
    project = Project(name="R0 WP07 Legacy DDT YAML Escalation")
    db_session.add(project)
    db_session.commit()
    pid = int(project.id)
    cases_dir = tmp_path / "legacy_ddt_yaml_cases"
    project_dir = cases_dir / f"project_{pid}"
    (project_dir / "data").mkdir(parents=True)
    save_project_data_file(
        pid,
        "ddt.yaml",
        [{"row_name": "safe_row", "req_path": "/api/items"}],
        db=db_session,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )
    escalated_rows = [
        {
            "row_name": "esc_row",
            "req_path": "/api/admin/users/1/reset-password",
        }
    ]
    (project_dir / "data" / "ddt.yaml").write_text(
        yaml.safe_dump({"rows": escalated_rows}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    ddt_case = TestCase(
        project_id=pid,
        case_code="TC_LEGACY_DDT_YAML",
        module="items",
        name="DDT POST /api/items",
        case_type="positive",
        priority="P1",
        phase="main",
        data_file="data/ddt.yaml",
        request_data={"method": "POST", "path": "{{req_path}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="approved",
    )
    db_session.add(ddt_case)
    db_session.commit()
    case_id = int(ddt_case.id)
    updated_spec = {
        "case_code": "TC_LEGACY_DDT_YAML",
        "module": "items",
        "name": "DDT POST /api/items refreshed",
        "case_type": "positive",
        "priority": "P1",
        "phase": "main",
        "data_file": "data/ddt.yaml",
        "request": {"method": "POST", "path": "{{req_path}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    (project_dir / "TC_LEGACY_DDT_YAML_1.yaml").write_text(
        yaml.safe_dump(updated_spec, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    summary = import_legacy_cases_directory(
        db_session,
        cases_dir=cases_dir,
        project_id=pid,
    )
    assert summary["data_files_imported"] == 1
    assert summary["cases_updated"] == 1
    db_session.expire_all()
    row = db_session.get(TestCase, case_id)
    assert row is not None
    assert row.name == "DDT POST /api/items refreshed"
    assert row.review_status == "draft"
