"""大模型测试用例生成与诊断质量黄金评测套件（支持离线 Mock 与真实云端 LLM 门禁）。"""

from __future__ import annotations

import asyncio
import json
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import LLMClient
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import CaseResult, Environment, Project, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import diagnose_case_result
from api_pilot.services.ai_generator import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.case_storage import load_case_execution_payload
from api_pilot.services.openapi_service import import_openapi_for_project


def _start_target_app_server() -> tuple[str, uvicorn.Server, threading.Thread]:
    from target_app.main import app as target_app
    from target_app.main import reset_state as reset_target_state

    reset_target_state()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2.0)
        sock.close()
        raise RuntimeError("target_app server failed to start for LLM evaluation")

    base_url = f"http://127.0.0.1:{port}"
    return base_url, server, thread


async def run_llm_golden_evaluation(
    *,
    llm_mode: str | None = None,
    llm_config_id: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """在隔离靶场上执行黄金评测：统计 Schema 合法率、正向零误报率、缺陷检出率与归因准确率。"""
    base_settings = settings or get_settings()
    eval_settings = (
        base_settings.model_copy(update={"llm_mode": llm_mode})
        if llm_mode in {"mock", "openai_compatible"}
        else base_settings
    )
    llm_client = LLMClient(settings=eval_settings)

    base_url, server, thread = _start_target_app_server()
    with tempfile.TemporaryDirectory(prefix="apipilot-eval-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        db_file = tmp_root / "eval.db"
        cases_dir = tmp_root / "cases"
        engine = create_db_engine(f"sqlite:///{db_file}")
        init_db(engine)
        factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )

        try:
            return await _execute_golden_eval_session(
                factory,
                base_url=base_url,
                cases_dir=cases_dir,
                llm_client=llm_client,
                llm_config_id=llm_config_id,
                eval_settings=eval_settings,
            )
        finally:
            engine.dispose()
            server.should_exit = True
            thread.join(timeout=5.0)
            from target_app.main import reset_state as reset_target_state

            reset_target_state()


async def _execute_golden_eval_session(
    factory: sessionmaker[Session],
    *,
    base_url: str,
    cases_dir: Path,
    llm_client: LLMClient,
    llm_config_id: int | None,
    eval_settings: Settings,
) -> dict[str, Any]:
    from target_app.main import app as target_app

    openapi_bytes = json.dumps(target_app.openapi(), ensure_ascii=False).encode("utf-8")
    target_keys = [
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("GET", "/products"),
        ("POST", "/orders"),
        ("GET", "/orders"),
    ]

    with factory() as db:
        proj = Project(name="GoldenEvalProject")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        env = Environment(project_id=proj.id, name="target", base_url=base_url, global_vars={})
        db.add(env)
        db.commit()
        db.refresh(env)

        summary = import_openapi_for_project(
            db,
            project_id=proj.id,
            raw_bytes=openapi_bytes,
            cases_dir=cases_dir,
        )
        ep_map = {(ep.method.upper(), ep.path): ep for ep in summary.endpoints}

        total_gen_tasks = 0
        first_pass_tasks = 0
        final_pass_tasks = 0
        all_cases: list[TestCase] = []
        defect_probe_case_ids: set[int] = set()

        for method, path in target_keys:
            ep = ep_map[(method, path)]
            total_gen_tasks += 1
            try:
                res = await generate_test_cases_for_endpoint(
                    db,
                    ep,
                    strategies=["positive", "boundary", "negative", "security"],
                    llm_config_id=llm_config_id,
                    save=True,
                    llm_client=llm_client,
                    cases_dir=cases_dir,
                )
                final_pass_tasks += 1
                if res.retries == 0:
                    first_pass_tasks += 1
                all_cases.extend(res.saved_cases)
                for tc in res.saved_cases:
                    is_order_defect = (
                        method == "POST"
                        and path == "/orders"
                        and tc.case_type in {"boundary", "negative"}
                    )
                    is_idor_defect = (
                        method == "GET" and path == "/orders" and tc.case_type == "security"
                    )
                    if is_order_defect or is_idor_defect:
                        defect_probe_case_ids.add(tc.id)
            except Exception:
                pass

        # 生成端到端串联正向上下文流，验证多接口协作生成与执行
        total_gen_tasks += 1
        flow_eps = [ep_map[k] for k in target_keys]
        positive_flow_case_ids: set[int] = set()
        try:
            flow_res = await generate_flow_for_endpoints(
                db,
                proj.id,
                flow_eps,
                scenario="用户注册登录浏览商品并创建与查询订单",
                flow_mode="functional",
                include_defect_probes=False,
                llm_config_id=llm_config_id,
                save=True,
                create_suite=False,
                llm_client=llm_client,
                cases_dir=cases_dir,
            )
            final_pass_tasks += 1
            if flow_res.retries == 0:
                first_pass_tasks += 1
            for tc in flow_res.saved_cases:
                if tc.case_type == "positive":
                    positive_flow_case_ids.add(tc.id)
            all_cases.extend(flow_res.saved_cases)
        except Exception:
            pass

        # 编排执行顺序：先跑串联正向链路，再跑缺陷探测用例
        ordered_cases = [
            tc for tc in all_cases if tc.id in positive_flow_case_ids
        ] + [tc for tc in all_cases if tc.id in defect_probe_case_ids]

        exec_payloads = [
            load_case_execution_payload(tc, db=db, cases_dir=cases_dir)
            for tc in ordered_cases
        ]
        suite = TestSuite(
            project_id=proj.id,
            name="Golden Eval Suite",
            case_ids=[tc.id for tc in ordered_cases],
        )
        db.add(suite)
        db.commit()
        db.refresh(suite)

        run_row = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="running",
            total=len(exec_payloads),
            started_at=utc_now(),
        )
        db.add(run_row)
        db.commit()
        db.refresh(run_row)

        exec_result = await asyncio.to_thread(
            execute_run,
            {
                "run_id": run_row.id,
                "base_url": base_url,
                "global_vars": {},
                "cases": exec_payloads,
            },
        )
        cr_rows: list[CaseResult] = []
        for item in exec_result["case_results"]:
            cr = CaseResult(
                run_id=run_row.id,
                case_id=item.get("case_id"),
                case_name=str(item.get("case_name", "")),
                status=str(item.get("status", "error")),
                duration_ms=int(item.get("duration_ms", 0)),
                actual_request=dict(item.get("actual_request") or {}),
                actual_response=dict(item.get("actual_response") or {}),
                assertion_results=list(item.get("assertion_results") or []),
                coverage_points=list(item.get("coverage_points") or []),
                error_msg=item.get("error_msg"),
            )
            db.add(cr)
            cr_rows.append(cr)
        run_row.status = "completed"
        run_row.passed = int(exec_result["passed"])
        run_row.failed = int(exec_result["failed"])
        run_row.skipped = int(exec_result["skipped"])
        run_row.finished_at = utc_now()
        db.commit()
        for cr in cr_rows:
            db.refresh(cr)

        pos_results = [cr for cr in cr_rows if cr.case_id in positive_flow_case_ids]
        pos_passed = sum(1 for cr in pos_results if cr.status == "passed")
        defect_results = [cr for cr in cr_rows if cr.case_id in defect_probe_case_ids]
        defects_detected = sum(1 for cr in defect_results if cr.status in {"failed", "error"})

        real_bug_count = 0
        diagnosed_defects = 0
        for cr in defect_results:
            if cr.status not in {"failed", "error"}:
                continue
            diagnosed_defects += 1
            try:
                diag_cr = await diagnose_case_result(
                    db,
                    cr.id,
                    llm_config_id=llm_config_id,
                    llm_client=llm_client,
                )
                if diag_cr.diagnosis_category == "real_bug":
                    real_bug_count += 1
            except Exception:
                pass

    schema_first_pass_rate = round(first_pass_tasks / max(1, total_gen_tasks), 4)
    schema_final_pass_rate = round(final_pass_tasks / max(1, total_gen_tasks), 4)
    positive_pass_rate = round(pos_passed / max(1, len(pos_results)), 4) if pos_results else 0.0
    seeded_defect_detection_rate = (
        round(defects_detected / max(1, len(defect_results)), 4) if defect_results else 0.0
    )
    real_bug_diagnosis_rate = (
        round(real_bug_count / max(1, diagnosed_defects), 4) if diagnosed_defects else 0.0
    )
    overall_score = round(
        (
            schema_first_pass_rate
            + schema_final_pass_rate
            + positive_pass_rate
            + seeded_defect_detection_rate
            + real_bug_diagnosis_rate
        )
        / 5.0,
        4,
    )

    return {
        "llm_mode": eval_settings.llm_mode,
        "llm_provider": eval_settings.llm_provider,
        "llm_model": eval_settings.llm_model,
        "total_generation_tasks": total_gen_tasks,
        "schema_first_pass_rate": schema_first_pass_rate,
        "schema_final_pass_rate": schema_final_pass_rate,
        "positive_cases_total": len(pos_results),
        "positive_cases_passed": pos_passed,
        "positive_pass_rate": positive_pass_rate,
        "defect_probes_total": len(defect_results),
        "defects_detected": defects_detected,
        "seeded_defect_detection_rate": seeded_defect_detection_rate,
        "real_bug_diagnosed": real_bug_count,
        "real_bug_diagnosis_rate": real_bug_diagnosis_rate,
        "overall_score": overall_score,
    }


def verify_httpx_imported() -> bool:
    """保持模块依赖自省检查（用于验证 httpx 可用）。"""
    return httpx.__name__ == "httpx"
