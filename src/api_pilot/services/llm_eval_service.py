"""大模型测试用例生成与诊断质量双版本差分黄金评测套件（支持离线 Mock 与真实 LLM 门禁）。"""

from __future__ import annotations

import contextlib
import json
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMConfigNotFoundError,
    resolve_llm_config,
)
from api_pilot.engine.test_executor import execute_run  # noqa: F401  # 兼容既有 monkeypatch 探测
from api_pilot.models import (
    CaseResult,
    Environment,
    LLMConfig,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import diagnose_case_result
from api_pilot.services.ai_generator import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.case_storage import load_case_execution_payload
from api_pilot.services.isolated_executor import run_isolated_executor
from api_pilot.services.openapi_service import import_openapi_for_project

SEEDED_DEFECT_CATALOG: dict[str, str] = {
    "D1_order_quantity_stock": "POST /orders 缺少数量 <= 0 与超库存校验",
    "D2_order_idor": "GET /orders 或 /orders/{order_id} 缺少归属校验（越权读取）",
}

_EVAL_ALLOWED_TARGET_HOSTS = ("127.0.0.1", "localhost")
_EVAL_EXECUTOR_TIMEOUT_SECONDS = 180.0


def _build_eval_execution_payload(
    *,
    run_id: int,
    base_url: str,
    global_vars: dict[str, Any],
    auth_payload: dict[str, Any],
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    """构建仅允许访问本地评测靶场的隔离执行载荷，阻止模型越界探测内网主机。"""
    return {
        "run_id": run_id,
        "base_url": base_url,
        "global_vars": dict(global_vars),
        **auth_payload,
        "allow_private_network_urls": False,
        "allowed_target_hosts": list(_EVAL_ALLOWED_TARGET_HOSTS),
        "strict_base_origin": True,
        "cases": cases,
    }


async def _run_eval_executor(
    payload: dict[str, Any],
    settings: Settings | None = None,
) -> dict[str, Any]:
    """在最小环境变量隔离的子进程中执行评测用例，避免主进程直接发起业务请求。"""
    return await run_isolated_executor(
        payload,
        timeout_seconds=_EVAL_EXECUTOR_TIMEOUT_SECONDS,
        settings=settings,
    )


def _start_uvicorn_target(
    asgi_app: Any,
    *,
    reset_fn: Any,
    label: str,
) -> tuple[str, uvicorn.Server, threading.Thread]:
    reset_fn(defects_enabled=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(asgi_app, host="127.0.0.1", port=port, log_level="warning")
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
        raise RuntimeError(f"{label} server failed to start for LLM evaluation")

    return f"http://127.0.0.1:{port}", server, thread


def _stop_uvicorn_target(server: uvicorn.Server, thread: threading.Thread) -> None:
    """停止后台评测靶场 Uvicorn 线程并等待退出，确保端口与线程零泄漏。"""
    server.should_exit = True
    thread.join(timeout=5.0)


def _is_unexecutable_result(item: dict[str, Any]) -> bool:
    """判断单条执行结果是否属于不可执行（运行报错或存在未解析模板变量）。"""
    status_val = str(item.get("status") or "")
    if status_val == "error":
        return True
    actual_req = item.get("actual_request") or {}
    if isinstance(actual_req, dict) and actual_req.get("unresolved_vars"):
        return True
    err_msg = str(item.get("error_msg") or "").lower()
    if "unresolved template variable" in err_msg:
        return True
    return False


def _aggregate_case_results_status(
    pairs: Sequence[tuple[dict[str, Any], CaseResult | None]],
    *,
    has_skip_if: bool = False,
) -> tuple[str, CaseResult | None, bool]:
    """聚合单用例结果状态；未配置 skip_if 的 skipped 视为连坐未执行，避免伪装成 passed。"""
    if not pairs:
        return "error", None, True
    for raw_it, cr_it in pairs:
        if _is_unexecutable_result(raw_it):
            return str(raw_it.get("status") or "error"), cr_it, True
    for raw_it, cr_it in pairs:
        st = str(raw_it.get("status") or "error")
        if st in {"failed", "error"}:
            return st, cr_it, False
    for raw_it, cr_it in pairs:
        st = str(raw_it.get("status") or "")
        if st == "skipped":
            return "skipped", cr_it, not has_skip_if
    return "passed", pairs[0][1], False


def _order_eval_cases(
    all_cases: Sequence[TestCase],
    positive_flow_case_ids: set[int],
    defect_probe_case_ids: set[int],
) -> list[TestCase]:
    """编排评测用例顺序：先跑非破坏性正向链，再跑缺陷探测，无下游依赖的 DELETE/teardown 后置。"""
    positive_flow_cases = [tc for tc in all_cases if tc.id in positive_flow_case_ids]
    probe_cases = [tc for tc in all_cases if tc.id in defect_probe_case_ids]

    depended_codes: set[str] = set()
    used_vars_by_idx: list[set[str]] = []
    for tc in positive_flow_cases:
        deps = getattr(tc, "depends_on", None) or []
        for dep in deps:
            if isinstance(dep, str) and dep.strip():
                depended_codes.add(dep.strip())
        raw_blob = json.dumps(
            {
                "request": getattr(tc, "request_data", None) or {},
                "assertions": getattr(tc, "assertions", None) or [],
            },
            ensure_ascii=False,
        )
        found_vars: set[str] = set()
        start = 0
        while True:
            lpos = raw_blob.find("{{", start)
            if lpos == -1:
                break
            rpos = raw_blob.find("}}", lpos + 2)
            if rpos == -1:
                break
            var_name = raw_blob[lpos + 2 : rpos].strip()
            if var_name and not var_name.startswith("$"):
                found_vars.add(var_name)
            start = rpos + 2
        used_vars_by_idx.append(found_vars)

    leading_positive: list[TestCase] = []
    deferred_cleanup: list[TestCase] = []
    for idx, tc in enumerate(positive_flow_cases):
        req = tc.request_data or {}
        method = str(req.get("method") or "").upper()
        phase = str(getattr(tc, "phase", None) or "").strip().lower()
        is_destructive = method == "DELETE" or phase == "teardown"
        if not is_destructive:
            leading_positive.append(tc)
            continue

        code = str(getattr(tc, "case_code", None) or "").strip()
        is_code_depended = bool(code and code in depended_codes)
        extracted_vars = {
            str(rule.get("var_name") or "").strip()
            for rule in (getattr(tc, "extract_rules", None) or [])
            if isinstance(rule, dict) and str(rule.get("var_name") or "").strip()
        }
        downstream_vars = set().union(*used_vars_by_idx[idx + 1 :]) if idx + 1 < len(
            used_vars_by_idx
        ) else set()
        is_var_depended = bool(extracted_vars & downstream_vars)
        if is_code_depended or is_var_depended:
            leading_positive.append(tc)
        else:
            deferred_cleanup.append(tc)

    return leading_positive + probe_cases + deferred_cleanup


def _map_case_to_seeded_defect(case_obj: TestCase, *, scenario: str = "ecommerce") -> str | None:
    """将真实检出（修复版通过、缺陷版失败）的用例映射到预埋缺陷编号。"""
    req = case_obj.request_data or {}
    method = str(req.get("method") or "").upper()
    path = str(req.get("path") or "").split("?", 1)[0].rstrip("/") or "/"
    if scenario == "ticketing":
        if method == "POST" and path == "/tickets":
            return "T1_ticket_estimated_hours"
        if method == "POST" and path.startswith("/tickets/") and path.endswith("/transition"):
            return "T2_ticket_closed_transition"
        return None
    if scenario == "rbac":
        if method == "GET" and path.startswith("/workspace/docs/"):
            return "R1_doc_horizontal_idor"
        if method == "DELETE" and path.startswith("/workspace/audit-logs/"):
            return "R2_admin_vertical_escalation"
        return None
    if method == "POST" and path == "/orders":
        return "D1_order_quantity_stock"
    if method == "GET" and (path == "/orders" or path.startswith("/orders/")):
        return "D2_order_idor"
    return None


def _persist_eval_run(
    db: Session,
    *,
    suite_id: int,
    env_id: int,
    exec_result: dict[str, Any],
) -> tuple[TestRun, list[CaseResult]]:
    """将一轮靶场执行结果持久化为 TestRun + CaseResult，供 AI 根因诊断读取完整证据。"""
    raw_results = list(exec_result.get("case_results") or [])
    run_row = TestRun(
        suite_id=suite_id,
        env_id=env_id,
        status="completed",
        total=len(raw_results),
        passed=int(exec_result.get("passed", 0)),
        failed=int(exec_result.get("failed", 0)),
        skipped=int(exec_result.get("skipped", 0)),
        started_at=utc_now(),
        finished_at=utc_now(),
    )
    db.add(run_row)
    db.commit()
    db.refresh(run_row)

    cr_rows: list[CaseResult] = []
    for item in raw_results:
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
    db.commit()
    for cr in cr_rows:
        db.refresh(cr)
    return run_row, cr_rows


def _snapshot_source_llm_config(
    settings: Settings,
    *,
    llm_config_id: int | None,
) -> dict[str, Any] | None:
    """从主数据库只读加载目标 LLMConfig 快照，供隔离评测库复用前端保存的模型配置。"""
    db_url = (settings.database_url or "").strip()
    if not db_url:
        return None
    if db_url.startswith("sqlite:///"):
        raw_path = db_url.removeprefix("sqlite:///")
        if raw_path != ":memory:" and not Path(raw_path).is_file():
            if llm_config_id is not None:
                raise LLMConfigNotFoundError(
                    f"LLM config {llm_config_id} not found (source DB missing)"
                )
            return None

    src_engine = create_db_engine(db_url)
    try:
        src_factory = sessionmaker(bind=src_engine, autocommit=False, autoflush=False)
        with src_factory() as src_db:
            cfg: LLMConfig | None
            if llm_config_id is not None:
                cfg = src_db.get(LLMConfig, llm_config_id)
                if cfg is None:
                    raise LLMConfigNotFoundError(f"LLM config {llm_config_id} not found")
            else:
                cfg = src_db.scalars(
                    select(LLMConfig)
                    .where(LLMConfig.is_default.is_(True))
                    .order_by(LLMConfig.id.desc())
                ).first()
            if cfg is None:
                return None
            return {
                "id": cfg.id,
                "name": cfg.name,
                "provider": cfg.provider,
                "base_url": cfg.base_url,
                "api_key": cfg.decrypted_api_key,
                "model": cfg.model,
                "is_default": bool(cfg.is_default),
            }
    except LLMConfigNotFoundError:
        raise
    except Exception:
        if llm_config_id is not None:
            raise
        return None
    finally:
        src_engine.dispose()


async def run_llm_golden_evaluation(
    *,
    llm_mode: str | None = None,
    llm_config_id: int | None = None,
    llm_timeout_seconds: int | None = None,
    scenario: str = "ecommerce",
    domain_context_mode: str = "none",
    settings: Settings | None = None,
) -> dict[str, Any]:
    """在隔离靶场上执行双版本差分黄金评测（支持多场景与持久化领域上下文消融对比）。"""
    normalized_scenario = (scenario or "ecommerce").strip().lower()
    if normalized_scenario not in {"ecommerce", "ticketing", "rbac", "all"}:
        raise ValueError(f"Unsupported eval-llm scenario: {scenario!r}")
    normalized_dc_mode = (domain_context_mode or "none").strip().lower()
    if normalized_dc_mode not in {"none", "persisted", "compare"}:
        raise ValueError(f"Unsupported domain_context_mode: {domain_context_mode!r}")

    if normalized_scenario == "all":
        ec_report = await run_llm_golden_evaluation(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            scenario="ecommerce",
            domain_context_mode="none",
            settings=settings,
        )
        tk_report = await run_llm_golden_evaluation(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            scenario="ticketing",
            domain_context_mode=normalized_dc_mode,
            settings=settings,
        )
        rbac_report = await run_llm_golden_evaluation(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            scenario="rbac",
            domain_context_mode="none",
            settings=settings,
        )
        return _aggregate_multi_scenario_reports([ec_report, tk_report, rbac_report])

    if normalized_dc_mode == "compare" and normalized_scenario == "ticketing":
        baseline_rep = await _run_single_scenario_eval(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            scenario="ticketing",
            use_persisted_domain_context=False,
            minimal_doc=True,
            settings=settings,
        )
        enriched_rep = await _run_single_scenario_eval(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            scenario="ticketing",
            use_persisted_domain_context=True,
            minimal_doc=True,
            settings=settings,
        )
        diag_ablation = await _run_ticketing_f3_diagnosis_ablation(
            llm_mode=llm_mode,
            llm_config_id=llm_config_id,
            llm_timeout_seconds=llm_timeout_seconds,
            settings=settings,
        )
        delta = {
            "defect_recall_delta": round(
                float(enriched_rep["defect_recall"]) - float(baseline_rep["defect_recall"]),
                4,
            ),
            "diagnosis_real_bug_precision_delta": round(
                float(enriched_rep["diagnosis_real_bug_precision"])
                - float(baseline_rep["diagnosis_real_bug_precision"]),
                4,
            ),
            "false_positive_rate_delta": round(
                float(enriched_rep["false_positive_rate"])
                - float(baseline_rep["false_positive_rate"]),
                4,
            ),
            "overall_score_delta": round(
                float(enriched_rep["overall_score"]) - float(baseline_rep["overall_score"]),
                4,
            ),
        }
        return {
            **enriched_rep,
            "domain_context_mode": "compare",
            "domain_context_comparison": {
                "baseline_without_domain_context": {
                    "defect_recall": baseline_rep["defect_recall"],
                    "detected_defects": baseline_rep["detected_defects"],
                    "diagnosis_real_bug_precision": baseline_rep["diagnosis_real_bug_precision"],
                    "false_positive_rate": baseline_rep["false_positive_rate"],
                    "overall_score": baseline_rep["overall_score"],
                },
                "with_persisted_domain_context": {
                    "defect_recall": enriched_rep["defect_recall"],
                    "detected_defects": enriched_rep["detected_defects"],
                    "diagnosis_real_bug_precision": enriched_rep["diagnosis_real_bug_precision"],
                    "false_positive_rate": enriched_rep["false_positive_rate"],
                    "overall_score": enriched_rep["overall_score"],
                },
                "delta": delta,
                "f3_state_machine_diagnosis_ablation": diag_ablation,
            },
        }

    return await _run_single_scenario_eval(
        llm_mode=llm_mode,
        llm_config_id=llm_config_id,
        llm_timeout_seconds=llm_timeout_seconds,
        scenario=normalized_scenario,
        use_persisted_domain_context=(normalized_dc_mode == "persisted"),
        minimal_doc=(normalized_dc_mode == "persisted" and normalized_scenario == "ticketing"),
        settings=settings,
    )


async def _run_ticketing_f3_diagnosis_ablation(
    *,
    llm_mode: str | None = None,
    llm_config_id: int | None = None,
    llm_timeout_seconds: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """针对 F3 类状态机终态回退故障执行受控诊断消融对比（无领域规则 vs 注入持久化领域规则）。"""
    from api_pilot.services.eval_scenarios.ticketing import (
        TICKETING_ENDPOINT_DOMAIN_CONTEXTS,
        TICKETING_PROJECT_DOMAIN_CONTEXT,
        create_ticketing_app,
    )

    base_settings = settings or get_settings()
    update_map: dict[str, Any] = {"allow_private_network_urls": True}
    if llm_mode in {"mock", "openai_compatible"}:
        update_map["llm_mode"] = llm_mode
    if llm_timeout_seconds is not None and llm_timeout_seconds > 0:
        update_map["llm_timeout_seconds"] = int(llm_timeout_seconds)
    eval_settings = base_settings.model_copy(update=update_map)
    llm_client = LLMClient(settings=eval_settings)
    seed_llm_cfg = (
        _snapshot_source_llm_config(base_settings, llm_config_id=llm_config_id)
        if (eval_settings.llm_mode == "openai_compatible" or llm_config_id is not None)
        else None
    )

    openapi_bytes = json.dumps(
        create_ticketing_app(minimal_doc=True).openapi(), ensure_ascii=False
    ).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="apipilot-eval-f3-") as tmp_dir:
        db_file = Path(tmp_dir) / "ablation.db"
        engine = create_db_engine(f"sqlite:///{db_file}")
        try:
            init_db(engine)
        except Exception:
            engine.dispose()
            raise
        factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        try:
            with factory() as db:
                if seed_llm_cfg is not None:
                    db.add(
                        LLMConfig(
                            id=int(seed_llm_cfg["id"]),
                            name=str(seed_llm_cfg["name"]),
                            provider=str(seed_llm_cfg["provider"]),
                            base_url=str(seed_llm_cfg["base_url"]),
                            api_key=str(seed_llm_cfg["api_key"]),
                            model=str(seed_llm_cfg["model"]),
                            is_default=bool(seed_llm_cfg["is_default"]),
                        )
                    )
                    db.commit()
                proj = Project(name="F3AblationProject")
                db.add(proj)
                db.commit()
                db.refresh(proj)
                imported = import_openapi_for_project(db, proj.id, openapi_bytes)
                trans_ep = next(
                    ep for ep in imported.endpoints if ep.path == "/tickets/{ticket_id}/transition"
                )
                tc = TestCase(
                    project_id=proj.id,
                    endpoint_id=trans_ep.id,
                    case_code="TC_F3_CLOSED_TRANSITION",
                    module="tickets",
                    name="流转工单状态-closed终态禁止回退in_progress",
                    case_type="negative",
                    priority="P0",
                    preconditions=["工单 #1 状态为 closed"],
                    expected_result="返回 HTTP 409 拒绝终态回退",
                    request_data={
                        "method": "POST",
                        "path": "/tickets/1/transition",
                        "headers": {"Authorization": "Bearer ***"},
                        "query": {},
                        "json_body": {"target_status": "in_progress"},
                    },
                    assertions=[{"type": "status_code", "target": "", "expected": 409}],
                )
                db.add(tc)
                db.commit()
                db.refresh(tc)
                suite = TestSuite(project_id=proj.id, name="F3Suite", case_ids=[tc.id])
                db.add(suite)
                db.commit()
                db.refresh(suite)
                run_row = TestRun(
                    suite_id=suite.id,
                    status="completed",
                    total=1,
                    passed=0,
                    failed=1,
                    skipped=0,
                )
                db.add(run_row)
                db.commit()
                db.refresh(run_row)
                cr = CaseResult(
                    run_id=run_row.id,
                    case_id=tc.id,
                    case_name=tc.name,
                    status="failed",
                    duration_ms=25,
                    actual_request={
                        "method": "POST",
                        "path": "/tickets/1/transition",
                        "json_body": {"target_status": "in_progress"},
                    },
                    actual_response={
                        "status_code": 200,
                        "json": {"code": 0, "data": {"id": 1, "status": "in_progress"}},
                    },
                    assertion_results=[
                        {
                            "type": "status_code",
                            "target": "",
                            "expected": 409,
                            "actual": 200,
                            "passed": False,
                            "error": "Expected status 409, got 200",
                        }
                    ],
                    error_msg="Expected status 409, got 200",
                )
                db.add(cr)
                db.commit()
                db.refresh(cr)

                # 对照组：无持久化领域上下文
                base_diag = await diagnose_case_result(
                    db, cr.id, llm_config_id=llm_config_id, llm_client=llm_client
                )
                baseline_cat = str(base_diag.diagnosis_category or "indeterminate")

                # 实验组：写入项目级与端点级持久化领域上下文后重新诊断
                proj.domain_context = dict(TICKETING_PROJECT_DOMAIN_CONTEXT)
                trans_ep.domain_context = dict(
                    TICKETING_ENDPOINT_DOMAIN_CONTEXTS[("POST", "/tickets/{ticket_id}/transition")]
                )
                db.commit()

                ctx_diag = await diagnose_case_result(
                    db, cr.id, llm_config_id=llm_config_id, llm_client=llm_client
                )
                with_ctx_cat = str(ctx_diag.diagnosis_category or "indeterminate")

                return {
                    "baseline_category": baseline_cat,
                    "with_domain_context_category": with_ctx_cat,
                    "improved_to_real_bug": (
                        baseline_cat != "real_bug" and with_ctx_cat == "real_bug"
                    ),
                }
        finally:
            engine.dispose()


async def _run_single_scenario_eval(
    *,
    llm_mode: str | None = None,
    llm_config_id: int | None = None,
    llm_timeout_seconds: int | None = None,
    scenario: str = "ecommerce",
    use_persisted_domain_context: bool = False,
    minimal_doc: bool = False,
    settings: Settings | None = None,
) -> dict[str, Any]:
    normalized_scenario = scenario
    base_settings = settings or get_settings()
    update_map: dict[str, Any] = {"allow_private_network_urls": True}
    if llm_mode in {"mock", "openai_compatible"}:
        update_map["llm_mode"] = llm_mode
    if llm_timeout_seconds is not None and llm_timeout_seconds > 0:
        update_map["llm_timeout_seconds"] = int(llm_timeout_seconds)
    eval_settings = base_settings.model_copy(update=update_map)
    llm_client = LLMClient(settings=eval_settings)

    seed_llm_cfg: dict[str, Any] | None = None
    if eval_settings.llm_mode == "openai_compatible" or llm_config_id is not None:
        seed_llm_cfg = _snapshot_source_llm_config(base_settings, llm_config_id=llm_config_id)

    env_auth_profiles: dict[str, Any] = {}
    project_domain_context: dict[str, Any] = {}
    endpoint_domain_contexts: dict[tuple[str, str], dict[str, Any]] = {}
    if normalized_scenario == "ticketing":
        from api_pilot.services.eval_scenarios.ticketing import (
            TICKETING_DEFECT_CATALOG,
            TICKETING_ENDPOINT_DOMAIN_CONTEXTS,
            TICKETING_ENV_AUTH_CONFIG,
            TICKETING_ENV_GLOBAL_VARS,
            TICKETING_PROJECT_DOMAIN_CONTEXT,
            create_ticketing_app,
            reset_ticketing_state,
        )

        target_asgi = create_ticketing_app(minimal_doc=minimal_doc)
        reset_fn = reset_ticketing_state
        defect_catalog = TICKETING_DEFECT_CATALOG
        env_auth_config: dict[str, Any] = dict(TICKETING_ENV_AUTH_CONFIG)
        env_global_vars: dict[str, Any] = dict(TICKETING_ENV_GLOBAL_VARS)
        if use_persisted_domain_context:
            project_domain_context = dict(TICKETING_PROJECT_DOMAIN_CONTEXT)
            endpoint_domain_contexts = {
                k: dict(v) for k, v in TICKETING_ENDPOINT_DOMAIN_CONTEXTS.items()
            }
        target_keys = [
            ("POST", "/tickets/auth/login"),
            ("POST", "/tickets"),
            ("GET", "/tickets"),
            ("GET", "/tickets/{ticket_id}"),
            ("POST", "/tickets/{ticket_id}/transition"),
        ]
        flow_scenario_desc = "用户登录工单系统、创建工单并查询详情"
    elif normalized_scenario == "rbac":
        from api_pilot.services.eval_scenarios.rbac import (
            RBAC_DEFECT_CATALOG,
            RBAC_ENV_AUTH_CONFIG,
            RBAC_ENV_AUTH_PROFILES,
            RBAC_ENV_GLOBAL_VARS,
            create_rbac_app,
            reset_rbac_state,
        )

        target_asgi = create_rbac_app()
        reset_fn = reset_rbac_state
        defect_catalog = RBAC_DEFECT_CATALOG
        env_auth_config = dict(RBAC_ENV_AUTH_CONFIG)
        env_auth_profiles = dict(RBAC_ENV_AUTH_PROFILES)
        env_global_vars = dict(RBAC_ENV_GLOBAL_VARS)
        target_keys = [
            ("POST", "/workspace/auth/login"),
            ("POST", "/workspace/docs"),
            ("GET", "/workspace/docs/{doc_id}"),
            ("DELETE", "/workspace/audit-logs/{log_id}"),
        ]
        flow_scenario_desc = "多角色成员创建读取私有文档并由管理员清理审计日志"
    else:
        try:
            from target_app.main import app as target_asgi, reset_state as reset_fn
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Built-in ecommerce benchmark target_app is only included in the source "
                "repository; run `api-pilot eval-llm` from a source checkout."
            ) from exc

        defect_catalog = SEEDED_DEFECT_CATALOG
        env_auth_config = {}
        env_global_vars = {}
        target_keys = [
            ("POST", "/auth/register"),
            ("POST", "/auth/login"),
            ("GET", "/products"),
            ("POST", "/orders"),
            ("GET", "/orders"),
        ]
        flow_scenario_desc = "用户注册登录浏览商品并创建与查询订单"

    base_url, server, thread = _start_uvicorn_target(
        target_asgi,
        reset_fn=reset_fn,
        label=normalized_scenario,
    )
    with contextlib.ExitStack() as stack:
        stack.callback(reset_fn, defects_enabled=True)
        stack.callback(_stop_uvicorn_target, server, thread)
        tmp_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="apipilot-eval-"))
        tmp_root = Path(tmp_dir)
        db_file = tmp_root / "eval.db"
        cases_dir = tmp_root / "cases"
        engine = create_db_engine(f"sqlite:///{db_file}")
        stack.callback(engine.dispose)
        init_db(engine)
        factory = sessionmaker(
            bind=engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        if seed_llm_cfg is not None:
            with factory() as seed_db:
                seed_db.add(
                    LLMConfig(
                        id=int(seed_llm_cfg["id"]),
                        name=str(seed_llm_cfg["name"]),
                        provider=str(seed_llm_cfg["provider"]),
                        base_url=str(seed_llm_cfg["base_url"]),
                        api_key=str(seed_llm_cfg["api_key"]),
                        model=str(seed_llm_cfg["model"]),
                        is_default=bool(seed_llm_cfg["is_default"]),
                    )
                )
                seed_db.commit()

        return await _execute_golden_eval_session(
            factory,
            base_url=base_url,
            cases_dir=cases_dir,
            llm_client=llm_client,
            llm_config_id=llm_config_id,
            eval_settings=eval_settings,
            scenario=normalized_scenario,
            target_app=target_asgi,
            reset_fn=reset_fn,
            target_keys=target_keys,
            defect_catalog=defect_catalog,
            flow_scenario_desc=flow_scenario_desc,
            env_auth_config=env_auth_config,
            env_auth_profiles=env_auth_profiles,
            env_global_vars=env_global_vars,
            project_domain_context=project_domain_context,
            endpoint_domain_contexts=endpoint_domain_contexts,
        )


def _aggregate_multi_scenario_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """按用例/缺陷权重汇总多场景 eval-llm 评测报告。"""
    first = reports[0]
    total_gen = sum(int(r.get("total_generation_tasks", 0)) for r in reports)
    total_eval = sum(int(r.get("evaluated_cases_total", 0)) for r in reports)
    generated_total = sum(int(r.get("generated_cases_total", 0)) for r in reports)
    unselected_total = sum(int(r.get("unselected_cases_total", 0)) for r in reports)
    exec_cases = sum(int(r.get("executable_cases", 0)) for r in reports)
    unexec_cases = sum(int(r.get("unexecutable_cases", 0)) for r in reports)
    fp_cases = sum(int(r.get("false_positive_cases", 0)) for r in reports)
    pos_total = sum(int(r.get("positive_cases_total", 0)) for r in reports)
    pos_passed = sum(int(r.get("positive_cases_passed", 0)) for r in reports)
    probe_total = sum(int(r.get("defect_probes_total", 0)) for r in reports)
    true_det = sum(int(r.get("true_detection_cases", 0)) for r in reports)
    non_disc = sum(int(r.get("non_discriminating_cases", 0)) for r in reports)
    seeded_total = sum(int(r.get("seeded_defects_total", 0)) for r in reports)
    detected_all = sorted({d for r in reports for d in (r.get("detected_defects") or [])})
    real_bug_ok = sum(int(r.get("real_bug_diagnosed", 0)) for r in reports)
    fp_diag = sum(int(r.get("false_positive_diagnosed", 0)) for r in reports)
    fp_rej = sum(int(r.get("false_positive_rejected", 0)) for r in reports)
    dropped_total = sum(int(r.get("dropped_cases_total", 0)) for r in reports)
    hygiene_total = sum(int(r.get("hygiene_warnings_total", 0)) for r in reports)
    gen_errors = [e for r in reports for e in (r.get("generation_errors") or [])]

    schema_first = round(
        sum(float(r["schema_first_pass_rate"]) * int(r["total_generation_tasks"]) for r in reports)
        / max(1, total_gen),
        4,
    )
    schema_final = round(
        sum(float(r["schema_final_pass_rate"]) * int(r["total_generation_tasks"]) for r in reports)
        / max(1, total_gen),
        4,
    )
    executable_rate = round(exec_cases / max(1, total_eval), 4) if total_eval else 0.0
    false_positive_rate = (
        round(fp_cases / exec_cases, 4) if exec_cases > 0 else (1.0 if total_eval > 0 else 0.0)
    )
    positive_pass_rate = round(pos_passed / max(1, pos_total), 4) if pos_total else 0.0
    defect_recall = round(len(detected_all) / max(1, seeded_total), 4)
    diag_prec = round(real_bug_ok / true_det, 4) if true_det else 0.0
    fp_rej_rate = round(fp_rej / fp_diag, 4) if fp_diag > 0 else 1.0
    overall_score = round(
        0.15 * schema_final
        + 0.15 * executable_rate
        + 0.25 * (1.0 - false_positive_rate)
        + 0.25 * defect_recall
        + 0.10 * diag_prec
        + 0.10 * fp_rej_rate,
        4,
    )
    return {
        "scenario": "all",
        "evaluated_at": datetime.now(UTC).isoformat(),
        "llm_mode": first.get("llm_mode"),
        "llm_provider": first.get("llm_provider"),
        "llm_model": first.get("llm_model"),
        "llm_config_source": first.get("llm_config_source"),
        "total_generation_tasks": total_gen,
        "schema_first_pass_rate": schema_first,
        "schema_final_pass_rate": schema_final,
        "evaluated_cases_total": total_eval,
        "generated_cases_total": generated_total,
        "unselected_cases_total": unselected_total,
        "executable_cases": exec_cases,
        "unexecutable_cases": unexec_cases,
        "executable_rate": executable_rate,
        "false_positive_cases": fp_cases,
        "false_positive_rate": false_positive_rate,
        "positive_cases_total": pos_total,
        "positive_cases_passed": pos_passed,
        "positive_pass_rate": positive_pass_rate,
        "defect_probes_total": probe_total,
        "true_detection_cases": true_det,
        "non_discriminating_cases": non_disc,
        "seeded_defects_total": seeded_total,
        "detected_defects": detected_all,
        "defect_recall": defect_recall,
        "defects_detected": true_det,
        "seeded_defect_detection_rate": defect_recall,
        "real_bug_diagnosed": real_bug_ok,
        "real_bug_diagnosis_rate": diag_prec,
        "diagnosis_real_bug_precision": diag_prec,
        "false_positive_diagnosed": fp_diag,
        "false_positive_rejected": fp_rej,
        "diagnosis_false_positive_rejection": fp_rej_rate,
        "dropped_cases_total": dropped_total,
        "hygiene_warnings_total": hygiene_total,
        "generation_errors": gen_errors,
        "overall_score": overall_score,
        "scenarios": {str(r.get("scenario", "unknown")): r for r in reports},
    }


async def _execute_golden_eval_session(
    factory: sessionmaker[Session],
    *,
    base_url: str,
    cases_dir: Path,
    llm_client: LLMClient,
    llm_config_id: int | None,
    eval_settings: Settings,
    scenario: str = "ecommerce",
    target_app: Any = None,
    reset_fn: Any = None,
    target_keys: list[tuple[str, str]] | None = None,
    defect_catalog: dict[str, str] | None = None,
    flow_scenario_desc: str = "用户注册登录浏览商品并创建与查询订单",
    env_auth_config: dict[str, Any] | None = None,
    env_auth_profiles: dict[str, Any] | None = None,
    env_global_vars: dict[str, Any] | None = None,
    project_domain_context: dict[str, Any] | None = None,
    endpoint_domain_contexts: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if target_app is None or reset_fn is None:
        try:
            from target_app.main import app as default_app, reset_state as default_reset
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Built-in ecommerce benchmark target_app is only included in the source "
                "repository; run `api-pilot eval-llm` from a source checkout."
            ) from exc

        target_app = default_app
        reset_fn = default_reset
    reset_target_state = reset_fn
    active_catalog = defect_catalog if defect_catalog is not None else SEEDED_DEFECT_CATALOG

    openapi_bytes = json.dumps(target_app.openapi(), ensure_ascii=False).encode("utf-8")
    if target_keys is None:
        target_keys = [
            ("POST", "/auth/register"),
            ("POST", "/auth/login"),
            ("GET", "/products"),
            ("POST", "/orders"),
            ("GET", "/orders"),
        ]

    with factory() as db:
        resolved_cfg = resolve_llm_config(
            db,
            llm_config_id=llm_config_id,
            settings=eval_settings,
        )
        proj = Project(
            name="GoldenEvalProject",
            domain_context=dict(project_domain_context or {}),
        )
        db.add(proj)
        db.commit()
        db.refresh(proj)
        env = Environment(
            project_id=proj.id,
            name="target",
            base_url=base_url,
            global_vars=dict(env_global_vars or {}),
            auth_config=dict(env_auth_config or {}),
            auth_profiles=dict(env_auth_profiles or {}),
        )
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
        if endpoint_domain_contexts:
            for ep_key, ep_dom in endpoint_domain_contexts.items():
                ep_row = ep_map.get(ep_key)
                if ep_row is not None and ep_dom:
                    ep_row.domain_context = dict(ep_dom)
            db.commit()
            for ep_row in summary.endpoints:
                db.refresh(ep_row)

        total_gen_tasks = 0
        first_pass_tasks = 0
        final_pass_tasks = 0
        dropped_cases_total = 0
        hygiene_warnings_total = 0
        generation_errors: list[str] = []
        all_cases: list[TestCase] = []
        defect_probe_case_ids: set[int] = set()

        for method, path in target_keys:
            ep = ep_map[(method, path)]
            total_gen_tasks += 1
            t_task = time.monotonic()
            try:
                res = await generate_test_cases_for_endpoint(
                    db,
                    ep,
                    strategies=["positive", "boundary", "negative", "security"],
                    env_id=env.id,
                    probe=True,
                    settings=eval_settings,
                    llm_config_id=llm_config_id,
                    save=True,
                    llm_client=llm_client,
                    cases_dir=cases_dir,
                )
                final_pass_tasks += 1
                if res.retries == 0:
                    first_pass_tasks += 1
                dropped_cases_total += len(res.dropped_cases)
                hygiene_warnings_total += len(res.quality_warnings)
                all_cases.extend(res.saved_cases)
                for tc in res.saved_cases:
                    if scenario == "ticketing":
                        is_defect_probe = (
                            (
                                method == "POST"
                                and path == "/tickets"
                                and tc.case_type in {"boundary", "negative"}
                            )
                            or (
                                method == "POST"
                                and path.endswith("/transition")
                                and tc.case_type in {"negative", "boundary"}
                            )
                            or tc.case_type == "security"
                        )
                    elif scenario == "rbac":
                        is_defect_probe = tc.case_type in {"security", "negative"}
                    else:
                        is_defect_probe = (
                            (
                                method == "POST"
                                and path == "/orders"
                                and tc.case_type in {"boundary", "negative"}
                            )
                            or (
                                method == "GET"
                                and path == "/orders"
                                and tc.case_type == "security"
                            )
                        )
                    if is_defect_probe:
                        defect_probe_case_ids.add(tc.id)
                if eval_settings.llm_mode == "openai_compatible":
                    print(
                        f"[eval-llm] {method} {path}: saved={len(res.saved_cases)} "
                        f"dropped={len(res.dropped_cases)} warnings={len(res.quality_warnings)} "
                        f"retries={res.retries} ({time.monotonic() - t_task:.1f}s)",
                        file=sys.stderr,
                        flush=True,
                    )
            except Exception as exc:
                generation_errors.append(f"{method} {path}: {type(exc).__name__}: {exc}")
                if eval_settings.llm_mode == "openai_compatible":
                    print(
                        f"[eval-llm] {method} {path}: FAILED ({time.monotonic() - t_task:.1f}s) "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )

        # 生成端到端串联正向上下文流，验证多接口协作生成与执行
        total_gen_tasks += 1
        flow_eps = [ep_map[k] for k in target_keys]
        positive_flow_case_ids: set[int] = set()
        t_flow = time.monotonic()
        try:
            flow_res = await generate_flow_for_endpoints(
                db,
                proj.id,
                flow_eps,
                scenario=flow_scenario_desc,
                flow_mode="functional",
                include_defect_probes=False,
                env_id=env.id,
                probe=True,
                settings=eval_settings,
                llm_config_id=llm_config_id,
                save=True,
                create_suite=False,
                llm_client=llm_client,
                cases_dir=cases_dir,
            )
            final_pass_tasks += 1
            if flow_res.retries == 0:
                first_pass_tasks += 1
            dropped_cases_total += len(flow_res.dropped_cases)
            hygiene_warnings_total += len(flow_res.quality_warnings)
            for tc in flow_res.saved_cases:
                if tc.case_type == "positive":
                    positive_flow_case_ids.add(tc.id)
            all_cases.extend(flow_res.saved_cases)
            if eval_settings.llm_mode == "openai_compatible":
                print(
                    f"[eval-llm] FLOW: saved={len(flow_res.saved_cases)} "
                    f"warnings={len(flow_res.quality_warnings)} retries={flow_res.retries} "
                    f"({time.monotonic() - t_flow:.1f}s)",
                    file=sys.stderr,
                    flush=True,
                )
        except Exception as exc:
            generation_errors.append(f"FLOW: {type(exc).__name__}: {exc}")
            if eval_settings.llm_mode == "openai_compatible":
                print(
                    f"[eval-llm] FLOW: FAILED ({time.monotonic() - t_flow:.1f}s) "
                    f"{type(exc).__name__}: {exc}",
                    file=sys.stderr,
                    flush=True,
                )

        # 编排执行顺序：先跑非破坏性正向链，再跑缺陷探测，无下游依赖的 DELETE/teardown 后置防污染
        ep_by_id = {ep.id: ep for ep in summary.endpoints}
        ordered_cases = _order_eval_cases(
            all_cases,
            positive_flow_case_ids,
            defect_probe_case_ids,
        )

        exec_payloads = [
            load_case_execution_payload(
                tc,
                db=db,
                cases_dir=cases_dir,
                endpoint_response_schema=(
                    dict(ep_by_id[tc.endpoint_id].response_schema or {})
                    if tc.endpoint_id is not None and tc.endpoint_id in ep_by_id
                    else None
                ),
            )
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

        # 第 1 轮：已修复版靶场（用于判定可执行性与误报）
        run_auth_payload: dict[str, Any] = {}
        if env.auth_config:
            run_auth_payload["auth_config"] = dict(env.auth_config)
        if env.auth_profiles:
            run_auth_payload["auth_profiles"] = dict(env.auth_profiles)
        base_exec_payload = _build_eval_execution_payload(
            run_id=1,
            base_url=base_url,
            global_vars=dict(env.global_vars or {}),
            auth_payload=run_auth_payload,
            cases=exec_payloads,
        )
        reset_target_state(defects_enabled=False)
        fixed_exec = await _run_eval_executor(base_exec_payload, eval_settings)
        _fixed_run, fixed_crs = _persist_eval_run(
            db, suite_id=suite.id, env_id=env.id, exec_result=fixed_exec
        )

        # 第 2 轮：有缺陷版靶场（用于差分识别真实缺陷检出）
        reset_target_state(defects_enabled=True)
        buggy_exec = await _run_eval_executor(
            {**base_exec_payload, "run_id": 2},
            eval_settings,
        )
        _buggy_run, buggy_crs = _persist_eval_run(
            db, suite_id=suite.id, env_id=env.id, exec_result=buggy_exec
        )

        fixed_raw = list(fixed_exec.get("case_results") or [])
        buggy_raw = list(buggy_exec.get("case_results") or [])

        # 按 case_id 聚合结果，避免数据驱动用例展开为多条 CaseResult 时按列表下标错位
        fixed_pairs_by_cid: dict[int, list[tuple[dict[str, Any], CaseResult | None]]] = {}
        for idx, raw_item in enumerate(fixed_raw):
            cid = raw_item.get("case_id")
            if isinstance(cid, int):
                cr_obj = fixed_crs[idx] if idx < len(fixed_crs) else None
                fixed_pairs_by_cid.setdefault(cid, []).append((raw_item, cr_obj))

        buggy_pairs_by_cid: dict[int, list[tuple[dict[str, Any], CaseResult | None]]] = {}
        for idx, raw_item in enumerate(buggy_raw):
            cid = raw_item.get("case_id")
            if isinstance(cid, int):
                cr_obj = buggy_crs[idx] if idx < len(buggy_crs) else None
                buggy_pairs_by_cid.setdefault(cid, []).append((raw_item, cr_obj))

        unexecutable_count = 0
        false_positive_crs: list[CaseResult] = []
        true_detection_crs: list[CaseResult] = []
        non_discriminating_count = 0
        detected_defect_ids: set[str] = set()
        case_diffs: list[dict[str, Any]] = []

        for tc in ordered_cases:
            has_skip_if = bool(getattr(tc, "skip_if", None))
            f_status, f_cr, f_unexec = _aggregate_case_results_status(
                fixed_pairs_by_cid.get(tc.id, []),
                has_skip_if=has_skip_if,
            )
            b_status, b_cr, _b_unexec = _aggregate_case_results_status(
                buggy_pairs_by_cid.get(tc.id, []),
                has_skip_if=has_skip_if,
            )

            defect_id: str | None = None
            if f_unexec:
                diff_class = "unexecutable"
                unexecutable_count += 1
            elif f_status == "failed":
                diff_class = "false_positive"
                if f_cr is not None:
                    false_positive_crs.append(f_cr)
            elif f_status == "passed" and b_status in {"failed", "error"}:
                diff_class = "true_detection"
                defect_id = _map_case_to_seeded_defect(tc, scenario=scenario)
                if defect_id is not None:
                    detected_defect_ids.add(defect_id)
                if b_cr is not None:
                    true_detection_crs.append(b_cr)
            else:
                diff_class = "non_discriminating"
                non_discriminating_count += 1

            case_diffs.append(
                {
                    "case_id": tc.id,
                    "case_code": tc.case_code,
                    "case_name": tc.name,
                    "case_type": tc.case_type,
                    "fixed_status": f_status,
                    "buggy_status": b_status,
                    "classification": diff_class,
                    "defect_id": defect_id,
                    "diagnosis_category": None,
                }
            )

        diff_by_case_id = {d["case_id"]: d for d in case_diffs}

        # 双向 AI 诊断评测 1：真实检出用例应归类为 real_bug
        real_bug_correct = 0
        for cr in true_detection_crs:
            try:
                diag_cr = await diagnose_case_result(
                    db,
                    cr.id,
                    llm_config_id=llm_config_id,
                    llm_client=llm_client,
                )
                if cr.case_id in diff_by_case_id:
                    diff_by_case_id[cr.case_id]["diagnosis_category"] = diag_cr.diagnosis_category
                if diag_cr.diagnosis_category == "real_bug":
                    real_bug_correct += 1
            except Exception:
                pass

        # 双向 AI 诊断评测 2：误报用例（在已修复版上失败）不应被误诊为 real_bug
        fp_rejected_correct = 0
        fp_diagnosed_count = 0
        for cr in false_positive_crs:
            fp_diagnosed_count += 1
            try:
                diag_cr = await diagnose_case_result(
                    db,
                    cr.id,
                    llm_config_id=llm_config_id,
                    llm_client=llm_client,
                )
                if cr.case_id in diff_by_case_id:
                    diff_by_case_id[cr.case_id]["diagnosis_category"] = diag_cr.diagnosis_category
                if diag_cr.diagnosis_category != "real_bug":
                    fp_rejected_correct += 1
            except Exception:
                pass

        positive_case_diffs = [
            diff for diff in case_diffs if diff["case_id"] in positive_flow_case_ids
        ]
        pos_passed = sum(
            1
            for diff in positive_case_diffs
            if diff["fixed_status"] == "passed"
            and diff["classification"] != "unexecutable"
        )
        defect_probe_results = [cr for cr in buggy_crs if cr.case_id in defect_probe_case_ids]

    total_eval_cases = len(ordered_cases)
    generated_cases_total = len(all_cases)
    unselected_cases_total = max(0, generated_cases_total - total_eval_cases)
    executable_cases = max(0, total_eval_cases - unexecutable_count)

    schema_first_pass_rate = round(first_pass_tasks / max(1, total_gen_tasks), 4)
    schema_final_pass_rate = round(final_pass_tasks / max(1, total_gen_tasks), 4)
    positive_pass_rate = (
        round(pos_passed / max(1, len(positive_case_diffs)), 4)
        if positive_case_diffs
        else 0.0
    )
    executable_rate = (
        round(executable_cases / max(1, total_eval_cases), 4) if total_eval_cases else 0.0
    )
    false_positive_rate = (
        round(len(false_positive_crs) / executable_cases, 4)
        if executable_cases > 0
        else (1.0 if total_eval_cases > 0 else 0.0)
    )
    defect_recall = round(len(detected_defect_ids) / float(len(active_catalog)), 4)
    diagnosis_real_bug_precision = (
        round(real_bug_correct / len(true_detection_crs), 4) if true_detection_crs else 0.0
    )
    diagnosis_false_positive_rejection = (
        round(fp_rejected_correct / fp_diagnosed_count, 4) if fp_diagnosed_count > 0 else 1.0
    )

    overall_score = round(
        0.15 * schema_final_pass_rate
        + 0.15 * executable_rate
        + 0.25 * (1.0 - false_positive_rate)
        + 0.25 * defect_recall
        + 0.10 * diagnosis_real_bug_precision
        + 0.10 * diagnosis_false_positive_rejection,
        4,
    )

    return {
        "scenario": scenario,
        "evaluated_at": datetime.now(UTC).isoformat(),
        "llm_mode": eval_settings.llm_mode,
        "llm_provider": resolved_cfg.provider,
        "llm_model": resolved_cfg.model,
        "llm_config_source": resolved_cfg.source,
        "total_generation_tasks": total_gen_tasks,
        "schema_first_pass_rate": schema_first_pass_rate,
        "schema_final_pass_rate": schema_final_pass_rate,
        "evaluated_cases_total": total_eval_cases,
        "generated_cases_total": generated_cases_total,
        "unselected_cases_total": unselected_cases_total,
        "executable_cases": executable_cases,
        "unexecutable_cases": unexecutable_count,
        "executable_rate": executable_rate,
        "false_positive_cases": len(false_positive_crs),
        "false_positive_rate": false_positive_rate,
        "positive_cases_total": len(positive_case_diffs),
        "positive_cases_passed": pos_passed,
        "positive_pass_rate": positive_pass_rate,
        "defect_probes_total": len(defect_probe_results),
        "true_detection_cases": len(true_detection_crs),
        "non_discriminating_cases": non_discriminating_count,
        "seeded_defects_total": len(active_catalog),
        "detected_defects": sorted(detected_defect_ids),
        "defect_recall": defect_recall,
        # 兼容既有报告键名，统一按差分真实检出召回率与真实检出诊断精确率口径输出
        "defects_detected": len(true_detection_crs),
        "seeded_defect_detection_rate": defect_recall,
        "real_bug_diagnosed": real_bug_correct,
        "real_bug_diagnosis_rate": diagnosis_real_bug_precision,
        "diagnosis_real_bug_precision": diagnosis_real_bug_precision,
        "false_positive_diagnosed": fp_diagnosed_count,
        "false_positive_rejected": fp_rejected_correct,
        "diagnosis_false_positive_rejection": diagnosis_false_positive_rejection,
        "dropped_cases_total": dropped_cases_total,
        "hygiene_warnings_total": hygiene_warnings_total,
        "generation_errors": generation_errors,
        "overall_score": overall_score,
        "case_diffs": case_diffs,
    }


def render_eval_markdown_report(report: dict[str, Any]) -> str:
    """将双版本差分评测 JSON 结果渲染为可直接用于评审与论文实验章节的中文 Markdown 报告。"""
    def _pct(val: Any) -> str:
        return f"{float(val or 0.0) * 100:.2f}%"

    detected = set(report.get("detected_defects") or [])
    class_labels = {
        "true_detection": "真实检出",
        "false_positive": "误报",
        "unexecutable": "不可执行",
        "non_discriminating": "无区分/正常通过",
    }

    provider = report.get("llm_provider", "-")
    model = report.get("llm_model", "-")
    exec_cases = report.get("executable_cases", 0)
    eval_total = report.get("evaluated_cases_total", 0)
    fp_cases = report.get("false_positive_cases", 0)
    seeded_total = report.get("seeded_defects_total", 2)
    true_det_cases = report.get("true_detection_cases", 0)
    dropped_total = report.get("dropped_cases_total", 0)
    hygiene_total = report.get("hygiene_warnings_total", 0)
    score_val = float(report.get("overall_score", 0.0))

    lines = [
        "# ApiPilot 大模型双版本差分评测报告",
        "",
        "## 1. 评测配置",
        f"- **评测时间 (UTC)**：{report.get('evaluated_at', '-')}",
        f"- **运行模式**：`{report.get('llm_mode', '-')}`",
        f"- **模型服务商 / 模型**：`{provider}` / `{model}`",
        f"- **生成任务总数**：{report.get('total_generation_tasks', 0)}（单接口 + 串联流）",
        f"- **参与差分评测用例总数**：{eval_total}",
        "",
        "## 2. 核心量化指标",
        "| 指标 | 数值 | 说明 |",
        "|---|---|---|",
        (
            f"| Schema 一次通过率 | {_pct(report.get('schema_first_pass_rate'))} "
            "| 首次生成即通过结构校验的任务占比 |"
        ),
        (
            f"| Schema 最终通过率 | {_pct(report.get('schema_final_pass_rate'))} "
            "| 含自修复重试后的最终任务成功率 |"
        ),
        (
            f"| 用例可执行率 (`executable_rate`) | {_pct(report.get('executable_rate'))} "
            f"| {exec_cases} / {eval_total}（剔除报错与未解析变量） |"
        ),
        (
            f"| 误报率 (`false_positive_rate`) | {_pct(report.get('false_positive_rate'))} "
            f"| {fp_cases} 条在已修复版上失败 |"
        ),
        (
            f"| 缺陷召回率 (`defect_recall`) | {_pct(report.get('defect_recall'))} "
            f"| 检出 {len(detected)} / {seeded_total} 个预埋缺陷（{true_det_cases} 条真实检出） |"
        ),
        (
            "| 真实缺陷诊断精确率 (`diagnosis_real_bug_precision`) "
            f"| {_pct(report.get('diagnosis_real_bug_precision'))} "
            "| 真实检出中判为 `real_bug` 的比例 |"
        ),
        (
            "| 误报诊断拒绝率 (`diagnosis_false_positive_rejection`) "
            f"| {_pct(report.get('diagnosis_false_positive_rejection'))} "
            "| 误报用例中未误判为 `real_bug` 的比例 |"
        ),
        (
            f"| 丢弃不合格用例数 (`dropped_cases_total`) | {dropped_total} "
            "| 逐条校验重试耗尽后丢弃的条目 |"
        ),
        (
            f"| 用例卫生告警数 (`hygiene_warnings_total`) | {hygiene_total} "
            "| 卫生检查与反幻觉提示总数 |"
        ),
        (
            f"| **综合加权得分 (`overall_score`)** | **{score_val:.4f}** "
            "| 融合合法性、可执行性、低误报、召回与双向诊断 |"
        ),
    ]
    multi_scenarios = report.get("scenarios")
    if isinstance(multi_scenarios, dict) and multi_scenarios:
        lines.extend(
            [
                "",
                "## 3. 分场景评测对比",
                "| 场景 | 用例总数 | 可执行率 | 误报率 | 缺陷召回率 | 诊断精确率 | 综合得分 |",
                "|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for s_name, s_rep in multi_scenarios.items():
            lines.append(
                f"| `{s_name}` | {s_rep.get('evaluated_cases_total', 0)} "
                f"| {_pct(s_rep.get('executable_rate'))} "
                f"| {_pct(s_rep.get('false_positive_rate'))} "
                f"| {_pct(s_rep.get('defect_recall'))} "
                f"| {_pct(s_rep.get('diagnosis_real_bug_precision'))} "
                f"| {float(s_rep.get('overall_score', 0.0)):.4f} |"
            )
    else:
        lines.extend(
            [
                "",
                "## 3. 预埋缺陷检出明细",
                "| 缺陷编号 | 缺陷描述 | 检出结果 |",
                "|---|---|---|",
            ]
        )
        if report.get("scenario") == "ticketing":
            from api_pilot.services.eval_scenarios.ticketing import TICKETING_DEFECT_CATALOG

            catalog_to_show = TICKETING_DEFECT_CATALOG
        elif report.get("scenario") == "rbac":
            from api_pilot.services.eval_scenarios.rbac import RBAC_DEFECT_CATALOG

            catalog_to_show = RBAC_DEFECT_CATALOG
        else:
            catalog_to_show = SEEDED_DEFECT_CATALOG
        for defect_id, desc in catalog_to_show.items():
            status_txt = "已检出" if defect_id in detected else "未检出"
            lines.append(f"| `{defect_id}` | {desc} | {status_txt} |")

    dc_cmp = report.get("domain_context_comparison")
    if isinstance(dc_cmp, dict):
        base_d = dc_cmp.get("baseline_without_domain_context") or {}
        with_d = dc_cmp.get("with_persisted_domain_context") or {}
        delta_d = dc_cmp.get("delta") or {}
        f3_d = dc_cmp.get("f3_state_machine_diagnosis_ablation") or {}
        lines.extend(
            [
                "",
                "## 3.5 持久化领域业务上下文消融对比（文档缺失对照组 vs 规则注入实验组）",
                (
                    "| 评估指标 | 无领域规则（对照组） | "
                    "注入持久化领域规则（实验组） | 提升幅度 (Delta) |"
                ),
                "|---|---:|---:|---:|",
                (
                    f"| 真实缺陷召回率 (`defect_recall`) | {_pct(base_d.get('defect_recall'))} "
                    f"| {_pct(with_d.get('defect_recall'))} "
                    f"| {_pct(delta_d.get('defect_recall_delta'))} |"
                ),
                (
                    f"| 真实缺陷诊断精确率 | {_pct(base_d.get('diagnosis_real_bug_precision'))} "
                    f"| {_pct(with_d.get('diagnosis_real_bug_precision'))} "
                    f"| {_pct(delta_d.get('diagnosis_real_bug_precision_delta'))} |"
                ),
                (
                    f"| 误报率 (`false_positive_rate`) | {_pct(base_d.get('false_positive_rate'))} "
                    f"| {_pct(with_d.get('false_positive_rate'))} "
                    f"| {_pct(delta_d.get('false_positive_rate_delta'))} |"
                ),
                (
                    f"| 综合得分 (`overall_score`) "
                    f"| {float(base_d.get('overall_score', 0.0)):.4f} "
                    f"| {float(with_d.get('overall_score', 0.0)):.4f} "
                    f"| {float(delta_d.get('overall_score_delta', 0.0)):+.4f} |"
                ),
            ]
        )
        if f3_d:
            lines.append(
                f"\n- **F3 状态机终态回退诊断消融**：对照组=`{f3_d.get('baseline_category')}` → "
                f"注入持久化规则=`{f3_d.get('with_domain_context_category')}`"
                f"（成功纠正为 `real_bug`：{f3_d.get('improved_to_real_bug')}）"
            )

    case_diffs = report.get("case_diffs") or []
    if case_diffs:
        lines.extend(
            [
                "",
                "## 4. 逐条用例双版本差分明细",
                (
                    "| 用例编号 | 用例标题 | 类型 | 已修复版 | 有缺陷版 "
                    "| 差分归类 | 关联缺陷 | 诊断分类 |"
                ),
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for item in case_diffs:
            raw_cls = str(item.get("classification"))
            cls_zh = class_labels.get(raw_cls, raw_cls)
            defect_str = f"`{item['defect_id']}`" if item.get("defect_id") else "-"
            diag_str = f"`{item['diagnosis_category']}`" if item.get("diagnosis_category") else "-"
            name_safe = str(item.get("case_name") or "").replace("|", "\\|")
            code_str = item.get("case_code") or "-"
            ctype = item.get("case_type", "-")
            lines.append(
                f"| `{code_str}` | {name_safe} | `{ctype}` "
                f"| `{item.get('fixed_status', '-')}` | `{item.get('buggy_status', '-')}` "
                f"| {cls_zh} | {defect_str} | {diag_str} |"
            )

    lines.append("")
    return "\n".join(lines)


__all__ = [
    "SEEDED_DEFECT_CATALOG",
    "render_eval_markdown_report",
    "run_llm_golden_evaluation",
]
