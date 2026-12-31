"""安全草稿批量试跑分流审核引擎（Draft Triage）。

核心安全与工程不变量：
1. 严格基于 case_risk.py 单一事实源前置隔离 R1~R3 高危写操作，高危草稿绝不送入执行子进程；
2. 100% 复用 isolated_executor.py（stdin 密文、白名单 env、SSRF 防护），不污染正式 TestRun；
3. 对单次试跑数量（<=50）、DDT 行数及重放/超时实施防放大封顶，跳过 load_profile 并发施压；
4. 叠加只读静态卫生复检（services/hygiene/），严格划分三类分流视图：
   - ready_to_approve：低风险 + 试跑全过 + 无严重 H 告警（可一键筛选批量批准）；
   - needs_review：低风险但试跑失败/跳过或存在严重质量告警（高亮归因与断言差异）；
   - high_risk_manual：R1~R3 高危写操作（未执行，继续强制 409 人工确认）。
"""

from __future__ import annotations

import copy
import logging
import subprocess
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.async_utils import LoopSemaphoreCache
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.security import redact_sensitive_payload
from api_pilot.models import ApiEndpoint, Environment, TestCase
from api_pilot.schemas.test_case import TestCaseSpec, normalize_module_path
from api_pilot.schemas.triage import (
    DraftTriageItem,
    DraftTriageRequest,
    DraftTriageResponse,
    DraftTriageSummary,
    TriageBucket,
    TriageQualityWarning,
    TriageTrialStatus,
    TriageWarningSeverity,
)
from api_pilot.services.ai_gen.auth_posture import (
    classify_auth_posture,
    project_declares_security,
    resolve_env_managed_auth_headers,
    resolve_primary_auth_header,
    resolve_profile_managed_auth_headers,
)
from api_pilot.services.case_hygiene import apply_case_hygiene, apply_pre_grounding_hygiene
from api_pilot.services.case_risk import CaseRiskAssessment, assess_cases_risk_with_db
from api_pilot.services.case_storage import (
    CaseYamlError,
    build_yaml_payload,
    load_case_execution_payload,
    resolve_cases_dir,
)
from api_pilot.services.isolated_executor import (
    build_raw_env_execution_payload,
    run_isolated_executor,
)

logger = logging.getLogger(__name__)

_MAX_TRIAGE_CASES = 50
_MAX_TRIAGE_REPEAT = 5
_MAX_TRIAGE_RETRIES = 2
_MAX_TRIAGE_DELAY_MS = 3_000
_MAX_TRIAGE_TIMEOUT_MS = 20_000
_MAX_TRIAGE_POLL_TIMEOUT_MS = 20_000
_MAX_TRIAGE_FOR_EACH = 10

# 静态卫生复检中阻断直通「一键安全批准」的严重规则前缀/名称
_SEVERE_HYGIENE_RULE_PREFIXES = (
    "H4_",
    "H5_",
    "H8_",
    "H9_",
    "H11_",
    "H16_",
    "H17_",
    "H19_",
)

_TRIAGE_SEMAPHORES = LoopSemaphoreCache()


class TriageResourceNotFoundError(LookupError):
    """目标环境或用例不存在或不属于当前项目（404）。"""


class TriageValidationError(ValueError):
    """试跑分流请求不合法或执行异常。"""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _is_severe_hygiene_warning(rule: str, auto_fixed: bool) -> bool:
    """判定静态卫生告警是否为需人工核查的严重告警。"""
    if not auto_fixed:
        return True
    return any(rule.startswith(prefix) for prefix in _SEVERE_HYGIENE_RULE_PREFIXES)


def _inspect_case_hygiene_readonly(
    tc: TestCase,
    *,
    endpoint: ApiEndpoint | None,
    proj_has_security: bool,
    env: Environment,
    managed_auth_headers: frozenset[str],
    valid_auth_profiles: tuple[str, ...],
    has_default_auth: bool,
    profile_managed_map: dict[str, frozenset[str]],
    batch_extracted_vars: set[str],
) -> list[TriageQualityWarning]:
    """在内存副本上对已存草稿执行非破坏性只读卫生复检，绝不修改数据库记录。"""
    payload = build_yaml_payload(tc)
    for drop_key in ("id", "project_id", "endpoint_id", "is_ai_generated", "updated_at"):
        payload.pop(drop_key, None)
    try:
        spec = TestCaseSpec.model_validate(payload)
    except ValidationError as exc:
        first_msg = exc.errors()[0].get("msg", str(exc)) if exc.errors() else str(exc)
        return [
            TriageQualityWarning(
                rule="schema_invalid",
                severity="severe",
                message=f"用例结构未通过 TestCaseSpec 校验：{first_msg}",
            )
        ]

    auth_posture = (
        classify_auth_posture(endpoint, project_declares_security=proj_has_security)
        if endpoint is not None
        else "unknown"
    )
    inject_header = resolve_primary_auth_header(env, endpoint)

    _pre_specs, pre_warnings = apply_pre_grounding_hygiene(
        [spec],
        endpoint,
        mode="single",
        auth_posture=auth_posture,
        inject_header=inject_header,
        valid_auth_profiles=valid_auth_profiles,
        has_default_auth=has_default_auth,
    )
    _post_specs, post_warnings = apply_case_hygiene(
        [spec],
        endpoint,
        mode="single",
        inject_header=inject_header,
        managed_auth_headers=managed_auth_headers,
        extracted_vars=batch_extracted_vars,
        profile_managed_headers=profile_managed_map or None,
    )

    out: list[TriageQualityWarning] = []
    seen: set[tuple[str, str]] = set()
    for warn in [*pre_warnings, *post_warnings]:
        if warn.rule == "H17_high_risk_mutation":
            # R1~R3 已由顶层风险引擎单独隔离至第 3 桶，此处不重复输出
            continue
        key = (warn.rule, warn.message)
        if key in seen:
            continue
        seen.add(key)
        sev: TriageWarningSeverity = (
            "severe" if _is_severe_hygiene_warning(warn.rule, warn.auto_fixed) else "info"
        )
        out.append(TriageQualityWarning(rule=warn.rule, severity=sev, message=warn.message))
    return out


def _safe_int(value: Any, default: int) -> int:
    """将不可信草稿字段安全转为整型，畸形值回退默认值而非中断整批试跑。"""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _sanitize_triage_execution_case(
    raw_case: dict[str, Any],
    *,
    max_ddt_rows: int,
) -> dict[str, Any]:
    """对低风险草稿施加防放大与无数据校验边界，安全送入隔离子进程。"""
    case_dict = copy.deepcopy(raw_case) if isinstance(raw_case, dict) else {}
    case_dict.pop("load_profile", None)
    case_dict.pop("data_checks", None)

    raw_req = case_dict.get("request")
    req = dict(raw_req) if isinstance(raw_req, dict) else {}
    if "repeat" in req:
        req["repeat"] = min(_MAX_TRIAGE_REPEAT, max(1, _safe_int(req.get("repeat"), 1)))
    if req.get("delay_before_ms") is not None:
        req["delay_before_ms"] = min(
            _MAX_TRIAGE_DELAY_MS,
            max(0, _safe_int(req["delay_before_ms"], 0)),
        )
    if req.get("timeout_ms") is not None:
        req["timeout_ms"] = min(
            _MAX_TRIAGE_TIMEOUT_MS,
            max(100, _safe_int(req["timeout_ms"], 100)),
        )
    retry_cfg = req.get("retry")
    if isinstance(retry_cfg, dict):
        rc = dict(retry_cfg)
        rc["max_retries"] = min(
            _MAX_TRIAGE_RETRIES,
            max(0, _safe_int(rc.get("max_retries"), 0)),
        )
        req["retry"] = rc
    poll_cfg = req.get("poll_until")
    if isinstance(poll_cfg, dict):
        pc = dict(poll_cfg)
        pc["timeout_ms"] = min(
            _MAX_TRIAGE_POLL_TIMEOUT_MS,
            max(200, _safe_int(pc.get("timeout_ms"), 15_000)),
        )
        req["poll_until"] = pc
    case_dict["request"] = req

    for_each_cfg = case_dict.get("for_each")
    if isinstance(for_each_cfg, dict):
        fe = dict(for_each_cfg)
        fe["max_iterations"] = min(
            _MAX_TRIAGE_FOR_EACH,
            max(1, _safe_int(fe.get("max_iterations"), _MAX_TRIAGE_FOR_EACH)),
        )
        case_dict["for_each"] = fe

    raw_rows = case_dict.get("dataset_rows")
    if isinstance(raw_rows, list) and len(raw_rows) > max_ddt_rows:
        case_dict["dataset_rows"] = [
            dict(r) for r in raw_rows[:max_ddt_rows] if isinstance(r, dict)
        ]
    return case_dict


def _extract_http_status(raw_result: dict[str, Any]) -> int | None:
    resp = raw_result.get("actual_response")
    if isinstance(resp, dict):
        sc = resp.get("status_code")
        if isinstance(sc, int) and not isinstance(sc, bool):
            return sc
    return None


def _extract_failed_assertions(raw_result: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw_result.get("assertion_results") or []:
        if isinstance(item, dict) and not item.get("passed"):
            out.append(
                {
                    "type": item.get("type"),
                    "target": item.get("target"),
                    "expected": item.get("expected"),
                    "actual": item.get("actual"),
                    "error": item.get("error"),
                }
            )
    return out


def _aggregate_case_trial_rows(
    rows: list[dict[str, Any]],
) -> tuple[TriageTrialStatus, int, int | None, str | None, list[dict[str, Any]], bool]:
    """聚合单条用例（含 DDT 多行）的试跑执行结果。"""
    if not rows:
        return "error", 0, None, "未捕获到试跑执行结果", [], False

    total_duration = sum(int(r.get("duration_ms") or 0) for r in rows)
    has_unresolved = any(
        isinstance(r.get("actual_request"), dict)
        and bool(r["actual_request"].get("unresolved_vars"))
        for r in rows
    )

    for r in rows:
        st = str(r.get("status") or "error")
        if st in {"failed", "error"}:
            return (
                "error" if st == "error" else "failed",
                total_duration,
                _extract_http_status(r),
                str(r.get("error_msg") or "").strip() or None,
                _extract_failed_assertions(r),
                has_unresolved,
            )

    for r in rows:
        if str(r.get("status") or "") == "skipped":
            return (
                "skipped",
                total_duration,
                _extract_http_status(r),
                str(r.get("error_msg") or "前置依赖未满足，已跳过").strip(),
                [],
                has_unresolved,
            )

    first = rows[0]
    return (
        "passed",
        total_duration,
        _extract_http_status(first),
        None,
        [],
        has_unresolved,
    )


async def run_safe_draft_triage(
    db: Session,
    project_id: int,
    payload: DraftTriageRequest,
    *,
    settings: Settings | None = None,
    cases_dir: Path | None = None,
) -> DraftTriageResponse:
    """在指定环境安全批量试跑待审草稿并输出三类分流视图（严格跳过 R1~R3 高危用例）。"""
    started = time.perf_counter()
    active_settings = settings or get_settings()
    active_cases_dir = cases_dir or resolve_cases_dir(active_settings)

    env = db.get(Environment, payload.env_id)
    if env is None or env.project_id != project_id:
        raise TriageResourceNotFoundError(
            f"Environment {payload.env_id} not found in project {project_id}"
        )

    target_cases: list[TestCase]
    if payload.case_ids:
        unique_ids = list(dict.fromkeys(payload.case_ids))
        if len(unique_ids) > _MAX_TRIAGE_CASES:
            raise TriageValidationError(
                f"单次试跑分流最多支持 {_MAX_TRIAGE_CASES} 条用例",
                status_code=422,
            )
        rows = list(
            db.scalars(
                select(TestCase).where(
                    TestCase.project_id == project_id,
                    TestCase.id.in_(unique_ids),
                )
            ).all()
        )
        by_id = {tc.id: tc for tc in rows}
        missing = [cid for cid in unique_ids if cid not in by_id]
        if missing:
            raise TriageResourceNotFoundError(
                f"Test case(s) {missing} not found in project {project_id}"
            )
        ordered = [by_id[cid] for cid in unique_ids]
        target_cases = (
            ordered
            if payload.include_non_draft
            else [tc for tc in ordered if tc.review_status == "draft"]
        )
    else:
        filters: list[Any] = [TestCase.project_id == project_id]
        if not payload.include_non_draft:
            filters.append(TestCase.review_status == "draft")
        if payload.endpoint_id is not None:
            filters.append(TestCase.endpoint_id == payload.endpoint_id)
        if payload.module is not None and payload.module.strip():
            try:
                clean_mod = normalize_module_path(payload.module) or "default"
            except ValueError as exc:
                raise TriageValidationError(str(exc), status_code=422) from exc
            filters.append(TestCase.module == clean_mod)
        target_cases = list(
            db.scalars(
                select(TestCase)
                .where(*filters)
                .order_by(TestCase.id.asc())
                .limit(_MAX_TRIAGE_CASES)
            ).all()
        )

    if not target_cases:
        raise TriageValidationError(
            "未找到符合条件的待审核草稿用例（可勾选草稿或放宽筛选条件）",
            status_code=400,
        )

    # 1. R1~R3 高危写操作前置识别（单一事实源）
    risk_map: dict[int, CaseRiskAssessment] = assess_cases_risk_with_db(db, target_cases)

    ep_ids = {tc.endpoint_id for tc in target_cases if tc.endpoint_id is not None}
    endpoints_by_id: dict[int, ApiEndpoint] = {}
    if ep_ids:
        for ep in db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(ep_ids))).all():
            endpoints_by_id[ep.id] = ep

    proj_has_security = project_declares_security(db, project_id)
    managed_auth_headers = resolve_env_managed_auth_headers(env)
    raw_profiles = getattr(env, "auth_profiles", None)
    valid_auth_profiles = tuple(
        sorted(str(k).strip() for k in (raw_profiles or {}).keys() if str(k).strip())
        if isinstance(raw_profiles, dict)
        else ()
    )
    raw_auth = getattr(env, "auth_config", None)
    has_default_auth = bool(isinstance(raw_auth, dict) and str(raw_auth.get("type") or "").strip())
    profile_managed_map: dict[str, frozenset[str]] = {
        pname: resolve_profile_managed_auth_headers(env, pname) for pname in valid_auth_profiles
    }
    batch_extracted_vars = {
        str(rule.get("var_name") or "").strip()
        for tc in target_cases
        for rule in (tc.extract_rules or [])
        if isinstance(rule, dict) and str(rule.get("var_name") or "").strip()
    }

    # 2. 分类整理：高危隔离、压测跳过、低风险可执行队列 + 只读静态卫生复检
    case_meta: dict[int, dict[str, Any]] = {}
    hygiene_by_cid: dict[int, list[TriageQualityWarning]] = {}
    exec_cases_payload: list[dict[str, Any]] = []
    skipped_load_ids: set[int] = set()
    load_error_by_cid: dict[int, str] = {}

    for tc in target_cases:
        risk = risk_map.get(tc.id, CaseRiskAssessment())
        case_meta[tc.id] = {
            "case_id": int(tc.id),
            "case_code": str(tc.case_code or ""),
            "name": str(tc.name),
            "module": str(tc.module or "default"),
            "case_type": str(tc.case_type or "positive"),
            "review_status": str(tc.review_status or "draft"),
            "risk_level": risk.risk_level,
            "risk_reasons": list(risk.risk_reasons),
        }
        if risk.risk_level == "high":
            # 硬红线：R1~R3 高危草稿绝对不进入执行载荷
            hygiene_by_cid[tc.id] = []
            continue

        ep_obj = endpoints_by_id.get(tc.endpoint_id) if tc.endpoint_id is not None else None
        sanitized_exec: dict[str, Any] = {}
        try:
            warnings = _inspect_case_hygiene_readonly(
                tc,
                endpoint=ep_obj,
                proj_has_security=proj_has_security,
                env=env,
                managed_auth_headers=managed_auth_headers,
                valid_auth_profiles=valid_auth_profiles,
                has_default_auth=has_default_auth,
                profile_managed_map=profile_managed_map,
                batch_extracted_vars=batch_extracted_vars,
            )

            if isinstance(tc.load_profile, dict) and tc.load_profile:
                skipped_load_ids.add(tc.id)
                warnings.append(
                    TriageQualityWarning(
                        rule="triage_load_profile_skipped",
                        severity="severe",
                        message="包含并发压测配置（load_profile），安全试跑已跳过施压，请人工核查压测参数",
                    )
                )
                hygiene_by_cid[tc.id] = warnings
                continue

            hygiene_by_cid[tc.id] = warnings
            raw_exec = load_case_execution_payload(
                tc,
                db=db,
                cases_dir=active_cases_dir,
                endpoint_response_schema=(
                    dict(ep_obj.response_schema or {})
                    if (ep_obj is not None and ep_obj.response_schema)
                    else None
                ),
            )
            sanitized_exec = _sanitize_triage_execution_case(
                raw_exec,
                max_ddt_rows=payload.max_ddt_rows,
            )
        except CaseYamlError as exc:
            load_error_by_cid[tc.id] = f"加载用例数据文件失败：{exc}"
            continue
        except (TypeError, ValueError) as exc:
            malformed_msg = f"草稿字段畸形，无法安全试跑：{exc}"
            hygiene_by_cid[tc.id] = [
                *hygiene_by_cid.get(tc.id, []),
                TriageQualityWarning(
                    rule="triage_malformed_case",
                    severity="severe",
                    message=malformed_msg,
                ),
            ]
            load_error_by_cid[tc.id] = malformed_msg
            continue

        exec_cases_payload.append(sanitized_exec)

    # 3. 提取环境纯字典并在归还连接池后执行受控隔离子进程试跑
    env_name = str(env.name)
    decrypted_secrets = dict(env.decrypted_secret_vars)
    decrypted_helper_hooks = copy.deepcopy(env.decrypted_helper_hooks)
    sensitive_vals = [v for v in decrypted_secrets.values() if v]
    for helper_secret in env.helper_secret_values:
        if helper_secret not in sensitive_vals:
            sensitive_vals.append(helper_secret)
    raw_pre_var_presets = getattr(env, "pre_var_presets", None)
    pre_var_presets_copy = (
        copy.deepcopy(dict(raw_pre_var_presets))
        if isinstance(raw_pre_var_presets, dict)
        else {}
    )
    auth_cfg_copy = copy.deepcopy(dict(raw_auth)) if isinstance(raw_auth, dict) else None
    auth_profiles_copy = (
        copy.deepcopy(dict(raw_profiles)) if isinstance(raw_profiles, dict) else {}
    )
    exec_payload: dict[str, Any] | None = None
    if exec_cases_payload:
        exec_payload, _secret_keys = build_raw_env_execution_payload(
            env_id=env.id,
            base_url=env.base_url,
            global_vars=dict(env.global_vars or {}),
            decrypted_secrets=decrypted_secrets,
            default_headers=dict(getattr(env, "default_headers", None) or {}),
            verify_tls=bool(getattr(env, "verify_tls", True)),
            service_urls=dict(getattr(env, "service_urls", None) or {}),
            auth_config=auth_cfg_copy,
            auth_profiles=auth_profiles_copy,
            data_sources={},
            pre_var_presets=pre_var_presets_copy,
            helper_hooks=decrypted_helper_hooks,
            cases=exec_cases_payload,
            settings=active_settings,
            run_id=0,
            persist_cookies=bool(payload.persist_cookies),
            setup_failure_policy="dependents_only",
        )
        for extra_sensitive in exec_payload.get("sensitive_values") or []:
            if (
                isinstance(extra_sensitive, str)
                and extra_sensitive
                and extra_sensitive not in sensitive_vals
            ):
                sensitive_vals.append(extra_sensitive)
    sensitive_snapshot = tuple(sensitive_vals)

    if db.in_transaction():
        db.rollback()

    results_by_cid: dict[int, list[dict[str, Any]]] = {}
    if exec_payload is not None:
        sem = _TRIAGE_SEMAPHORES.get(max(1, min(int(active_settings.max_concurrent_runs), 4)))
        try:
            async with sem:
                exec_result = await run_isolated_executor(
                    exec_payload,
                    timeout_seconds=float(payload.timeout_seconds),
                    settings=active_settings,
                )
        except subprocess.TimeoutExpired as exc:
            raise TriageValidationError(
                f"安全草稿试跑执行超时（超过 {payload.timeout_seconds} 秒上限）",
                status_code=504,
            ) from exc
        except (RuntimeError, ValueError, OSError) as exc:
            redacted = redact_sensitive_payload(
                str(exc),
                sensitive_snapshot,
                mask_sensitive_keys=True,
            )
            logger.warning("安全草稿试跑子进程异常退出（project_id=%s）: %s", project_id, redacted)
            raise TriageValidationError(
                "安全草稿试跑子进程异常退出，请稍后重试或检查环境连通性",
                status_code=502,
            ) from exc

        for item in exec_result.get("case_results") or []:
            if isinstance(item, dict) and isinstance(item.get("case_id"), int):
                results_by_cid.setdefault(int(item["case_id"]), []).append(item)

    # 4. 组装三类分流视图
    items: list[DraftTriageItem] = []
    ready_ids: list[int] = []
    needs_review_ids: list[int] = []
    high_risk_ids: list[int] = []
    executed_count = 0

    for cid, meta in case_meta.items():
        warnings = hygiene_by_cid.get(cid, [])
        severe_warnings = [w for w in warnings if w.severity == "severe"]

        if meta["risk_level"] == "high":
            high_risk_ids.append(cid)
            items.append(
                DraftTriageItem(
                    **meta,
                    bucket="high_risk_manual",
                    trial_status="not_run",
                    quality_warnings=warnings,
                    triage_reasons=[
                        "命中 R1~R3 高危破坏性写操作，已严格跳过未自动执行；"
                        "审批时仍须触发 409 人工风险确认。"
                    ],
                )
            )
            continue

        if cid in skipped_load_ids:
            needs_review_ids.append(cid)
            items.append(
                DraftTriageItem(
                    **meta,
                    bucket="needs_review",
                    trial_status="not_run",
                    quality_warnings=warnings,
                    triage_reasons=["含并发压测配置，试跑已跳过施压，请人工核查"],
                )
            )
            continue

        if cid in load_error_by_cid:
            needs_review_ids.append(cid)
            items.append(
                DraftTriageItem(
                    **meta,
                    bucket="needs_review",
                    trial_status="error",
                    error_msg=load_error_by_cid[cid],
                    quality_warnings=warnings,
                    triage_reasons=[load_error_by_cid[cid]],
                )
            )
            continue

        executed_count += 1
        trial_status, dur_ms, http_status, err_msg, failed_asserts, has_unresolved = (
            _aggregate_case_trial_rows(results_by_cid.get(cid, []))
        )
        if has_unresolved:
            warnings = [
                *warnings,
                TriageQualityWarning(
                    rule="unresolved_template_var",
                    severity="severe",
                    message="试跑请求存在未解析的模板变量占位符 {{var}}",
                ),
            ]
            severe_warnings = [w for w in warnings if w.severity == "severe"]

        reasons: list[str] = []
        bucket: TriageBucket
        if trial_status == "passed" and not severe_warnings:
            bucket = "ready_to_approve"
            ready_ids.append(cid)
            reasons.append("低风险且试跑全过、无严重质量告警，建议一键批量批准")
        else:
            bucket = "needs_review"
            needs_review_ids.append(cid)
            if trial_status != "passed":
                status_desc = (
                    f"HTTP {http_status}" if http_status is not None else trial_status
                )
                reasons.append(f"试跑未通过（状态：{trial_status} / {status_desc}）")
            if severe_warnings:
                rule_tags = "、".join(w.rule for w in severe_warnings[:4])
                reasons.append(f"存在 {len(severe_warnings)} 项严重质量告警（{rule_tags}）")

        items.append(
            DraftTriageItem(
                **meta,
                bucket=bucket,
                trial_status=trial_status,
                duration_ms=dur_ms,
                http_status=http_status,
                error_msg=err_msg,
                failed_assertions=failed_asserts,
                quality_warnings=warnings,
                triage_reasons=reasons,
            )
        )

    total_ms = int((time.perf_counter() - started) * 1000)
    return DraftTriageResponse(
        project_id=project_id,
        env_id=payload.env_id,
        env_name=env_name,
        total_evaluated=len(items),
        executed_count=executed_count,
        skipped_high_risk_count=len(high_risk_ids),
        duration_ms=total_ms,
        summary=DraftTriageSummary(
            ready_to_approve=len(ready_ids),
            needs_review=len(needs_review_ids),
            high_risk_manual=len(high_risk_ids),
        ),
        ready_to_approve_ids=ready_ids,
        needs_review_ids=needs_review_ids,
        high_risk_manual_ids=high_risk_ids,
        items=items,
    )


__all__ = [
    "TriageResourceNotFoundError",
    "TriageValidationError",
    "run_safe_draft_triage",
]
