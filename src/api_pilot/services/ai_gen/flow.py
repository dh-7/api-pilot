"""多接口串联流 AI 测试用例生成编排流程。"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.sec.redact import (
    redact_openapi_schema_for_prompt,
    redact_prompt_context,
)
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase, TestSuite
from api_pilot.schemas.test_case import (
    FlowMode,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.auth_posture import (
    classify_auth_posture,
    infer_endpoint_auth_profile,
    project_declares_security,
    resolve_env_managed_auth_headers,
    resolve_primary_auth_header,
    resolve_profile_managed_auth_headers,
)
from api_pilot.services.ai_gen.models import (
    AIFlowGenerationResult,
    CancelCheck,
    ProgressCallback,
    _notify_progress,
    _raise_if_cancelled,
)
from api_pilot.services.ai_gen.prompts import (
    build_flow_generation_messages,
    format_environment_context,
)
from api_pilot.services.ai_gen.sanitizer import (
    _match_endpoint_for_spec,
    _persist_generated_cases,
    _run_generation_with_repair,
    enforce_flow_case_budget,
    sanitize_ungrounded_error_assertions,
    sanitize_ungrounded_success_assertions,
)
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.case_storage import (
    write_yaml_mirrors_sync,
)
from api_pilot.services.coverage_planner import (
    recommend_flow_order,
)
from api_pilot.services.domain_context import merge_and_render_domain_context
from api_pilot.services.portable_yaml import build_project_suites_yaml_write
from api_pilot.services.response_probe import (
    ProbeObservation,
    format_probe_observation_for_prompt,
    probe_endpoints,
)


async def generate_flow_for_endpoints(
    db: Session,
    project_id: int,
    endpoints: Sequence[ApiEndpoint],
    *,
    scenario: str | None = None,
    flow_mode: FlowMode = "functional",
    auto_order: bool = False,
    include_defect_probes: bool = False,
    max_cases: int | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    env_id: int | None = None,
    probe: bool = True,
    probe_unsafe_methods: bool = False,
    settings: Settings | None = None,
    llm_config_id: int | None = None,
    save: bool = True,
    create_suite: bool = True,
    suite_name: str | None = None,
    llm_client: LLMClient | None = None,
    max_retries: int = 2,
    cases_dir: Path | None = None,
    require_eight_elements: bool | None = None,
    user_id: int | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
    persist_lock: AbstractAsyncContextManager[Any] | None = None,
) -> AIFlowGenerationResult:
    """Generate an ordered variable-chained test flow across multiple endpoints."""
    _raise_if_cancelled(cancel_check)
    if not endpoints:
        raise ValueError("endpoints must not be empty")

    target_env: Environment | None = None
    if env_id is not None:
        target_env = db.get(Environment, env_id)
        if target_env is None or target_env.project_id != project_id:
            raise ValueError(f"Environment {env_id} not found in project {project_id}")

    ordered_eps = recommend_flow_order(endpoints) if auto_order else list(endpoints)
    project_row = db.get(Project, project_id)
    merged_domain = merge_and_render_domain_context(
        project_context=getattr(project_row, "domain_context", None) if project_row else None,
        endpoint_contexts=[getattr(ep, "domain_context", None) for ep in ordered_eps],
        request_business_rules=business_rules,
        request_role_matrix=role_matrix,
        purpose="generate_flow",
    )
    clean_rules = merged_domain.effective_business_rules
    clean_roles = merged_domain.effective_role_matrix
    env_context_text, env_var_names = format_environment_context(target_env)
    effective_managed_headers = resolve_env_managed_auth_headers(target_env)
    flow_profile_managed_map: dict[str, frozenset[str]] = {}
    if target_env is not None:
        raw_profiles = getattr(target_env, "auth_profiles", None)
        if isinstance(raw_profiles, dict):
            for raw_pname in raw_profiles:
                pname = str(raw_pname).strip()
                if pname:
                    flow_profile_managed_map[pname] = resolve_profile_managed_auth_headers(
                        target_env, pname
                    )
        flow_profile_managed_map["none"] = resolve_profile_managed_auth_headers(
            target_env, "none"
        )

    proj_has_security = project_declares_security(db, project_id)
    ep_auth_profiles: dict[int, str] = {}
    if target_env is not None:
        for ep in ordered_eps:
            ep_posture = classify_auth_posture(ep, project_declares_security=proj_has_security)
            inferred = infer_endpoint_auth_profile(
                ep, target_env, auth_posture=ep_posture, role_matrix=clean_roles
            )
            if inferred:
                ep_auth_profiles[ep.id] = inferred
    if db.in_transaction():
        db.commit()

    obs_map: dict[int, ProbeObservation] = {}
    probe_contexts_by_ep: dict[int, str] = {}
    probe_observations_summary: list[dict[str, Any]] = []
    if target_env is not None and probe:
        _raise_if_cancelled(cancel_check)
        await _notify_progress(
            progress_callback,
            "probing",
            f"正在对 {len(ordered_eps)} 个串联接口执行实测响应探测...",
        )
        obs_map = await probe_endpoints(
            ordered_eps,
            target_env,
            allow_unsafe=probe_unsafe_methods,
            settings=settings,
            endpoint_auth_profiles=ep_auth_profiles or None,
        )
        for ep in ordered_eps:
            obs = obs_map.get(ep.id)
            if obs is not None:
                probe_observations_summary.append(obs.to_summary_dict())
                formatted = format_probe_observation_for_prompt(obs)
                if formatted:
                    probe_contexts_by_ep[ep.id] = formatted

    active_client = llm_client or LLMClient()
    messages = build_flow_generation_messages(
        ordered_eps,
        scenario=scenario,
        flow_mode=flow_mode,
        include_defect_probes=include_defect_probes,
        max_cases=max_cases,
        business_rules=clean_rules,
        role_matrix=clean_roles,
        domain_context_text=merged_domain.prompt_text,
        available_vars=env_var_names or None,
        env_context_text=env_context_text,
        probe_contexts_by_ep=probe_contexts_by_ep or None,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_flow",
        "project_id": project_id,
        "scenario": redact_prompt_context(scenario),
        "flow_mode": flow_mode,
        "include_defect_probes": include_defect_probes,
        "max_cases": max_cases,
        "business_rules": redact_prompt_context(clean_rules),
        "role_matrix": redact_prompt_context(clean_roles),
        "domain_context": redact_prompt_context(merged_domain.structured_payload),
        "endpoints": [
            {
                "id": ep.id,
                "project_id": ep.project_id,
                "method": ep.method,
                "path": ep.path,
                "summary": redact_prompt_context(ep.summary),
                "description": redact_prompt_context(getattr(ep, "description", None)),
                "tags": ep.tags or [],
                "request_schema": redact_openapi_schema_for_prompt(ep.request_schema or {}),
                "response_schema": redact_openapi_schema_for_prompt(ep.response_schema or {}),
            }
            for ep in ordered_eps
        ],
    }

    specs, retries_used, last_completion, dropped_cases = await _run_generation_with_repair(
        db,
        llm_client=active_client,
        messages=messages,
        llm_config_id=llm_config_id,
        task_type="generate_flow",
        mock_context=mock_context,
        max_retries=max_retries,
        require_eight_elements=require_eight_elements,
        operation_type="generate_flow",
        project_id=project_id,
        user_id=user_id,
        allow_partial=False,
        progress_callback=progress_callback,
        cancel_check=cancel_check,
    )

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "validating",
        "正在执行串联流断言清洗与用例卫生检查...",
    )

    matched_ep_ids = [
        _match_endpoint_for_spec(spec, ordered_eps, idx) for idx, spec in enumerate(specs)
    ]
    ep_by_id = {ep.id: ep for ep in ordered_eps}
    sanitized_flow_specs: list[TestCaseSpec] = []
    quality_warnings: list[dict[str, Any]] = []
    if merged_domain.truncated:
        quality_warnings.append(
            {
                "rule": "D1_domain_context_truncated",
                "case_code": "",
                "case_name": "flow",
                "message": (
                    "持久化领域业务上下文超出串联流 Prompt 预算"
                    f"（{merged_domain.budget_chars} 字符），已按优先级裁剪"
                ),
                "auto_fixed": True,
            }
        )
    upstream_extracted_vars: set[str] = set()
    flow_valid_auth_profiles: tuple[str, ...] | None = None
    flow_has_default_auth = False
    if target_env is not None:
        flow_valid_auth_profiles = tuple(sorted(flow_profile_managed_map.keys()))
        raw_flow_auth = getattr(target_env, "auth_config", None)
        flow_has_default_auth = bool(
            isinstance(raw_flow_auth, dict) and str(raw_flow_auth.get("type") or "").strip()
        )
    for spec, ep_id in zip(specs, matched_ep_ids, strict=True):
        ep_obj = ep_by_id.get(ep_id) if ep_id is not None else None
        obs = obs_map.get(ep_id) if ep_id is not None else None
        step_posture = (
            classify_auth_posture(ep_obj, project_declares_security=proj_has_security)
            if ep_obj is not None
            else "unknown"
        )
        step_inject_header = resolve_primary_auth_header(target_env, ep_obj)
        step_specs, pre_warns = apply_pre_grounding_hygiene(
            [spec],
            ep_obj,
            mode="flow",
            auth_posture=step_posture,
            observation=obs,
            inject_header=step_inject_header,
            managed_auth_headers=effective_managed_headers,
            profile_managed_headers=flow_profile_managed_map,
            valid_auth_profiles=flow_valid_auth_profiles,
            has_default_auth=flow_has_default_auth,
            recommended_auth_profile=(
                ep_auth_profiles.get(ep_id) if ep_id is not None else None
            ),
        )
        err_warns: list[dict[str, Any]] = []
        step_specs = sanitize_ungrounded_error_assertions(
            step_specs, ep_obj, warnings_out=err_warns
        )
        step_specs, s_warns = sanitize_ungrounded_success_assertions(step_specs, ep_obj, obs)
        step_specs, h_warns = apply_case_hygiene(
            step_specs,
            ep_obj,
            observation=obs,
            mode="flow",
            inject_header=step_inject_header,
            managed_auth_headers=effective_managed_headers,
            extracted_vars=upstream_extracted_vars,
            profile_managed_headers=flow_profile_managed_map or None,
        )
        for s_item in step_specs:
            for ext in s_item.extract:
                vname = (ext.var_name or "").strip()
                if vname:
                    upstream_extracted_vars.add(vname)
        sanitized_flow_specs.extend(step_specs)
        quality_warnings.extend(w.to_dict() for w in pre_warns)
        quality_warnings.extend(err_warns)
        quality_warnings.extend(s_warns)
        quality_warnings.extend(w.to_dict() for w in h_warns)
    specs = sanitized_flow_specs
    if max_cases is not None:
        specs = enforce_flow_case_budget(specs, max_cases)
        matched_ep_ids = [
            _match_endpoint_for_spec(spec, ordered_eps, idx) for idx, spec in enumerate(specs)
        ]

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "hygiene_and_saving",
        f"正在保存 {len(specs)} 条串联流用例与测试集...",
    )

    saved_cases: list[TestCase] = []
    suite_id: int | None = None
    if save:
        # 延迟导入避免 ai_generator <-> ai_jobs 顶层循环导入
        from api_pilot.services.ai_jobs.locks import (
            ProjectPersistLockError,
            _DistributedProjectPersistLock,
            acquire_pg_project_persist_advisory_lock,
            assert_persist_lock_held,
        )

        mirror_enabled = (settings or get_settings()).yaml_mirror_enabled
        pending_disk_writes: list[tuple[Path, str, Path | None]] = []
        suite: TestSuite | None = None
        try:
            async with AsyncExitStack() as stack:
                active_lock: Any
                if persist_lock is not None:
                    entered_lock = await stack.enter_async_context(persist_lock)
                    if callable(getattr(entered_lock, "assert_lock_held", None)):
                        active_lock = entered_lock
                    else:
                        active_lock = persist_lock
                else:
                    active_lock = _DistributedProjectPersistLock(
                        project_id, settings=settings
                    )
                    await stack.enter_async_context(active_lock)

                assert_persist_lock_held(active_lock)
                if specs or create_suite:
                    acquire_pg_project_persist_advisory_lock(db, project_id)
                saved_cases, case_writes = _persist_generated_cases(
                    db,
                    project_id,
                    matched_ep_ids,
                    specs,
                    cases_dir=cases_dir,
                    write_yaml_mirror=mirror_enabled,
                    commit=False,
                )
                pending_disk_writes.extend(case_writes)
                if create_suite and saved_cases:
                    resolved_suite_name = suite_name or (
                        f"AI Flow ({flow_mode}): {scenario[:60]}"
                        if scenario
                        else f"AI Chained Flow Suite ({flow_mode})"
                    )
                    suite = TestSuite(
                        project_id=project_id,
                        name=resolved_suite_name,
                        case_ids=[tc.id for tc in saved_cases],
                    )
                    db.add(suite)
                    db.flush()
                # 单事务唯一一次提交前复检分布式锁，失锁则整事务回滚（0 用例 / 0 套件 / 0 YAML）
                assert_persist_lock_held(active_lock)
                db.commit()
                for tc in saved_cases:
                    db.refresh(tc)
                if suite is not None:
                    db.refresh(suite)
                    suite_id = suite.id
                # suites.yaml / 用例 YAML 均在分布式锁内构建并落盘
                if mirror_enabled:
                    if suite is not None:
                        pending_disk_writes.append(
                            build_project_suites_yaml_write(
                                db, project_id, cases_dir=cases_dir
                            )
                        )
                    if pending_disk_writes:
                        assert_persist_lock_held(active_lock)
                        await asyncio.to_thread(
                            write_yaml_mirrors_sync, pending_disk_writes
                        )
        except ProjectPersistLockError:
            db.rollback()
            raise

    return AIFlowGenerationResult(
        project_id=project_id,
        saved=save,
        suite_id=suite_id,
        retries=retries_used,
        llm_mode=last_completion.mode,
        llm_provider=last_completion.config.provider,
        llm_model=last_completion.config.model,
        specs=specs,
        saved_cases=saved_cases,
        ordered_endpoint_ids=[ep.id for ep in ordered_eps],
        dropped_cases=dropped_cases,
        quality_warnings=quality_warnings,
        probe_observations=probe_observations_summary,
    )
