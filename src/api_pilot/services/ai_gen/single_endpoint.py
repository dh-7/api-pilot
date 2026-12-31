"""单接口 AI 测试用例生成编排流程。"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.sec.redact import (
    redact_openapi_schema_for_prompt,
    redact_prompt_context,
)
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase
from api_pilot.schemas.test_case import (
    ALL_CASE_STRATEGIES,
    DEFAULT_CASE_STRATEGIES,
    CaseType,
    CoverageLevel,
    LoadProfile,
    dump_request_spec,
)
from api_pilot.services.ai_gen.auth_posture import (
    classify_auth_posture,
    infer_endpoint_auth_profile,
    project_declares_security,
    resolve_baseline_strip_auth_headers,
    resolve_env_managed_auth_headers,
    resolve_primary_auth_header,
    resolve_profile_inject_header,
    resolve_profile_managed_auth_headers,
    strip_managed_auth_placeholders,
    validate_explicit_auth_profile,
)
from api_pilot.services.ai_gen.models import (
    AIGenerationResult,
    CancelCheck,
    ProgressCallback,
    _notify_progress,
    _raise_if_cancelled,
)
from api_pilot.services.ai_gen.prompts import (
    build_generation_messages,
    format_environment_context,
    measure_schema_weight,
)
from api_pilot.services.ai_gen.sanitizer import (
    _persist_generated_cases,
    _run_generation_with_repair,
    enforce_single_endpoint_case_budget,
    sanitize_ungrounded_error_assertions,
    sanitize_ungrounded_success_assertions,
)
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.case_storage import (
    prepare_project_data_file_write,
    write_yaml_mirrors_sync,
)
from api_pilot.services.coverage_planner import (
    build_baseline_request,
    evaluate_endpoint_coverage,
    filter_coverage_points_by_strategies,
    format_coverage_plan_for_prompt,
    plan_endpoint_coverage,
    select_fast_coverage_points,
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.services.domain_context import merge_and_render_domain_context
from api_pilot.services.hygiene.auth_rules import _apply_h9_public_endpoint_auth
from api_pilot.services.response_probe import (
    ProbeObservation,
    format_probe_observation_for_prompt,
    probe_endpoints,
)

# 延迟解析默认分布式持久化锁，避免 ai_generator <-> ai_jobs 顶层循环导入
_DistributedProjectPersistLock: Any = None


async def generate_test_cases_for_endpoint(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType] | None = None,
    available_vars: Sequence[str] | None = None,
    coverage_level: CoverageLevel = "standard",
    max_cases: int | None = None,
    use_ddt_matrix: bool = True,
    load_profile: LoadProfile | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    env_id: int | None = None,
    default_auth_profile: str | None = None,
    probe: bool = True,
    probe_unsafe_methods: bool = False,
    settings: Settings | None = None,
    llm_config_id: int | None = None,
    save: bool = True,
    llm_client: LLMClient | None = None,
    max_retries: int = 2,
    cases_dir: Path | None = None,
    require_eight_elements: bool | None = None,
    user_id: int | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
    persist_lock: AbstractAsyncContextManager[Any] | None = None,
) -> AIGenerationResult:
    """Generate, validate, self-repair (up to max_retries), and optionally persist cases."""
    _raise_if_cancelled(cancel_check)
    if strategies is not None:
        active_strategies: list[CaseType] = list(dict.fromkeys(strategies))
    elif coverage_level == "exhaustive":
        active_strategies = list(ALL_CASE_STRATEGIES)
    else:
        active_strategies = list(DEFAULT_CASE_STRATEGIES)

    target_env: Environment | None = None
    if env_id is not None:
        target_env = db.get(Environment, env_id)
        if target_env is None or target_env.project_id != endpoint.project_id:
            raise ValueError(
                f"Environment {env_id} not found in project {endpoint.project_id}"
            )

    active_settings = settings or get_settings()
    raw_schema_weight = measure_schema_weight(endpoint)
    is_giant = raw_schema_weight > active_settings.ai_giant_schema_chars

    project_row = db.get(Project, endpoint.project_id)
    merged_domain = merge_and_render_domain_context(
        project_context=getattr(project_row, "domain_context", None) if project_row else None,
        endpoint_contexts=[getattr(endpoint, "domain_context", None)],
        request_business_rules=business_rules,
        request_role_matrix=role_matrix,
        purpose="generate_single_giant" if is_giant else "generate_single",
    )
    clean_rules = merged_domain.effective_business_rules
    clean_roles = merged_domain.effective_role_matrix
    validated_explicit_profile = validate_explicit_auth_profile(target_env, default_auth_profile)

    env_context_text, env_var_names = format_environment_context(target_env)
    managed_auth_headers = resolve_env_managed_auth_headers(target_env)
    env_inject_header = resolve_primary_auth_header(target_env, endpoint)
    merged_available_vars = list(dict.fromkeys([*(available_vars or []), *env_var_names]))

    sibling_methods = [
        str(m).upper()
        for m in db.scalars(
            select(ApiEndpoint.method).where(
                ApiEndpoint.project_id == endpoint.project_id,
                ApiEndpoint.path == endpoint.path,
                ApiEndpoint.is_deprecated.is_(False),
                ApiEndpoint.is_spec_deprecated.is_(False),
            )
        ).all()
    ] or [endpoint.method.upper()]
    proj_has_security = project_declares_security(db, endpoint.project_id)
    auth_posture = classify_auth_posture(
        endpoint,
        project_declares_security=proj_has_security,
    )
    resolved_auth_profile = infer_endpoint_auth_profile(
        endpoint,
        target_env,
        auth_posture=auth_posture,
        role_matrix=clean_roles,
        explicit_profile=validated_explicit_profile,
    )
    profile_inject_header = resolve_profile_inject_header(target_env, resolved_auth_profile)
    effective_inject_header = profile_inject_header or env_inject_header
    effective_managed_headers = resolve_profile_managed_auth_headers(
        target_env, resolved_auth_profile
    )
    profile_managed_map: dict[str, frozenset[str]] = {}
    if target_env is not None:
        raw_profiles = getattr(target_env, "auth_profiles", None)
        if isinstance(raw_profiles, dict):
            for raw_pname in raw_profiles:
                pname = str(raw_pname).strip()
                if pname:
                    profile_managed_map[pname] = resolve_profile_managed_auth_headers(
                        target_env, pname
                    )
        profile_managed_map["none"] = resolve_profile_managed_auth_headers(
            target_env, "none"
        )
    # H9 清零需覆盖完整环境托管头（显式 default_auth_profile 不得收窄默认环境头集合）
    pre_managed_auth_headers = sorted({*managed_auth_headers, *effective_managed_headers})

    if is_giant and max_cases is None and coverage_level != "fast":
        implicit_budget: int | None = (
            active_settings.ai_giant_schema_max_cases
            if coverage_level == "exhaustive"
            else min(10, active_settings.ai_giant_schema_max_cases)
        )
    else:
        implicit_budget = None

    # 进入长耗时异步探测与 LLM 调用前提交释放只读事务，归还连接池连接
    if db.in_transaction():
        db.commit()

    probe_obs: ProbeObservation | None = None
    probe_observations_summary: list[dict[str, Any]] = []
    if target_env is not None and probe:
        _raise_if_cancelled(cancel_check)
        await _notify_progress(
            progress_callback,
            "probing",
            f"正在探测目标环境响应结构 ({endpoint.method.upper()} {endpoint.path})...",
        )
        obs_map = await probe_endpoints(
            [endpoint],
            target_env,
            allow_unsafe=probe_unsafe_methods,
            settings=settings,
            endpoint_auth_profiles=(
                {endpoint.id: resolved_auth_profile} if resolved_auth_profile else None
            ),
        )
        probe_obs = obs_map.get(endpoint.id)
        if probe_obs is not None:
            probe_observations_summary.append(probe_obs.to_summary_dict())

    active_client = llm_client or LLMClient()
    baseline = build_baseline_request(endpoint, available_vars=merged_available_vars or None)
    baseline_strip_headers = resolve_baseline_strip_auth_headers(
        target_env, endpoint, resolved_auth_profile
    )
    if baseline_strip_headers and isinstance(baseline.get("headers"), dict):
        baseline["headers"] = strip_managed_auth_placeholders(
            baseline["headers"], baseline_strip_headers
        )
    planned_points = plan_endpoint_coverage(
        endpoint,
        sibling_methods=sibling_methods,
        business_rules=clean_rules,
        role_matrix=clean_roles,
    )
    if coverage_level == "fast":
        fast_points = select_fast_coverage_points(planned_points, active_strategies)
        coverage_plan_text: str | None = (
            format_coverage_plan_for_prompt(fast_points, max_points=40 if is_giant else None)
            if fast_points
            else None
        )
    else:
        need_checklist = (
            coverage_level == "exhaustive"
            or bool((endpoint.response_schema or {}).get("error_codes"))
            or bool(clean_rules)
            or bool(clean_roles)
            or "performance" in active_strategies
            or "idempotency" in active_strategies
        )
        filtered_points = (
            filter_coverage_points_by_strategies(planned_points, active_strategies)
            if need_checklist
            else []
        )
        coverage_plan_text = (
            format_coverage_plan_for_prompt(filtered_points, max_points=40 if is_giant else None)
            if filtered_points
            else None
        )
    probe_prompt_text = format_probe_observation_for_prompt(probe_obs)
    effective_prompt_max_cases = max_cases if max_cases is not None else implicit_budget
    messages = build_generation_messages(
        endpoint,
        active_strategies,
        available_vars=merged_available_vars or None,
        coverage_level=coverage_level,
        max_cases=effective_prompt_max_cases,
        coverage_plan_text=coverage_plan_text,
        load_profile=load_profile,
        business_rules=clean_rules,
        role_matrix=clean_roles,
        domain_context_text=merged_domain.prompt_text,
        baseline_request=baseline,
        env_context_text=env_context_text,
        probe_context_text=probe_prompt_text,
        auth_posture=auth_posture,
        giant_schema_mode=is_giant,
        recommended_auth_profile=resolved_auth_profile,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_cases",
        "endpoint": {
            "id": endpoint.id,
            "project_id": endpoint.project_id,
            "method": endpoint.method,
            "path": endpoint.path,
            "summary": redact_prompt_context(endpoint.summary),
            "description": redact_prompt_context(getattr(endpoint, "description", None)),
            "tags": endpoint.tags or [],
            "request_schema": redact_openapi_schema_for_prompt(endpoint.request_schema or {}),
            "response_schema": redact_openapi_schema_for_prompt(endpoint.response_schema or {}),
        },
        "strategies": active_strategies,
        "available_vars": merged_available_vars,
        "coverage_level": coverage_level,
        "max_cases": max_cases,
        "load_profile": load_profile.model_dump() if load_profile else None,
        "business_rules": redact_prompt_context(clean_rules),
        "role_matrix": redact_prompt_context(clean_roles),
        "domain_context": redact_prompt_context(merged_domain.structured_payload),
        "sibling_methods": sibling_methods,
    }

    specs, retries_used, last_completion, dropped_cases = await _run_generation_with_repair(
        db,
        llm_client=active_client,
        messages=messages,
        llm_config_id=llm_config_id,
        task_type="generate_fast" if coverage_level == "fast" else "generate_standard",
        mock_context=mock_context,
        max_retries=max_retries,
        require_eight_elements=require_eight_elements,
        operation_type="generate_cases",
        project_id=endpoint.project_id,
        user_id=user_id,
        allow_partial=True,
        progress_callback=progress_callback,
        cancel_check=cancel_check,
    )

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "validating",
        "正在执行反幻觉断言清洗与用例卫生检查...",
    )

    valid_auth_profiles: tuple[str, ...] | None = None
    has_default_auth = False
    if target_env is not None:
        raw_env_profiles = getattr(target_env, "auth_profiles", None)
        valid_auth_profiles = tuple(
            sorted(
                str(k).strip()
                for k in (raw_env_profiles or {}).keys()
                if str(k).strip()
            )
            if isinstance(raw_env_profiles, dict)
            else ()
        )
        raw_env_auth = getattr(target_env, "auth_config", None)
        has_default_auth = bool(
            isinstance(raw_env_auth, dict) and str(raw_env_auth.get("type") or "").strip()
        )
    specs, pre_warnings = apply_pre_grounding_hygiene(
        specs,
        endpoint,
        mode="single",
        auth_posture=auth_posture,
        observation=probe_obs,
        load_profile=load_profile,
        inject_header=effective_inject_header,
        valid_auth_profiles=valid_auth_profiles,
        has_default_auth=has_default_auth,
        recommended_auth_profile=resolved_auth_profile,
        managed_auth_headers=pre_managed_auth_headers,
        profile_managed_headers=profile_managed_map,
    )
    if implicit_budget is not None:
        specs = enforce_single_endpoint_case_budget(specs, active_strategies, implicit_budget)

    public_posture = auth_posture == "public"
    synth_managed_headers = (
        pre_managed_auth_headers if public_posture else effective_managed_headers
    )
    synth_auth_profile = "none" if public_posture else resolved_auth_profile
    synth_profile_inject_header = None if public_posture else profile_inject_header

    pending_matrices: list[Any] = []
    data_files_created: list[str] = []
    if coverage_level == "exhaustive" and use_ddt_matrix:
        matrices = synthesize_ddt_matrices(
            endpoint,
            strategies=active_strategies,
            env_managed_auth_headers=synth_managed_headers,
            available_vars=merged_available_vars or None,
            auth_profile=synth_auth_profile,
        )
        for matrix in matrices:
            if public_posture:
                cleaned_matrix_spec, matrix_warnings = _apply_h9_public_endpoint_auth(
                    matrix.case_spec,
                    endpoint,
                    auth_posture=auth_posture,
                    inject_header=effective_inject_header,
                    managed_auth_headers=synth_managed_headers,
                    profile_managed_headers=profile_managed_map,
                )
                matrix.case_spec = cleaned_matrix_spec
                pre_warnings.extend(matrix_warnings)
            if save:
                pending_matrices.append(matrix)
            else:
                matrix.case_spec.data_file = None
                matrix.case_spec.parameters = matrix.rows
            specs.append(matrix.case_spec)

    # Deterministic supplement for protocol probes, inline security, performance & idempotency
    if coverage_level == "exhaustive" and use_ddt_matrix:
        suppl_strategies: list[CaseType] = list(active_strategies)
    else:
        suppl_strategies = [s for s in active_strategies if s in {"performance", "idempotency"}]

    if suppl_strategies:
        extra_specs = synthesize_protocol_and_non_functional_cases(
            endpoint,
            strategies=suppl_strategies,
            sibling_methods=sibling_methods,
            load_profile=load_profile.model_dump() if load_profile else None,
            business_rules=clean_rules,
            role_matrix=clean_roles,
            env_managed_auth_headers=synth_managed_headers,
            available_vars=merged_available_vars or None,
            auth_profile=synth_auth_profile,
            profile_inject_header=synth_profile_inject_header,
        )
        if public_posture:
            cleaned_extra_specs = []
            for extra in extra_specs:
                cleaned_extra, extra_warnings = _apply_h9_public_endpoint_auth(
                    extra,
                    endpoint,
                    auth_posture=auth_posture,
                    inject_header=effective_inject_header,
                    managed_auth_headers=synth_managed_headers,
                    profile_managed_headers=profile_managed_map,
                )
                pre_warnings.extend(extra_warnings)
                cleaned_extra_specs.append(cleaned_extra)
            extra_specs = cleaned_extra_specs
        existing_points = {pt for s in specs for pt in s.coverage_points}
        has_perf_load = any(
            s.load_profile is not None and s.case_type == "performance" for s in specs
        )
        has_idem_replay = any(s.request.repeat > 1 for s in specs)
        has_idem_race = any(
            s.load_profile is not None and s.case_type == "idempotency" for s in specs
        )
        for extra in extra_specs:
            if extra.case_type == "performance" and has_perf_load:
                continue
            if "idempotency:replay" in extra.coverage_points and has_idem_replay:
                continue
            if "idempotency:concurrent_race" in extra.coverage_points and has_idem_race:
                continue
            if extra.coverage_points and all(pt in existing_points for pt in extra.coverage_points):
                continue
            specs.append(extra)
            existing_points.update(extra.coverage_points)

    err_warnings: list[dict[str, Any]] = []
    specs = sanitize_ungrounded_error_assertions(specs, endpoint, warnings_out=err_warnings)
    specs, success_warnings = sanitize_ungrounded_success_assertions(specs, endpoint, probe_obs)
    batch_extracted_vars = {
        (ext.var_name or "").strip()
        for s in specs
        for ext in s.extract
        if (ext.var_name or "").strip()
    }
    specs, hygiene_warnings = apply_case_hygiene(
        specs,
        endpoint,
        baseline=baseline,
        observation=probe_obs,
        mode="single",
        inject_header=effective_inject_header,
        managed_auth_headers=managed_auth_headers,
        extracted_vars=batch_extracted_vars,
        profile_managed_headers=profile_managed_map or None,
    )
    if max_cases is not None or coverage_level == "fast":
        budget = (
            max_cases
            if max_cases is not None
            else min(8, max(4, len(active_strategies) * 2))
        )
        specs = enforce_single_endpoint_case_budget(specs, active_strategies, budget)

    giant_warnings: list[dict[str, Any]] = []
    if is_giant:
        compacted_prompt_len = sum(len(m.get("content", "")) for m in messages)
        budget_desc = (
            f"，隐式 LLM 用例上限={implicit_budget}" if implicit_budget is not None else ""
        )
        giant_warnings.append(
            {
                "rule": "G1_giant_schema_compaction",
                "case_code": "",
                "case_name": f"{endpoint.method.upper()} {endpoint.path}",
                "message": (
                    f"检测到巨型 Schema（原始约 {raw_schema_weight} 字符），"
                    f"已启用激进压缩与重复子树折叠（提示词 {compacted_prompt_len} 字符）"
                    f"{budget_desc}"
                ),
                "auto_fixed": True,
            }
        )

    if merged_domain.truncated:
        giant_warnings.append(
            {
                "rule": "D1_domain_context_truncated",
                "case_code": "",
                "case_name": f"{endpoint.method.upper()} {endpoint.path}",
                "message": (
                    "持久化领域业务上下文超出本环节 Prompt 预算"
                    f"（{merged_domain.budget_chars} 字符），"
                    "已按「状态机/业务规则 > 角色/错误码 > 代码摘要」优先级裁剪"
                ),
                "auto_fixed": True,
            }
        )

    quality_warnings: list[dict[str, Any]] = [
        *[w.to_dict() for w in pre_warnings],
        *err_warnings,
        *success_warnings,
        *[w.to_dict() for w in hygiene_warnings],
        *giant_warnings,
    ]

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "hygiene_and_saving",
        f"正在保存 {len(specs)} 条用例并计算覆盖率...",
    )

    saved_cases: list[TestCase] = []
    if save:
        # 延迟导入避免 ai_generator <-> ai_jobs 顶层循环导入
        from api_pilot.services.ai_jobs.locks import (
            ProjectPersistLockError,
            acquire_pg_project_persist_advisory_lock,
            assert_persist_lock_held,
        )

        pending_disk_writes: list[tuple[Path, str, Path | None]] = []
        mirror_enabled = active_settings.yaml_mirror_enabled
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
                    lock_cls = _DistributedProjectPersistLock
                    if lock_cls is None:
                        from api_pilot.services.ai_jobs.locks import (
                            _DistributedProjectPersistLock as default_lock_cls,
                        )

                        lock_cls = default_lock_cls
                    active_lock = lock_cls(
                        endpoint.project_id,
                        settings=active_settings,
                    )
                    await stack.enter_async_context(active_lock)

                assert_persist_lock_held(active_lock)
                acquire_pg_project_persist_advisory_lock(db, endpoint.project_id)
                for matrix in pending_matrices:
                    _summary, matrix_write = prepare_project_data_file_write(
                        endpoint.project_id,
                        matrix.filename,
                        matrix.rows,
                        db=db,
                        cases_dir=cases_dir,
                        write_yaml_mirror=mirror_enabled,
                        commit=False,
                    )
                    if matrix_write is not None:
                        pending_disk_writes.append(matrix_write)
                    data_files_created.append(matrix.data_file)
                saved_cases, case_writes = _persist_generated_cases(
                    db,
                    endpoint.project_id,
                    [endpoint.id] * len(specs),
                    specs,
                    cases_dir=cases_dir,
                    write_yaml_mirror=mirror_enabled,
                    commit=False,
                )
                pending_disk_writes.extend(case_writes)
                # 唯一一次提交前复检分布式锁，失锁则整事务回滚（0 用例 / 0 数据文件 / 0 YAML）
                assert_persist_lock_held(active_lock)
                db.commit()
                for tc in saved_cases:
                    db.refresh(tc)
                # YAML 镜像写盘仍收在分布式锁内，避免失锁后旧锁持有者覆盖磁盘快照
                if pending_disk_writes:
                    assert_persist_lock_held(active_lock)
                    await asyncio.to_thread(write_yaml_mirrors_sync, pending_disk_writes)
        except ProjectPersistLockError:
            db.rollback()
            raise
        coverage_rep = evaluate_endpoint_coverage(
            db,
            endpoint,
            cases_dir=cases_dir,
            sibling_methods=sibling_methods,
            business_rules=clean_rules,
            role_matrix=clean_roles,
        )
    else:
        preview_cases = [
            TestCase(
                id=idx,
                project_id=endpoint.project_id,
                endpoint_id=endpoint.id,
                case_code=s.case_code,
                module=s.module,
                name=s.name,
                case_type=s.case_type,
                priority=s.priority or "P1",
                phase=s.phase,
                preconditions=s.preconditions,
                steps=s.steps,
                test_data=s.test_data,
                expected_result=s.expected_result,
                parameters=s.parameters,
                data_file=s.data_file,
                load_profile=s.load_profile.model_dump() if s.load_profile else None,
                coverage_points=list(s.coverage_points),
                auth_profile=s.auth_profile,
                data_checks=[r.model_dump() for r in s.data_checks],
                request_data=dump_request_spec(s.request),
                extract_rules=[r.model_dump() for r in s.extract],
                assertions=[r.model_dump() for r in s.assertions],
            )
            for idx, s in enumerate(specs, start=1)
        ]
        coverage_rep = evaluate_endpoint_coverage(
            db,
            endpoint,
            cases=preview_cases,
            cases_dir=cases_dir,
            sibling_methods=sibling_methods,
            business_rules=clean_rules,
            role_matrix=clean_roles,
        )

    return AIGenerationResult(
        endpoint_id=endpoint.id,
        project_id=endpoint.project_id,
        saved=save,
        retries=retries_used,
        llm_mode=last_completion.mode,
        llm_provider=last_completion.config.provider,
        llm_model=last_completion.config.model,
        specs=specs,
        saved_cases=saved_cases,
        data_files_created=data_files_created,
        coverage_summary={
            "total_points": coverage_rep.total_points,
            "covered_points": coverage_rep.covered_points,
            "coverage_rate": coverage_rep.coverage_rate,
            "design_coverage_rate": coverage_rep.design_coverage_rate,
            "verified_pass_rate": coverage_rep.verified_pass_rate,
            "categories": [c.model_dump() for c in coverage_rep.categories],
        },
        dropped_cases=dropped_cases,
        quality_warnings=quality_warnings,
        probe_observations=probe_observations_summary,
    )
