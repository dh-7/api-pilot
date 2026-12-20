"""单接口 AI 测试用例生成编排流程。"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.models import ApiEndpoint, Environment, TestCase
from api_pilot.schemas.test_case import (
    ALL_CASE_STRATEGIES,
    DEFAULT_CASE_STRATEGIES,
    CaseType,
    CoverageLevel,
    LoadProfile,
    dump_request_spec,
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
)
from api_pilot.services.ai_gen.sanitizer import (
    _persist_generated_cases,
    _run_generation_with_repair,
    enforce_single_endpoint_case_budget,
    sanitize_ungrounded_error_assertions,
    sanitize_ungrounded_success_assertions,
)
from api_pilot.services.case_hygiene import apply_case_hygiene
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
from api_pilot.services.response_probe import (
    ProbeObservation,
    format_probe_observation_for_prompt,
    probe_endpoints,
)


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
    persist_lock: asyncio.Lock | None = None,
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

    env_context_text, env_var_names = format_environment_context(target_env)
    env_inject_header = (
        str((target_env.auth_config or {}).get("inject_header") or "Authorization").strip()
        if target_env is not None and isinstance(target_env.auth_config, dict)
        else "Authorization"
    ) or "Authorization"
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
        )
        probe_obs = obs_map.get(endpoint.id)
        if probe_obs is not None:
            probe_observations_summary.append(probe_obs.to_summary_dict())

    clean_rules = [str(r).strip() for r in (business_rules or []) if str(r).strip()]
    clean_roles = [str(r).strip() for r in (role_matrix or []) if str(r).strip()]

    active_client = llm_client or LLMClient()
    baseline = build_baseline_request(endpoint)
    has_env_auto_auth = bool(
        target_env is not None
        and isinstance(target_env.auth_config, dict)
        and str(target_env.auth_config.get("type") or "").strip()
    )
    if has_env_auto_auth and isinstance(baseline.get("headers"), dict):
        inject_lower = env_inject_header.lower()
        baseline["headers"] = {
            hk: hv
            for hk, hv in baseline["headers"].items()
            if not (
                str(hk).strip().lower() == inject_lower
                and isinstance(hv, str)
                and ("{{auth_token}}" in hv or "{{api_key}}" in hv)
            )
        }
    planned_points = plan_endpoint_coverage(
        endpoint,
        sibling_methods=sibling_methods,
        business_rules=clean_rules,
        role_matrix=clean_roles,
    )
    if coverage_level == "fast":
        fast_points = select_fast_coverage_points(planned_points, active_strategies)
        coverage_plan_text: str | None = (
            format_coverage_plan_for_prompt(fast_points) if fast_points else None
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
            format_coverage_plan_for_prompt(filtered_points) if filtered_points else None
        )
    probe_prompt_text = format_probe_observation_for_prompt(probe_obs)
    messages = build_generation_messages(
        endpoint,
        active_strategies,
        available_vars=merged_available_vars or None,
        coverage_level=coverage_level,
        max_cases=max_cases,
        coverage_plan_text=coverage_plan_text,
        load_profile=load_profile,
        business_rules=clean_rules,
        role_matrix=clean_roles,
        baseline_request=baseline,
        env_context_text=env_context_text,
        probe_context_text=probe_prompt_text,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_cases",
        "endpoint": {
            "id": endpoint.id,
            "project_id": endpoint.project_id,
            "method": endpoint.method,
            "path": endpoint.path,
            "summary": endpoint.summary,
            "description": getattr(endpoint, "description", None),
            "tags": endpoint.tags or [],
            "request_schema": endpoint.request_schema or {},
            "response_schema": endpoint.response_schema or {},
        },
        "strategies": active_strategies,
        "available_vars": merged_available_vars,
        "coverage_level": coverage_level,
        "max_cases": max_cases,
        "load_profile": load_profile.model_dump() if load_profile else None,
        "business_rules": clean_rules,
        "role_matrix": clean_roles,
        "sibling_methods": sibling_methods,
    }

    specs, retries_used, last_completion, dropped_cases = await _run_generation_with_repair(
        db,
        llm_client=active_client,
        messages=messages,
        llm_config_id=llm_config_id,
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

    pending_matrices: list[Any] = []
    data_files_created: list[str] = []
    if coverage_level == "exhaustive" and use_ddt_matrix:
        matrices = synthesize_ddt_matrices(endpoint, strategies=active_strategies)
        for matrix in matrices:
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
        )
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

    specs = sanitize_ungrounded_error_assertions(specs, endpoint)
    specs, success_warnings = sanitize_ungrounded_success_assertions(specs, endpoint, probe_obs)
    specs, hygiene_warnings = apply_case_hygiene(
        specs,
        endpoint,
        baseline=baseline,
        observation=probe_obs,
        mode="single",
        inject_header=env_inject_header,
    )
    if max_cases is not None or coverage_level == "fast":
        budget = (
            max_cases
            if max_cases is not None
            else min(8, max(4, len(active_strategies) * 2))
        )
        specs = enforce_single_endpoint_case_budget(specs, active_strategies, budget)

    quality_warnings: list[dict[str, Any]] = [
        *success_warnings,
        *[w.to_dict() for w in hygiene_warnings],
    ]

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "hygiene_and_saving",
        f"正在保存 {len(specs)} 条用例并计算覆盖率...",
    )

    saved_cases: list[TestCase] = []
    if save:
        pending_disk_writes: list[tuple[Path, str, Path | None]] = []
        async with AsyncExitStack() as stack:
            if persist_lock is not None:
                await stack.enter_async_context(persist_lock)
            for matrix in pending_matrices:
                _summary, matrix_write = prepare_project_data_file_write(
                    endpoint.project_id,
                    matrix.filename,
                    matrix.rows,
                    db=db,
                    cases_dir=cases_dir,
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
            )
            pending_disk_writes.extend(case_writes)
        if pending_disk_writes:
            await asyncio.to_thread(write_yaml_mirrors_sync, pending_disk_writes)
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
