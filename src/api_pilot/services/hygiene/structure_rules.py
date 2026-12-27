"""用例结构、依赖编排、负载档位与高危写操作风险领域卫生规则：H7 / H8 / H17。"""

from __future__ import annotations

import json
from collections.abc import Collection

from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    AssertionRule,
    LoadProfile,
    TestCaseSpec,
    dump_request_spec,
)
from api_pilot.services.ai_gen.models import _TEMPLATE_VAR_RE
from api_pilot.services.case_risk import assess_case_risk
from api_pilot.services.coverage_planner import default_load_profile_for_method
from api_pilot.services.hygiene.helpers import (
    _LOAD_ASSERTION_TYPES,
    _REPEAT_ASSERTION_TYPES,
    HygieneMode,
    HygieneWarning,
    _validate_or_rollback,
)
from api_pilot.specs.schema_utils import extract_primary_2xx_status


def _apply_h7_demote_single_setup(
    specs: list[TestCaseSpec],
    *,
    mode: HygieneMode,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """H7：单接口生成禁止全局 phase='setup'，降级为 main 并建立局部 depends_on 与顺序调整。"""
    if mode != "single" or not specs:
        return specs, []

    warnings: list[HygieneWarning] = []
    updated = list(specs)
    demoted_indices: set[int] = set()
    producer_vars: dict[str, str] = {}

    for idx, spec in enumerate(updated):
        if spec.phase != "setup":
            continue
        if spec.parameters or spec.data_file:
            continue
        demoted_indices.add(idx)
        code = (spec.case_code or "").strip()
        extract_vars = [
            (ext.var_name or "").strip()
            for ext in spec.extract
            if (ext.var_name or "").strip()
        ]
        candidate = spec.model_copy(update={"phase": "main"})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H7_single_setup_demoted", warnings=warnings
        )
        if not ok:
            demoted_indices.discard(idx)
            continue
        updated[idx] = checked
        if extract_vars and not code:
            warnings.append(
                HygieneWarning(
                    rule="H7_single_setup_demoted",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "已将单接口 phase='setup' 降级为 'main'，"
                        "但该用例缺少 case_code，无法自动为消费者建立 depends_on"
                    ),
                    auto_fixed=False,
                )
            )
        else:
            for vname in extract_vars:
                producer_vars.setdefault(vname, code)
            warnings.append(
                HygieneWarning(
                    rule="H7_single_setup_demoted",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message="已将单接口 phase='setup' 降级为 'main'，避免整套 Fail-Fast 误伤",
                    auto_fixed=True,
                )
            )

    if not demoted_indices or not producer_vars:
        return updated, warnings

    consumers_by_producer: dict[str, list[int]] = {}
    for idx, spec in enumerate(updated):
        if spec.parameters or spec.data_file:
            continue
        own_code = (spec.case_code or "").strip()
        blob = json.dumps(
            {
                "request": dump_request_spec(spec.request),
                "assertions": [a.model_dump() for a in spec.assertions],
            },
            ensure_ascii=False,
        )
        referenced = set(_TEMPLATE_VAR_RE.findall(blob))
        added_deps: list[str] = []
        for var_name in sorted(referenced):
            prod_code = producer_vars.get(var_name)
            if not prod_code or prod_code == own_code:
                continue
            if prod_code not in spec.depends_on and prod_code not in added_deps:
                added_deps.append(prod_code)
            consumers_by_producer.setdefault(prod_code, []).append(idx)
        if added_deps:
            candidate = spec.model_copy(
                update={"depends_on": [*spec.depends_on, *added_deps]}
            )
            checked, ok = _validate_or_rollback(
                spec, candidate, rule="H7_single_setup_demoted", warnings=warnings
            )
            if ok:
                updated[idx] = checked

    # 稳定重排：若被降级生产者位于其首个消费者之后，则前移到该消费者之前
    code_to_pos = {
        (s.case_code or "").strip(): i
        for i, s in enumerate(updated)
        if (s.case_code or "").strip()
    }
    ordered = list(updated)
    for prod_code in list(dict.fromkeys(producer_vars.values())):
        if prod_code not in code_to_pos:
            continue
        prod_spec = updated[code_to_pos[prod_code]]
        consumer_specs = [
            updated[ci] for ci in consumers_by_producer.get(prod_code, []) if ci < len(updated)
        ]
        if not consumer_specs:
            continue
        try:
            prod_pos = ordered.index(prod_spec)
            min_cons_pos = min(ordered.index(cs) for cs in consumer_specs if cs is not prod_spec)
        except ValueError:
            continue
        if prod_pos > min_cons_pos:
            item = ordered.pop(prod_pos)
            ordered.insert(min_cons_pos, item)

    return ordered, warnings


def _apply_h8_load_assertion_guard(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    preferred_load_profile: LoadProfile | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H8：负载性能断言缺少 load_profile 时自动补齐默认档位，冲突或非压测用例则剥离。"""
    if spec.request.websocket is not None:
        return spec, []
    if spec.parameters or spec.data_file:
        return spec, []
    if spec.load_profile is not None:
        return spec, []
    has_load_assert = any(r.type in _LOAD_ASSERTION_TYPES for r in spec.assertions)
    if not has_load_assert:
        return spec, []

    warnings: list[HygieneWarning] = []
    has_repeat_assert = any(r.type in _REPEAT_ASSERTION_TYPES for r in spec.assertions)
    can_attach_lp = (
        spec.case_type in {"performance", "idempotency"}
        and spec.request.stream_mode is None
        and spec.request.repeat == 1
        and spec.request.retry is None
        and spec.request.poll_until is None
        and spec.for_each is None
        and not (spec.case_type == "idempotency" and has_repeat_assert)
    )
    if can_attach_lp:
        lp = (
            preferred_load_profile.model_copy()
            if preferred_load_profile is not None
            else default_load_profile_for_method(spec.request.method)
        )
        candidate = spec.model_copy(update={"load_profile": lp})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H8_load_assertion_guard", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H8_load_assertion_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "检测到性能指标断言缺少 load_profile，已自动补齐 "
                        f"concurrency={lp.concurrency}, total_requests={lp.total_requests}"
                    ),
                    auto_fixed=True,
                )
            )
            return checked, warnings

    kept = [r for r in spec.assertions if r.type not in _LOAD_ASSERTION_TYPES]
    if not kept:
        primary_2xx = (
            extract_primary_2xx_status(endpoint.method, endpoint.response_schema or {})
            if endpoint is not None
            else 200
        )
        kept = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
    candidate = spec.model_copy(update={"assertions": kept})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H8_load_assertion_guard", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H8_load_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message="用例不满足并发压测条件，已剥离需要 load_profile 的性能指标断言",
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h17_high_risk_mutation(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    mode: HygieneMode,
    extracted_vars: Collection[str] | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H17：高危破坏性写操作告警（SSOT 委托 case_risk.py，不自动改写用例）。"""
    risk_info = assess_case_risk(
        spec,
        endpoint_path=endpoint.path if endpoint is not None else None,
        upstream_extracted_vars=(
            extracted_vars if (mode == "flow" or spec.depends_on) else None
        ),
    )
    if risk_info.risk_level != "high":
        return spec, []
    return (
        spec,
        [
            HygieneWarning(
                rule="H17_high_risk_mutation",
                case_code=spec.case_code,
                case_name=spec.name,
                message="；".join(risk_info.risk_reasons),
                auto_fixed=False,
            )
        ],
    )
