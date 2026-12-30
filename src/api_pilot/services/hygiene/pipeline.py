"""声明式用例卫生规则管线（H1 ~ H20）。

显式声明每条规则的 `id`、`stage: pre|post`、`order`、`scope: batch|case` 与适用条件，
保证前置与后置卫生规则按确定顺序串联执行并维持与历史实现 100% 等价的行为。
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import LoadProfile, TestCaseSpec
from api_pilot.services.ai_gen.auth_posture import AuthPosture
from api_pilot.services.coverage_planner import build_baseline_request
from api_pilot.services.hygiene.assertion_rules import (
    _apply_h3_schema_assertion,
    _apply_h4_negative_assertions,
    _apply_h10_eq_candidate_list,
    _apply_h11_repeat_assertion_guard,
    _apply_h13_no_body_status_guard,
    _apply_h14_exists_expected_normalize,
    _apply_h15_leak_pattern_schema_conflict,
    _apply_h18_body_text_assertion_hygiene,
    _apply_h20_graphql_errors_guard,
)
from api_pilot.services.hygiene.auth_rules import (
    _apply_h5_unauth_header_guard,
    _apply_h9_public_endpoint_auth,
    _apply_h12_env_managed_auth_header,
    _apply_h19_auth_profile_hygiene,
)
from api_pilot.services.hygiene.helpers import (
    HygieneContext,
    HygieneMode,
    HygieneScope,
    HygieneStage,
    HygieneWarning,
    _collect_2xx_path_types,
)
from api_pilot.services.hygiene.payload_rules import (
    _apply_h1_unique_randomization,
    _apply_h2_single_variable,
    _apply_h6_header_syntax_hygiene,
    _apply_h16_template_func_prefix_repair,
)
from api_pilot.services.hygiene.structure_rules import (
    _apply_h7_demote_single_setup,
    _apply_h8_load_assertion_guard,
    _apply_h17_high_risk_mutation,
)
from api_pilot.services.response_probe import ProbeObservation
from api_pilot.specs.schema_walker import walk_request_schema

BatchRuleFn = Callable[
    [list[TestCaseSpec], HygieneContext],
    tuple[list[TestCaseSpec], list[HygieneWarning]],
]
CaseRuleFn = Callable[
    [TestCaseSpec, HygieneContext],
    tuple[TestCaseSpec, list[HygieneWarning]],
]


@dataclass(frozen=True, slots=True)
class HygieneRule:
    """声明式卫生规则元数据与执行适配器。"""

    id: str
    name: str
    stage: HygieneStage
    order: int
    scope: HygieneScope = "case"
    requires_endpoint: bool = False
    modes: frozenset[HygieneMode] = frozenset({"single", "flow"})
    description: str = ""
    apply_batch: BatchRuleFn | None = None
    apply_case: CaseRuleFn | None = None


def _h7_batch(
    specs: list[TestCaseSpec],
    ctx: HygieneContext,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    return _apply_h7_demote_single_setup(specs, mode=ctx.mode)


def _h19_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h19_auth_profile_hygiene(
        spec,
        valid_auth_profiles=ctx.valid_auth_profiles,
        has_default_auth=ctx.has_default_auth,
        recommended_auth_profile=ctx.recommended_auth_profile,
    )


def _h9_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h9_public_endpoint_auth(
        spec,
        ctx.endpoint,
        auth_posture=ctx.auth_posture,
        inject_header=ctx.inject_header,
        managed_auth_headers=ctx.managed_auth_headers,
        profile_managed_headers=ctx.profile_managed_headers,
    )


def _h10_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h10_eq_candidate_list(spec, ctx.path_types)


def _h8_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h8_load_assertion_guard(
        spec,
        ctx.endpoint,
        preferred_load_profile=ctx.load_profile,
    )


def _h11_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h11_repeat_assertion_guard(spec, ctx.endpoint)


def _h13_case(
    spec: TestCaseSpec,
    _ctx: HygieneContext,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h13_no_body_status_guard(spec)


def _h14_case(
    spec: TestCaseSpec,
    _ctx: HygieneContext,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h14_exists_expected_normalize(spec)


def _h18_case(
    spec: TestCaseSpec,
    _ctx: HygieneContext,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h18_body_text_assertion_hygiene(spec)


def _h16_case(
    spec: TestCaseSpec,
    _ctx: HygieneContext,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h16_template_func_prefix_repair(spec)


def _h2_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h2_single_variable(spec, ctx.body_schema, ctx.baseline)


def _h1_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    assert ctx.endpoint is not None
    return _apply_h1_unique_randomization(spec, ctx.endpoint, ctx.body_props, mode=ctx.mode)


def _h3_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h3_schema_assertion(spec, ctx.observation)


def _h4_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    assert ctx.endpoint is not None
    return _apply_h4_negative_assertions(spec, ctx.endpoint)


def _h15_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h15_leak_pattern_schema_conflict(spec, ctx.endpoint, ctx.observation)


def _h6_case(
    spec: TestCaseSpec,
    _ctx: HygieneContext,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h6_header_syntax_hygiene(spec)


def _h12_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h12_env_managed_auth_header(
        spec,
        managed_auth_headers=ctx.managed_auth_headers,
        extracted_vars=ctx.extracted_vars,
        profile_managed_headers=ctx.profile_managed_headers,
    )


def _h5_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h5_unauth_header_guard(
        spec,
        inject_header=ctx.inject_header,
        managed_auth_headers=ctx.managed_auth_headers,
        profile_managed_headers=ctx.profile_managed_headers,
    )


def _h17_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h17_high_risk_mutation(
        spec,
        ctx.endpoint,
        mode=ctx.mode,
        extracted_vars=ctx.extracted_vars,
    )


def _h20_case(spec: TestCaseSpec, ctx: HygieneContext) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    return _apply_h20_graphql_errors_guard(spec, ctx.endpoint)


# 全部 20 条卫生规则的单一声明式事实源：
# - pre 阶段顺序：H7 -> H19 -> H9 -> H10 -> H8 -> H11 -> H13 -> H14 -> H18 -> H16
# - post 阶段顺序：H2 -> H1 -> H3 -> H4 -> H15 -> H6 -> H12 -> H5 -> H17 -> H20
HYGIENE_RULES: tuple[HygieneRule, ...] = (
    # ---------------- pre stage（接地清洗前） ----------------
    HygieneRule(
        id="H7",
        name="H7_single_setup_demoted",
        stage="pre",
        order=10,
        scope="batch",
        modes=frozenset({"single"}),
        description="禁止单接口产出全局 phase='setup'，降级为 main 并建立局部 depends_on 与重排",
        apply_batch=_h7_batch,
    ),
    HygieneRule(
        id="H19",
        name="H19_invalid_auth_profile",
        stage="pre",
        order=20,
        description="对照环境已声明 auth_profiles 归一化或安全回退非法槽位",
        apply_case=_h19_case,
    ),
    HygieneRule(
        id="H9",
        name="H9_public_endpoint_auth",
        stage="pre",
        order=30,
        description="公开接口上误断言 401/403 的用例改写为匿名或健壮性校验",
        apply_case=_h9_case,
    ),
    HygieneRule(
        id="H10",
        name="H10_eq_candidate_list",
        stage="pre",
        order=40,
        description="标量字段上误用 jsonpath_eq 传入候选列表时改写为 jsonpath_in",
        apply_case=_h10_case,
    ),
    HygieneRule(
        id="H8",
        name="H8_load_assertion_guard",
        stage="pre",
        order=50,
        description="缺失 load_profile 时补齐默认压测档位，冲突或非压测用例剥离负载断言",
        apply_case=_h8_case,
    ),
    HygieneRule(
        id="H11",
        name="H11_repeat_assertion_guard",
        stage="pre",
        order=60,
        description="对齐 repeat_* 断言与 request.repeat，展开误写标量/候选集或剥离互斥冲突",
        apply_case=_h11_case,
    ),
    HygieneRule(
        id="H13",
        name="H13_no_body_status_guard",
        stage="pre",
        order=70,
        description="HEAD 或期望含 204/205/304 时剥离无意义 JSON/Schema 响应体断言",
        apply_case=_h13_case,
    ),
    HygieneRule(
        id="H14",
        name="H14_exists_expected_normalize",
        stage="pre",
        order=80,
        description="将 jsonpath_exists/header_exists 的非布尔 expected 规范为显式 bool",
        apply_case=_h14_case,
    ),
    HygieneRule(
        id="H18",
        name="H18_body_text_assertion_hygiene",
        stage="pre",
        order=90,
        description="修复 body_not_contains/body_contains 错位 target 并清洗空断言",
        apply_case=_h18_case,
    ),
    HygieneRule(
        id="H16",
        name="H16_template_func_prefix_repair",
        stage="pre",
        order=100,
        description="补齐白名单动态函数调用形态缺失的 '$' 前缀并对未知函数告警",
        apply_case=_h16_case,
    ),
    # ---------------- post stage（接地清洗后） ----------------
    HygieneRule(
        id="H2",
        name="H2_multi_variable",
        stage="post",
        order=10,
        requires_endpoint=True,
        description="反向/边界单变量约束检查与耦合背景字段基线恢复（先于 H1 执行）",
        apply_case=_h2_case,
    ),
    HygieneRule(
        id="H1",
        name="H1_unique_literal",
        stage="post",
        order=20,
        requires_endpoint=True,
        modes=frozenset({"single"}),
        description="创建类接口唯一字面量字段替换为安全随机动态模板",
        apply_case=_h1_case,
    ),
    HygieneRule(
        id="H3",
        name="H3_schema_assertion",
        stage="post",
        order=30,
        description="实测确认符合契约且期望有体纯 2xx 时补充 json_schema 断言",
        apply_case=_h3_case,
    ),
    HygieneRule(
        id="H4",
        name="H4_weak_negative_assertion",
        stage="post",
        order=40,
        requires_endpoint=True,
        description="反向用例弱断言告警并补齐堆栈防泄露断言（先于 H15 执行）",
        apply_case=_h4_case,
    ),
    HygieneRule(
        id="H15",
        name="H15_leak_pattern_schema_conflict",
        stage="post",
        order=50,
        description="预期允许 2xx 时豁免与合法响应属性名子串冲突的 body_not_contains",
        apply_case=_h15_case,
    ),
    HygieneRule(
        id="H6",
        name="H6_header_syntax",
        stage="post",
        order=60,
        description="清洗请求头非法头名、空白、控制字符与非 ASCII 字符（先于 H12/H5 执行）",
        apply_case=_h6_case,
    ),
    HygieneRule(
        id="H12",
        name="H12_env_managed_auth_header",
        stage="post",
        order=70,
        description="移除环境已接管的冗余默认鉴权占位符头并固化拼接篡改头",
        apply_case=_h12_case,
    ),
    HygieneRule(
        id="H5",
        name="H5_unauth_header_guard",
        stage="post",
        order=80,
        description="为未携带凭据安全用例显式置空注入头，阻止环境自动鉴权覆盖",
        apply_case=_h5_case,
    ),
    HygieneRule(
        id="H17",
        name="H17_high_risk_mutation",
        stage="post",
        order=90,
        description="委托 case_risk.py 检测高危破坏性写操作并留痕告警",
        apply_case=_h17_case,
    ),
    HygieneRule(
        id="H20",
        name="H20_graphql_errors_guard",
        stage="post",
        order=95,
        description=(
            "GraphQL 正向用例补齐 $.errors 不存在校验，负向/安全 200 用例提示校验错误体"
        ),
        apply_case=_h20_case,
    ),
)


def get_stage_rules(stage: HygieneStage) -> tuple[HygieneRule, ...]:
    """按声明的 order 升序返回指定阶段的全部卫生规则。"""
    return tuple(
        sorted((rule for rule in HYGIENE_RULES if rule.stage == stage), key=lambda r: r.order)
    )


def run_hygiene_stage(
    stage: HygieneStage,
    specs: list[TestCaseSpec],
    ctx: HygieneContext,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """按声明顺序执行指定阶段的卫生规则管线（兼容 batch 段与逐条 case 段交错收集告警）。"""
    if not specs:
        return specs, []

    active_rules = [
        rule
        for rule in get_stage_rules(stage)
        if ctx.mode in rule.modes and (not rule.requires_endpoint or ctx.endpoint is not None)
    ]
    current_specs = list(specs)
    all_warnings: list[HygieneWarning] = []

    idx = 0
    total = len(active_rules)
    while idx < total:
        rule = active_rules[idx]
        if rule.scope == "batch":
            if rule.apply_batch is not None:
                current_specs, batch_warnings = rule.apply_batch(current_specs, ctx)
                all_warnings.extend(batch_warnings)
            idx += 1
            continue

        # 合并连续的 per-case 规则段，按外层用例顺序依次应用，保持告警顺序 100% 等价
        case_segment: list[HygieneRule] = []
        while idx < total and active_rules[idx].scope == "case":
            case_segment.append(active_rules[idx])
            idx += 1

        next_specs: list[TestCaseSpec] = []
        for spec in current_specs:
            current = spec
            for case_rule in case_segment:
                if case_rule.apply_case is not None:
                    current, rule_warnings = case_rule.apply_case(current, ctx)
                    all_warnings.extend(rule_warnings)
            next_specs.append(current)
        current_specs = next_specs

    return current_specs, all_warnings


def apply_pre_grounding_hygiene(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    mode: HygieneMode = "single",
    auth_posture: AuthPosture = "unknown",
    observation: ProbeObservation | None = None,
    load_profile: LoadProfile | None = None,
    inject_header: str = "Authorization",
    valid_auth_profiles: Collection[str] | None = None,
    has_default_auth: bool = False,
    recommended_auth_profile: str | None = None,
    managed_auth_headers: Collection[str] | None = None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """接地清洗前顺序执行前置卫生规则。

    顺序：H7 -> H19 -> H9 -> H10 -> H8 -> H11 -> H13 -> H14 -> H18 -> H16。
    """
    if not specs:
        return specs, []
    ctx = HygieneContext(
        endpoint=endpoint,
        mode=mode,
        auth_posture=auth_posture,
        observation=observation,
        load_profile=load_profile,
        inject_header=inject_header,
        valid_auth_profiles=valid_auth_profiles,
        has_default_auth=has_default_auth,
        recommended_auth_profile=recommended_auth_profile,
        managed_auth_headers=managed_auth_headers,
        profile_managed_headers=profile_managed_headers,
        path_types=_collect_2xx_path_types(endpoint, observation),
    )
    return run_hygiene_stage("pre", specs, ctx)


def apply_case_hygiene(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    baseline: dict[str, Any] | None = None,
    observation: ProbeObservation | None = None,
    mode: HygieneMode = "single",
    inject_header: str = "Authorization",
    managed_auth_headers: Collection[str] | None = None,
    extracted_vars: Collection[str] | None = None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[list[TestCaseSpec], list[HygieneWarning]]:
    """对生成用例顺序执行后置卫生规则；endpoint 缺失时仍执行 H3/H15/H6/H12/H5/H17。

    顺序：H2 -> H1 -> H3 -> H4 -> H15 -> H6 -> H12 -> H5 -> H17。
    """
    if not specs:
        return specs, []

    if endpoint is not None:
        walk = walk_request_schema(endpoint.request_schema or {})
        resolved_baseline = (
            baseline if baseline is not None else build_baseline_request(endpoint, walk=walk)
        )
        body_schema = walk.body_schema if isinstance(walk.body_schema, dict) else None
        raw_props = body_schema.get("properties") if isinstance(body_schema, dict) else None
        body_props: dict[str, dict[str, Any]] = (
            {str(k): v for k, v in raw_props.items() if isinstance(v, dict)}
            if isinstance(raw_props, dict)
            else {}
        )
    else:
        resolved_baseline = baseline or {}
        body_schema = None
        body_props = {}

    ctx = HygieneContext(
        endpoint=endpoint,
        mode=mode,
        observation=observation,
        inject_header=inject_header,
        baseline=resolved_baseline,
        body_schema=body_schema,
        body_props=body_props,
        managed_auth_headers=managed_auth_headers,
        extracted_vars=extracted_vars,
        profile_managed_headers=profile_managed_headers,
    )
    return run_hygiene_stage("post", specs, ctx)
