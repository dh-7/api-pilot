"""AI 生成测试用例的前置与后置卫生校验门面（H1 ~ H20）。

具体规则实现与声明式管线已拆包至 ``api_pilot.services.hygiene``，
本模块作为薄 Facade 保留全部既有公开与测试导入符号，确保 100% 向后兼容。
"""

from __future__ import annotations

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
)
from api_pilot.services.hygiene.payload_rules import (
    _apply_h1_unique_randomization,
    _apply_h2_single_variable,
    _apply_h6_header_syntax_hygiene,
    _apply_h16_template_func_prefix_repair,
)
from api_pilot.services.hygiene.pipeline import (
    HYGIENE_RULES,
    HygieneRule,
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
    get_stage_rules,
    run_hygiene_stage,
)
from api_pilot.services.hygiene.structure_rules import (
    _apply_h7_demote_single_setup,
    _apply_h8_load_assertion_guard,
    _apply_h17_high_risk_mutation,
)

__all__ = [
    "HYGIENE_RULES",
    "HygieneContext",
    "HygieneMode",
    "HygieneRule",
    "HygieneScope",
    "HygieneStage",
    "HygieneWarning",
    "apply_case_hygiene",
    "apply_pre_grounding_hygiene",
    "get_stage_rules",
    "run_hygiene_stage",
    "_apply_h1_unique_randomization",
    "_apply_h2_single_variable",
    "_apply_h3_schema_assertion",
    "_apply_h4_negative_assertions",
    "_apply_h5_unauth_header_guard",
    "_apply_h6_header_syntax_hygiene",
    "_apply_h7_demote_single_setup",
    "_apply_h8_load_assertion_guard",
    "_apply_h9_public_endpoint_auth",
    "_apply_h10_eq_candidate_list",
    "_apply_h11_repeat_assertion_guard",
    "_apply_h12_env_managed_auth_header",
    "_apply_h13_no_body_status_guard",
    "_apply_h14_exists_expected_normalize",
    "_apply_h15_leak_pattern_schema_conflict",
    "_apply_h16_template_func_prefix_repair",
    "_apply_h17_high_risk_mutation",
    "_apply_h18_body_text_assertion_hygiene",
    "_apply_h19_auth_profile_hygiene",
    "_apply_h20_graphql_errors_guard",
]
