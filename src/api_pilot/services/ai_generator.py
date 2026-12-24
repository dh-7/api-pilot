"""AI 测试用例生成服务统一出口 Facade。"""

from __future__ import annotations

from api_pilot.services.ai_gen.auth_posture import (
    AuthPosture as AuthPosture,
    classify_auth_posture as classify_auth_posture,
    project_declares_security as project_declares_security,
)
from api_pilot.services.ai_gen.flow import (
    generate_flow_for_endpoints as generate_flow_for_endpoints,
)
from api_pilot.services.ai_gen.models import (
    AIFlowGenerationResult as AIFlowGenerationResult,
    AIGenerationError as AIGenerationError,
    AIGenerationResult as AIGenerationResult,
    CancelCheck as CancelCheck,
    FailedCaseItem as FailedCaseItem,
    ProgressCallback as ProgressCallback,
    _notify_progress as _notify_progress,
    _raise_if_cancelled as _raise_if_cancelled,
)
from api_pilot.services.ai_gen.prompts import (
    _SYSTEM_PROMPT as _SYSTEM_PROMPT,
    build_flow_generation_messages as build_flow_generation_messages,
    build_generation_messages as build_generation_messages,
    build_partial_repair_prompt as build_partial_repair_prompt,
    build_repair_prompt as build_repair_prompt,
    format_baseline_request_for_prompt as format_baseline_request_for_prompt,
    format_environment_context as format_environment_context,
    measure_schema_weight as measure_schema_weight,
)
from api_pilot.services.ai_gen.sanitizer import (
    _PRIORITY_RANK as _PRIORITY_RANK,
    _TEMPLATE_VAR_RE as _TEMPLATE_VAR_RE,
    _match_endpoint_for_spec as _match_endpoint_for_spec,
    _persist_generated_cases as _persist_generated_cases,
    _run_generation_with_repair as _run_generation_with_repair,
    enforce_flow_case_budget as enforce_flow_case_budget,
    enforce_single_endpoint_case_budget as enforce_single_endpoint_case_budget,
    parse_and_validate_cases as parse_and_validate_cases,
    parse_cases_partial as parse_cases_partial,
    sanitize_ungrounded_error_assertions as sanitize_ungrounded_error_assertions,
    sanitize_ungrounded_success_assertions as sanitize_ungrounded_success_assertions,
    strip_markdown_fences as strip_markdown_fences,
)
from api_pilot.services.ai_gen.single_endpoint import (
    generate_test_cases_for_endpoint as generate_test_cases_for_endpoint,
)
