"""模板渲染、多来源变量提取与 32 类断言引擎统一出口 Facade。"""

from __future__ import annotations

from api_pilot.engine.extraction.assertions import (
    _normalize_openapi_schema_for_jsonschema as _normalize_openapi_schema_for_jsonschema,
    _resolve_json_schema_for_assertion as _resolve_json_schema_for_assertion,
    evaluate_assertions as evaluate_assertions,
)
from api_pilot.engine.extraction.extractors import (
    extract_variables as extract_variables,
)
from api_pilot.engine.extraction.templates import (
    _EXACT_PLACEHOLDER_RE as _EXACT_PLACEHOLDER_RE,
    _INLINE_PLACEHOLDER_RE as _INLINE_PLACEHOLDER_RE,
    _MAX_REGEX_EXPRESSION_LEN as _MAX_REGEX_EXPRESSION_LEN,
    _MAX_REGEX_INPUT_CHARS as _MAX_REGEX_INPUT_CHARS,
    _MAX_RENDERED_STRING_CHARS as _MAX_RENDERED_STRING_CHARS,
    _PATH_PARAM_RE as _PATH_PARAM_RE,
    OMIT_SENTINEL as OMIT_SENTINEL,
    _is_unsafe_regex_pattern as _is_unsafe_regex_pattern,
    find_unresolved_placeholders as find_unresolved_placeholders,
    render_request_spec as render_request_spec,
    render_template as render_template,
)
