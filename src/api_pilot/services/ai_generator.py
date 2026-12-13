"""AI test case generation service with Pydantic validation and self-repair loop."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMCompletionResult
from api_pilot.models import ApiEndpoint, TestCase, TestSuite
from api_pilot.schemas.test_case import (
    ALL_CASE_STRATEGIES,
    DEFAULT_CASE_STRATEGIES,
    CaseType,
    CoverageLevel,
    FlowMode,
    LoadProfile,
    TestCaseSpec,
    dump_request_spec,
    validate_strict_eight_elements,
)
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    save_cases_yaml_batch,
    save_project_data_file,
)
from api_pilot.services.coverage_planner import (
    evaluate_endpoint_coverage,
    format_coverage_plan_for_prompt,
    plan_endpoint_coverage,
    recommend_flow_order,
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.services.portable_yaml import sync_project_suites_yaml

_CODE_FENCE_RE = re.compile(
    r"```(?:json|JSON)?\s*\n?(.*?)\n?```",
    re.DOTALL,
)

_SYSTEM_PROMPT = """You are a senior API QA engineer.
Generate structured HTTP API test cases strictly conforming to the TestCaseSpec JSON schema.
Never output Python code, shell commands, or explanations.

Return ONLY a valid JSON object of the form:
{
  "cases": [
    {
      "case_code": "TC_MODULE_001",
      "module": "所属中文模块名，如：认证鉴权、商品管理、订单管理",
      "name": "简洁清晰的中文用例标题，如：创建订单-正常下单",
      "case_type": "positive | boundary | negative | security | performance | idempotency",
      "priority": "P0 | P1 | P2 | P3",
      "coverage_points": ["positive:valid"],
      "preconditions": [
        "前置条件中文说明，例如：已登录并获取有效 {{auth_token}}"
      ],
      "steps": [
        "1. 构造合法请求参数",
        "2. 发送 HTTP 请求并校验响应状态码与返回字段"
      ],
      "test_data": {
        "headers": {},
        "query": {},
        "json_body": null
      },
      "expected_result": "清晰的中文预期结果描述，如：返回 HTTP 200 且 $.code 为 0",
      "request": {
        "method": "GET | POST | PUT | DELETE | PATCH | HEAD | OPTIONS",
        "path": "/endpoint/path",
        "headers": {},
        "query": {},
        "json_body": null
      },
      "extract": [
        { "var_name": "variable_name", "jsonpath": "$.data.id" }
      ],
      "assertions": [
        {
          "type": "status_code",
          "target": "",
          "expected": 200
        }
      ]
    }
  ]
}

Rules:
- Every case MUST include all 8 QA elements: case_code, module, name, priority, preconditions,
  steps, test_data, expected_result, plus case_type, request, extract, assertions.
- Language requirement: ALL human-readable descriptive fields — specifically "module", "name",
  "preconditions", "steps", and "expected_result" — MUST be written in concise, clear Simplified
  Chinese (简体中文). Keep protocol enum/key fields ("case_type", "priority", "request.method",
  "assertions[].type", "case_code", JSONPath expressions, and {{var_name}}) in their exact
  canonical ASCII format.
- Only use allowed case_type values:
  "positive", "boundary", "negative", "security", "performance", "idempotency".
- Only use allowed priority values: "P0", "P1", "P2", "P3".
- Allowed assertion types:
  "status_code", "jsonpath_eq", "jsonpath_contains", "jsonpath_exists", "response_time_lt",
  "json_schema", "header_eq", "header_exists", "header_contains", "body_not_contains",
  "jsonpath_gt", "jsonpath_gte", "jsonpath_lt", "jsonpath_lte",
  "p95_latency_lt", "p99_latency_lt", "error_rate_lt", "rps_gt", "success_count_lte",
  "repeat_statuses_eq", "repeat_consistent_jsonpath".
- For "status_code", "expected" may be a single integer (e.g., 200) OR a list of acceptable
  integers (e.g., [403, 404] for multi-tenant isolation, or [401, 422] when auth varies).
- Optional execution & coverage fields:
  * "coverage_points": list of checklist keys covered by this case (e.g., ["positive:valid"]).
  * "phase": "setup" | "main" | "teardown"; "depends_on": list of upstream case_code strings.
  * "load_profile": {"concurrency": 5, "total_requests": 20, "timeout_seconds": 15.0}
    (only for performance/race cases; cannot combine with repeat > 1, retry, or poll_until).
  * "request.cookies": explicit Cookie dict; "request.repeat" (1..50),
    "request.repeat_rerender" (bool), "request.delay_before_ms" (0..60000).
  * "request.retry": {"max_retries": 2, "backoff_ms": 200, "allow_non_idempotent": false};
    "request.poll_until": {"interval_ms": 500, "timeout_ms": 15000, "until_assertions": [...]}.
  * "extract" supports 5 sources via {"var_name": "...",
    "source": "json|header|cookie|regex|text", "expression": "...",
    "required": false, "default": null, "sensitive": false}.
- If Response Schema contains "error_responses" or "error_codes" (4xx/5xx), generate negative or
  security cases covering those documented error codes and response formats.
- Anti-hallucination rule for error bodies: When the OpenAPI Response Schema does NOT explicitly
  define an "error_responses" JSON object schema ("properties") for a 4xx/5xx status code, NEVER
  fabricate JSONPath assertions on guessed error body keys such as $.status, $.message, $.code, or
  $.detail; assert ONLY HTTP "status_code" and safety assertions like "body_not_contains".
- Request body options (use at most one of json_body, form_body, multipart_body, raw_body;
  optional timeout_ms): "json_body" (JSON), "form_body" (x-www-form-urlencoded dict),
  "multipart_body" (dict), "raw_body" (raw string for malformed JSON or text/plain probes),
  "timeout_ms" (integer ms, 100~300000).
- Negative/boundary payload hygiene:
  * Never place malformed raw JSON strings inside "json_body" (use "raw_body" instead when
    testing malformed JSON syntax); test schema violations with missing required fields, {},
    null, invalid types, invalid enums, or out-of-range boundaries instead.
  * Check "required" vs "default" in Request Schema before expecting 422 when omitting a field:
    optional or defaulted fields (e.g., OAuth2 password with default "") may return [401, 422]
    rather than strictly 422.
- Dynamic placeholders supported:
  "{{var_name}}", "{{$random_phone}}", "{{$random_email}}", "{{$random_str(length?)}}",
  "{{$random_int(min?, max?)}}", "{{$timestamp}}", "{{$uuid}}",
  "{{$hmac_sha256(key, msg)}}", "{{$base64_encode(...)}}".
- NEVER invent undefined {{...}} placeholders for dummy or invalid test values (e.g., use literal
  "invalid_token", NOT "{{invalid_token}}"). Only use {{var_name}} when var_name comes from an
  upstream extract rule, available_vars, or known environment/auth context (e.g., {{auth_token}}).
- For positive and security cases, populate schema properties that carry explicit "example" or
  "default" values (including non-readOnly "id" fields) so payloads satisfy server expectations,
  unless the case specifically tests omitting an optional field.
- Isolate concerns: in "security" cases keep path, query, and json_body completely valid; in
  payload "negative"/"boundary" cases keep auth headers valid.
- If Request Schema contains "security" (e.g., HTTP Bearer or apiKey header), include the required
  authentication header (such as {"Authorization": "Bearer {{auth_token}}"}) in positive, boundary,
  and non-auth negative cases. Note that OpenAPI "security" list items [{A}, {B}] are OR
  alternatives: to test missing/invalid auth in a security case, omit or tamper ALL auth headers.
- Output pure JSON with no trailing prose."""


class AIGenerationError(LLMClientError):
    """Raised when AI test case generation fails after exhausting self-repair retries."""


@dataclass(slots=True)
class AIGenerationResult:
    """Result returned by AI test case generation and optional persistence."""

    endpoint_id: int
    project_id: int
    saved: bool
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    specs: list[TestCaseSpec]
    saved_cases: list[TestCase]
    data_files_created: list[str] = field(default_factory=list)
    coverage_summary: dict[str, Any] | None = None


@dataclass(slots=True)
class AIFlowGenerationResult:
    """Result returned by chained multi-endpoint AI flow generation."""

    project_id: int
    saved: bool
    suite_id: int | None
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    specs: list[TestCaseSpec]
    saved_cases: list[TestCase]
    ordered_endpoint_ids: list[int] = field(default_factory=list)


def strip_markdown_fences(raw_text: str) -> str:
    """Strip surrounding Markdown code fences (e.g. ```json ... ```) if present."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.search(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def parse_and_validate_cases(
    raw_text: str,
    *,
    require_eight_elements: bool = False,
) -> list[TestCaseSpec]:
    """Extract JSON from LLM output and strictly validate against TestCaseSpec."""
    cleaned = strip_markdown_fences(raw_text)
    if not cleaned:
        raise ValueError("LLM returned empty response text")

    try:
        parsed: Any = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"JSON decode error at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if isinstance(parsed, dict):
        if "cases" not in parsed:
            raise ValueError("JSON object must contain a 'cases' key, e.g. {\"cases\": [...]}")
        raw_cases = parsed["cases"]
        if not isinstance(raw_cases, list):
            raise ValueError("'cases' field must be a JSON array")
    elif isinstance(parsed, list):
        raw_cases = parsed
    else:
        raise ValueError(
            'Expected JSON object {"cases": [...]} or JSON array [...], '
            f"got {type(parsed).__name__}"
        )

    if not raw_cases:
        raise ValueError("Generated 'cases' list must not be empty")

    validated: list[TestCaseSpec] = []
    errors: list[str] = []
    for idx, item in enumerate(raw_cases):
        if not isinstance(item, dict):
            errors.append(f"cases[{idx}]: expected JSON object, got {type(item).__name__}")
            continue
        item_errors: list[str] = []
        if require_eight_elements:
            missing = validate_strict_eight_elements(item)
            if missing:
                item_errors.append("missing 8-element fields: " + ", ".join(missing))
        try:
            spec = TestCaseSpec.model_validate(item)
        except ValidationError as exc:
            detail_parts = [
                f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            ]
            item_errors.extend(detail_parts)
        else:
            if not item_errors:
                validated.append(spec)
                continue
        if item_errors:
            errors.append(f"cases[{idx}]: " + "; ".join(item_errors))

    if errors:
        raise ValueError("TestCaseSpec validation failed: " + " | ".join(errors))

    return validated


def build_generation_messages(
    endpoint: ApiEndpoint,
    strategies: Sequence[CaseType],
    *,
    available_vars: Sequence[str] | None = None,
    coverage_level: CoverageLevel = "standard",
    coverage_plan_text: str | None = None,
    load_profile: LoadProfile | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
) -> list[dict[str, str]]:
    """Build initial system + user chat messages containing endpoint contract and strategies."""
    strategies_text = ", ".join(strategies)
    request_schema_json = json.dumps(endpoint.request_schema or {}, ensure_ascii=False, indent=2)
    response_schema_json = json.dumps(endpoint.response_schema or {}, ensure_ascii=False, indent=2)
    tags_text = ", ".join(endpoint.tags or []) if endpoint.tags else "(none)"
    vars_section = (
        f"- Upstream Context Variables Available (prefer referencing via {{{{var_name}}}}): "
        f"{', '.join(available_vars)}\n"
        if available_vars
        else ""
    )
    lp_section = (
        f"- Preferred Load Profile for performance cases: {json.dumps(load_profile.model_dump())}\n"
        if load_profile
        else ""
    )
    rules_section = (
        "- Business Rules / State Machine Constraints (cover via dedicated cases):\n"
        + "\n".join(f"  * {r}" for r in business_rules if str(r).strip())
        + "\n"
        if business_rules
        else ""
    )
    roles_section = (
        "- Role / RBAC Matrix (cover with coverage_points=['security:vertical_rbac']):\n"
        + "\n".join(f"  * {r}" for r in role_matrix if str(r).strip())
        + "\n"
        if role_matrix
        else ""
    )
    checklist_section = f"\n{coverage_plan_text}\n" if coverage_plan_text else ""
    depth_instruction = (
        "Cover ALL requested strategies AND every applicable error code, required/typed field, "
        "boundary constraint, security, performance, and idempotency rule from the checklist above."
        if coverage_level == "exhaustive"
        else "Cover each requested strategy with at least one test case"
    )

    user_content = (
        "Generate API test cases for the following OpenAPI endpoint:\n"
        f"- Method: {endpoint.method.upper()}\n"
        f"- Path: {endpoint.path}\n"
        f"- Summary: {endpoint.summary or '(none)'}\n"
        f"- Tags: {tags_text}\n"
        f"- Strategies: {strategies_text}\n"
        f"- Coverage Level: {coverage_level}\n"
        f"{vars_section}"
        f"{lp_section}"
        f"{rules_section}"
        f"{roles_section}\n"
        f"Request Schema:\n{request_schema_json}\n\n"
        f"Response Schema:\n{response_schema_json}\n"
        f"{checklist_section}\n"
        "- Keep request.method strictly equal to the target endpoint method above (do not switch "
        "to GET/DELETE to guess 405, as the same path may validly serve other HTTP methods "
        "unless explicitly testing negative:method_not_allowed).\n"
        f"{depth_instruction} and return ONLY "
        'a JSON object formatted as {"cases": [<TestCaseSpec>, ...]}.'
    )
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]


def build_flow_generation_messages(
    endpoints: Sequence[ApiEndpoint],
    *,
    scenario: str | None = None,
    flow_mode: FlowMode = "functional",
    include_defect_probes: bool = False,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
) -> list[dict[str, str]]:
    """Build chat messages instructing the LLM to generate an ordered, chained flow."""
    step_blocks: list[str] = []
    for idx, endpoint in enumerate(endpoints, start=1):
        req_json = json.dumps(endpoint.request_schema or {}, ensure_ascii=False, indent=2)
        resp_json = json.dumps(endpoint.response_schema or {}, ensure_ascii=False, indent=2)
        step_blocks.append(
            f"### Step {idx}: {endpoint.method.upper()} {endpoint.path}\n"
            f"- Summary: {endpoint.summary or '(none)'}\n"
            f"- Request Schema:\n{req_json}\n"
            f"- Response Schema:\n{resp_json}"
        )

    probe_instruction = (
        "After the ordered positive end-to-end chain, ALSO append boundary/negative/security "
        "defect-probe cases for key operations (reusing extracted auth/context variables)."
        if include_defect_probes
        else "Focus on the ordered end-to-end scenario chain."
    )
    mode_rules = ""
    if flow_mode == "security_idor":
        mode_rules = (
            "- FLOW MODE = security_idor (Multi-Role / Cross-Account Authorization Test):\n"
            "  * Register/login User A (extract user_a_token) and create a private resource "
            "(extract user_a_resource_id).\n"
            "  * Register/login User B (extract user_b_token) with a distinct username/email.\n"
            "  * Send User B's token to read/modify/delete User A's resource and assert "
            'status_code expected=[403, 404] (multi-tenant APIs often return 404 to hide '
            "resource existence).\n"
            "  * For unauthenticated probes, omit Authorization header completely and assert "
            "status_code expected=[401, 403].\n"
        )
    elif flow_mode == "resilience":
        mode_rules = (
            "- FLOW MODE = resilience (Error Recovery, Idempotency & Cleanup):\n"
            "  * Include at least one idempotency replay probe with case_type='idempotency', "
            "request.repeat=2, and assertions using repeat_statuses_eq (plus "
            "repeat_consistent_jsonpath when an ID is returned), or post-delete 404 verification.\n"
            "  * Mark cleanup DELETE steps with phase='teardown' so cleanup runs "
            "even if main steps fail.\n"
        )
    rules_block = (
        "- Business Rules to enforce:\n"
        + "\n".join(f"  * {r}" for r in business_rules if str(r).strip())
        + "\n"
        if business_rules
        else ""
    )
    roles_block = (
        "- Role / RBAC Matrix to verify:\n"
        + "\n".join(f"  * {r}" for r in role_matrix if str(r).strip())
        + "\n"
        if role_matrix
        else ""
    )
    scenario_line = f"Scenario Goal: {scenario}\n\n" if scenario else ""

    user_content = (
        "Generate an ordered, executable multi-step API test flow across these endpoints:\n\n"
        f"{scenario_line}"
        + "\n\n".join(step_blocks)
        + "\n\nChaining Rules:\n"
        "- Steps execute sequentially in the returned 'cases' array and share context variables.\n"
        "- Whenever an upstream step creates/returns a reusable credential or ID (username, "
        "access_token/auth_token, product_id, order_id), define 'extract' rules with clear "
        "var_name values and reference those exact {{var_name}} placeholders in downstream steps.\n"
        "- For POST creation steps in the positive chain, if the request schema defines an 'id' "
        "field with an 'example' or 'default' (and not readOnly: true), include a valid 'id' value "
        "in the request body while still extracting the returned ID into context.\n"
        "- Keep login credentials consistent with the preceding registration step if both exist.\n"
        "- When adding defect probes alongside a DELETE step, place read/auth probes that rely on "
        "an existing {{extracted_id}} BEFORE the DELETE step, or target a literal ID afterwards.\n"
        f"{rules_block}"
        f"{roles_block}"
        f"{mode_rules}"
        f"- {probe_instruction}\n"
        '- Return ONLY a JSON object formatted as {"cases": [<TestCaseSpec>, ...]}.'
    )
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]


def build_repair_prompt(error_detail: str) -> str:
    """Build a follow-up user prompt instructing the LLM to fix parse/validation errors."""
    return (
        "Your previous response could not be parsed or validated against TestCaseSpec.\n"
        f"Error details:\n{error_detail}\n\n"
        "Please fix all issues and reply ONLY with valid JSON matching "
        '{"cases": [<TestCaseSpec>, ...]}.'
    )


async def _run_generation_with_repair(
    db: Session,
    *,
    llm_client: LLMClient,
    messages: list[dict[str, str]],
    llm_config_id: int | None,
    mock_context: dict[str, Any],
    max_retries: int,
    require_eight_elements: bool | None = None,
    operation_type: str = "generate_cases",
    project_id: int | None = None,
    user_id: int | None = None,
) -> tuple[list[TestCaseSpec], int, LLMCompletionResult]:
    """Invoke LLMClient and retry with validation feedback up to max_retries."""
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    retries_used = 0
    specs: list[TestCaseSpec] = []
    last_completion: LLMCompletionResult | None = None

    for attempt in range(max_retries + 1):
        completion = await llm_client.chat_completion(
            db,
            messages,
            llm_config_id=llm_config_id,
            mock_context=mock_context,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
        )
        last_completion = completion
        strict_8 = (
            require_eight_elements
            if require_eight_elements is not None
            else (not llm_client.has_custom_transport and completion.mode == "openai_compatible")
        )

        try:
            specs = parse_and_validate_cases(
                completion.content,
                require_eight_elements=strict_8,
            )
            break
        except ValueError as exc:
            error_detail = str(exc)
            if attempt >= max_retries:
                raise AIGenerationError(
                    f"AI test case generation failed after {max_retries + 1} attempts "
                    f"({max_retries} retries): {error_detail}"
                ) from exc

            retries_used += 1
            messages.append({"role": "assistant", "content": completion.content})
            messages.append({"role": "user", "content": build_repair_prompt(error_detail)})

    assert last_completion is not None
    return specs, retries_used, last_completion


def _match_endpoint_for_spec(
    spec: TestCaseSpec,
    endpoints: Sequence[ApiEndpoint],
    index: int,
) -> int | None:
    """Resolve the best matching endpoint_id for a generated flow case."""
    method = spec.request.method.upper()
    req_path = spec.request.path.split("?", 1)[0].rstrip("/") or "/"
    for ep in endpoints:
        ep_path = ep.path.rstrip("/") or "/"
        if ep.method.upper() == method and ep_path == req_path:
            return ep.id

    for ep in endpoints:
        if ep.method.upper() != method:
            continue
        pattern = "^" + re.sub(r"\{[^{}]+\}", r"[^/]+", ep.path.rstrip("/") or "/") + "$"
        if re.match(pattern, req_path):
            return ep.id

    if 0 <= index < len(endpoints):
        return endpoints[index].id
    return None


def _extract_top_jsonpath_key(target: str) -> str | None:
    cleaned = (target or "").strip()
    if not cleaned.startswith("$"):
        return None
    rest = cleaned[1:]
    if rest.startswith("."):
        rest = rest[1:]
        key = re.split(r"[.\[\]]", rest, maxsplit=1)[0].strip()
        return key or None
    if rest.startswith("['") or rest.startswith('["'):
        m = re.match(r"^\[['\"]([^'\"]+)['\"]\]", rest)
        return m.group(1) if m else None
    return None


def sanitize_ungrounded_error_assertions(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
) -> list[TestCaseSpec]:
    """剥离 4xx/5xx 用例中未在 OpenAPI error_responses 契约中声明的响应体 JSONPath 臆测断言。"""
    if not specs:
        return specs
    resp_schema = dict(endpoint.response_schema or {}) if endpoint is not None else {}
    error_responses = resp_schema.get("error_responses")
    err_map = error_responses if isinstance(error_responses, dict) else {}

    cleaned_specs: list[TestCaseSpec] = []
    for spec in specs:
        expected_codes: list[int] = []
        for rule in spec.assertions:
            if rule.type == "status_code":
                if isinstance(rule.expected, int) and not isinstance(rule.expected, bool):
                    expected_codes.append(rule.expected)
                elif isinstance(rule.expected, list):
                    expected_codes.extend(
                        int(c)
                        for c in rule.expected
                        if isinstance(c, int) and not isinstance(c, bool)
                    )

        if not expected_codes or not all(code >= 400 for code in expected_codes):
            cleaned_specs.append(spec)
            continue

        prop_sets: list[set[str]] = []
        all_documented = True
        for code in expected_codes:
            doc_schema = err_map.get(str(code))
            props = doc_schema.get("properties") if isinstance(doc_schema, dict) else None
            if isinstance(props, dict) and props:
                prop_sets.append({str(k) for k in props})
            else:
                all_documented = False
                break

        documented_props = set.intersection(*prop_sets) if all_documented and prop_sets else set()
        filtered_assertions = []
        for rule in spec.assertions:
            if rule.type in {"jsonpath_eq", "jsonpath_contains", "jsonpath_exists"}:
                top_key = _extract_top_jsonpath_key(rule.target)
                if not documented_props or (
                    top_key is not None and top_key not in documented_props
                ):
                    continue
            filtered_assertions.append(rule)

        if not filtered_assertions:
            filtered_assertions = [
                r for r in spec.assertions if r.type == "status_code"
            ] or list(spec.assertions[:1])

        if len(filtered_assertions) != len(spec.assertions):
            spec = spec.model_copy(update={"assertions": filtered_assertions})
        cleaned_specs.append(spec)

    return cleaned_specs


def _persist_generated_cases(
    db: Session,
    project_id: int,
    endpoint_ids: Sequence[int | None],
    specs: Sequence[TestCaseSpec],
    *,
    cases_dir: Path | None = None,
) -> list[TestCase]:
    """Persist validated TestCaseSpec items into DB (default draft) and YAML mirror."""
    rows: list[TestCase] = []
    for spec, ep_id in zip(specs, endpoint_ids, strict=True):
        row = TestCase(project_id=project_id, endpoint_id=ep_id)
        apply_spec_to_case(row, spec, is_ai_generated=True)
        row.review_status = "draft"
        rows.append(row)

    save_cases_yaml_batch(db, rows, cases_dir=cases_dir)
    return rows


async def generate_test_cases_for_endpoint(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType] | None = None,
    available_vars: Sequence[str] | None = None,
    coverage_level: CoverageLevel = "standard",
    use_ddt_matrix: bool = True,
    load_profile: LoadProfile | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    llm_config_id: int | None = None,
    save: bool = True,
    llm_client: LLMClient | None = None,
    max_retries: int = 2,
    cases_dir: Path | None = None,
    require_eight_elements: bool | None = None,
    user_id: int | None = None,
) -> AIGenerationResult:
    """Generate, validate, self-repair (up to max_retries), and optionally persist cases."""
    if strategies is not None:
        active_strategies: list[CaseType] = list(dict.fromkeys(strategies))
    elif coverage_level == "exhaustive":
        active_strategies = list(ALL_CASE_STRATEGIES)
    else:
        active_strategies = list(DEFAULT_CASE_STRATEGIES)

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

    clean_rules = [str(r).strip() for r in (business_rules or []) if str(r).strip()]
    clean_roles = [str(r).strip() for r in (role_matrix or []) if str(r).strip()]

    active_client = llm_client or LLMClient()
    planned_points = plan_endpoint_coverage(
        endpoint,
        sibling_methods=sibling_methods,
        business_rules=clean_rules,
        role_matrix=clean_roles,
    )
    need_checklist = (
        coverage_level == "exhaustive"
        or bool((endpoint.response_schema or {}).get("error_codes"))
        or bool(clean_rules)
        or bool(clean_roles)
        or "performance" in active_strategies
        or "idempotency" in active_strategies
    )
    coverage_plan_text = format_coverage_plan_for_prompt(planned_points) if need_checklist else None
    messages = build_generation_messages(
        endpoint,
        active_strategies,
        available_vars=available_vars,
        coverage_level=coverage_level,
        coverage_plan_text=coverage_plan_text,
        load_profile=load_profile,
        business_rules=clean_rules,
        role_matrix=clean_roles,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_cases",
        "endpoint": {
            "id": endpoint.id,
            "project_id": endpoint.project_id,
            "method": endpoint.method,
            "path": endpoint.path,
            "summary": endpoint.summary,
            "tags": endpoint.tags or [],
            "request_schema": endpoint.request_schema or {},
            "response_schema": endpoint.response_schema or {},
        },
        "strategies": active_strategies,
        "available_vars": list(available_vars or []),
        "coverage_level": coverage_level,
        "load_profile": load_profile.model_dump() if load_profile else None,
        "business_rules": clean_rules,
        "role_matrix": clean_roles,
        "sibling_methods": sibling_methods,
    }

    specs, retries_used, last_completion = await _run_generation_with_repair(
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
    )

    data_files_created: list[str] = []
    if coverage_level == "exhaustive" and use_ddt_matrix:
        matrices = synthesize_ddt_matrices(endpoint, strategies=active_strategies)
        for matrix in matrices:
            if save:
                save_project_data_file(
                    endpoint.project_id,
                    matrix.filename,
                    matrix.rows,
                    db=db,
                    cases_dir=cases_dir,
                )
                data_files_created.append(matrix.data_file)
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

    saved_cases: list[TestCase] = []
    if save:
        saved_cases = _persist_generated_cases(
            db,
            endpoint.project_id,
            [endpoint.id] * len(specs),
            specs,
            cases_dir=cases_dir,
        )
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
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    llm_config_id: int | None = None,
    save: bool = True,
    create_suite: bool = True,
    suite_name: str | None = None,
    llm_client: LLMClient | None = None,
    max_retries: int = 2,
    cases_dir: Path | None = None,
    require_eight_elements: bool | None = None,
    user_id: int | None = None,
) -> AIFlowGenerationResult:
    """Generate an ordered variable-chained test flow across multiple endpoints."""
    if not endpoints:
        raise ValueError("endpoints must not be empty")

    ordered_eps = recommend_flow_order(endpoints) if auto_order else list(endpoints)
    clean_rules = [str(r).strip() for r in (business_rules or []) if str(r).strip()]
    clean_roles = [str(r).strip() for r in (role_matrix or []) if str(r).strip()]
    active_client = llm_client or LLMClient()
    messages = build_flow_generation_messages(
        ordered_eps,
        scenario=scenario,
        flow_mode=flow_mode,
        include_defect_probes=include_defect_probes,
        business_rules=clean_rules,
        role_matrix=clean_roles,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_flow",
        "project_id": project_id,
        "scenario": scenario,
        "flow_mode": flow_mode,
        "include_defect_probes": include_defect_probes,
        "business_rules": clean_rules,
        "role_matrix": clean_roles,
        "endpoints": [
            {
                "id": ep.id,
                "project_id": ep.project_id,
                "method": ep.method,
                "path": ep.path,
                "summary": ep.summary,
                "tags": ep.tags or [],
                "request_schema": ep.request_schema or {},
                "response_schema": ep.response_schema or {},
            }
            for ep in ordered_eps
        ],
    }

    specs, retries_used, last_completion = await _run_generation_with_repair(
        db,
        llm_client=active_client,
        messages=messages,
        llm_config_id=llm_config_id,
        mock_context=mock_context,
        max_retries=max_retries,
        require_eight_elements=require_eight_elements,
        operation_type="generate_flow",
        project_id=project_id,
        user_id=user_id,
    )

    matched_ep_ids = [
        _match_endpoint_for_spec(spec, ordered_eps, idx) for idx, spec in enumerate(specs)
    ]
    ep_by_id = {ep.id: ep for ep in ordered_eps}
    sanitized_flow_specs: list[TestCaseSpec] = []
    for spec, ep_id in zip(specs, matched_ep_ids, strict=True):
        ep_obj = ep_by_id.get(ep_id) if ep_id is not None else None
        sanitized_flow_specs.extend(sanitize_ungrounded_error_assertions([spec], ep_obj))
    specs = sanitized_flow_specs

    saved_cases: list[TestCase] = []
    suite_id: int | None = None
    if save:
        saved_cases = _persist_generated_cases(
            db,
            project_id,
            matched_ep_ids,
            specs,
            cases_dir=cases_dir,
        )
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
            db.commit()
            db.refresh(suite)
            suite_id = suite.id
            sync_project_suites_yaml(db, project_id, cases_dir=cases_dir)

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
    )
