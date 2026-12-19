"""AI test case generation service with Pydantic validation and self-repair loop."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient, LLMClientError, LLMCompletionResult
from api_pilot.models import ApiEndpoint, Environment, TestCase, TestSuite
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
from api_pilot.services.case_hygiene import apply_case_hygiene
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    prepare_cases_yaml_batch,
    prepare_project_data_file_write,
    write_yaml_mirrors_sync,
)
from api_pilot.services.coverage_planner import (
    build_baseline_request,
    evaluate_endpoint_coverage,
    format_coverage_plan_for_prompt,
    plan_endpoint_coverage,
    recommend_flow_order,
    select_fast_coverage_points,
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.services.portable_yaml import build_project_suites_yaml_write
from api_pilot.services.response_probe import (
    ProbeObservation,
    extract_schema_jsonpaths,
    format_probe_observation_for_prompt,
    normalize_jsonpath_for_comparison,
    probe_endpoints,
)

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
- Every case MUST include QA elements: case_code, module, name, priority, preconditions,
  steps, expected_result, plus case_type, request, extract, assertions.
  ("test_data" is auto-derived by the platform from "request"; OMIT "test_data" to save tokens
  and prevent drift.)
- Language requirement: ALL human-readable descriptive fields — specifically "module", "name",
  "preconditions", "steps", and "expected_result" — MUST be written in concise, clear Simplified
  Chinese (简体中文). Keep protocol enum/key fields ("case_type", "priority", "request.method",
  "assertions[].type", "case_code", JSONPath expressions, and {{var_name}}) in their exact
  canonical ASCII format.
- Only use allowed case_type values:
  "positive", "boundary", "negative", "security", "performance", "idempotency".
- Only use allowed priority values: "P0", "P1", "P2", "P3".
- Allowed assertion types:
  "status_code", "jsonpath_eq", "jsonpath_ne", "jsonpath_contains", "jsonpath_exists",
  "jsonpath_all_eq", "jsonpath_any_eq", "jsonpath_len_eq", "jsonpath_len_gte",
  "jsonpath_len_lte", "jsonpath_regex", "jsonpath_type",
  "response_time_lt", "json_schema", "header_eq", "header_exists", "header_contains",
  "body_contains", "body_not_contains", "binary_sha256_eq", "binary_size_gte",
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
  * "extract" supports 6 sources via {"var_name": "...",
    "source": "json|header|cookie|regex|text|binary", "expression": "...",
    "match_mode": "first|all|count|last", "required": false, "default": null,
    "sensitive": false}.
  * Optional flow-control fields:
    "skip_if": {"left": "token", "operator": "empty", "right": "", "reason": "skip when empty"},
    "for_each": {"items_var": "items", "item_alias": "item",
      "index_alias": "loop_index", "max_iterations": 20}
    (for_each cannot combine with load_profile, parameters, or data_file);
    "request.path" also supports "@service_alias/path" for multi-microservice projects.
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
  "{{var_name}}", "{{$random_phone}}", "{{$random_email}}",
  "{{$random_str(length?)}}" (length MUST be in [1, 256]; use literal text if longer),
  "{{$random_int(min?, max?)}}", "{{$timestamp}}", "{{$uuid}}",
  "{{$hmac_sha256(key, msg)}}", "{{$hmac_sha1(key, msg)}}", "{{$hmac_sha512(key, msg)}}",
  "{{$base64_encode(...)}}", "{{$url_encode(...)}}", "{{$url_decode(...)}}",
  "{{$canonical_query(obj)}}", "{{$aes_gcm_encrypt(key_b64, plaintext)}}", "{{$calc(expr)}}".
- NEVER invent undefined {{...}} placeholders for dummy or invalid test values (e.g., use literal
  "invalid_token", NOT "{{invalid_token}}"). Only use {{var_name}} when var_name comes from an
  upstream extract rule, available_vars, or known environment/auth context (e.g., {{auth_token}}).
- For positive and security cases, populate schema properties that carry explicit "example" or
  "default" values (including non-readOnly "id" fields) so payloads satisfy server expectations,
  unless the case specifically tests omitting an optional field.
- Isolate concerns (Single-Variable Mutation Rule):
  * In "negative" and "boundary" cases, copy the Baseline Valid Request verbatim and mutate ONLY
    ONE target field or constraint per case, keeping all other fields and auth headers valid.
  * In "security" cases keep path, query, and json_body completely valid.
- Unique field randomization: for creation/registration POST/PUT requests, use dynamic templates
  like "{{$random_email}}", "{{$random_phone}}", or "{{$random_str(8)}}" for unique fields
  (username, email, phone) unless the case explicitly tests duplicate/conflict handling.
- Grounded 2xx assertions: when an Observed Live Response skeleton or Response Schema is provided,
  ONLY reference JSONPath paths that exist in the observed skeleton or Response Schema.
- If Request Schema contains "security" (e.g., HTTP Bearer or apiKey header), include the required
  authentication header (such as {"Authorization": "Bearer {{auth_token}}"}) in positive, boundary,
  and non-auth negative cases — note that if target Environment already defines "auth_config" /
  "default_headers", auth headers are automatically inherited unless explicitly overridden by a
  static header on security negative cases. Note that OpenAPI "security" list items [{A}, {B}]
  are OR alternatives: to test missing/invalid auth in a security case, omit or tamper ALL headers.
- Missing-credential security guard: When generating a "security" case testing missing credentials
  (unauthenticated access expecting 401/403), ALWAYS explicitly set the auth header to an empty
  string (e.g., {"Authorization": ""} or the endpoint's custom auth header set to "") so environment
  auto-auth injection cannot silently attach a valid token.
- Unconstrained path-ID boundary codes: When an OpenAPI numeric path parameter (e.g., id/tid) does
  NOT explicitly declare "minimum"/"maximum", assert compatible status codes such as [400, 404, 422]
  for zero/negative/non-existent ID boundary probes rather than asserting [200, 422].
- Output pure JSON with no trailing prose."""


class AIGenerationError(LLMClientError):
    """Raised when AI test case generation fails after exhausting self-repair retries."""


@dataclass(slots=True)
class FailedCaseItem:
    """逐条校验失败的单条原始用例及具体错误列表（用于局部定向自修复）。"""

    index: int
    case_code: str | None
    raw_item: Any
    errors: list[str]

    def to_dropped_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "case_code": self.case_code,
            "errors": list(self.errors),
        }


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
    dropped_cases: list[dict[str, Any]] = field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = field(default_factory=list)
    probe_observations: list[dict[str, Any]] = field(default_factory=list)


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
    dropped_cases: list[dict[str, Any]] = field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = field(default_factory=list)
    probe_observations: list[dict[str, Any]] = field(default_factory=list)


def strip_markdown_fences(raw_text: str) -> str:
    """Strip surrounding Markdown code fences (e.g. ```json ... ```) if present."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.search(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _extract_raw_cases_list(raw_text: str) -> list[Any]:
    """解析顶层 JSON 并提取非空的 cases 列表；结构非法时抛出 ValueError。"""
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
            raise ValueError('JSON object must contain a \'cases\' key, e.g. {"cases": [...]}')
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
    return raw_cases


def parse_cases_partial(
    raw_text: str,
    *,
    require_eight_elements: bool = False,
) -> tuple[list[TestCaseSpec], list[FailedCaseItem]]:
    """逐条校验 LLM 输出的用例列表，将合格用例与失败用例拆分返回（不因单条错作废整批）。"""
    raw_cases = _extract_raw_cases_list(raw_text)
    validated: list[TestCaseSpec] = []
    failed_items: list[FailedCaseItem] = []

    for idx, item in enumerate(raw_cases):
        if not isinstance(item, dict):
            failed_items.append(
                FailedCaseItem(
                    index=idx,
                    case_code=None,
                    raw_item=item,
                    errors=[f"expected JSON object, got {type(item).__name__}"],
                )
            )
            continue
        raw_code = item.get("case_code")
        case_code = raw_code.strip() if isinstance(raw_code, str) and raw_code.strip() else None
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
        failed_items.append(
            FailedCaseItem(
                index=idx,
                case_code=case_code,
                raw_item=item,
                errors=item_errors,
            )
        )

    return validated, failed_items


def parse_and_validate_cases(
    raw_text: str,
    *,
    require_eight_elements: bool = False,
) -> list[TestCaseSpec]:
    """Extract JSON from LLM output and strictly validate against TestCaseSpec."""
    validated, failed_items = parse_cases_partial(
        raw_text,
        require_eight_elements=require_eight_elements,
    )
    if failed_items:
        errors = [
            f"cases[{item.index}]: " + "; ".join(item.errors)
            for item in failed_items
        ]
        raise ValueError("TestCaseSpec validation failed: " + " | ".join(errors))
    return validated


def format_environment_context(env: Environment | None) -> tuple[str | None, list[str]]:
    """提取环境非密钥变量值与密钥键名（绝不解密密钥原值），供 Prompt 减少变量臆测。"""
    if env is None:
        return None, []
    secret_keys = sorted(str(k) for k in (env.secret_vars or {}).keys() if str(k).strip())
    secret_set = set(secret_keys)
    non_secret_items: list[str] = []
    all_var_names: list[str] = []

    for key in sorted((env.global_vars or {}).keys(), key=lambda k: str(k)):
        k_str = str(key).strip()
        if not k_str or k_str in secret_set:
            continue
        all_var_names.append(k_str)
        if len(non_secret_items) < 30:
            raw_val = (env.global_vars or {})[key]
            val_str = (
                raw_val
                if isinstance(raw_val, str)
                else json.dumps(raw_val, ensure_ascii=False)
            )
            if len(val_str) > 120:
                val_str = val_str[:120] + "…"
            non_secret_items.append(f"{k_str}={val_str}")

    for sk in secret_keys:
        all_var_names.append(sk)
        non_secret_items.append(f"{sk}=<secret>")

    if not non_secret_items:
        return None, []
    return ", ".join(non_secret_items), all_var_names


def format_baseline_request_for_prompt(baseline: dict[str, Any] | None) -> str | None:
    """将确定性基线请求精简序列化为 JSON 字符串，供 LLM 在反向/边界用例中作为单变量基准。"""
    if not isinstance(baseline, dict) or not baseline:
        return None
    compact: dict[str, Any] = {
        "method": baseline.get("method"),
        "path": baseline.get("path"),
    }
    if baseline.get("headers"):
        compact["headers"] = baseline["headers"]
    if baseline.get("cookies"):
        compact["cookies"] = baseline["cookies"]
    if baseline.get("query"):
        compact["query"] = baseline["query"]
    body_payload = baseline.get("body_payload")
    if body_payload is not None:
        body_kind = baseline.get("body_kind")
        if body_kind == "form":
            compact["form_body"] = body_payload
        elif body_kind == "multipart":
            compact["multipart_body"] = body_payload
        elif body_kind == "raw":
            compact["raw_body"] = body_payload
        else:
            compact["json_body"] = body_payload
    rendered = json.dumps(compact, ensure_ascii=False, indent=2)
    return rendered[:2000] + "\n...(truncated)" if len(rendered) > 2000 else rendered


ProgressCallback = Callable[[str, str], Awaitable[None]]
CancelCheck = Callable[[], bool]

_PRIORITY_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def _raise_if_cancelled(cancel_check: CancelCheck | None) -> None:
    if cancel_check is not None and cancel_check():
        raise asyncio.CancelledError("AI generation cancelled by user")


async def _notify_progress(
    progress_callback: ProgressCallback | None,
    stage: str,
    message: str,
) -> None:
    if progress_callback is not None:
        await progress_callback(stage, message)


def enforce_single_endpoint_case_budget(
    specs: list[TestCaseSpec],
    strategies: Sequence[CaseType],
    budget: int,
) -> list[TestCaseSpec]:
    """按策略代表性 + 优先级对单接口生成用例做确定性裁剪，不超标且保留每类代表用例。"""
    if budget <= 0 or len(specs) <= budget:
        return specs

    chosen_indices: set[int] = set()

    def _rank(idx: int) -> tuple[int, int]:
        prio = str(specs[idx].priority or "P1")
        return (_PRIORITY_RANK.get(prio, 2), idx)

    # 第一轮：按请求的 strategies 为每种策略保底保留优先级最高的 1 条用例
    for strat in strategies:
        if len(chosen_indices) >= budget:
            break
        candidates = [
            idx
            for idx, s in enumerate(specs)
            if s.case_type == strat and idx not in chosen_indices
        ]
        if candidates:
            best_idx = min(candidates, key=_rank)
            chosen_indices.add(best_idx)

    # 第二轮：其余用例按优先级从高到低、原始顺序从前到后补齐至 budget
    remaining = [idx for idx in range(len(specs)) if idx not in chosen_indices]
    remaining.sort(key=_rank)
    for idx in remaining:
        if len(chosen_indices) >= budget:
            break
        chosen_indices.add(idx)

    return [specs[idx] for idx in sorted(chosen_indices)]


def enforce_flow_case_budget(
    specs: list[TestCaseSpec],
    max_cases: int,
) -> list[TestCaseSpec]:
    """按 max_cases 裁剪串联流用例，强制保护 setup/teardown、正向链与下游被引用变量步骤。"""
    if max_cases <= 0 or len(specs) <= max_cases:
        return specs

    # 统计每个变量被步骤引用的最大索引位置
    max_ref_idx: dict[str, int] = {}
    for idx, spec in enumerate(specs):
        raw_blob = json.dumps(
            {
                "request": dump_request_spec(spec.request),
                "assertions": [a.model_dump() for a in spec.assertions],
            },
            ensure_ascii=False,
        )
        for var_name in _TEMPLATE_VAR_RE.findall(raw_blob):
            prev = max_ref_idx.get(var_name, -1)
            if idx > prev:
                max_ref_idx[var_name] = idx

    protected: set[int] = set()
    code_to_idx: dict[str, int] = {}
    for idx, spec in enumerate(specs):
        if spec.case_code:
            code_to_idx[spec.case_code] = idx
        if spec.phase in {"setup", "teardown"} or spec.case_type == "positive":
            protected.add(idx)
        for ext in spec.extract:
            if max_ref_idx.get(ext.var_name, -1) > idx:
                protected.add(idx)
                break

    # 传递保护 depends_on 上游节点
    changed = True
    while changed:
        changed = False
        for idx in list(protected):
            for dep_code in specs[idx].depends_on:
                dep_idx = code_to_idx.get(dep_code)
                if dep_idx is not None and dep_idx not in protected:
                    protected.add(dep_idx)
                    changed = True

    if len(protected) >= max_cases:
        return [specs[idx] for idx in sorted(protected)]

    # 保留全部受保护步骤，剩余名额优先保留非受保护的高优先级探测步骤
    optional_indices = [idx for idx in range(len(specs)) if idx not in protected]
    optional_indices.sort(
        key=lambda idx: (_PRIORITY_RANK.get(str(specs[idx].priority or "P2"), 2), idx)
    )
    for idx in optional_indices[: max_cases - len(protected)]:
        protected.add(idx)

    return [specs[idx] for idx in sorted(protected)]


def build_generation_messages(
    endpoint: ApiEndpoint,
    strategies: Sequence[CaseType],
    *,
    available_vars: Sequence[str] | None = None,
    coverage_level: CoverageLevel = "standard",
    max_cases: int | None = None,
    coverage_plan_text: str | None = None,
    load_profile: LoadProfile | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    baseline_request: dict[str, Any] | None = None,
    env_context_text: str | None = None,
    probe_context_text: str | None = None,
) -> list[dict[str, str]]:
    """Build initial system + user chat messages containing endpoint contract and strategies."""
    strategies_text = ", ".join(strategies)
    request_schema_json = json.dumps(endpoint.request_schema or {}, ensure_ascii=False, indent=2)
    response_schema_json = json.dumps(endpoint.response_schema or {}, ensure_ascii=False, indent=2)
    tags_text = ", ".join(endpoint.tags or []) if endpoint.tags else "(none)"
    raw_desc = getattr(endpoint, "description", None)
    desc_text = raw_desc.strip()[:1500] if isinstance(raw_desc, str) and raw_desc.strip() else ""
    desc_line = f"- Description: {desc_text}\n" if desc_text else ""
    vars_section = (
        f"- Upstream Context Variables Available (prefer referencing via {{{{var_name}}}}): "
        f"{', '.join(available_vars)}\n"
        if available_vars
        else ""
    )
    env_section = (
        f"- Environment Context (non-secret values & secret key names): {env_context_text}\n"
        if env_context_text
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
    baseline_obj = (
        baseline_request if baseline_request is not None else build_baseline_request(endpoint)
    )
    baseline_json = format_baseline_request_for_prompt(baseline_obj)
    baseline_section = (
        f"\nBaseline Valid Request (copy verbatim and mutate ONLY ONE field/aspect per "
        f"negative or boundary case):\n{baseline_json}\n"
        if baseline_json
        else ""
    )
    probe_section = f"\n{probe_context_text}\n" if probe_context_text else ""
    checklist_section = f"\n{coverage_plan_text}\n" if coverage_plan_text else ""
    if coverage_level == "exhaustive":
        budget_note = (
            f" Keep total generated cases within {max_cases} cases while prioritizing P0/P1 items."
            if max_cases is not None
            else ""
        )
        depth_instruction = (
            "Cover ALL requested strategies AND every applicable error code, required/typed field, "
            "boundary constraint, security, performance, and idempotency rule from the checklist "
            f"above.{budget_note}"
        )
    elif coverage_level == "fast":
        fast_budget = max_cases if max_cases is not None else min(8, max(4, len(strategies) * 2))
        depth_instruction = (
            f"FAST & CONCISE MODE: Strictly generate NO MORE THAN {fast_budget} high-value test "
            "cases total (1-2 representative cases per requested strategy; merge equivalent "
            "negative/boundary checks; skip redundant per-field null/type repetitions; keep "
            "steps/preconditions concise)"
        )
    else:
        if max_cases is not None:
            depth_instruction = (
                f"Cover each requested strategy and strictly generate NO MORE THAN {max_cases} "
                "test cases total"
            )
        else:
            depth_instruction = (
                "Cover each requested strategy with at least one test case (aim for <= 14 cases "
                "total; avoid generating more than 2 near-identical negative variants for the same "
                "validation rule)"
            )

    user_content = (
        "Generate API test cases for the following OpenAPI endpoint:\n"
        f"- Method: {endpoint.method.upper()}\n"
        f"- Path: {endpoint.path}\n"
        f"- Summary: {endpoint.summary or '(none)'}\n"
        f"{desc_line}"
        f"- Tags: {tags_text}\n"
        f"- Strategies: {strategies_text}\n"
        f"- Coverage Level: {coverage_level}\n"
        f"{vars_section}"
        f"{env_section}"
        f"{lp_section}"
        f"{rules_section}"
        f"{roles_section}\n"
        f"Request Schema:\n{request_schema_json}\n\n"
        f"Response Schema:\n{response_schema_json}\n"
        f"{baseline_section}"
        f"{probe_section}"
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
    max_cases: int | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
    available_vars: Sequence[str] | None = None,
    env_context_text: str | None = None,
    probe_contexts_by_ep: dict[int, str] | None = None,
) -> list[dict[str, str]]:
    """Build chat messages instructing the LLM to generate an ordered, chained flow."""
    step_blocks: list[str] = []
    for idx, endpoint in enumerate(endpoints, start=1):
        req_json = json.dumps(endpoint.request_schema or {}, ensure_ascii=False, indent=2)
        resp_json = json.dumps(endpoint.response_schema or {}, ensure_ascii=False, indent=2)
        raw_desc = getattr(endpoint, "description", None)
        desc_line = (
            f"- Description: {raw_desc.strip()[:1000]}\n"
            if isinstance(raw_desc, str) and raw_desc.strip()
            else ""
        )
        probe_block = (
            f"\n{probe_contexts_by_ep[endpoint.id]}"
            if probe_contexts_by_ep and endpoint.id in probe_contexts_by_ep
            else ""
        )
        step_blocks.append(
            f"### Step {idx}: {endpoint.method.upper()} {endpoint.path}\n"
            f"- Summary: {endpoint.summary or '(none)'}\n"
            f"{desc_line}"
            f"- Request Schema:\n{req_json}\n"
            f"- Response Schema:\n{resp_json}"
            f"{probe_block}"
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
    env_line = (
        f"Environment Context (non-secret values & secret key names): {env_context_text}\n\n"
        if env_context_text
        else ""
    )
    vars_line = (
        f"Available Context Variables: {', '.join(available_vars)}\n\n"
        if available_vars
        else ""
    )

    budget_line = (
        f"- Case Budget: Strictly generate NO MORE THAN {max_cases} cases total while keeping "
        "all core positive chain steps and variable extractions intact.\n"
        if max_cases is not None
        else ""
    )

    user_content = (
        "Generate an ordered, executable multi-step API test flow across these endpoints:\n\n"
        f"{scenario_line}"
        f"{env_line}"
        f"{vars_line}"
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
        f"{budget_line}"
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


def build_partial_repair_prompt(failed_items: Sequence[FailedCaseItem]) -> str:
    """仅针对逐条校验未通过的用例构造局部修复提示，避免让模型重做已合格用例。"""
    blocks: list[str] = []
    for item in failed_items:
        try:
            raw_json = json.dumps(item.raw_item, ensure_ascii=False)
        except TypeError:
            raw_json = repr(item.raw_item)
        if len(raw_json) > 2000:
            raw_json = raw_json[:2000] + "...(truncated)"
        err_text = "; ".join(item.errors)
        blocks.append(f"- cases[{item.index}] error: {err_text}\n  raw: {raw_json}")
    detail = "\n".join(blocks)
    return (
        "TestCaseSpec validation failed for the following case(s) ONLY "
        "(all other valid cases from your previous reply have already been kept):\n"
        f"{detail}\n\n"
        "Fix ONLY these failed case(s) (keep their original case_code if present) "
        'and reply ONLY with valid JSON matching {"cases": [<fixed TestCaseSpec>, ...]}.'
    )


def _merge_accepted_specs(
    accepted_by_key: dict[str, TestCaseSpec],
    new_specs: Sequence[TestCaseSpec],
    *,
    attempt: int,
) -> None:
    """按 case_code 合并已合格用例（缺失 case_code 时按尝试轮次+序号分配唯一键）。"""
    for idx, spec in enumerate(new_specs):
        code = (spec.case_code or "").strip()
        key = f"code:{code}" if code else f"anon:{attempt}:{idx}"
        accepted_by_key[key] = spec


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
    allow_partial: bool = False,
    progress_callback: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> tuple[list[TestCaseSpec], int, LLMCompletionResult, list[dict[str, Any]]]:
    """Invoke LLMClient and retry with validation feedback up to max_retries."""
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    retries_used = 0
    specs: list[TestCaseSpec] = []
    last_completion: LLMCompletionResult | None = None
    accepted_by_key: dict[str, TestCaseSpec] = {}
    last_failed_items: list[FailedCaseItem] = []

    for attempt in range(max_retries + 1):
        _raise_if_cancelled(cancel_check)
        if attempt == 0:
            await _notify_progress(
                progress_callback,
                "generating",
                "正在调用大模型生成测试用例...",
            )
        else:
            await _notify_progress(
                progress_callback,
                "validating",
                f"正在执行第 {attempt} 轮结构化校验与局部修复...",
            )
        completion = await llm_client.chat_completion(
            db,
            messages,
            llm_config_id=llm_config_id,
            mock_context=mock_context,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            max_retries_override=1 if attempt > 0 else None,
        )
        last_completion = completion
        strict_8 = (
            require_eight_elements
            if require_eight_elements is not None
            else (not llm_client.has_custom_transport and completion.mode == "openai_compatible")
        )

        if not allow_partial:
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
            continue

        # 逐条容错解析：先保留合格用例，仅对失败用例发起局部定向修复
        try:
            valid_batch, failed_batch = parse_cases_partial(
                completion.content,
                require_eight_elements=strict_8,
            )
        except ValueError as exc:
            error_detail = str(exc)
            if attempt >= max_retries:
                if accepted_by_key:
                    specs = list(accepted_by_key.values())
                    break
                raise AIGenerationError(
                    f"AI test case generation failed after {max_retries + 1} attempts "
                    f"({max_retries} retries): {error_detail}"
                ) from exc

            retries_used += 1
            messages.append({"role": "assistant", "content": completion.content})
            messages.append({"role": "user", "content": build_repair_prompt(error_detail)})
            continue

        _merge_accepted_specs(accepted_by_key, valid_batch, attempt=attempt)
        last_failed_items = failed_batch
        if not failed_batch:
            specs = list(accepted_by_key.values())
            break

        if attempt >= max_retries:
            if accepted_by_key:
                specs = list(accepted_by_key.values())
                break
            err_summary = " | ".join(
                f"cases[{item.index}]: {'; '.join(item.errors)}" for item in failed_batch
            )
            raise AIGenerationError(
                f"AI test case generation failed after {max_retries + 1} attempts "
                f"({max_retries} retries): TestCaseSpec validation failed: {err_summary}"
            )

        retries_used += 1
        messages.append({"role": "assistant", "content": completion.content})
        messages.append({"role": "user", "content": build_partial_repair_prompt(failed_batch)})

    assert last_completion is not None
    dropped = [item.to_dropped_dict() for item in last_failed_items]
    return specs, retries_used, last_completion, dropped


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


_JSONPATH_ASSERTION_TYPES = frozenset(
    {
        "jsonpath_eq",
        "jsonpath_contains",
        "jsonpath_exists",
        "jsonpath_gt",
        "jsonpath_gte",
        "jsonpath_lt",
        "jsonpath_lte",
    }
)


def _collect_endpoint_2xx_schema_paths(endpoint: ApiEndpoint | None) -> tuple[set[str], set[str]]:
    """收集接口契约 2xx response_schema 中声明的所有合法 JSONPath 路径与自由结构前缀。"""
    if endpoint is None or not isinstance(endpoint.response_schema, dict):
        return set(), set()
    resp_schema = endpoint.response_schema
    paths: set[str] = set()
    open_prefixes: set[str] = set()

    responses = resp_schema.get("responses")
    if isinstance(responses, dict):
        for code_key, entry in responses.items():
            if not str(code_key).startswith("2"):
                continue
            if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
                p, op = extract_schema_jsonpaths(entry["schema"])
                paths.update(p)
                open_prefixes.update(op)

    primary = resp_schema.get("schema")
    if isinstance(primary, dict) and primary:
        p, op = extract_schema_jsonpaths(primary)
        paths.update(p)
        open_prefixes.update(op)
    elif "type" in resp_schema or "properties" in resp_schema:
        p, op = extract_schema_jsonpaths(resp_schema)
        paths.update(p)
        open_prefixes.update(op)

    return paths, open_prefixes


def _path_is_grounded(
    norm_path: str,
    allowed_paths: set[str],
    open_prefixes: set[str],
) -> bool:
    if not norm_path:
        return True
    if norm_path in allowed_paths:
        return True
    for prefix in open_prefixes:
        if (
            norm_path == prefix
            or norm_path.startswith(f"{prefix}.")
            or norm_path.startswith(f"{prefix}[")
        ):
            return True
    return False


def sanitize_ungrounded_success_assertions(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None = None,
) -> tuple[list[TestCaseSpec], list[dict[str, Any]]]:
    """基于实测骨架与 2xx 契约剥离 2xx 用例中的臆测 JSONPath 断言，并对可疑提取规则告警。"""
    if not specs:
        return specs, []

    allowed_paths, open_prefixes = _collect_endpoint_2xx_schema_paths(endpoint)
    if (
        observation is not None
        and observation.status == "ok"
        and observation.status_code is not None
        and 200 <= observation.status_code < 300
        and observation.skeleton
    ):
        allowed_paths.update(
            normalize_jsonpath_for_comparison(k) for k in observation.skeleton
        )
        open_prefixes.update(
            normalize_jsonpath_for_comparison(p) for p in observation.unknown_prefixes
        )

    if not allowed_paths:
        return specs, []

    cleaned_specs: list[TestCaseSpec] = []
    warnings: list[dict[str, Any]] = []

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

        if not expected_codes or not all(200 <= code < 300 for code in expected_codes):
            cleaned_specs.append(spec)
            continue

        kept_assertions = []
        for rule in spec.assertions:
            if rule.type in _JSONPATH_ASSERTION_TYPES:
                target = (rule.target or "").strip()
                # 含模板变量或复杂过滤/递归语法的 JSONPath 放行，避免误杀
                if "{{" not in target and ".." not in target and "[?(" not in target:
                    norm = normalize_jsonpath_for_comparison(target)
                    if not _path_is_grounded(norm, allowed_paths, open_prefixes):
                        warnings.append(
                            {
                                "rule": "ungrounded_jsonpath",
                                "case_code": spec.case_code,
                                "case_name": spec.name,
                                "message": (
                                    f"已移除 2xx 响应中未在实测骨架与契约中出现的臆测断言: "
                                    f"{rule.type}({target})"
                                ),
                                "auto_fixed": True,
                            }
                        )
                        continue
            kept_assertions.append(rule)

        if not kept_assertions:
            kept_assertions = [r for r in spec.assertions if r.type == "status_code"] or list(
                spec.assertions[:1]
            )

        # 提取规则只告警不删除，避免打断多接口串联上下文链
        for ext in spec.extract:
            if ext.source != "json":
                continue
            expr = (ext.expression or ext.jsonpath or "").strip()
            if expr and "{{" not in expr and ".." not in expr and "[?(" not in expr:
                norm_expr = normalize_jsonpath_for_comparison(expr)
                if not _path_is_grounded(norm_expr, allowed_paths, open_prefixes):
                    warnings.append(
                        {
                            "rule": "ungrounded_extract",
                            "case_code": spec.case_code,
                            "case_name": spec.name,
                            "message": (
                                f"变量提取 '{ext.var_name}' 的 JSONPath ({expr}) "
                                "未在实测骨架或 2xx 契约中出现，请人工核对"
                            ),
                            "auto_fixed": False,
                        }
                    )

        if len(kept_assertions) != len(spec.assertions):
            spec = spec.model_copy(update={"assertions": kept_assertions})
        cleaned_specs.append(spec)

    return cleaned_specs, warnings


def _persist_generated_cases(
    db: Session,
    project_id: int,
    endpoint_ids: Sequence[int | None],
    specs: Sequence[TestCaseSpec],
    *,
    cases_dir: Path | None = None,
) -> tuple[list[TestCase], list[tuple[Path, str, Path | None]]]:
    """Persist validated TestCaseSpec items into DB (default draft) and pending YAML writes."""
    rows: list[TestCase] = []
    for spec, ep_id in zip(specs, endpoint_ids, strict=True):
        row = TestCase(project_id=project_id, endpoint_id=ep_id)
        apply_spec_to_case(row, spec, is_ai_generated=True)
        row.review_status = "draft"
        rows.append(row)

    _paths, pending_writes = prepare_cases_yaml_batch(db, rows, cases_dir=cases_dir)
    return rows, pending_writes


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
        coverage_plan_text = (
            format_coverage_plan_for_prompt(planned_points) if need_checklist else None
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
    persist_lock: asyncio.Lock | None = None,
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
    clean_rules = [str(r).strip() for r in (business_rules or []) if str(r).strip()]
    clean_roles = [str(r).strip() for r in (role_matrix or []) if str(r).strip()]
    env_context_text, env_var_names = format_environment_context(target_env)
    flow_inject_header = (
        str((target_env.auth_config or {}).get("inject_header") or "Authorization").strip()
        if target_env is not None and isinstance(target_env.auth_config, dict)
        else "Authorization"
    ) or "Authorization"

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
        available_vars=env_var_names or None,
        env_context_text=env_context_text,
        probe_contexts_by_ep=probe_contexts_by_ep or None,
    )
    mock_context: dict[str, Any] = {
        "task": "generate_flow",
        "project_id": project_id,
        "scenario": scenario,
        "flow_mode": flow_mode,
        "include_defect_probes": include_defect_probes,
        "max_cases": max_cases,
        "business_rules": clean_rules,
        "role_matrix": clean_roles,
        "endpoints": [
            {
                "id": ep.id,
                "project_id": ep.project_id,
                "method": ep.method,
                "path": ep.path,
                "summary": ep.summary,
                "description": getattr(ep, "description", None),
                "tags": ep.tags or [],
                "request_schema": ep.request_schema or {},
                "response_schema": ep.response_schema or {},
            }
            for ep in ordered_eps
        ],
    }

    specs, retries_used, last_completion, dropped_cases = await _run_generation_with_repair(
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
    for spec, ep_id in zip(specs, matched_ep_ids, strict=True):
        ep_obj = ep_by_id.get(ep_id) if ep_id is not None else None
        obs = obs_map.get(ep_id) if ep_id is not None else None
        step_specs = sanitize_ungrounded_error_assertions([spec], ep_obj)
        step_specs, s_warns = sanitize_ungrounded_success_assertions(step_specs, ep_obj, obs)
        step_specs, h_warns = apply_case_hygiene(
            step_specs,
            ep_obj,
            observation=obs,
            mode="flow",
            inject_header=flow_inject_header,
        )
        sanitized_flow_specs.extend(step_specs)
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
        pending_disk_writes: list[tuple[Path, str, Path | None]] = []
        async with AsyncExitStack() as stack:
            if persist_lock is not None:
                await stack.enter_async_context(persist_lock)
            saved_cases, case_writes = _persist_generated_cases(
                db,
                project_id,
                matched_ep_ids,
                specs,
                cases_dir=cases_dir,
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
                db.commit()
                db.refresh(suite)
                suite_id = suite.id
                pending_disk_writes.append(
                    build_project_suites_yaml_write(db, project_id, cases_dir=cases_dir)
                )
        if pending_disk_writes:
            await asyncio.to_thread(write_yaml_mirrors_sync, pending_disk_writes)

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
