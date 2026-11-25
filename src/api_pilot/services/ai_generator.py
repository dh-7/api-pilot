"""AI test case generation service with Pydantic validation and self-repair loop."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.core.llm_client import LLMClient, LLMClientError
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.test_case import (
    DEFAULT_CASE_STRATEGIES,
    CaseType,
    TestCaseSpec,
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
      "name": "short descriptive test case name",
      "case_type": "positive | boundary | negative | security",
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
- Only use allowed case_type values: "positive", "boundary", "negative", "security".
- Allowed assertion types:
  "status_code", "jsonpath_eq", "jsonpath_contains", "jsonpath_exists", "response_time_lt".
- Dynamic placeholders supported:
  "{{var_name}}", "{{$random_phone}}", "{{$random_email}}", "{{$random_str}}".
- If Request Schema contains "security" (e.g., HTTP Bearer or apiKey header), include the required
  authentication header (such as {"Authorization": "Bearer {{auth_token}}"}) in positive, boundary,
  and non-auth negative cases; omit or tamper it only in authentication/security negative cases.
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


def strip_markdown_fences(raw_text: str) -> str:
    """Strip surrounding Markdown code fences (e.g. ```json ... ```) if present."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.search(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def parse_and_validate_cases(raw_text: str) -> list[TestCaseSpec]:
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
        try:
            validated.append(TestCaseSpec.model_validate(item))
        except ValidationError as exc:
            detail_parts = [
                f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            ]
            errors.append(f"cases[{idx}]: " + "; ".join(detail_parts))

    if errors:
        raise ValueError("TestCaseSpec validation failed: " + " | ".join(errors))

    return validated


def build_generation_messages(
    endpoint: ApiEndpoint,
    strategies: Sequence[CaseType],
) -> list[dict[str, str]]:
    """Build initial system + user chat messages containing endpoint contract and strategies."""
    strategies_text = ", ".join(strategies)
    request_schema_json = json.dumps(endpoint.request_schema or {}, ensure_ascii=False, indent=2)
    response_schema_json = json.dumps(endpoint.response_schema or {}, ensure_ascii=False, indent=2)
    tags_text = ", ".join(endpoint.tags or []) if endpoint.tags else "(none)"

    user_content = (
        "Generate API test cases for the following OpenAPI endpoint:\n"
        f"- Method: {endpoint.method.upper()}\n"
        f"- Path: {endpoint.path}\n"
        f"- Summary: {endpoint.summary or '(none)'}\n"
        f"- Tags: {tags_text}\n"
        f"- Strategies: {strategies_text}\n\n"
        f"Request Schema:\n{request_schema_json}\n\n"
        f"Response Schema:\n{response_schema_json}\n\n"
        "Cover each requested strategy with at least one test case and return ONLY "
        'a JSON object formatted as {"cases": [<TestCaseSpec>, ...]}.'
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


def _persist_generated_cases(
    db: Session,
    endpoint: ApiEndpoint,
    specs: Sequence[TestCaseSpec],
) -> list[TestCase]:
    """Persist validated TestCaseSpec items into test_cases linked to endpoint and project."""
    rows: list[TestCase] = []
    for spec in specs:
        row = TestCase(
            project_id=endpoint.project_id,
            endpoint_id=endpoint.id,
            name=spec.name,
            case_type=spec.case_type,
            request_data=spec.request.model_dump(),
            extract_rules=[rule.model_dump() for rule in spec.extract],
            assertions=[rule.model_dump() for rule in spec.assertions],
            is_ai_generated=True,
        )
        rows.append(row)

    db.add_all(rows)
    db.commit()
    for row in rows:
        db.refresh(row)
    return rows


async def generate_test_cases_for_endpoint(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType] | None = None,
    llm_config_id: int | None = None,
    save: bool = True,
    llm_client: LLMClient | None = None,
    max_retries: int = 2,
) -> AIGenerationResult:
    """Generate, validate, self-repair (up to max_retries), and optionally persist cases."""
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    active_strategies: list[CaseType] = (
        list(dict.fromkeys(strategies)) if strategies else list(DEFAULT_CASE_STRATEGIES)
    )
    active_client = llm_client or LLMClient()
    messages = build_generation_messages(endpoint, active_strategies)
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
    }

    retries_used = 0
    specs: list[TestCaseSpec] = []
    last_completion = None

    for attempt in range(max_retries + 1):
        completion = await active_client.chat_completion(
            db,
            messages,
            llm_config_id=llm_config_id,
            mock_context=mock_context,
        )
        last_completion = completion

        try:
            specs = parse_and_validate_cases(completion.content)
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

    saved_cases: list[TestCase] = []
    if save:
        saved_cases = _persist_generated_cases(db, endpoint, specs)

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
    )
