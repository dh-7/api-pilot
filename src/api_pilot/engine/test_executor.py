"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx

# Ensure src/ is importable when pytest invokes this script from outside the repo root.
_SRC_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from api_pilot.engine.extractor import (  # noqa: E402
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
)

_MAX_TEXT_PREVIEW = 4000


def _build_target_url(base_url: str, path: str) -> str:
    """Join base_url and rendered request path without stripping base_url path prefixes."""
    if path.startswith(("http://", "https://")):
        return path
    clean_base = base_url.rstrip("/")
    clean_path = path.lstrip("/")
    return f"{clean_base}/{clean_path}" if clean_path else clean_base


def execute_single_case(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    *,
    row_vars: dict[str, Any] | None = None,
    case_name_override: str | None = None,
) -> dict[str, Any]:
    """Execute one standardized test case, update context_vars, and evaluate assertions."""
    case_id = case_payload.get("case_id")
    case_name = case_name_override or str(case_payload.get("name", ""))
    raw_request = dict(case_payload.get("request") or {})
    extract_rules = list(case_payload.get("extract") or [])
    assertions = list(case_payload.get("assertions") or [])
    effective_context = {**context_vars, **(row_vars or {})}

    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=global_vars,
    )
    target_url = _build_target_url(base_url, rendered_request["path"])
    unresolved_vars = find_unresolved_placeholders(rendered_request)
    actual_request: dict[str, Any] = {
        "method": rendered_request["method"],
        "url": target_url,
        "path": rendered_request["path"],
        "headers": rendered_request["headers"],
        "query": rendered_request["query"],
        "json_body": rendered_request["json_body"],
    }
    if unresolved_vars:
        actual_request["unresolved_vars"] = unresolved_vars

    started = time.perf_counter()
    try:
        response = client.request(
            method=rendered_request["method"],
            url=target_url,
            headers=rendered_request["headers"] or None,
            params=rendered_request["query"] or None,
            json=rendered_request["json_body"],
        )
        duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
    except Exception as exc:
        duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        return {
            "case_id": case_id,
            "case_name": case_name,
            "status": "error",
            "duration_ms": duration_ms,
            "actual_request": actual_request,
            "actual_response": {},
            "assertion_results": [],
            "error_msg": f"HTTP request failed: {exc}",
        }

    response_json: Any = None
    try:
        response_json = response.json()
    except ValueError:
        response_json = None

    actual_response: dict[str, Any] = {
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "json": response_json,
        "text": response.text[:_MAX_TEXT_PREVIEW],
        "duration_ms": duration_ms,
    }

    if response_json is not None:
        extract_variables(response_json, extract_rules, context_vars)

    assertion_results = evaluate_assertions(
        assertions,
        status_code=response.status_code,
        response_json=response_json,
        duration_ms=duration_ms,
        context_vars=effective_context,
        global_vars=global_vars,
    )
    failed_messages = [
        str(item["error"])
        for item in assertion_results
        if not item.get("passed") and item.get("error")
    ]
    all_passed = all(bool(item.get("passed")) for item in assertion_results)
    if not all_passed and unresolved_vars:
        failed_messages.append(
            f"Unresolved template variable(s): {', '.join(unresolved_vars)}"
        )

    return {
        "case_id": case_id,
        "case_name": case_name,
        "status": "passed" if all_passed else "failed",
        "duration_ms": duration_ms,
        "actual_request": actual_request,
        "actual_response": actual_response,
        "assertion_results": assertion_results,
        "error_msg": "; ".join(failed_messages) if failed_messages else None,
    }


def execute_run(input_payload: dict[str, Any]) -> dict[str, Any]:
    """Execute an ordered batch of cases and return summarized run output."""
    run_id = input_payload.get("run_id")
    base_url = str(input_payload.get("base_url", ""))
    global_vars = dict(input_payload.get("global_vars") or {})
    cases = list(input_payload.get("cases") or [])

    context_vars: dict[str, Any] = {}
    case_results: list[dict[str, Any]] = []
    suite_started = time.perf_counter()

    with httpx.Client(timeout=30.0) as client:
        for case_payload in cases:
            raw_rows = case_payload.get("dataset_rows")
            dataset_rows = (
                [row for row in raw_rows if isinstance(row, dict)]
                if isinstance(raw_rows, list)
                else []
            )
            if not dataset_rows:
                result = execute_single_case(
                    client=client,
                    base_url=base_url,
                    case_payload=case_payload,
                    global_vars=global_vars,
                    context_vars=context_vars,
                )
                case_results.append(result)
            else:
                base_name = str(case_payload.get("name", ""))
                for idx, row in enumerate(dataset_rows, start=1):
                    row_label = str(
                        row.get("row_name")
                        or row.get("case_title")
                        or row.get("name")
                        or f"row#{idx}"
                    )
                    result = execute_single_case(
                        client=client,
                        base_url=base_url,
                        case_payload=case_payload,
                        global_vars=global_vars,
                        context_vars=context_vars,
                        row_vars=row,
                        case_name_override=f"{base_name} [{row_label}]",
                    )
                    case_results.append(result)

    total_duration_ms = max(0, int(round((time.perf_counter() - suite_started) * 1000)))
    passed_count = sum(1 for item in case_results if item["status"] == "passed")
    failed_count = len(case_results) - passed_count

    return {
        "run_id": run_id,
        "total": len(case_results),
        "passed": passed_count,
        "failed": failed_count,
        "duration_ms": total_duration_ms,
        "case_results": case_results,
    }


def execute_run_from_files(input_path: Path, output_path: Path) -> dict[str, Any]:
    """Read input JSON, execute the suite, and persist result JSON atomically."""
    input_payload = json.loads(input_path.read_text(encoding="utf-8"))
    result_payload = execute_run(input_payload)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(result_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return result_payload


def test_execute_suite() -> None:
    """Pytest entrypoint invoked by runner_service in an isolated subprocess."""
    input_env = os.environ.get("APIPILOT_RUN_INPUT")
    output_env = os.environ.get("APIPILOT_RUN_OUTPUT")
    assert input_env, "APIPILOT_RUN_INPUT environment variable is required"
    assert output_env, "APIPILOT_RUN_OUTPUT environment variable is required"

    execute_run_from_files(Path(input_env), Path(output_env))
