"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import base64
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


def _build_multipart_payload(
    multipart_body: dict[str, Any],
) -> tuple[dict[str, str], dict[str, tuple[str, bytes, str]], dict[str, Any]]:
    """Split declarative multipart_body into httpx form data, files, and snapshot preview."""
    form_fields: dict[str, str] = {}
    file_parts: dict[str, tuple[str, bytes, str]] = {}
    snapshot: dict[str, Any] = {}

    for field_name, raw_val in multipart_body.items():
        key = str(field_name)
        if isinstance(raw_val, dict) and (
            "filename" in raw_val or "content" in raw_val or "content_base64" in raw_val
        ):
            filename = str(raw_val.get("filename") or f"{key}.bin")
            content_type = str(raw_val.get("content_type") or "application/octet-stream")
            if "content_base64" in raw_val and raw_val["content_base64"] is not None:
                raw_bytes = base64.b64decode(str(raw_val["content_base64"]))
            else:
                text_content = raw_val.get("content")
                raw_bytes = ("" if text_content is None else str(text_content)).encode("utf-8")
            file_parts[key] = (filename, raw_bytes, content_type)
            snapshot[key] = {
                "filename": filename,
                "content_type": content_type,
                "size_bytes": len(raw_bytes),
            }
        elif raw_val is not None:
            str_val = str(raw_val)
            form_fields[key] = str_val
            snapshot[key] = str_val

    return form_fields, file_parts, snapshot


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
    endpoint_response_schema = case_payload.get("endpoint_response_schema")
    effective_context = {**context_vars, **(row_vars or {})}

    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=global_vars,
    )
    target_url = _build_target_url(base_url, rendered_request["path"])
    unresolved_vars = find_unresolved_placeholders(rendered_request)

    request_kwargs: dict[str, Any] = {
        "method": rendered_request["method"],
        "url": target_url,
        "headers": rendered_request["headers"] or None,
        "params": rendered_request["query"] or None,
    }

    timeout_ms = rendered_request.get("timeout_ms")
    if isinstance(timeout_ms, (int, float)) and timeout_ms > 0:
        request_kwargs["timeout"] = float(timeout_ms) / 1000.0

    actual_request: dict[str, Any] = {
        "method": rendered_request["method"],
        "url": target_url,
        "path": rendered_request["path"],
        "headers": rendered_request["headers"],
        "query": rendered_request["query"],
        "json_body": rendered_request["json_body"],
    }
    if timeout_ms is not None:
        actual_request["timeout_ms"] = timeout_ms

    if rendered_request.get("multipart_body") is not None:
        mp_data, mp_files, mp_snapshot = _build_multipart_payload(
            rendered_request["multipart_body"]
        )
        if mp_data:
            request_kwargs["data"] = mp_data
        if mp_files:
            request_kwargs["files"] = mp_files
        elif not mp_data:
            # Ensure multipart/form-data Content-Type even with empty dict
            request_kwargs["files"] = {}
        actual_request["multipart_body"] = mp_snapshot
    elif rendered_request.get("form_body") is not None:
        form_data = {
            str(k): "" if v is None else str(v)
            for k, v in rendered_request["form_body"].items()
        }
        request_kwargs["data"] = form_data
        actual_request["form_body"] = form_data
    elif rendered_request["json_body"] is not None:
        request_kwargs["json"] = rendered_request["json_body"]

    if unresolved_vars:
        actual_request["unresolved_vars"] = unresolved_vars

    started = time.perf_counter()
    try:
        response = client.request(**request_kwargs)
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

    response_headers = dict(response.headers)
    actual_response: dict[str, Any] = {
        "status_code": response.status_code,
        "headers": response_headers,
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
        response_headers=response_headers,
        endpoint_response_schema=(
            endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
        ),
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
