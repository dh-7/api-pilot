"""Isolated Pytest subprocess executor for TestCaseSpec suites."""

from __future__ import annotations

import asyncio
import base64
import http.cookiejar
import json
import math
import os
import sys
import time
import urllib.request
from collections import Counter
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


class _NoStoreCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Cookie policy preventing httpx from storing Set-Cookie headers across requests."""

    def set_ok(
        self,
        cookie: http.cookiejar.Cookie,
        request: urllib.request.Request,
    ) -> bool:
        return False


def _disable_cookie_persistence(client: httpx.Client | httpx.AsyncClient) -> None:
    """Clear stored cookies and attach a non-persisting cookie policy."""
    client.cookies.clear()
    client.cookies.jar.set_policy(_NoStoreCookiePolicy())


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


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute a linear-interpolated percentile from sorted numeric values."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(sorted_values[low], 2)
    fraction = rank - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * fraction
    return round(val, 2)


def _prepare_request_kwargs(
    base_url: str,
    rendered_request: dict[str, Any],
    unresolved_vars: list[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build httpx request kwargs and sanitized actual_request snapshot."""
    target_url = _build_target_url(base_url, rendered_request["path"])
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

    return request_kwargs, actual_request


async def _run_concurrent_load(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """Execute concurrent async requests inside the subprocess and aggregate load metrics."""
    concurrency = max(1, min(200, int(load_profile.get("concurrency", 5))))
    total_requests = max(1, min(5000, int(load_profile.get("total_requests", 10))))
    timeout_seconds = max(1.0, min(300.0, float(load_profile.get("timeout_seconds", 30.0))))

    semaphore = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    status_counter: Counter[int] = Counter()
    network_errors = 0
    last_response: httpx.Response | None = None
    first_actual_request: dict[str, Any] = {}

    async with httpx.AsyncClient(timeout=timeout_seconds) as async_client:
        _disable_cookie_persistence(async_client)

        async def _send_one(idx: int) -> None:
            nonlocal network_errors, last_response, first_actual_request
            rendered = render_request_spec(
                raw_request,
                context_vars=effective_context,
                global_vars=global_vars,
            )
            unresolved = find_unresolved_placeholders(rendered)
            req_kwargs, req_snapshot = _prepare_request_kwargs(base_url, rendered, unresolved)
            if idx == 0:
                first_actual_request = req_snapshot
            async with semaphore:
                req_start = time.perf_counter()
                try:
                    resp = await async_client.request(**req_kwargs)
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    status_counter[resp.status_code] += 1
                    last_response = resp
                except Exception:
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    network_errors += 1

        suite_start = time.perf_counter()
        await asyncio.gather(*(_send_one(i) for i in range(total_requests)))
        total_wall_ms = max(1, int(round((time.perf_counter() - suite_start) * 1000)))

    sorted_lat = sorted(latencies_ms)
    success_count = sum(cnt for code, cnt in status_counter.items() if 200 <= code < 400)
    failed_http_count = sum(cnt for code, cnt in status_counter.items() if code >= 400)
    total_errors = network_errors + failed_http_count
    avg_ms = round(sum(sorted_lat) / len(sorted_lat), 2) if sorted_lat else 0.0
    rps = round(total_requests / (total_wall_ms / 1000.0), 2)

    load_metrics: dict[str, Any] = {
        "concurrency": concurrency,
        "total_requests": total_requests,
        "success_count": success_count,
        "http_error_count": failed_http_count,
        "network_error_count": network_errors,
        "error_rate": round(total_errors / total_requests, 4),
        "rps": rps,
        "min_ms": round(sorted_lat[0], 2) if sorted_lat else 0.0,
        "avg_ms": avg_ms,
        "p95_ms": _percentile(sorted_lat, 95.0),
        "p99_ms": _percentile(sorted_lat, 99.0),
        "max_ms": round(sorted_lat[-1], 2) if sorted_lat else 0.0,
        "status_counts": {str(k): v for k, v in sorted(status_counter.items())},
        "dominant_status": status_counter.most_common(1)[0][0] if status_counter else 0,
        "total_duration_ms": total_wall_ms,
    }
    return load_metrics, first_actual_request, last_response, total_wall_ms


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
    load_profile = case_payload.get("load_profile")
    effective_context = {**context_vars, **(row_vars or {})}

    if isinstance(load_profile, dict) and load_profile:
        load_metrics, actual_request, last_resp, duration_ms = asyncio.run(
            _run_concurrent_load(
                base_url,
                raw_request,
                effective_context,
                global_vars,
                load_profile,
            )
        )
        unresolved_vars = list(actual_request.get("unresolved_vars") or [])
        response_json: Any = None
        response_headers: dict[str, str] = {}
        resp_status = 0
        resp_text = ""
        if last_resp is not None:
            resp_status = int(load_metrics.get("dominant_status") or last_resp.status_code)
            response_headers = dict(last_resp.headers)
            resp_text = last_resp.text[:_MAX_TEXT_PREVIEW]
            try:
                response_json = last_resp.json()
            except ValueError:
                response_json = None

        if response_json is not None:
            extract_variables(response_json, extract_rules, context_vars)

        actual_response: dict[str, Any] = {
            "status_code": resp_status,
            "headers": response_headers,
            "json": response_json,
            "text": resp_text,
            "duration_ms": duration_ms,
            "load_metrics": load_metrics,
        }
        assertion_results = evaluate_assertions(
            assertions,
            status_code=resp_status,
            response_json=response_json,
            duration_ms=duration_ms,
            response_headers=response_headers,
            endpoint_response_schema=(
                endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
            ),
            context_vars=effective_context,
            global_vars=global_vars,
            load_metrics=load_metrics,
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

    rendered_request = render_request_spec(
        raw_request,
        context_vars=effective_context,
        global_vars=global_vars,
    )
    unresolved_vars = find_unresolved_placeholders(rendered_request)
    request_kwargs, actual_request = _prepare_request_kwargs(
        base_url,
        rendered_request,
        unresolved_vars,
    )
    delay_before_ms = rendered_request.get("delay_before_ms")
    if isinstance(delay_before_ms, (int, float)) and delay_before_ms > 0:
        time.sleep(float(delay_before_ms) / 1000.0)

    repeat_count = max(1, int(rendered_request.get("repeat") or 1))
    repeat_statuses: list[int] = []
    response: httpx.Response | None = None
    client.cookies.clear()
    started = time.perf_counter()
    try:
        for _ in range(repeat_count):
            response = client.request(**request_kwargs)
            repeat_statuses.append(response.status_code)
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

    assert response is not None
    response_json = None
    try:
        response_json = response.json()
    except ValueError:
        response_json = None

    response_headers = dict(response.headers)
    actual_response = {
        "status_code": response.status_code,
        "headers": response_headers,
        "json": response_json,
        "text": response.text[:_MAX_TEXT_PREVIEW],
        "duration_ms": duration_ms,
    }
    if repeat_count > 1:
        actual_response["repeat_count"] = repeat_count
        actual_response["repeat_statuses"] = repeat_statuses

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


def _execute_case_entry(
    client: httpx.Client,
    base_url: str,
    case_payload: dict[str, Any],
    global_vars: dict[str, Any],
    context_vars: dict[str, Any],
    case_results: list[dict[str, Any]],
) -> None:
    """Execute a single case or expand its DDT dataset_rows."""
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
        return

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


def execute_run(input_payload: dict[str, Any]) -> dict[str, Any]:
    """Execute an ordered batch of cases (setup -> main -> guaranteed teardown)."""
    run_id = input_payload.get("run_id")
    base_url = str(input_payload.get("base_url", ""))
    global_vars = dict(input_payload.get("global_vars") or {})
    cases = list(input_payload.get("cases") or [])

    setup_cases = [c for c in cases if str(c.get("phase") or "main") == "setup"]
    main_cases = [c for c in cases if str(c.get("phase") or "main") not in {"setup", "teardown"}]
    teardown_cases = [c for c in cases if str(c.get("phase") or "main") == "teardown"]

    context_vars: dict[str, Any] = {}
    case_results: list[dict[str, Any]] = []
    suite_started = time.perf_counter()

    with httpx.Client(timeout=30.0) as client:
        _disable_cookie_persistence(client)
        try:
            for case_payload in setup_cases + main_cases:
                _execute_case_entry(
                    client,
                    base_url,
                    case_payload,
                    global_vars,
                    context_vars,
                    case_results,
                )
        finally:
            for case_payload in teardown_cases:
                try:
                    _execute_case_entry(
                        client,
                        base_url,
                        case_payload,
                        global_vars,
                        context_vars,
                        case_results,
                    )
                except Exception as exc:
                    case_results.append(
                        {
                            "case_id": case_payload.get("case_id"),
                            "case_name": str(case_payload.get("name", "")),
                            "status": "error",
                            "duration_ms": 0,
                            "actual_request": {},
                            "actual_response": {},
                            "assertion_results": [],
                            "error_msg": f"Teardown execution failed: {exc}",
                        }
                    )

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
