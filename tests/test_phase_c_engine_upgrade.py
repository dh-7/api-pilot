"""Tests for Phase C (T16~T18): dynamic functions, 5-source extract, skipped, retry, poll_until."""

from __future__ import annotations

import base64
import hashlib
import hmac
import socket
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI, Header, Request, Response
from pydantic import ValidationError

from api_pilot.engine.extractor import (
    find_unresolved_placeholders,
    render_template,
)
from api_pilot.engine.test_executor import execute_run
from api_pilot.schemas.test_case import (
    AssertionRule,
    ExtractRule,
    LoadProfile,
    PollConfig,
    RequestSpec,
    RetryPolicy,
    TestCaseSpec,
    dump_extract_rule,
)
from api_pilot.services.report_exporter import export_run_html_report, export_run_junit_xml


def _build_engine_target_app() -> tuple[FastAPI, dict[str, int]]:
    app = FastAPI(title="PhaseCEngineTarget")
    state: dict[str, int] = {
        "flaky_get_calls": 0,
        "post_calls": 0,
        "poll_calls": 0,
        "teardown_calls": 0,
    }

    @app.post("/login-cookie")
    def login_cookie(response: Response) -> dict[str, Any]:
        response.set_cookie(key="sid", value="sess_secret_987654")
        response.headers["X-Request-Id"] = "req-abc-123"
        response.headers["ETag"] = '"etag-v1"'
        response.headers["Location"] = "/resources/42"
        return {"code": 0, "data": {"msg": "ticket=TK-9988"}}

    @app.get("/check-cookie")
    def check_cookie(request: Request) -> dict[str, Any]:
        return {"cookie_sid": request.cookies.get("sid")}

    @app.get("/verify-sig")
    def verify_sig(
        x_sig: str | None = Header(default=None),
        x_ts: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return {"sig": x_sig, "ts": x_ts}

    @app.get("/flaky-get")
    def flaky_get(response: Response) -> dict[str, Any]:
        state["flaky_get_calls"] += 1
        if state["flaky_get_calls"] < 3:
            response.status_code = 503
            return {"status": "unavailable"}
        return {"status": "ok", "calls": state["flaky_get_calls"]}

    @app.post("/non-idempotent")
    def non_idempotent(response: Response) -> dict[str, Any]:
        state["post_calls"] += 1
        response.status_code = 503
        return {"calls": state["post_calls"]}

    @app.get("/async-job")
    def async_job() -> dict[str, Any]:
        state["poll_calls"] += 1
        job_status = "done" if state["poll_calls"] >= 3 else "running"
        return {"status": job_status, "attempt": state["poll_calls"]}

    @app.get("/fail-now")
    def fail_now(response: Response) -> dict[str, Any]:
        response.status_code = 500
        return {"error": "setup_boom"}

    @app.delete("/cleanup")
    def cleanup() -> dict[str, Any]:
        state["teardown_calls"] += 1
        return {"cleaned": True}

    return app, state


@pytest.fixture(scope="module")
def engine_server() -> Iterator[tuple[str, dict[str, int]]]:
    host_app, state = _build_engine_target_app()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(host_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started

    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


def test_dynamic_functions_nested_and_validation_and_exclusivity() -> None:
    """T16/T18: allow-listed functions with nested vars, error rejection, and schema exclusivity."""
    errors: list[str] = []
    secret = "my-key"
    msg = "hello-world"
    expected_hmac = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    expected_b64 = base64.b64encode(b"user:alice").decode()

    rendered = render_template(
        {
            "ts": "{{$timestamp}}",
            "ts_ms": "{{$timestamp_ms}}",
            "uid": "{{$uuid}}",
            "num": "{{$random_int(10, 20)}}",
            "dt": "{{$random_date(%Y-%m-%d)}}",
            "offset": "{{$date_offset(days=1, hours=0, fmt=%Y-%m-%d)}}",
            "md5": "{{$md5(abc)}}",
            "sha": "{{$sha256(abc)}}",
            "sig": "{{$hmac_sha256({{sec}}, {{payload}})}}",
            "b64": "{{$base64_encode(user:{{uname}})}}",
            "b64_dec": f"{{{{$base64_decode({expected_b64})}}}}",
        },
        context_vars={"sec": secret, "payload": msg, "uname": "alice"},
        render_errors=errors,
    )
    assert errors == []
    assert rendered["ts"].isdigit()
    assert len(rendered["uid"]) == 36
    assert 10 <= int(rendered["num"]) <= 20
    assert rendered["md5"] == hashlib.md5(b"abc").hexdigest()
    assert rendered["sha"] == hashlib.sha256(b"abc").hexdigest()
    assert rendered["sig"] == expected_hmac
    assert rendered["b64"] == expected_b64
    assert rendered["b64_dec"] == "user:alice"

    # Disallowed / invalid function produces explicit error and stays unresolved
    bad_errors: list[str] = []
    bad_rendered = render_template("{{$eval(1+1)}}", render_errors=bad_errors)
    assert bad_errors and "Unsupported dynamic function" in bad_errors[0]
    assert find_unresolved_placeholders(bad_rendered) == ["$eval(1+1)"]

    # ExtractRule serialization cleanly avoids duplicate jsonpath/expression keys
    json_rule = ExtractRule(var_name="uid", jsonpath="$.id")
    assert dump_extract_rule(json_rule) == {"var_name": "uid", "jsonpath": "$.id"}
    hdr_rule = ExtractRule(
        var_name="req_id",
        source="header",
        expression="X-Request-Id",
        required=True,
    )
    assert dump_extract_rule(hdr_rule) == {
        "var_name": "req_id",
        "source": "header",
        "expression": "X-Request-Id",
        "required": True,
    }

    # Mutual exclusivity guards
    with pytest.raises(ValidationError):
        RequestSpec(
            method="GET",
            path="/x",
            repeat=2,
            poll_until=PollConfig(
                until_assertions=[AssertionRule(type="status_code", expected=200)]
            ),
        )
    with pytest.raises(ValidationError):
        TestCaseSpec(
            name="conflict",
            case_type="positive",
            load_profile=LoadProfile(concurrency=2, total_requests=4),
            request=RequestSpec(method="GET", path="/x", retry=RetryPolicy(max_retries=1)),
        )


def test_five_source_extraction_explicit_cookie_and_zero_cookie_pollution(
    engine_server: tuple[str, dict[str, int]],
) -> None:
    """T16: extract header/cookie/regex/text, send explicit cookie without leaking to next case."""
    base_url, _state = engine_server
    result = execute_run(
        {
            "run_id": 10,
            "base_url": base_url,
            "global_vars": {},
            "mask_request_headers": True,
            "cases": [
                {
                    "case_id": 1,
                    "case_code": "TC_LOGIN",
                    "name": "Login sets cookie and headers",
                    "request": {"method": "POST", "path": "/login-cookie"},
                    "extract": [
                        {
                            "var_name": "sid",
                            "source": "cookie",
                            "expression": "sid",
                            "required": True,
                            "sensitive": True,
                        },
                        {
                            "var_name": "req_id",
                            "source": "header",
                            "expression": "x-request-id",
                            "required": True,
                        },
                        {"var_name": "etag", "source": "header", "expression": "ETag"},
                        {"var_name": "loc", "source": "header", "expression": "Location"},
                        {
                            "var_name": "ticket",
                            "source": "regex",
                            "expression": r"ticket=(TK-\d+)",
                            "required": True,
                        },
                        {"var_name": "raw_txt", "source": "text", "expression": "strip"},
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "case_code": "TC_WITH_COOKIE",
                    "name": "Explicit cookie works and snapshot masks secret",
                    "request": {
                        "method": "GET",
                        "path": "/check-cookie",
                        "cookies": {"sid": "{{sid}}"},
                        "headers": {"X-From-Ticket": "{{ticket}}"},
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.cookie_sid", "expected": "{{sid}}"},
                    ],
                },
                {
                    "case_id": 3,
                    "case_code": "TC_NO_COOKIE",
                    "name": "Unauthenticated case has zero cookie pollution",
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.cookie_sid", "expected": None},
                    ],
                },
                {
                    "case_id": 4,
                    "case_code": "TC_MISSING_REQ_EXTRACT",
                    "name": "Missing required extraction fails case",
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "extract": [
                        {
                            "var_name": "must_exist",
                            "source": "header",
                            "expression": "X-Not-There",
                            "required": True,
                        },
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert result["total"] == 4
    assert result["passed"] == 3
    assert result["failed"] == 1
    assert result["skipped"] == 0

    # Sensitive cookie was masked in actual_request snapshot
    c2 = result["case_results"][1]
    assert "sess_secret_987654" not in str(c2["actual_request"])
    # Required missing extraction caused failure
    c4 = result["case_results"][3]
    assert c4["status"] == "failed"
    assert "X-Not-There" in (c4["error_msg"] or "")


def test_setup_fail_fast_depends_on_skip_and_teardown_guaranteed(
    engine_server: tuple[str, dict[str, int]],
) -> None:
    """T17: setup failure fail-fasts main cases while teardown still runs; depends_on skips."""
    base_url, state = engine_server
    state["teardown_calls"] = 0

    # 1) Setup fails -> main skipped, teardown still runs
    res_setup_fail = execute_run(
        {
            "run_id": 11,
            "base_url": base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "case_code": "SETUP_1",
                    "name": "Broken setup",
                    "phase": "setup",
                    "request": {"method": "GET", "path": "/fail-now"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "case_code": "MAIN_1",
                    "name": "Main case should skip",
                    "phase": "main",
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 3,
                    "case_code": "TD_1",
                    "name": "Guaranteed teardown",
                    "phase": "teardown",
                    "request": {"method": "DELETE", "path": "/cleanup"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert res_setup_fail["total"] == 3
    assert res_setup_fail["passed"] == 1
    assert res_setup_fail["failed"] == 1
    assert res_setup_fail["skipped"] == 1
    assert res_setup_fail["total"] == (
        res_setup_fail["passed"] + res_setup_fail["failed"] + res_setup_fail["skipped"]
    )
    assert state["teardown_calls"] == 1
    assert res_setup_fail["case_results"][1]["status"] == "skipped"

    # Verify JUnit XML & HTML handle 4-state skipped cleanly
    xml_out = export_run_junit_xml(res_setup_fail, res_setup_fail["case_results"])
    root = ET.fromstring(xml_out)
    ts = root.find("testsuite")
    assert ts is not None
    assert ts.attrib["skipped"] == "1"
    assert ts.find("testcase[@name='Main case should skip']/skipped") is not None
    html_out = export_run_html_report(res_setup_fail, res_setup_fail["case_results"])
    assert "Skipped (1)" in html_out

    # 2) depends_on skips downstream when upstream fails
    res_dep = execute_run(
        {
            "run_id": 12,
            "base_url": base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 10,
                    "case_code": "STEP_A",
                    "name": "Step A fails",
                    "request": {"method": "GET", "path": "/fail-now"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 11,
                    "case_code": "STEP_B",
                    "name": "Step B depends on A",
                    "depends_on": ["STEP_A"],
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 12,
                    "case_code": "STEP_C",
                    "name": "Step C independent passes",
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert res_dep["passed"] == 1
    assert res_dep["failed"] == 1
    assert res_dep["skipped"] == 1
    assert res_dep["case_results"][1]["status"] == "skipped"


def test_safe_retry_non_idempotent_guard_and_poll_until(
    engine_server: tuple[str, dict[str, int]],
) -> None:
    """T18: GET retries 503 with backoff, POST blocks auto-retry by default, poll_until succeeds."""
    base_url, state = engine_server
    state["flaky_get_calls"] = 0
    state["post_calls"] = 0
    state["poll_calls"] = 0

    result = execute_run(
        {
            "run_id": 13,
            "base_url": base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "Flaky GET recovers on attempt 3",
                    "request": {
                        "method": "GET",
                        "path": "/flaky-get",
                        "retry": {
                            "max_retries": 3,
                            "backoff_ms": 50,
                            "backoff_multiplier": 1.5,
                            "retry_on_status_codes": [503],
                        },
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "name": "POST non-idempotent blocks retry by default",
                    "request": {
                        "method": "POST",
                        "path": "/non-idempotent",
                        "retry": {
                            "max_retries": 3,
                            "backoff_ms": 50,
                            "retry_on_status_codes": [503],
                            "allow_non_idempotent": False,
                        },
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 3,
                    "name": "Async job poll_until done",
                    "request": {
                        "method": "GET",
                        "path": "/async-job",
                        "poll_until": {
                            "interval_ms": 50,
                            "timeout_ms": 3000,
                            "until_assertions": [
                                {"type": "jsonpath_eq", "target": "$.status", "expected": "done"}
                            ],
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.status", "expected": "done"},
                    ],
                },
            ],
        }
    )
    c_get, c_post, c_poll = result["case_results"]
    assert c_get["status"] == "passed"
    assert c_get["attempts"] == 3
    assert len(c_get["actual_response"]["attempt_history"]) == 3

    assert c_post["status"] == "failed"
    assert c_post["attempts"] == 1
    assert state["post_calls"] == 1
    assert "non-idempotent" in c_post["actual_response"]["retry_blocked_reason"].lower()

    assert c_poll["status"] == "passed"
    assert c_poll["attempts"] == 3
    assert c_poll["actual_response"]["poll_timed_out"] is False
