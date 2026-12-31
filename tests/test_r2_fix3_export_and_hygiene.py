"""R2-FIX3 回归：卫生管线防崩、Pytest 导出断言/预算/Cookie/点路径与退避对齐。"""

from __future__ import annotations

import importlib.util
import time
import types
from pathlib import Path
from typing import Any

import httpx
import pytest

from api_pilot.schemas.test_case import (
    AssertionRule,
    GraphQLRequestSpec,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)
from api_pilot.services.pytest_export.templates import _HELPERS_PY


def _load_helpers(tmp_path: Path, name: str) -> Any:
    module_path = tmp_path / f"{name}.py"
    module_path.write_text(_HELPERS_PY, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"r2_fix3_{name}", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _common_kwargs() -> dict[str, Any]:
    return {
        "base_url": "http://mock.test",
        "service_urls": {},
        "default_headers": {},
    }


def _make_spec(
    case_code: str,
    assertions: list[AssertionRule],
    *,
    case_type: str = "positive",
    request: RequestSpec | None = None,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        name=case_code,
        case_type=case_type,  # type: ignore[arg-type]
        request=request or RequestSpec(method="GET", path="/ping"),
        assertions=assertions,
    )


def _helper_step(name: str) -> dict[str, Any]:
    return {
        "kind": "helper",
        "helper": "signer",
        "extract": [{"var_name": name, "jsonpath": "$.value"}],
    }


def _helper_bundle() -> dict[str, Any]:
    return {
        "helper_hooks": {
            "signer": {
                "url": "http://helper.test/sign",
                "method": "POST",
            }
        }
    }


# ---------------------------------------------------------------------------
# FINAL-P2-024：平台卫生管线不因非法/未解析 exists expected 崩溃
# ---------------------------------------------------------------------------


def test_p2_024_hygiene_pipeline_tolerates_invalid_and_unresolved_exists() -> None:
    bad_literal = _make_spec(
        "TC_R2_FIX3_INVALID_EXISTS",
        [
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="jsonpath_exists", target="$.id", expected="present"),
        ],
    )
    graphql_positive = _make_spec(
        "TC_R2_FIX3_GQL_TEMPLATE",
        [
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(
                type="jsonpath_exists",
                target="$.errors",
                expected="{{want}}",
            ),
        ],
        request=RequestSpec(
            method="POST",
            path="/graphql",
            graphql=GraphQLRequestSpec(query="{ ping }"),
        ),
    )
    graphql_negative = _make_spec(
        "TC_R2_FIX3_GQL_NEG_TEMPLATE",
        [
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(
                type="jsonpath_exists",
                target="$.errors",
                expected="{{want}}",
            ),
        ],
        case_type="negative",
        request=RequestSpec(
            method="POST",
            path="/graphql",
            graphql=GraphQLRequestSpec(query="{ broken }"),
        ),
    )

    pre_out, _pre_warnings = apply_pre_grounding_hygiene(
        [bad_literal, graphql_positive, graphql_negative], None
    )
    post_out, _post_warnings = apply_case_hygiene(pre_out, None)

    assert len(pre_out) == 3
    assert len(post_out) == 3
    preserved = next(s for s in pre_out if s.case_code == "TC_R2_FIX3_INVALID_EXISTS")
    assert preserved.assertions[1].expected == "present"
    template_spec = next(s for s in pre_out if s.case_code == "TC_R2_FIX3_GQL_TEMPLATE")
    assert template_spec.assertions[1].expected == "{{want}}"


# ---------------------------------------------------------------------------
# FINAL-P2-024：导出 _HELPERS_PY 对齐 exists 严格语义与 unresolved 检测
# ---------------------------------------------------------------------------


def test_p2_024_export_check_assertions_rejects_unresolved_and_invalid_exists(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "p2_024_export")
    resp = httpx.Response(200, json={"flag": True})
    body = {"flag": True}

    with pytest.raises(ValueError, match="Unresolved template variable"):
        helpers._parse_exists_expected("{{missing_flag}}")
    with pytest.raises(ValueError, match="Invalid boolean expected"):
        helpers._parse_exists_expected("present")

    with pytest.raises(AssertionError, match="Unresolved template variable"):
        helpers.check_assertions(
            [
                {
                    "type": "jsonpath_exists",
                    "target": "$.flag",
                    "expected": "{{missing_flag}}",
                }
            ],
            resp,
            body,
            5.0,
            {},
        )
    with pytest.raises(AssertionError, match="Invalid boolean expected"):
        helpers.check_assertions(
            [
                {
                    "type": "jsonpath_exists",
                    "target": "$.flag",
                    "expected": "present",
                }
            ],
            resp,
            body,
            5.0,
            {},
        )
    with pytest.raises(AssertionError, match="Invalid boolean expected"):
        helpers.check_assertions(
            [
                {
                    "type": "header_exists",
                    "target": "X-Flag",
                    "expected": "present",
                }
            ],
            resp,
            body,
            5.0,
            {},
        )

    helpers.check_assertions(
        [
            {
                "type": "jsonpath_exists",
                "target": "$.{{field}}",
                "expected": "{{want}}",
            }
        ],
        resp,
        body,
        5.0,
        {"field": "flag", "want": True},
    )


# ---------------------------------------------------------------------------
# FINAL-P2-020：导出 run_case 联合 pre_vars + post_vars Helper 上限 8
# ---------------------------------------------------------------------------


def test_p2_020_export_combined_helper_budget_blocks_over_limit(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "p2_020_export")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"value": "ok", "ok": True})

    case_def = {
        "pre_vars": [_helper_step(f"pre_{i}") for i in range(5)],
        "post_vars": [_helper_step(f"post_{i}") for i in range(5)],
        "request": {"method": "GET", "path": "/budget"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(
            RuntimeError,
            match=r"Combined pre_vars and post_vars helper hook calls \(10\) "
            r"exceeded maximum limit \(8\)",
        ):
            helpers.run_case(
                client,
                case_def,
                ctx={},
                bundle_config=_helper_bundle(),
                **_common_kwargs(),
            )


def test_p2_020_export_combined_helper_budget_allows_limit(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "p2_020_export_boundary")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"value": "ok", "ok": True})

    case_def = {
        "pre_vars": [_helper_step(f"pre_{i}") for i in range(4)],
        "post_vars": [_helper_step(f"post_{i}") for i in range(4)],
        "request": {"method": "GET", "path": "/budget"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            ctx={},
            bundle_config=_helper_bundle(),
            **_common_kwargs(),
        )


# ---------------------------------------------------------------------------
# FINAL-P2-066：for_each 点路径、persist_cookies=False 防泄漏与默认退避因子
# ---------------------------------------------------------------------------


def test_p2_066_export_for_each_dotted_items_var(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "for_each_dot")
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    case_def = {
        "for_each": {"items_var": "data.items", "item_alias": "cur"},
        "request": {"method": "GET", "path": "/items/{{cur.id}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            ctx={"data": {"items": [{"id": 1}, {"id": 2}]}},
            bundle_config={"persist_cookies": False},
            **_common_kwargs(),
        )
    assert paths == ["/items/1", "/items/2"]


def test_p2_066_export_persist_cookies_false_never_leaks_within_case(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "cookies_scope")
    seen_cookies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie", ""))
        count = len(seen_cookies)
        headers = (
            {"Set-Cookie": "sid=leak_me; Path=/"} if count == 1 else {}
        )
        return httpx.Response(200, json={"ok": True}, headers=headers)

    for_each_case = {
        "for_each": {
            "items_var": "items",
            "item_alias": "cur",
            "index_alias": "idx",
        },
        "request": {
            "method": "GET",
            "path": "/iter/{{idx}}",
            "cookies": {"explicit": "keep"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            for_each_case,
            ctx={"items": ["a", "b"]},
            bundle_config={"persist_cookies": False},
            **_common_kwargs(),
        )
    assert len(seen_cookies) == 2
    assert all("explicit=keep" in item for item in seen_cookies)
    assert all("sid=leak_me" not in item for item in seen_cookies)

    seen_cookies.clear()
    repeat_case = {
        "request": {
            "method": "GET",
            "path": "/repeat",
            "repeat": 2,
            "cookies": {"explicit": "keep"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            repeat_case,
            ctx={},
            bundle_config={"persist_cookies": False},
            **_common_kwargs(),
        )
    assert len(seen_cookies) == 2
    assert all("explicit=keep" in item for item in seen_cookies)
    assert all("sid=leak_me" not in item for item in seen_cookies)

    seen_cookies.clear()
    retry_case = {
        "request": {
            "method": "GET",
            "path": "/retry",
            "cookies": {"explicit": "keep"},
            "retry": {
                "max_retries": 1,
                "backoff_ms": 0,
                "retry_on_status_codes": [503],
            },
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    attempts = 0

    def retry_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        seen_cookies.append(request.headers.get("cookie", ""))
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                503,
                json={"ok": False},
                headers={"Set-Cookie": "sid=leak_me; Path=/"},
            )
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(retry_handler)) as client:
        helpers.run_case(
            client,
            retry_case,
            ctx={},
            bundle_config={"persist_cookies": False},
            **_common_kwargs(),
        )
    assert len(seen_cookies) == 2
    assert all("explicit=keep" in item for item in seen_cookies)
    assert all("sid=leak_me" not in item for item in seen_cookies)


def test_p2_066_export_persist_cookies_false_clears_sse_retry(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "cookies_sse")
    seen_cookies: list[str] = []
    responses = iter(
        [
            httpx.Response(
                503,
                text="unavailable",
                headers={"Set-Cookie": "sid=leak_me; Path=/"},
            ),
            httpx.Response(
                200,
                text='data: {"ok": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie", ""))
        return next(responses)

    case_def = {
        "request": {
            "method": "GET",
            "path": "/stream",
            "stream_mode": "sse",
            "retry": {
                "max_retries": 1,
                "backoff_ms": 0,
                "retry_on_status_codes": [503],
            },
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            ctx={},
            bundle_config={"persist_cookies": False},
            **_common_kwargs(),
        )
    assert len(seen_cookies) == 2
    assert all("sid=leak_me" not in item for item in seen_cookies)


def test_p2_066_export_default_backoff_multiplier_is_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helpers = _load_helpers(tmp_path, "backoff_default")
    sleeps: list[float] = []
    monkeypatch.setattr(
        helpers,
        "time",
        types.SimpleNamespace(
            sleep=sleeps.append,
            perf_counter=time.perf_counter,
            monotonic=time.monotonic,
            time=time.time,
        ),
    )
    statuses = [503, 503, 200]

    def handler(_request: httpx.Request) -> httpx.Response:
        code = statuses.pop(0) if statuses else 200
        return httpx.Response(code, json={"ok": code == 200})

    case_def = {
        "request": {
            "method": "GET",
            "path": "/retry",
            "retry": {"max_retries": 2, "backoff_ms": 10},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            ctx={},
            bundle_config={},
            **_common_kwargs(),
        )
    assert sleeps == pytest.approx([0.01, 0.02])
