"""R1-WP09a 回归测试：WS 累计字节预算、深层 JSON 防护、条件依赖闭包与单用例异常隔离。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from api_pilot.engine import (
    case_runner,
    pre_vars,
    suite_runner,
    test_executor as test_executor_mod,
    ws_transport,
)

_DEEP_JSON = "[" * 200 + "1" + "]" * 200


class _FakeSocket:
    def settimeout(self, value: float | None) -> None:
        _ = value

    def close(self) -> None:
        return None


class _FakeWSConnection:
    def __init__(self, incoming: list[str | bytes]) -> None:
        self.response = type("_FakeResp", (), {"headers": {"X-Test": "ws"}})()
        self.subprotocol = None
        self.close_code = 1000
        self._incoming = list(incoming)
        self.sent: list[str] = []

    def __enter__(self) -> _FakeWSConnection:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False

    def send(self, data: str) -> None:
        self.sent.append(data)

    def recv(self, timeout: float | None = None) -> str | bytes:
        _ = timeout
        if not self._incoming:
            raise RuntimeError("fake websocket queue exhausted")
        return self._incoming.pop(0)


def _install_fake_ws(
    monkeypatch: pytest.MonkeyPatch,
    incoming: list[str | bytes],
) -> _FakeWSConnection:
    fake_conn = _FakeWSConnection(incoming)
    fake_sock = _FakeSocket()

    def _fake_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
    ) -> _FakeSocket:
        _ = address, timeout
        return fake_sock

    def _fake_ws_connect(url: str, **kwargs: object) -> _FakeWSConnection:
        _ = url, kwargs
        return fake_conn

    monkeypatch.setattr(ws_transport.socket, "create_connection", _fake_create_connection)
    monkeypatch.setattr(ws_transport, "ws_connect", _fake_ws_connect)
    return fake_conn


def test_ws_cumulative_response_budget_truncates_and_marks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frames = ["a" * 100 for _ in range(5)]
    _install_fake_ws(monkeypatch, frames)
    direct = ws_transport.execute_websocket_request(
        "ws://127.0.0.1:8765/ws",
        steps=[{"action": "recv"} for _ in range(5)],
        allow_private_networks=True,
        max_response_bytes=250,
    )
    direct_ws = direct["websocket"]
    assert direct_ws["truncated"] is True
    assert direct_ws["message_count"] == 3
    assert len(direct_ws["concat_text"].encode("utf-8")) == 250
    assert sum(len(m["data"].encode("utf-8")) for m in direct_ws["messages"]) == 250

    _install_fake_ws(monkeypatch, frames)
    case_payload = {
        "case_id": 1,
        "name": "ws budget",
        "request": {
            "method": "GET",
            "path": "/ws",
            "websocket": {
                "steps": [{"action": "recv"} for _ in range(5)],
                "connect_timeout_ms": 1000,
            },
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 101}],
    }
    transport = httpx.MockTransport(lambda _request: httpx.Response(500))
    with httpx.Client(transport=transport) as dummy_client:
        result = case_runner._execute_single_request_core(
            dummy_client,
            "http://127.0.0.1:8765",
            case_payload,
            {},
            {},
            allow_private_networks=True,
            max_response_bytes=250,
        )
    assert result["status"] == "passed", result.get("error_msg")
    ws_snap = result["actual_response"]["websocket"]
    assert ws_snap["truncated"] is True
    assert ws_snap["message_count"] == 3
    assert len(ws_snap["concat_text"].encode("utf-8")) <= 250


def test_deep_json_frames_poll_repeat_and_helper_responses_do_not_recurse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert ws_transport._try_parse_json_frame(_DEEP_JSON) is None

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_DEEP_JSON,
            headers={"Content-Type": "application/json"},
        )

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **_kw: httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    result = test_executor_mod.execute_run(
        {
            "run_id": 9901,
            "base_url": "http://127.0.0.1:8080",
            "allow_private_network_urls": True,
            "cases": [
                {
                    "case_id": 21,
                    "case_code": "DEEP_POLL",
                    "name": "deep poll",
                    "request": {
                        "method": "GET",
                        "path": "/deep",
                        "poll_until": {
                            "interval_ms": 50,
                            "timeout_ms": 500,
                            "until_assertions": [{"type": "status_code", "expected": 200}],
                        },
                    },
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
                {
                    "case_id": 22,
                    "case_code": "DEEP_REPEAT",
                    "name": "deep repeat",
                    "request": {"method": "GET", "path": "/deep", "repeat": 2},
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
            ],
        }
    )
    assert result["total"] == 2
    assert result["passed"] == 2, result["case_results"]

    def _helper_factory(**_kwargs: Any) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(_handler))

    extracted, meta, status_code, resp_len, err = pre_vars._invoke_single_helper_hook(
        helper_name="deep",
        hook_cfg={"url": "http://127.0.0.1:9000/helper", "method": "POST"},
        rel_path=None,
        raw_query=None,
        raw_json_body=None,
        extract_rules=[],
        step_sensitive=False,
        context_vars={},
        global_vars={},
        sensitive_snapshot_fn=lambda: (),
        record_sensitive_fn=lambda _values: None,
        allow_private_networks=True,
        allowed_target_hosts=(),
        default_verify_tls=True,
        sync_client_factory=_helper_factory,
        secret_keys=frozenset(),
    )
    assert err is None
    assert status_code == 200
    assert resp_len == len(_DEEP_JSON.encode("utf-8"))
    assert extracted == {}
    assert meta == {}


def _pre_var_when_case(when: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": 31,
        "case_code": "DEP_WHEN",
        "name": "cond consumer",
        "pre_vars": [{"name": "cond_out", "expr": "1", "when": when}],
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [{"type": "status_code", "expected": 200}],
    }


def test_condition_dependency_closure_and_conservative_collection() -> None:
    variants = [
        {"left": "flag_var", "operator": "eq", "right": "1"},
        {"left": "{{flag_var}}", "operator": "eq", "right": "1"},
        {"left": "1", "operator": "eq", "right": "{{flag_var}}"},
    ]
    for when in variants:
        case = _pre_var_when_case(when)
        refs = suite_runner._extract_referenced_vars(case)
        assert "flag_var" in refs, when
        assert suite_runner._is_stateless_independent(case, {"flag_var"}) is False

    skip_case = {
        "case_id": 32,
        "case_code": "DEP_SKIP",
        "name": "skip right consumer",
        "request": {"method": "GET", "path": "/ok"},
        "skip_if": {"left": "1", "operator": "eq", "right": "{{flag_var}}"},
    }
    assert "flag_var" in suite_runner._extract_referenced_vars(skip_case)

    cond_prod_case = {
        "request": {"method": "GET", "path": "/ok"},
        "pre_vars": [
            {
                "name": "maybe_var",
                "expr": "1",
                "when": {"left": "1", "operator": "eq", "right": "1"},
            },
            {"name": "derived", "expr": "{{maybe_var}}"},
        ],
    }
    cond_refs = suite_runner._extract_referenced_vars(cond_prod_case)
    assert "maybe_var" in cond_refs
    assert suite_runner._is_stateless_independent(cond_prod_case, {"maybe_var"}) is False


def test_dependents_only_skips_cases_conditionally_referencing_failed_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/fail":
            return httpx.Response(500, json={"err": True})
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **_kw: httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    cases: list[dict[str, Any]] = [
        {
            "case_id": 41,
            "case_code": "S_FAIL",
            "name": "setup fail",
            "phase": "setup",
            "request": {"method": "GET", "path": "/fail"},
            "extract": [
                {"var_name": "flag_var", "source": "json", "expression": "$.flag"}
            ],
            "assertions": [{"type": "status_code", "expected": 200}],
        }
    ]
    when_variants = [
        {"left": "flag_var", "operator": "eq", "right": "1"},
        {"left": "{{flag_var}}", "operator": "eq", "right": "1"},
        {"left": "1", "operator": "eq", "right": "{{flag_var}}"},
    ]
    for idx, when in enumerate(when_variants, start=1):
        cases.append(
            {
                "case_id": 41 + idx,
                "case_code": f"M_WHEN_{idx}",
                "name": f"when {idx}",
                "request": {"method": "GET", "path": "/ok"},
                "pre_vars": [{"name": "cond_out", "expr": "1", "when": when}],
                "assertions": [{"type": "status_code", "expected": 200}],
            }
        )
    cases.append(
        {
            "case_id": 45,
            "case_code": "M_SKIP_RIGHT",
            "name": "skip right",
            "request": {"method": "GET", "path": "/ok"},
            "skip_if": {"left": "1", "operator": "eq", "right": "{{flag_var}}"},
            "assertions": [{"type": "status_code", "expected": 200}],
        }
    )
    cases.append(
        {
            "case_id": 46,
            "case_code": "M_UNRELATED",
            "name": "unrelated when",
            "request": {"method": "GET", "path": "/ok"},
            "pre_vars": [
                {
                    "name": "other_out",
                    "expr": "1",
                    "when": {"left": "other_var", "operator": "eq", "right": "1"},
                }
            ],
            "assertions": [{"type": "status_code", "expected": 200}],
        }
    )
    result = test_executor_mod.execute_run(
        {
            "run_id": 9902,
            "base_url": "http://127.0.0.1:8080",
            "setup_failure_policy": "dependents_only",
            "allow_private_network_urls": True,
            "cases": cases,
        }
    )
    by_name = {item["case_name"]: item for item in result["case_results"]}
    assert by_name["setup fail"]["status"] == "failed"
    for idx in range(1, 4):
        item = by_name[f"when {idx}"]
        assert item["status"] == "skipped", item
        assert "flag_var" in str(item.get("error_msg") or "")
    skip_item = by_name["skip right"]
    assert skip_item["status"] == "skipped", skip_item
    assert "flag_var" in str(skip_item.get("error_msg") or "")
    unrelated = by_name["unrelated when"]
    assert unrelated["status"] == "passed", unrelated


def _fake_passing_result(case_payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": case_payload.get("case_id"),
        "case_name": str(case_payload.get("name", "")),
        "status": "passed",
        "duration_ms": 0,
        "actual_request": {},
        "actual_response": {},
        "assertion_results": [],
        "coverage_points": list(case_payload.get("coverage_points") or []),
        "attempts": 1,
        "dataset_row_index": None,
        "error_msg": None,
    }


@pytest.mark.parametrize("exc_type", [RecursionError, RuntimeError])
@pytest.mark.parametrize("parallelism", [1, 2])
def test_single_case_exception_isolation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    exc_type: type[Exception],
    parallelism: int,
) -> None:
    hidden_marker = "hidden-value-abc123"

    def _fake_core(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _ = args
        case_payload = kwargs.get("case_payload") or {}
        if case_payload.get("case_id") == 2:
            raise exc_type(f"simulated failure {hidden_marker}")
        return _fake_passing_result(case_payload)

    monkeypatch.setattr(test_executor_mod, "_execute_single_request_core", _fake_core)
    cases = [
        {
            "case_id": cid,
            "case_code": f"ISO_{cid}",
            "name": f"case {cid}",
            "request": {"method": "GET", "path": "/ok"},
        }
        for cid in (1, 2, 3)
    ]
    stream_path = tmp_path / "stream.ndjson"
    result = test_executor_mod.execute_run(
        {
            "run_id": 9903,
            "base_url": "http://127.0.0.1:8080",
            "allow_private_network_urls": True,
            "parallelism": parallelism,
            "sensitive_values": [hidden_marker],
            "cases": cases,
        },
        stream_path=stream_path,
    )
    by_id = {item["case_id"]: item for item in result["case_results"]}
    assert set(by_id) == {1, 2, 3}
    assert by_id[1]["status"] == "passed"
    assert by_id[3]["status"] == "passed"
    err_item = by_id[2]
    assert err_item["status"] == "error"
    assert err_item["duration_ms"] == 0
    assert err_item["attempts"] == 1
    assert err_item["actual_request"] == {}
    assert err_item["actual_response"] == {}
    assert err_item["assertion_results"] == []
    assert err_item["dataset_row_index"] is None
    assert "Unexpected case execution error" in err_item["error_msg"]
    assert exc_type.__name__ in err_item["error_msg"]
    assert hidden_marker not in err_item["error_msg"]
    assert "***" in err_item["error_msg"]
    assert result["passed"] == 2
    assert result["failed"] == 1
    lines = [
        json.loads(line)
        for line in stream_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 3
    assert any(item["case_id"] == 2 and item["status"] == "error" for item in lines)


def test_parallel_worker_unexpected_exception_records_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _raising_entry(
        client: httpx.Client,
        base_url: str,
        case_payload: dict[str, Any],
        global_vars: dict[str, Any],
        context_vars: dict[str, Any],
        case_results: list[dict[str, Any]],
        **kwargs: Any,
    ) -> str:
        _ = client, base_url, global_vars, context_vars, kwargs
        if case_payload.get("case_id") == 2:
            raise RecursionError("worker recursion exploded")
        result = _fake_passing_result(case_payload)
        case_results.append(result)
        return "passed"

    monkeypatch.setattr(test_executor_mod, "_execute_case_entry", _raising_entry)
    cases = [
        {
            "case_id": cid,
            "case_code": f"PAR_ISO_{cid}",
            "name": f"parallel case {cid}",
            "request": {"method": "GET", "path": "/ok"},
        }
        for cid in (1, 2, 3)
    ]
    result = test_executor_mod.execute_run(
        {
            "run_id": 9904,
            "base_url": "http://127.0.0.1:8080",
            "allow_private_network_urls": True,
            "parallelism": 2,
            "cases": cases,
        }
    )
    by_id = {item["case_id"]: item for item in result["case_results"]}
    assert set(by_id) == {1, 2, 3}
    assert by_id[1]["status"] == "passed"
    assert by_id[3]["status"] == "passed"
    assert by_id[2]["status"] == "error"
    assert "RecursionError" in by_id[2]["error_msg"]
    assert result["passed"] == 2
    assert result["failed"] == 1
