"""R2-B4b 回归：Pytest 导出运行语义对齐平台与自包含 .env/依赖补全。"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import sys
import time
import types
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.orm import Session

from api_pilot.models import Project, TestCase, TestSuite
from api_pilot.services.pytest_export.templates import _CONFTEST_PY, _HELPERS_PY
from api_pilot.services.pytest_exporter import (
    export_cases_as_pytest_zip,
    export_suite_as_pytest_zip,
)


def _load_helpers(tmp_path: Path, name: str) -> Any:
    module_path = tmp_path / f"{name}.py"
    module_path.write_text(_HELPERS_PY, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"r2_b4b_{name}", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _install_fake_time(
    helpers: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> list[float]:
    sleeps: list[float] = []

    def _sleep(seconds: float) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr(
        helpers,
        "time",
        types.SimpleNamespace(
            sleep=_sleep,
            perf_counter=time.perf_counter,
            monotonic=time.monotonic,
            time=time.time,
        ),
    )
    return sleeps


def _common_kwargs() -> dict[str, Any]:
    return {
        "base_url": "http://mock.test",
        "service_urls": {},
        "default_headers": {},
        "bundle_config": {},
    }


def test_p2_066_retry_non_idempotent_gate_and_exponential_backoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helpers = _load_helpers(tmp_path, "retry")
    sleeps = _install_fake_time(helpers, monkeypatch)
    calls: list[tuple[str, str]] = []
    get_statuses: list[int] = [503, 503, 200]

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "POST":
            return httpx.Response(503, json={"detail": "unavailable"})
        code = get_statuses.pop(0) if get_statuses else 200
        return httpx.Response(code, json={"ok": code == 200})

    retry_cfg = {
        "max_retries": 2,
        "backoff_ms": 10,
        "backoff_multiplier": 2.0,
        "retry_on_status_codes": [503],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            {
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "retry": retry_cfg,
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 503}
                ],
            },
            ctx={},
            **_common_kwargs(),
        )
        assert calls == [("POST", "/orders")]
        assert sleeps == []

        calls.clear()
        helpers.run_case(
            client,
            {
                "request": {
                    "method": "GET",
                    "path": "/status",
                    "retry": retry_cfg,
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200}
                ],
            },
            ctx={},
            **_common_kwargs(),
        )
        assert calls == [("GET", "/status")] * 3
        assert sleeps == [0.01, 0.02]

        calls.clear()
        sleeps.clear()
        get_statuses[:] = [503, 503, 200]
        helpers.run_case(
            client,
            {
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "retry": {**retry_cfg, "allow_non_idempotent": True},
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 503}
                ],
            },
            ctx={},
            **_common_kwargs(),
        )
    assert calls == [
        ("POST", "/orders"),
        ("POST", "/orders"),
        ("POST", "/orders"),
    ]
    assert sleeps == [0.01, 0.02]


def test_p2_066_sse_retry_respects_status_and_backoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helpers = _load_helpers(tmp_path, "sse_retry")
    sleeps = _install_fake_time(helpers, monkeypatch)
    responses = iter(
        [
            httpx.Response(503, text="unavailable"),
            httpx.Response(
                200,
                text='data: {"ok": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            ),
        ]
    )
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return next(responses)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            {
                "request": {
                    "method": "GET",
                    "path": "/stream",
                    "stream_mode": "sse",
                    "retry": {
                        "max_retries": 1,
                        "backoff_ms": 10,
                        "backoff_multiplier": 2.0,
                        "retry_on_status_codes": [503],
                    },
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200}
                ],
            },
            ctx={},
            **_common_kwargs(),
        )
    assert calls == ["GET", "GET"]
    assert sleeps == [0.01]


def test_p2_066_for_each_validation_skip_index_and_max_iterations(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "for_each")
    captured: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    base_case: dict[str, Any] = {
        "request": {"method": "GET", "path": "/items/{{cur}}/{{idx}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AssertionError, match="must resolve to a list"):
            helpers.run_case(
                client,
                {**base_case, "for_each": {"items_var": "items"}},
                ctx={"items": "abc"},
                **_common_kwargs(),
            )
        with pytest.raises(pytest.skip.Exception) as exc_info:
            helpers.run_case(
                client,
                {**base_case, "for_each": {"items_var": "items"}},
                ctx={"items": []},
                **_common_kwargs(),
            )
        assert "for_each items_var 'items' is empty" in str(exc_info.value)

        helpers.run_case(
            client,
            {
                **base_case,
                "for_each": {
                    "items_var": "items",
                    "item_alias": "cur",
                    "index_alias": "idx",
                    "max_iterations": 2,
                },
            },
            ctx={"items": ["a", "b", "c"]},
            **_common_kwargs(),
        )
    assert captured == ["/items/a/0", "/items/b/1"]


def test_p2_066_delay_before_ms_and_repeat_rerender(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helpers = _load_helpers(tmp_path, "repeat")
    sleeps = _install_fake_time(helpers, monkeypatch)
    seen: list[tuple[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (request.url.path, json.loads(request.content.decode("utf-8")))
        )
        return httpx.Response(200, json={"ok": True})

    case_def: dict[str, Any] = {
        "pre_vars": [
            {"name": "nonce", "kind": "expr", "expr": "{{$uuid()}}"}
        ],
        "request": {
            "method": "POST",
            "path": "/echo/{{nonce}}",
            "json_body": {"nonce": "{{nonce}}"},
            "repeat": 2,
            "delay_before_ms": 25,
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(client, case_def, ctx={}, **_common_kwargs())
        assert sleeps == [0.025]
        assert len(seen) == 2
        assert seen[0] == seen[1]

        seen.clear()
        sleeps.clear()
        rerender_case = {
            **case_def,
            "request": {**case_def["request"], "repeat_rerender": True},
        }
        helpers.run_case(client, rerender_case, ctx={}, **_common_kwargs())
    assert sleeps == [0.025]
    assert len(seen) == 2
    assert seen[0] != seen[1]
    assert seen[0][0] != seen[1][0]
    assert seen[0][1]["nonce"] != seen[1][1]["nonce"]


def test_p2_066_export_config_persist_cookies_flag(db_session: Session) -> None:
    project = Project(name="R2 B4b Cookies Export")
    db_session.add(project)
    db_session.flush()
    case = TestCase(
        project_id=project.id,
        case_code="TC_R2_B4B_COOKIE",
        module="r2",
        name="cookie export",
        case_type="positive",
        request_data={"method": "GET", "path": "/cookie"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(case)
    db_session.flush()
    suite_isolated = TestSuite(
        project_id=project.id,
        name="isolated",
        case_ids=[case.id],
        persist_cookies=False,
    )
    suite_shared = TestSuite(
        project_id=project.id,
        name="shared",
        case_ids=[case.id],
        persist_cookies=True,
    )
    db_session.add_all([suite_isolated, suite_shared])
    db_session.commit()
    db_session.refresh(case)
    db_session.refresh(suite_isolated)
    db_session.refresh(suite_shared)

    case_zip, _ = export_cases_as_pytest_zip(db_session, [case], env=None)
    with zipfile.ZipFile(io.BytesIO(case_zip)) as zf:
        config = json.loads(zf.read("config.json").decode("utf-8"))
    assert config["persist_cookies"] is False

    iso_zip, _ = export_suite_as_pytest_zip(
        db_session, suite_isolated, env=None
    )
    with zipfile.ZipFile(io.BytesIO(iso_zip)) as zf:
        config = json.loads(zf.read("config.json").decode("utf-8"))
    assert config["persist_cookies"] is False

    shared_zip, _ = export_suite_as_pytest_zip(
        db_session, suite_shared, env=None
    )
    with zipfile.ZipFile(io.BytesIO(shared_zip)) as zf:
        config = json.loads(zf.read("config.json").decode("utf-8"))
    assert config["persist_cookies"] is True


def test_p2_066_persist_cookies_false_clears_between_cases(
    tmp_path: Path,
) -> None:
    helpers = _load_helpers(tmp_path, "cookies")
    seen_cookies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie", ""))
        return httpx.Response(
            200,
            json={"ok": True},
            headers={"Set-Cookie": "sid=shared-cookie; Path=/"},
        )

    case_def: dict[str, Any] = {
        "request": {"method": "GET", "path": "/cookie"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        for _ in range(2):
            helpers.run_case(
                client,
                case_def,
                ctx={},
                **{
                    **_common_kwargs(),
                    "bundle_config": {"persist_cookies": False},
                },
            )
        assert seen_cookies == ["", ""]

        seen_cookies.clear()
        client.cookies.clear()
        for _ in range(2):
            helpers.run_case(
                client,
                case_def,
                ctx={},
                **{
                    **_common_kwargs(),
                    "bundle_config": {"persist_cookies": True},
                },
            )
    assert seen_cookies[0] == ""
    assert "sid=shared-cookie" in seen_cookies[1]


def test_p2_068_conftest_loads_dotenv_without_overriding_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "helpers.py").write_text(_HELPERS_PY, encoding="utf-8")
    conftest_path = tmp_path / "conftest.py"
    conftest_path.write_text(_CONFTEST_PY, encoding="utf-8")
    (tmp_path / ".env").write_text(
        "# comment line\n"
        "\n"
        'DOTENV_ONLY="quoted-value"\n'
        "DOTENV_SINGLE='single-value'\n"
        "EXISTING_KEY=from-dotenv\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EXISTING_KEY", "from-env")
    monkeypatch.delenv("DOTENV_ONLY", raising=False)
    monkeypatch.delenv("DOTENV_SINGLE", raising=False)

    prev_helpers = sys.modules.get("helpers")
    prev_path = list(sys.path)
    try:
        sys.path.insert(0, str(tmp_path))
        helpers_spec = importlib.util.spec_from_file_location(
            "helpers", tmp_path / "helpers.py"
        )
        assert helpers_spec is not None and helpers_spec.loader is not None
        helpers_module = importlib.util.module_from_spec(helpers_spec)
        sys.modules["helpers"] = helpers_module
        helpers_spec.loader.exec_module(helpers_module)

        spec = importlib.util.spec_from_file_location(
            "r2_b4b_dotenv_conftest", conftest_path
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        assert module._BUNDLE_DIR == tmp_path.resolve()
        assert os.environ["DOTENV_ONLY"] == "quoted-value"
        assert os.environ["DOTENV_SINGLE"] == "single-value"
        assert os.environ["EXISTING_KEY"] == "from-env"
    finally:
        sys.path[:] = prev_path
        if prev_helpers is None:
            sys.modules.pop("helpers", None)
        else:
            sys.modules["helpers"] = prev_helpers
        os.environ.pop("DOTENV_ONLY", None)
        os.environ.pop("DOTENV_SINGLE", None)


def test_p2_068_requirements_websocket_crypto_and_no_raw_secret(
    db_session: Session,
) -> None:
    project = Project(name="R2 B4b Requirements Export")
    db_session.add(project)
    db_session.flush()
    ws_case = TestCase(
        project_id=project.id,
        case_code="TC_R2_B4B_WS",
        module="r2",
        name="ws export",
        case_type="positive",
        request_data={
            "method": "GET",
            "path": "/ws",
            "websocket": {
                "connect_timeout_ms": 1000,
                "steps": [{"action": "recv", "timeout_ms": 500}],
            },
        },
        assertions=[{"type": "status_code", "target": "", "expected": 101}],
    )
    key_b64 = base64.b64encode(bytes(range(16))).decode("ascii")
    crypto_case = TestCase(
        project_id=project.id,
        case_code="TC_R2_B4B_CRYPTO",
        module="r2",
        name="crypto export",
        case_type="positive",
        request_data={
            "method": "POST",
            "path": "/crypto",
            "raw_body": "pass=raw_sec&k=1",
            "query": {
                "aes": "{{$aes_gcm_encrypt(" + key_b64 + ", hello)}}",
                "sm4": "{{$sm4_cbc_encrypt(" + key_b64 + ", hello)}}",
                "sig": "{{$hmac_sha256(secret, payload)}}",
            },
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add_all([ws_case, crypto_case])
    db_session.commit()
    db_session.refresh(ws_case)
    db_session.refresh(crypto_case)

    zip_bytes, _ = export_cases_as_pytest_zip(
        db_session, [ws_case, crypto_case], env=None
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zip_texts = {
            name: zf.read(name).decode("utf-8") for name in zf.namelist()
        }
    requirements_lines = zip_texts["requirements.txt"].splitlines()
    assert "websockets>=12.0" in requirements_lines
    assert "cryptography>=42.0.0" in requirements_lines
    assert requirements_lines.count("websockets>=12.0") == 1
    assert requirements_lines.count("cryptography>=42.0.0") == 1
    assert len(requirements_lines) == len(set(requirements_lines))
    assert all("raw_sec" not in text for text in zip_texts.values())
