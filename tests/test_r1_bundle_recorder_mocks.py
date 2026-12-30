"""R1-WP08b 专项回归：Bundle 路径防逃逸、录制代理流式限流与 Mock/Recorder 深度防护。"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from helpers import start_uvicorn_server
from httpx import ASGITransport
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from api_pilot.cli import EXIT_CONFIG_ERROR, EXIT_SUCCESS, main as cli_main
from api_pilot.cli.yaml_cmd import _load_dataset_from_project_dir
from api_pilot.core.config import Settings, get_settings
from api_pilot.main import app as fastapi_app
from api_pilot.recorder import (
    TrafficRecorderStore,
    create_recorder_proxy_app,
    synthesize_recorded_flow,
)
from api_pilot.recorder.flow_synthesizer import _parse_json_text
from api_pilot.recorder.normalizer import (
    sanitize_request_body_for_har,
    sanitize_response_body_for_har,
)
from api_pilot.services.case_storage import CaseYamlError

_MEDIUM_PAYLOAD = b'{"pad":"' + b"x" * 190 + b'"}'
_LARGE_PAYLOAD = b'{"pad":"' + b"x" * 300 + b'"}'


def _write_bundle(path: Path, data_files: list[dict[str, Any]]) -> Path:
    """写出引用 data/orders.yaml 的最小可执行 Bundle。"""
    bundle = {
        "version": "2.0",
        "data_files": data_files,
        "cases": [
            {
                "case_code": "TC_BUNDLE_DATA",
                "module": "security",
                "name": "Bundle data file safety",
                "case_type": "positive",
                "data_file": "data/orders.yaml",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [
                    {
                        "type": "status_code",
                        "target": "",
                        "expected": "{{expected_code}}",
                    }
                ],
            }
        ],
    }
    path.write_text(
        yaml.safe_dump(bundle, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    "bad_filename",
    [
        "D:pyproject.toml",
        "C:evil.yaml",
        "foo.yaml:ads",
        "evil\x00.yaml",
        "CON.yaml",
        "COM1.yaml",
        "LPT9.yml",
        "../escape.yaml",
        "script.py",
        ".hidden.yaml",
        "a/b.yaml",
        "a\\b.yaml",
        "",
        "   ",
        None,
        123,
    ],
)
def test_run_bundle_rejects_malicious_data_files(
    tmp_path: Path,
    bad_filename: Any,
) -> None:
    """bundle 内 data_files[].filename 逃逸/非法名均返回配置错误且不写出临时目录外。"""
    bundle_path = _write_bundle(
        tmp_path / "bundle.yaml",
        [
            {"filename": "orders.yaml", "rows": [{"expected_code": 200}]},
            {"filename": bad_filename, "rows": [{"expected_code": 200}]},
        ],
    )
    before = {entry.name for entry in tmp_path.iterdir()}
    rc = cli_main(
        [
            "run-bundle",
            "--bundle",
            str(bundle_path),
            "--base-url",
            "http://127.0.0.1:9",
        ]
    )
    assert rc == EXIT_CONFIG_ERROR
    assert {entry.name for entry in tmp_path.iterdir()} == before


def test_run_bundle_accepts_absolute_bundle_path_and_valid_data_file(
    tmp_path: Path,
) -> None:
    """CLI --bundle 绝对路径与合法平铺 orders.yaml 均正常执行通过。"""

    async def _ping(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    bundle_path = _write_bundle(
        tmp_path / "portable_bundle.yaml",
        [{"filename": "orders.yaml", "rows": [{"expected_code": 200}]}],
    )
    assert bundle_path.is_absolute()
    server_app = Starlette(routes=[Route("/ping", _ping, methods=["GET"])])
    with start_uvicorn_server(server_app) as base_url:
        rc = cli_main(
            [
                "run-bundle",
                "--bundle",
                str(bundle_path),
                "--base-url",
                base_url,
            ]
        )
    assert rc == EXIT_SUCCESS


def test_load_dataset_from_project_dir_rejects_control_chars(tmp_path: Path) -> None:
    """零库目录数据加载入口同步拒绝控制字符路径。"""
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    with pytest.raises(CaseYamlError):
        _load_dataset_from_project_dir(tmp_path, "evil\x00.yaml")
    with pytest.raises(CaseYamlError):
        _load_dataset_from_project_dir(tmp_path, "evil\x07.yaml")


class _UpstreamTransport(httpx.AsyncBaseTransport):
    """按路径返回小/中/大响应体的离线上游传输层。"""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/small":
            return httpx.Response(200, json={"ok": True}, request=request)
        if path == "/medium":
            return httpx.Response(
                200,
                content=_MEDIUM_PAYLOAD,
                headers={"content-type": "application/json"},
                request=request,
            )
        if path == "/large":
            return httpx.Response(
                200,
                content=_LARGE_PAYLOAD,
                headers={"content-type": "application/json"},
                request=request,
            )
        return httpx.Response(404, json={"detail": "not found"}, request=request)


def _proxy_url(mode: str, path: str) -> str:
    if mode == "forward":
        return f"http://127.0.0.1:9101{path}"
    return f"http://proxy.test{path}"


def _build_proxy_app(
    mode: str,
    store: TrafficRecorderStore,
    *,
    on_unique_recorded: Callable[[int], None] | None = None,
) -> Starlette:
    common: dict[str, Any] = {
        "listen_host": "127.0.0.1",
        "listen_port": 8888,
        "max_record_body_bytes": 128,
        "max_passthrough_body_bytes": 256,
        "request_timeout": 5.0,
        "upstream_transport": _UpstreamTransport(),
        "on_unique_recorded": on_unique_recorded,
    }
    if mode == "forward":
        return create_recorder_proxy_app(
            None,
            store,
            mode="forward",
            allow_hosts=("127.0.0.1:9101",),
            **common,
        )
    return create_recorder_proxy_app(
        "http://127.0.0.1:9101",
        store,
        mode="reverse",
        **common,
    )


@pytest.mark.parametrize("mode", ["reverse", "forward"])
async def test_recorder_proxy_body_limits_and_record_isolation(
    mode: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """反代与正代：请求流式 413、响应超限 502、中等响应完整透传与录制异常隔离。"""
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:9101")
    proxy_app = _build_proxy_app(mode, store)

    async def _chunked_upload() -> AsyncIterator[bytes]:
        for _ in range(4):
            yield b"x" * 100

    async with proxy_app.router.lifespan_context(proxy_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy_app),
            timeout=5.0,
        ) as client:
            resp_cl = await client.post(
                _proxy_url(mode, "/echo"),
                content=b"x" * 300,
            )
            assert resp_cl.status_code == 413, resp_cl.text

            resp_chunked = await client.post(
                _proxy_url(mode, "/echo"),
                content=_chunked_upload(),
            )
            assert resp_chunked.status_code == 413, resp_chunked.text

            resp_large = await client.get(_proxy_url(mode, "/large"))
            assert resp_large.status_code == 502, resp_large.text
            assert resp_large.json()["code"] == "upstream_response_too_large"

            assert 128 < len(_MEDIUM_PAYLOAD) <= 256
            resp_medium = await client.get(_proxy_url(mode, "/medium"))
            assert resp_medium.status_code == 200, resp_medium.text
            assert resp_medium.content == _MEDIUM_PAYLOAD

    exchanges = {item.raw_path: item for item in store.list_exchanges()}
    assert "/large" not in exchanges
    medium = exchanges["/medium"]
    assert medium.status_code == 200
    assert medium.response_body_text is None

    failing_store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:9101")
    failing_app = _build_proxy_app(mode, failing_store)

    def _raising_record(**_kwargs: Any) -> bool:
        raise RuntimeError("recording backend unavailable")

    monkeypatch.setattr(failing_store, "record", _raising_record)
    async with failing_app.router.lifespan_context(failing_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=failing_app),
            timeout=5.0,
        ) as client:
            resp_small = await client.get(_proxy_url(mode, "/small"))
            assert resp_small.status_code == 200, resp_small.text
            assert resp_small.json() == {"ok": True}


def _deep_json(depth: int, inner: str) -> str:
    return "[" * depth + inner + "]" * depth


def test_normalizer_and_flow_synthesizer_deep_json_graceful_fallback() -> None:
    """200 层嵌套 JSON 优雅降级不抛 RecursionError，且仍脱敏文本内联凭据。"""
    inline_token = "r1demo_inline_token_value"
    deep = _deep_json(
        200,
        '{"note":"Authorization: Bearer ' + inline_token + '"}',
    )

    req_text, req_mime = sanitize_request_body_for_har(
        deep.encode("utf-8"),
        "application/json",
        max_bytes=100_000,
    )
    assert req_text is not None
    assert req_mime == "application/json"
    assert inline_token not in req_text
    assert "Bearer ***" in req_text

    resp_text, resp_mime, has_json = sanitize_response_body_for_har(
        deep.encode("utf-8"),
        "application/json",
        max_bytes=100_000,
    )
    assert resp_text is not None
    assert resp_mime == "application/json"
    assert has_json is False
    assert inline_token not in resp_text

    assert _parse_json_text(deep, "application/json") is None

    header_secret = "r1demo_flow_header_token"
    entries = [
        {
            "startedDateTime": "2026-12-28T10:00:00.000Z",
            "request": {
                "method": "POST",
                "url": "http://api.example.test/api/deep",
                "headers": [
                    {"name": "X-Trace", "value": f"Bearer {header_secret}"},
                ],
                "queryString": [],
                "postData": {"mimeType": "application/json", "text": deep},
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"mimeType": "application/json", "text": deep},
            },
        }
    ]
    cases = synthesize_recorded_flow(entries)
    assert len(cases) == 1
    serialized = json.dumps(cases, ensure_ascii=False)
    assert header_secret not in serialized
    assert inline_token not in serialized


async def test_har_to_mocks_rejects_chunked_multipart_and_deep_json(
    client: httpx.AsyncClient,
    tmp_path: Path,
) -> None:
    """HAR 转 Mock：无 Content-Length 超限 chunked multipart 返 413，深层 JSON 返 400。"""
    settings = Settings(
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        llm_mode="mock",
        max_upload_bytes=1024,
    )
    fastapi_app.dependency_overrides[get_settings] = lambda: settings

    proj_resp = await client.post("/api/v1/projects", json={"name": "R1 Mock Safety"})
    assert proj_resp.status_code == 201, proj_resp.text
    pid = proj_resp.json()["id"]

    deep_json = "[" * 200 + '{"har_text":"x"}' + "]" * 200
    deep_resp = await client.post(
        f"/api/v1/projects/{pid}/import/har-to-mocks",
        content=deep_json.encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert deep_resp.status_code == 400, deep_resp.text

    boundary = "----apipilotr1boundary"
    prologue = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="huge.har"\r\n'
        "Content-Type: application/json\r\n\r\n"
    ).encode("ascii")
    epilogue = f"\r\n--{boundary}--\r\n".encode("ascii")

    async def _chunked_multipart() -> AsyncIterator[bytes]:
        yield prologue
        for _ in range(24):
            yield b"x" * 4096
        yield epilogue

    chunked_resp = await client.post(
        f"/api/v1/projects/{pid}/import/har-to-mocks",
        content=_chunked_multipart(),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert chunked_resp.status_code == 413, chunked_resp.text
