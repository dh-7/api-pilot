"""R0-WP05 回归：HAR 导入与录制代理双端脱敏，确保零明文凭据泄露。"""

from __future__ import annotations

import json
from typing import Any

import yaml

from api_pilot.recorder import TrafficRecorderStore, synthesize_recorded_flow
from api_pilot.recorder.har_builder import serialize_har_bytes
from api_pilot.specs.har_parser import ParsedHarArchive, parse_har_bytes

HAR_SECRETS: tuple[str, ...] = (
    "wh_live_secret_1",
    "pass_hdr_2",
    "raw_plain_pass_3",
    "raw_inline_tok_4",
    "mp_secret_5",
    "mp_tok_6",
    "mp_inline_7",
    "short_tok_8",
    "acc_9",
    "resp_inline_10",
)


def _har_entry(
    method: str,
    url: str,
    *,
    headers: list[dict[str, str]] | None = None,
    post_data: dict[str, Any] | None = None,
    status: int = 200,
    response_mime: str = "application/json",
    response_text: str = "",
    started: str | None = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": headers or [],
        "queryString": [],
    }
    if post_data is not None:
        request["postData"] = post_data
    entry: dict[str, Any] = {
        "request": request,
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": response_mime}],
            "content": {"mimeType": response_mime, "text": response_text},
        },
    }
    if started is not None:
        entry["startedDateTime"] = started
    return entry


def _serialize_archive(archive: ParsedHarArchive) -> str:
    payload = {
        "title": archive.archive_title,
        "entries": [
            {
                "name": entry.name,
                "module": entry.module,
                "path": entry.path,
                "headers": entry.headers,
                "query": entry.query,
                "json_body": entry.json_body,
                "form_body": entry.form_body,
                "multipart_body": entry.multipart_body,
                "raw_body": entry.raw_body,
                "assertions": [
                    rule.model_dump(mode="json") for rule in entry.assertions
                ],
                "response_schema": entry.response_schema,
            }
            for entry in archive.entries
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


def test_har_parser_redacts_headers_raw_multipart_and_sensitive_assertions() -> None:
    """HAR 解析：敏感头/raw_body/multipart 全量脱敏，敏感响应断言降级。"""
    entries = [
        _har_entry(
            "POST",
            "https://api.example.test/api/plain",
            headers=[
                {"name": "Content-Type", "value": "text/plain"},
                {"name": "X-Webhook-Token", "value": "wh_live_secret_1"},
                {"name": "X-Pass", "value": "pass_hdr_2"},
                {"name": "X-Token-Type", "value": "bearer"},
            ],
            post_data={
                "mimeType": "text/plain",
                "text": "pass=raw_plain_pass_3&note=Bearer raw_inline_tok_4",
            },
            response_text=json.dumps({"ok": True}),
        ),
        _har_entry(
            "POST",
            "https://api.example.test/api/upload",
            post_data={
                "mimeType": "multipart/form-data",
                "params": [
                    {"name": "password", "value": "mp_secret_5"},
                    {"name": "accessToken", "value": "mp_tok_6"},
                    {"name": "note", "value": "Authorization: Bearer mp_inline_7"},
                    {
                        "name": "avatar",
                        "fileName": "avatar.png",
                        "contentType": "image/png",
                        "value": "binary-avatar",
                    },
                ],
            },
            response_text=json.dumps({"ok": True}),
        ),
        _har_entry(
            "GET",
            "https://api.example.test/api/token-info",
            response_text=json.dumps(
                {
                    "token": "short_tok_8",
                    "accessToken": "acc_9",
                    "total_tokens": 42,
                    "msg": "Bearer resp_inline_10",
                }
            ),
        ),
    ]
    archive = parse_har_bytes(
        json.dumps({"log": {"version": "1.2", "entries": entries}}).encode("utf-8")
    )
    assert len(archive.entries) == 3
    serialized = _serialize_archive(archive)
    for secret in HAR_SECRETS:
        assert secret not in serialized

    plain_entry, upload_entry, token_entry = archive.entries
    assert plain_entry.headers["X-Webhook-Token"] == "{{x_webhook_token}}"
    assert plain_entry.headers["X-Pass"] == "{{x_pass}}"
    assert plain_entry.headers["X-Token-Type"] == "bearer"
    assert plain_entry.raw_body is not None
    assert "pass=***" in plain_entry.raw_body
    assert "Bearer ***" in plain_entry.raw_body

    assert upload_entry.multipart_body is not None
    assert upload_entry.multipart_body["password"] == "{{password}}"
    access_token_var = upload_entry.multipart_body["accessToken"]
    assert isinstance(access_token_var, str)
    assert access_token_var.startswith("{{") and access_token_var.endswith("}}")
    note_val = upload_entry.multipart_body["note"]
    assert isinstance(note_val, str)
    assert "Bearer ***" in note_val
    avatar = upload_entry.multipart_body["avatar"]
    assert isinstance(avatar, dict)
    assert avatar["filename"] == "avatar.png"
    assert avatar["content_type"] == "image/png"

    assertion_map = {
        rule.target: rule
        for rule in token_entry.assertions
        if rule.type != "status_code"
    }
    assert assertion_map["$.token"].type == "jsonpath_exists"
    assert assertion_map["$.accessToken"].type == "jsonpath_exists"
    assert assertion_map["$.msg"].type == "jsonpath_exists"
    assert assertion_map["$.total_tokens"].type == "jsonpath_eq"
    assert assertion_map["$.total_tokens"].expected == 42


def test_recorder_store_redacts_request_response_headers_and_body_inline_secrets() -> None:
    """录制代理：敏感头占位符化、回显响应头擦除、普通键内联凭据清洗。"""
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    recorded = store.record(
        method="POST",
        path="/api/webhooks/notify",
        request_headers=[
            ("Content-Type", "application/json"),
            ("X-Webhook-Token", "rec_wh_secret_alpha"),
            ("X-Token", "rec_x_token_beta"),
            ("X-Token-Type", "bearer"),
        ],
        request_body=json.dumps(
            {
                "note": "Authorization: Bearer body_inline_13",
                "pass": "body_pass_14",
                "passed": 5,
            }
        ).encode("utf-8"),
        status_code=200,
        response_headers=[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer echo_resp_11"),
            ("X-Api-Key", "echo_key_12"),
        ],
        response_body=b'{"ok": true}',
    )
    assert recorded is True

    exchanges = store.list_exchanges()
    assert len(exchanges) == 1
    exchange = exchanges[0]
    request_headers = {
        item["name"].lower(): item["value"] for item in exchange.request_headers
    }
    assert request_headers["x-webhook-token"] == "{{x_webhook_token}}"
    assert request_headers["x-token"] == "{{x_token}}"
    assert request_headers["x-token-type"] == "bearer"
    response_headers = {
        item["name"].lower(): item["value"] for item in exchange.response_headers
    }
    assert response_headers["authorization"] == "***"
    assert response_headers["x-api-key"] == "***"
    assert response_headers["content-type"] == "application/json"

    har_bytes = serialize_har_bytes(exchanges, title="R0 Recorder Redaction")
    har_text = har_bytes.decode("utf-8")
    for leaked in (
        "rec_wh_secret_alpha",
        "rec_x_token_beta",
        "echo_resp_11",
        "echo_key_12",
        "body_inline_13",
        "body_pass_14",
    ):
        assert leaked not in har_text
    har_doc = json.loads(har_text)
    post_data = har_doc["log"]["entries"][0]["request"]["postData"]
    exported_body = json.loads(post_data["text"])
    assert exported_body["passed"] == 5
    assert exported_body["note"] == "Authorization: Bearer ***"
    assert exported_body["pass"] == "{{pass}}"


def test_flow_synthesizer_redacts_inline_secrets_and_preserves_chaining() -> None:
    """串联合成：登录令牌串联占位符保留，下游内联明文凭据零落库。"""
    login_token = "tok_flow_login_secret_998877"
    entries = [
        _har_entry(
            "POST",
            "https://api.example.test/api/auth/login",
            headers=[{"name": "Content-Type", "value": "application/json"}],
            post_data={
                "mimeType": "application/json",
                "text": json.dumps(
                    {"username": "alice", "password": "flow_login_pw_secret"}
                ),
            },
            response_text=json.dumps(
                {"access_token": login_token, "token_type": "bearer"}
            ),
            started="2026-12-28T10:00:00.000Z",
        ),
        _har_entry(
            "POST",
            "https://api.example.test/api/orders",
            headers=[
                {"name": "Content-Type", "value": "application/json"},
                {"name": "X-Webhook-Token", "value": login_token},
                {"name": "Authorization", "value": f"Bearer {login_token}"},
            ],
            post_data={
                "mimeType": "application/json",
                "text": json.dumps(
                    {
                        "note": "Authorization: Bearer leak_15",
                        "token": login_token,
                    }
                ),
            },
            response_text=json.dumps({"order_id": 4242}),
            started="2026-12-28T10:00:01.000Z",
        ),
    ]
    cases = synthesize_recorded_flow(entries)
    assert len(cases) == 2
    downstream = cases[1]
    assert downstream["depends_on"] == ["TC_FLOW_001"]
    request = downstream["request"]
    assert request["headers"]["X-Webhook-Token"] == "{{access_token}}"
    assert request["headers"]["Authorization"] == "Bearer {{access_token}}"
    assert request["json_body"]["token"] == "{{access_token}}"
    assert request["json_body"]["note"] == "Authorization: Bearer ***"
    assert any(
        rule["var_name"] == "access_token" and rule["sensitive"] is True
        for rule in cases[0]["extract"]
    )
    output = json.dumps(cases, ensure_ascii=False) + yaml.safe_dump(
        cases, allow_unicode=True
    )
    for leaked in (login_token, "leak_15", "flow_login_pw_secret"):
        assert leaked not in output


def test_recorder_store_redacts_response_body_inline_and_short_bearer_tokens() -> None:
    """录制代理：响应体 JSON 叶子与纯文本均清洗混写占位符与短 Bearer 令牌。"""
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    recorded_json = store.record(
        method="GET",
        path="/api/record-json",
        response_headers=[("Content-Type", "application/json")],
        response_body=json.dumps(
            {
                "note": "Bearer {{dummy}}rawsecret",
                "short": "Bearer abc",
                "ok": True,
            }
        ).encode("utf-8"),
    )
    recorded_text = store.record(
        method="GET",
        path="/api/record-text",
        response_headers=[("Content-Type", "text/plain")],
        response_body=b"Bearer raw_text_tok",
    )
    assert recorded_json is True
    assert recorded_text is True

    har_text = serialize_har_bytes(
        store.list_exchanges(),
        title="R0 Recorder Response Redaction",
    ).decode("utf-8")
    for leaked in ("rawsecret", "abc", "raw_text_tok"):
        assert leaked not in har_text

    har_doc = json.loads(har_text)
    entries = {
        entry["request"]["url"]: entry for entry in har_doc["log"]["entries"]
    }
    json_entry = entries["http://127.0.0.1:8001/api/record-json"]
    json_body = json.loads(json_entry["response"]["content"]["text"])
    assert json_body["ok"] is True
    assert json_body["note"] == "Bearer ***"
    assert json_body["short"] == "Bearer ***"
    text_entry = entries["http://127.0.0.1:8001/api/record-text"]
    assert text_entry["response"]["content"]["text"] == "Bearer ***"


def test_recorder_store_redacts_space_mixed_and_credential_session_response_bodies() -> None:
    """录制代理：响应体空格混写 Bearer、credential/session 键与纯文本凭据零明文。"""
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    recorded_json = store.record(
        method="GET",
        path="/api/record-mixed-json",
        response_headers=[("Content-Type", "application/json")],
        response_body=json.dumps(
            {
                "note": "Bearer {{dummy}} rawsecret",
                "credentials": "RAW",
                "session": "RAW",
                "ok": True,
            }
        ).encode("utf-8"),
    )
    recorded_text = store.record(
        method="GET",
        path="/api/record-credential-text",
        response_headers=[("Content-Type", "text/plain")],
        response_body=b"credential=RAW",
    )
    assert recorded_json is True
    assert recorded_text is True

    har_text = serialize_har_bytes(
        store.list_exchanges(),
        title="R0 Recorder Mixed Response Redaction",
    ).decode("utf-8")
    for leaked in ("rawsecret", "RAW"):
        assert leaked not in har_text

    har_doc = json.loads(har_text)
    entries = {
        entry["request"]["url"]: entry for entry in har_doc["log"]["entries"]
    }
    json_entry = entries["http://127.0.0.1:8001/api/record-mixed-json"]
    json_body = json.loads(json_entry["response"]["content"]["text"])
    assert json_body["ok"] is True
    assert json_body["note"] == "Bearer ***"
    assert json_body["credentials"] == "***"
    assert json_body["session"] == "***"
    text_entry = entries["http://127.0.0.1:8001/api/record-credential-text"]
    assert text_entry["response"]["content"]["text"] == "credential=***"
