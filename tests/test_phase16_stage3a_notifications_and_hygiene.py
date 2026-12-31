"""阶段 3A（P16-3）专项测试：SSRF 零配额虚耗、H5 未授权守卫、IM 卡片通知与测试推送安全。"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import LLMClient, LLMInvocationError, ResolvedLLMConfig
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    mask_webhook_url,
    post_json_with_safe_redirects,
)
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, LLMUsageLog
from api_pilot.schemas.test_case import TestCaseSpec
from api_pilot.services.case_hygiene import apply_case_hygiene
from api_pilot.services.notification_service import (
    build_notification_payload,
    evaluate_provider_response,
    parse_and_validate_webhook_url,
    should_skip_notification,
    validate_public_base_url,
)


def _setup_client(
    tmp_path: Path,
    *,
    auth_enabled: bool = True,
    allow_private: bool = False,
    allowed_hosts: str = "",
    public_base_url: str = "",
) -> tuple[Settings, sessionmaker[Any], TestClient, Any]:
    db_path = tmp_path / "stage3a.db"
    settings = Settings(
        app_env="dev",
        database_url=f"sqlite:///{db_path.as_posix()}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
        auth_enabled=auth_enabled,
        initial_admin_username="admin",
        initial_admin_password="Stage3aAdminPass2026",
        apipilot_secret_key="stage3a-secret-key-at-least-32-bytes-long",
        apipilot_encryption_key="stage3a-encryption-key-at-least-32-bytes",
        allow_private_network_urls=allow_private,
        allowed_target_hosts=allowed_hosts,
        public_base_url=public_base_url,
        llm_mode="mock",
        enable_scheduler=False,
        yaml_mirror_enabled=False,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db():
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)
    return settings, factory, client, engine


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.mark.asyncio
async def test_llm_ssrf_block_does_not_burn_prompt_token_quota(tmp_path: Path) -> None:
    """SSRF 拦截未实际发出请求时，llm_usage_logs 记录 error 但 prompt_tokens 必须为 0。"""
    db_path = tmp_path / "quota.db"
    settings = Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        llm_mode="openai_compatible",
        llm_base_url="http://127.0.0.1:9999/v1",
        llm_api_key="sk-test-key",
        llm_model="deepseek-chat",
        llm_daily_token_quota=10000,
        allow_private_network_urls=False,
        allowed_target_hosts="",
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        llm = LLMClient(settings=settings)
        with factory() as db:
            with pytest.raises(LLMInvocationError) as exc_info:
                await llm.chat_completion(
                    db,
                    [{"role": "user", "content": "请生成测试用例" * 50}],
                    operation_type="generate_cases",
                )
            assert isinstance(exc_info.value.__cause__, SSRFBlockedError)

            logs = list(db.scalars(select(LLMUsageLog)).all())
            assert len(logs) == 1
            assert logs[0].status == "error"
            assert logs[0].prompt_tokens == 0
            assert logs[0].total_tokens == 0
    finally:
        engine.dispose()


def test_h5_unauth_header_guard_fixes_only_missing_credential_cases() -> None:
    """H5 自动为未携带凭据安全用例补空注入头，且不误伤无效 Token 或越权 IDOR 用例。"""
    ep = ApiEndpoint(
        id=1,
        project_id=1,
        method="GET",
        path="/api/tickets",
        summary="查询工单",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={},
    )
    unauth_case = TestCaseSpec.model_validate(
        {
            "case_code": "TC_SEC_01",
            "module": "tickets",
            "name": "查询工单-未携带认证凭据被拦截",
            "case_type": "security",
            "request": {"method": "GET", "path": "/api/tickets"},
            "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
        }
    )
    invalid_token_case = TestCaseSpec.model_validate(
        {
            "case_code": "TC_SEC_02",
            "module": "tickets",
            "name": "查询工单-无效过期Token被拦截",
            "case_type": "security",
            "request": {"method": "GET", "path": "/api/tickets"},
            "assertions": [{"type": "status_code", "target": "", "expected": 401}],
        }
    )
    idor_case = TestCaseSpec.model_validate(
        {
            "case_code": "TC_SEC_03",
            "module": "tickets",
            "name": "查询工单-跨用户IDOR越权未授权访问",
            "case_type": "security",
            "request": {"method": "GET", "path": "/api/tickets"},
            "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
        }
    )

    cleaned, warnings = apply_case_hygiene(
        [unauth_case, invalid_token_case, idor_case],
        ep,
        inject_header="X-Api-Token",
    )
    assert cleaned[0].request.headers.get("X-Api-Token") == ""
    assert cleaned[0].test_data.get("headers", {}).get("X-Api-Token") == ""
    assert any(w.rule == "H5_unauth_header_guard" and w.auto_fixed for w in warnings)
    assert "X-Api-Token" not in cleaned[1].request.headers
    assert "X-Api-Token" not in cleaned[2].request.headers


@pytest.mark.asyncio
async def test_post_json_streams_bounded_and_blocks_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """post_json_with_safe_redirects 强制 64 KiB 响应截断且 max_redirects=0 禁跳。"""
    big_body = b"x" * (128 * 1024)

    class _StreamTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/redir":
                return httpx.Response(307, headers={"Location": "https://evil.example/hook"})
            return httpx.Response(200, content=big_body)

    monkeypatch.setattr(
        "api_pilot.core.security.create_ssrf_safe_async_httpx_client",
        lambda **kwargs: httpx.AsyncClient(
            transport=_StreamTransport(),
            follow_redirects=False,
        ),
    )

    resp = await post_json_with_safe_redirects(
        "http://127.0.0.1:8080/big",
        payload={"ok": True},
        allow_private_networks=True,
        max_redirects=0,
        max_response_bytes=64 * 1024,
    )
    assert len(resp.content) == 64 * 1024

    redir_resp = await post_json_with_safe_redirects(
        "http://127.0.0.1:8080/redir",
        payload={"ok": True},
        allow_private_networks=True,
        max_redirects=0,
    )
    assert redir_resp.status_code == 307


def _fake_public_getaddrinfo(
    _host: str,
    port: int | str | None,
    *_args: Any,
    **_kwargs: Any,
) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))]


def test_notification_url_parsing_cards_provider_codes_and_masking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证渠道自动识别、fragment 白名单、卡片安全构造、HTTP 200 业务码与 URL 脱敏。"""
    monkeypatch.setattr("api_pilot.core.security.socket.getaddrinfo", _fake_public_getaddrinfo)
    t1 = parse_and_validate_webhook_url(
        "https://open.feishu.cn/open-apis/bot/v2/hook/abcdef1234567890#on=fail",
        allow_private_networks=True,
    )
    assert t1.channel == "feishu"
    assert t1.trigger == "fail"
    assert t1.send_url == "https://open.feishu.cn/open-apis/bot/v2/hook/abcdef1234567890"
    assert "abcdef1234567890" not in t1.masked_url
    assert "#on=fail" in t1.masked_url

    t2 = parse_and_validate_webhook_url(
        "https://hooks.internal.local/bot?access_token=secret999#format=dingtalk&on=all",
        allow_private_networks=True,
    )
    assert t2.channel == "dingtalk"
    assert "secret999" not in t2.masked_url
    assert "#format=dingtalk&on=all" in t2.masked_url

    with pytest.raises(ValueError):
        parse_and_validate_webhook_url(
            "https://hooks.example.com/notify#format=slack",
            allow_private_networks=True,
        )
    with pytest.raises(ValueError):
        parse_and_validate_webhook_url(
            "https://hooks.example.com/notify#foo=bar",
            allow_private_networks=True,
        )

    assert validate_public_base_url("https://apipilot.example.com/") == "https://apipilot.example.com"
    assert validate_public_base_url("javascript:alert(1)") is None
    assert validate_public_base_url("https://a.com/x)y") is None

    summary = {
        "project_id": 2,
        "run_id": 9,
        "suite_id": 3,
        "suite_name": "订单核心回归",
        "env_name": "staging",
        "status": "completed",
        "total": 5,
        "passed": 4,
        "failed": 1,
        "skipped": 0,
        "pass_rate": 80.0,
        "duration_ms": 1200,
        "top_failed_cases": ["创建订单-库存不足"],
    }
    feishu_no_link = build_notification_payload("feishu", summary, public_base_url="")
    assert feishu_no_link["msg_type"] == "interactive"
    assert "ApiPilot" in feishu_no_link["card"]["header"]["title"]["content"]
    # 无有效 public_base_url 时严禁塞相对路径按钮
    assert all(el["tag"] != "action" for el in feishu_no_link["card"]["elements"])

    feishu_with_link = build_notification_payload(
        "feishu",
        summary,
        public_base_url="https://qa.example.com",
    )
    action_els = [el for el in feishu_with_link["card"]["elements"] if el["tag"] == "action"]
    assert action_els[0]["actions"][0]["url"] == "https://qa.example.com/projects/2/runs/9"

    ding = build_notification_payload("dingtalk", summary, public_base_url="https://qa.example.com")
    assert "ApiPilot" in ding["markdown"]["title"]
    assert "/projects/2/runs/9" in ding["markdown"]["text"]

    wecom = build_notification_payload("wecom", summary)
    assert "ApiPilot" in wecom["markdown"]["content"]
    assert should_skip_notification("fail", {"status": "completed", "failed": 0}) is True
    assert should_skip_notification("fail", {"status": "completed", "failed": 1}) is False

    # HTTP 200 业务错误码识别
    assert (
        evaluate_provider_response("feishu", 200, json.dumps({"code": 19001}).encode())[0]
        is False
    )
    assert evaluate_provider_response("feishu", 200, json.dumps({"code": 0}).encode())[0] is True
    assert (
        evaluate_provider_response("dingtalk", 200, json.dumps({"errcode": 310000}).encode())[0]
        is False
    )
    assert (
        evaluate_provider_response("wecom", 200, json.dumps({"errcode": 0}).encode())[0] is True
    )

    # mask_webhook_url 兜底剥离 userinfo 与 query secret
    masked = mask_webhook_url("https://u:p@example.com/api/abc123def456ghi789?key=k999#format=wecom")
    assert masked is not None
    assert "u:p@" not in masked and "k999" not in masked and "#format=wecom" in masked


def test_schedule_test_notify_idor_viewer_masking_and_rate_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 test-notify 跨项目 IDOR 404、no-store、10次/分限流及 viewer URL 脱敏。"""
    monkeypatch.setattr("api_pilot.core.security.socket.getaddrinfo", _fake_public_getaddrinfo)
    _settings, _factory, client, engine = _setup_client(
        tmp_path,
        auth_enabled=True,
        allow_private=True,
        public_base_url="https://qa.example.com",
    )
    try:
        admin_hdrs = _login(client, "admin", "Stage3aAdminPass2026")
        p1 = client.post(
            "/api/v1/projects", json={"name": "S3A-P1"}, headers=admin_hdrs
        ).json()["id"]
        p2 = client.post(
            "/api/v1/projects", json={"name": "S3A-P2"}, headers=admin_hdrs
        ).json()["id"]

        # 创建 viewer 账号并加入 p1
        viewer_resp = client.post(
            "/api/v1/users",
            json={
                "username": "viewer1",
                "password": "ViewerPassword123",
                "email": "v@example.com",
                "is_superadmin": False,
            },
            headers=admin_hdrs,
        )
        assert viewer_resp.status_code == 201, viewer_resp.text
        vid = viewer_resp.json()["id"]
        client.post(
            f"/api/v1/projects/{p1}/members",
            json={"user_id": vid, "role": "viewer"},
            headers=admin_hdrs,
        )
        viewer_hdrs = _login(client, "viewer1", "ViewerPassword123")

        e2 = client.post(
            f"/api/v1/projects/{p2}/environments",
            json={"name": "e2", "base_url": "https://api.example.com"},
            headers=admin_hdrs,
        ).json()["id"]
        s2 = client.post(
            f"/api/v1/projects/{p2}/suites",
            json={"name": "s2", "case_ids": []},
            headers=admin_hdrs,
        ).json()["id"]
        sched2 = client.post(
            f"/api/v1/projects/{p2}/schedules",
            json={
                "name": "p2-sched",
                "suite_id": s2,
                "env_id": e2,
                "cron_expr": "0 2 * * *",
                "notify_webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/secret_token_98765#on=fail",
            },
            headers=admin_hdrs,
        ).json()

        # p1 测试推送传 p2 的 schedule_id 必须 404（防跨项目 IDOR）
        idor = client.post(
            f"/api/v1/projects/{p1}/schedules/test-notify",
            json={"schedule_id": sched2["id"]},
            headers=admin_hdrs,
        )
        assert idor.status_code == 404

        # viewer 访问 p1 定时任务列表看到脱敏 URL（保留 #on=fail）
        e1 = client.post(
            f"/api/v1/projects/{p1}/environments",
            json={"name": "e1", "base_url": "https://api.example.com"},
            headers=admin_hdrs,
        ).json()["id"]
        s1 = client.post(
            f"/api/v1/projects/{p1}/suites",
            json={"name": "s1", "case_ids": []},
            headers=admin_hdrs,
        ).json()["id"]
        client.post(
            f"/api/v1/projects/{p1}/schedules",
            json={
                "name": "p1-sched",
                "suite_id": s1,
                "env_id": e1,
                "cron_expr": "0 2 * * *",
                "notify_webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/very_secret_abc#on=fail",
            },
            headers=admin_hdrs,
        )
        v_list = client.get(f"/api/v1/projects/{p1}/schedules", headers=viewer_hdrs)
        assert v_list.status_code == 200
        v_url = v_list.json()[0]["notify_webhook_url"]
        assert "very_secret_abc" not in v_url
        assert "#on=fail" in v_url

        # viewer 不能调 test-notify
        assert (
            client.post(
                f"/api/v1/projects/{p1}/schedules/test-notify",
                json={"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/demo123456"},
                headers=viewer_hdrs,
            ).status_code
            == 403
        )

        # Mock 上游飞书 HTTP 200 业务错误码响应，验证返回 no-store 与脱敏错误
        async def _fake_post(*_args: Any, **_kwargs: Any) -> httpx.Response:
            return httpx.Response(200, json={"code": 19001, "msg": "internal secret token dump"})

        monkeypatch.setattr(
            "api_pilot.api.schedules.post_json_with_safe_redirects",
            _fake_post,
        )
        ok_resp = client.post(
            f"/api/v1/projects/{p1}/schedules/test-notify",
            json={"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/demo123456"},
            headers=admin_hdrs,
        )
        assert ok_resp.status_code == 200
        assert ok_resp.headers.get("cache-control") == "no-store"
        body = ok_resp.json()
        assert body["ok"] is False
        assert body["channel"] == "feishu"
        assert body["provider_code"] == "19001"
        assert "internal secret token dump" not in ok_resp.text

        # 独立 10 次/分限流校验：清空窗口后验证 IDOR 404 不消耗计数，
        # 再精确断言第 1~10 次合法请求均返回 200、第 11 次严格触发 429。
        _ = ResolvedLLMConfig
        reset_coordinator()
        idor_after_reset = client.post(
            f"/api/v1/projects/{p1}/schedules/test-notify",
            json={"schedule_id": sched2["id"]},
            headers=admin_hdrs,
        )
        assert idor_after_reset.status_code == 404
        for attempt in range(1, 11):
            r = client.post(
                f"/api/v1/projects/{p1}/schedules/test-notify",
                json={"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/demo123456"},
                headers=admin_hdrs,
            )
            assert r.status_code == 200, (
                f"第 {attempt} 次合法请求应返回 200，实际 {r.status_code}: {r.text}"
            )
        throttled = client.post(
            f"/api/v1/projects/{p1}/schedules/test-notify",
            json={"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/demo123456"},
            headers=admin_hdrs,
        )
        assert throttled.status_code == 429, throttled.text
    finally:
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()
