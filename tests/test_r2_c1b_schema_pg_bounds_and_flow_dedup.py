"""R2-C1b 回归测试：Schema 长度对齐列宽与 Flow 端点保序去重。"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from api_pilot.core.security import encrypt_secret_value
from api_pilot.schemas.llm_config import LLMConfigCreate, LLMConfigUpdate
from api_pilot.schemas.mock_stub import MockStubCreate, MockStubUpdate
from api_pilot.schemas.schedule import ScheduleCreate, ScheduleUpdate
from api_pilot.schemas.test_case import MAX_DB_INT32_ID, GenerateFlowRequest
from api_pilot.schemas.test_suite import WebhookTriggerRequest


def _llm_config_create_payload(api_key: str) -> dict[str, Any]:
    return {
        "name": "r2-c1b-llm",
        "provider": "deepseek",
        "base_url": "https://api.deepseek.com/v1",
        "api_key": api_key,
        "model": "deepseek-chat",
    }


def _schedule_create_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "r2-c1b-schedule",
        "suite_id": 1,
        "env_id": 1,
        "cron_expr": "0 0 * * *",
    }
    payload.update(overrides)
    return payload


def test_llm_config_api_key_utf8_byte_limit_and_ciphertext_width() -> None:
    ascii_key = "k" * 340
    created = LLMConfigCreate.model_validate(_llm_config_create_payload(ascii_key))
    assert created.api_key == ascii_key
    encrypted = encrypt_secret_value(created.api_key, force=True)
    assert len(encrypted) <= 500

    multibyte_key = "密" * 113 + "a"
    assert len(multibyte_key.encode("utf-8")) == 340
    updated = LLMConfigUpdate.model_validate({"api_key": multibyte_key})
    assert updated.api_key == multibyte_key
    assert len(encrypt_secret_value(multibyte_key, force=True)) <= 500

    with pytest.raises(ValidationError):
        LLMConfigCreate.model_validate(_llm_config_create_payload("k" * 341))
    with pytest.raises(ValidationError):
        LLMConfigCreate.model_validate(_llm_config_create_payload("密" * 114))
    with pytest.raises(ValidationError):
        LLMConfigUpdate.model_validate({"api_key": "k" * 341})
    with pytest.raises(ValidationError):
        LLMConfigUpdate.model_validate({"api_key": "密" * 114})
    assert LLMConfigUpdate.model_validate({"api_key": None}).api_key is None


def test_webhook_trigger_callback_url_and_env_name_bounds() -> None:
    prefix = "https://example.com/"
    callback_url = prefix + "a" * (1000 - len(prefix))
    assert len(callback_url) == 1000
    req = WebhookTriggerRequest.model_validate(
        {"callback_url": callback_url, "env_name": "e" * 200}
    )
    assert req.callback_url == callback_url
    assert req.env_name == "e" * 200

    with pytest.raises(ValidationError):
        WebhookTriggerRequest.model_validate({"callback_url": callback_url + "b"})
    with pytest.raises(ValidationError):
        WebhookTriggerRequest.model_validate({"env_name": "e" * 201})


def test_schedule_notify_webhook_url_bounds() -> None:
    prefix = "https://example.com/"
    webhook_url = prefix + "h" * (1000 - len(prefix))
    assert len(webhook_url) == 1000

    created = ScheduleCreate.model_validate(
        _schedule_create_payload(notify_webhook_url=webhook_url)
    )
    assert created.notify_webhook_url == webhook_url
    updated = ScheduleUpdate.model_validate({"notify_webhook_url": webhook_url})
    assert updated.notify_webhook_url == webhook_url

    with pytest.raises(ValidationError):
        ScheduleCreate.model_validate(
            _schedule_create_payload(notify_webhook_url=webhook_url + "x")
        )
    with pytest.raises(ValidationError):
        ScheduleUpdate.model_validate({"notify_webhook_url": webhook_url + "x"})


def test_mock_stub_path_pattern_checked_after_prefix_normalization() -> None:
    without_slash = "a" * 999
    created = MockStubCreate.model_validate(
        {"name": "r2-c1b-stub", "path_pattern": without_slash}
    )
    assert created.path_pattern == "/" + without_slash
    assert len(created.path_pattern) == 1000

    updated = MockStubUpdate.model_validate({"path_pattern": without_slash})
    assert updated.path_pattern == "/" + without_slash

    with pytest.raises(ValidationError):
        MockStubCreate.model_validate({"name": "r2-c1b-stub", "path_pattern": "a" * 1000})
    with pytest.raises(ValidationError):
        MockStubUpdate.model_validate({"path_pattern": "a" * 1000})

    with_slash = "/" + "a" * 999
    assert (
        MockStubCreate.model_validate(
            {"name": "r2-c1b-stub", "path_pattern": with_slash}
        ).path_pattern
        == with_slash
    )
    stripped = MockStubCreate.model_validate(
        {"name": "r2-c1b-stub", "path_pattern": "  users/{id}  "}
    )
    assert stripped.path_pattern == "/users/{id}"


def test_generate_flow_request_dedupes_endpoint_ids_preserving_order() -> None:
    req = GenerateFlowRequest.model_validate({"endpoint_ids": [3, 1, 3, 2, 1]})
    assert req.endpoint_ids == [3, 1, 2]

    max_ids = list(range(1, 51))
    parsed = GenerateFlowRequest.model_validate({"endpoint_ids": max_ids})
    assert parsed.endpoint_ids == max_ids
    with pytest.raises(ValidationError):
        GenerateFlowRequest.model_validate({"endpoint_ids": list(range(1, 52))})
    with pytest.raises(ValidationError):
        GenerateFlowRequest.model_validate({"endpoint_ids": [1, 1] * 26})

    for bad_id in (-1, MAX_DB_INT32_ID + 1):
        with pytest.raises(ValidationError):
            GenerateFlowRequest.model_validate({"endpoint_ids": [bad_id]})

    # 兼容既有 test_r1_schema_validation 以 list(range(N)) 构造含 0 合成 ID 的约定；
    # 真实端点存在性与归属由 API 路由/子任务提交层继续校验。
    legacy = GenerateFlowRequest.model_validate({"endpoint_ids": list(range(50))})
    assert legacy.endpoint_ids == list(range(50))
