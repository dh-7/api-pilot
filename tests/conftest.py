"""Pytest 全局默认隔离夹具：在未显式配置安全门禁时，允许离线测试套无需登录与本地回环互通。"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from api_pilot.core.config import get_settings
from api_pilot.core.llm_client import reset_llm_circuit_breakers
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.services.oidc_service import clear_oidc_caches


@pytest.fixture(autouse=True)
def _default_offline_test_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """为单元测试提供离线宽松默认环境变量，显式传参的 Settings(...) 仍优先覆盖。"""
    monkeypatch.setenv("AUTH_ENABLED", "false")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    get_settings.cache_clear()
    reset_coordinator()
    reset_llm_circuit_breakers()
    clear_oidc_caches()
    yield
    get_settings.cache_clear()
    reset_coordinator()
    reset_llm_circuit_breakers()
    clear_oidc_caches()
