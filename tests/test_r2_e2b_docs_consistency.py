"""R2-E2b 文档口径一致性回归：运维手册、安全策略、工程规范与架构契约对齐。"""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from api_pilot.core.config import Settings
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    _is_always_blocked_ip,
    validate_static_outbound_url,
)
from api_pilot.main import validate_production_baseline

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOK_PATH = _REPO_ROOT / "docs" / "PRODUCTION_RUNBOOK.md"
_SECURITY_PATH = _REPO_ROOT / "SECURITY.md"
_AGENTS_PATH = _REPO_ROOT / "AGENTS.md"
_SPEC_PATH = _REPO_ROOT / "docs" / "SPEC.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_production_runbook_separates_fail_fast_and_startup_warnings() -> None:
    """运维手册必须区分硬阻断项与启动期 WARNING 告警，并写明回退策略。"""
    text = _read(_RUNBOOK_PATH)
    fail_fast = text.split("#### 1.1 硬阻断（Fail-Fast 拒绝启动）", 1)[1].split(
        "#### 1.2 启动期安全告警", 1
    )[0]
    warnings = text.split("#### 1.2 启动期安全告警", 1)[1].split("### 2. 内网靶机", 1)[0]

    # 硬阻断表不再混入仅记录 WARNING 的启动项
    assert "AUTO_MIGRATE_ON_STARTUP" not in fail_fast
    assert "ALLOW_PRIVATE_NETWORK_URLS" not in fail_fast
    assert "METRICS_AUTH_TOKEN" in fail_fast
    assert "禁止空或包含" not in fail_fast
    assert "禁止包含 `*` 通配符" in fail_fast
    assert "留空时允许启动且不注册 CORS 中间件" in fail_fast
    assert "HTTPS" in fail_fast

    # 行为对齐：prod 下空 CORS_ALLOWED_ORIGINS 允许通过基线，含 '*' 则硬阻断
    base_prod_kwargs = dict(
        app_env="prod",
        auth_enabled=True,
        apipilot_secret_key="a" * 40,
        apipilot_encryption_key="b" * 40,
        initial_admin_password="ProdPassword123",
        metrics_auth_token="",
        webhook_secret="",
        database_url="postgresql+psycopg://db.internal:5432/apipilot",
        redis_url="redis://redis.internal:6379/0",
        run_dispatch_mode="worker",
        mock_gateway_allow_anonymous=False,
        llm_mode="mock",
    )
    validate_production_baseline(Settings(cors_allowed_origins="", **base_prod_kwargs))
    with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
        validate_production_baseline(Settings(cors_allowed_origins="*", **base_prod_kwargs))

    # 启动期告警节完整覆盖回退与 WARNING 行为
    assert "WARNING" in warnings
    assert "METRICS_AUTH_TOKEN" in warnings
    assert "留空" in warnings
    assert "is_superadmin" in warnings
    assert "JWT" in warnings
    assert "超管 API Token" not in warnings
    assert "API Token" in warnings
    assert "永不授予" in warnings
    assert "superadmin" in warnings
    assert "403" in warnings
    assert "AUTO_MIGRATE_ON_STARTUP=true" in warnings
    assert "ALLOW_PRIVATE_NETWORK_URLS=true" in warnings
    assert "ALLOWED_TARGET_HOSTS" in warnings


def test_agents_doc_has_no_stale_test_executor_line_count() -> None:
    """AGENTS.md 行数门禁不得残留易过期的静态行数描述。"""
    text = _read(_AGENTS_PATH)
    assert "当前 239 行" not in text
    assert "`test_executor.py` `< 600` 行" in text


def test_security_doc_matches_ssrf_always_blocked_and_allowlist_semantics() -> None:
    """SECURITY.md 的 SSRF 分层描述必须与 _is_always_blocked_ip 及白名单行为一致。"""
    text = _read(_SECURITY_PATH)
    assert "永久硬拦截（不可豁免）" in text
    assert "云元数据地址" in text
    assert "169.254.0.0/16" in text
    assert "100.100.100.200/32" in text
    assert "fd00:ec2::254/128" in text
    assert "链路本地" in text
    assert "默认拦截" in text
    assert "CGNAT" in text
    assert "ALLOWED_TARGET_HOSTS" in text
    assert "显式 IP/CIDR 或 `localhost`" in text
    # 旧的“永久拦截云元数据、CGNAT、回环与 IPv6 嵌入地址”笼统口径已移除
    assert "永久拦截云元数据" not in text
    assert "、CGNAT、回环与 IPv6 嵌入地址" not in text

    # 永久硬拦截集合与文档列出的云元数据/链路本地/未指定/组播一致
    assert "CGNAT（`100.64.0.0/10`）" in text
    assert "私网、CGNAT" not in text
    for raw_ip in (
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
    ):
        assert _is_always_blocked_ip(ipaddress.ip_address(raw_ip)) is not None

    # CGNAT 属于永久硬拦截：即使开启私网放行并命中白名单仍必须拒绝
    assert _is_always_blocked_ip(ipaddress.ip_address("100.64.0.1")) is not None
    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(
            "http://100.64.0.1/internal",
            allow_private_networks=True,
            allowed_hosts=("100.64.0.0/10",),
        )

    # 私网与回环默认拦截，仅精确 ALLOWED_TARGET_HOSTS 可显式放行
    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(
            "http://10.1.2.3:8080/health",
            allow_private_networks=False,
        )
    assert validate_static_outbound_url(
        "http://10.1.2.3:8080/health",
        allow_private_networks=False,
        allowed_hosts=("10.0.0.0/8",),
    ) == "http://10.1.2.3:8080/health"

    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(
            "http://127.0.0.1:8000/health",
            allow_private_networks=False,
        )
    assert validate_static_outbound_url(
        "http://127.0.0.1:8000/health",
        allow_private_networks=False,
        allowed_hosts=("127.0.0.1",),
    ) == "http://127.0.0.1:8000/health"

    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(
            "http://localhost:8000/health",
            allow_private_networks=False,
        )
    assert validate_static_outbound_url(
        "http://localhost:8000/health",
        allow_private_networks=False,
        allowed_hosts=("localhost",),
    ) == "http://localhost:8000/health"

    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(
            "http://[::ffff:127.0.0.1]:8000/health",
            allow_private_networks=False,
        )
    assert validate_static_outbound_url(
        "http://[::ffff:127.0.0.1]:8000/health",
        allow_private_networks=False,
        allowed_hosts=("127.0.0.1/32",),
    ) == "http://[::ffff:127.0.0.1]:8000/health"


def test_spec_migration_baseline_aligned_to_v018_without_phase_inversion() -> None:
    """SPEC.md 迁移基线需标注最新 V018，且 Phase 30/32/33 不得倒置为 V017。"""
    text = _read(_SPEC_PATH)
    assert "当前 Alembic 单轨基线 `V018`" in text
    assert "0012_v018_audit_remediation_hardening.py" in text
    assert "当前基线 `V017`" not in text

    phase30 = text.split("### 4.24 Phase 30", 1)[1].split("### 4.25 Phase 31", 1)[0]
    phase32 = text.split("### 4.26 Phase 32", 1)[1].split("### 4.27 Phase 33", 1)[0]
    phase33 = text.split("### 4.27 Phase 33", 1)[1].split("### 4.28 Phase 34", 1)[0]
    for section in (phase30, phase32, phase33):
        assert "V016" in section
        assert "V017" not in section

    phase34 = text.split("### 4.28 Phase 34", 1)[1].split("### 4.29", 1)[0]
    assert "V017" in phase34
    assert "0011_v017_case_post_vars.py" in phase34

    v018_section = text.split("### 4.30", 1)[1].split("## 5. Non-Goals", 1)[0]
    assert "V018" in v018_section
    assert "0012_v018_audit_remediation_hardening.py" in v018_section
