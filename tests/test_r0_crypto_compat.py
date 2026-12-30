"""R0-WP01 回归测试：独立加密主密钥兼容解密、错误显式化与密钥轮转闭环。"""

from __future__ import annotations

import logging

import pytest
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.security import (
    SecretDecryptionError,
    decrypt_secret_value,
    encrypt_secret_value,
    encrypt_secret_value_v1,
)
from api_pilot.models import Environment, LLMConfig, Project, mask_api_key
from api_pilot.services.maintenance_service import rotate_encrypted_secrets

_OLD_KEY = "r0-old-secret-key-0123456789abcdef0123456789"
_NEW_KEY = "r0-new-independent-encryption-key-0123456789abcdef"


def _configure_keys(
    monkeypatch: pytest.MonkeyPatch,
    *,
    secret_key: str,
    encryption_key: str = "",
) -> None:
    """切换密钥环境变量并清空 settings 缓存，模拟生产升级或轮转后的进程重启。"""
    monkeypatch.setenv("APIPILOT_SECRET_KEY", secret_key)
    monkeypatch.setenv("APIPILOT_ENCRYPTION_KEY", encryption_key)
    get_settings.cache_clear()


def _seed_legacy_rows(
    db: Session,
    *,
    llm_plaintext: str,
    env_secret: str,
    hook_secret: str,
) -> tuple[LLMConfig, Environment]:
    """在当前密钥配置下通过 ORM 事件监听落库历史加密数据。"""
    project = Project(name="R0 Crypto Compat Project")
    db.add(project)
    db.flush()
    cfg = LLMConfig(
        name="legacy-llm-config",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key=llm_plaintext,
        model="deepseek-chat",
    )
    env = Environment(
        project_id=project.id,
        name="legacy-environment",
        base_url="https://api.example.com",
        global_vars={},
        secret_vars={"API_TOKEN": env_secret},
        helper_hooks={
            "signer": {
                "headers": {},
                "secret_headers": {"X-Sign": hook_secret},
            }
        },
    )
    db.add_all([cfg, env])
    db.commit()
    return cfg, env


def test_legacy_ciphertexts_decrypt_with_independent_encryption_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """仅配置旧密钥加密的 v1/v2 密文，在启用独立加密主密钥后仍可解密。"""
    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key="")
    legacy_v1 = encrypt_secret_value_v1("legacy-v1-plaintext")
    legacy_v2 = encrypt_secret_value("legacy-v2-plaintext")
    assert legacy_v1.startswith("enc:v1:")
    assert legacy_v2.startswith("enc:v2:")

    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key=_NEW_KEY)
    assert decrypt_secret_value(legacy_v1) == "legacy-v1-plaintext"
    assert decrypt_secret_value(legacy_v2) == "legacy-v2-plaintext"
    assert decrypt_secret_value(legacy_v1, strict=True) == "legacy-v1-plaintext"
    assert decrypt_secret_value(legacy_v2, strict=True) == "legacy-v2-plaintext"

    fresh = encrypt_secret_value("fresh-v2-plaintext")
    assert fresh.startswith("enc:v2:")
    assert decrypt_secret_value(fresh) == "fresh-v2-plaintext"
    assert decrypt_secret_value(fresh, secret_key=_NEW_KEY) == "fresh-v2-plaintext"
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(fresh, secret_key=_OLD_KEY)


def test_explicit_single_key_does_not_fallback_to_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """显式传入单密钥时仅使用该密钥，不得隐式回退到 settings 中的其他密钥。"""
    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key="")
    legacy_v1 = encrypt_secret_value_v1("explicit-v1-plaintext")
    legacy_v2 = encrypt_secret_value("explicit-v2-plaintext")

    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key=_NEW_KEY)
    wrong_key = "wrong-explicit-key-must-not-fallback-0123456789"
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(legacy_v1, secret_key=wrong_key)
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(legacy_v2, secret_key=wrong_key)


def test_decrypt_raises_when_all_candidate_keys_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """独立加密密钥与回退旧密钥均不匹配时，v1/v2 解密必须显式报错。"""
    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key="")
    legacy_v1 = encrypt_secret_value_v1("mismatch-v1-plaintext")
    legacy_v2 = encrypt_secret_value("mismatch-v2-plaintext")

    _configure_keys(
        monkeypatch,
        secret_key="test-unrelated-secret-key-for-r0-mismatch-0123456789",
        encryption_key="test-unrelated-encryption-key-for-r0-mismatch-01234567",
    )
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(legacy_v1)
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(legacy_v2)


def test_llm_config_and_environment_upgrade_then_decryption_failure(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """升级独立加密密钥后可读历史密文；双密钥不匹配时显式报错且日志不泄露秘密。"""
    llm_plaintext = "".join(["sk-", "legacy-llm-secret-123456"])
    env_secret = "legacy-env-secret-7890"
    hook_secret = "legacy-hook-secret-4321"

    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key="")
    cfg, env = _seed_legacy_rows(
        db_session,
        llm_plaintext=llm_plaintext,
        env_secret=env_secret,
        hook_secret=hook_secret,
    )
    cfg_id = cfg.id
    env_id = env.id
    raw_cfg_cipher = cfg.api_key
    assert raw_cfg_cipher.startswith("enc:v2:")

    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key=_NEW_KEY)
    db_session.expire_all()
    upgraded_cfg = db_session.get(LLMConfig, cfg_id)
    upgraded_env = db_session.get(Environment, env_id)
    assert upgraded_cfg is not None
    assert upgraded_env is not None
    assert upgraded_cfg.decrypted_api_key == llm_plaintext
    assert upgraded_cfg.api_key_masked == mask_api_key(llm_plaintext)
    assert upgraded_cfg.has_decryption_error is False
    assert upgraded_env.decrypted_secret_vars == {"API_TOKEN": env_secret}
    upgraded_hooks = upgraded_env.decrypted_helper_hooks
    assert upgraded_hooks["signer"]["secret_headers"] == {"X-Sign": hook_secret}

    unrelated_secret = "unrelated-secret-key-for-r0-mismatch-0123456789"
    unrelated_enc = "unrelated-encryption-key-for-r0-mismatch-01234567"
    _configure_keys(monkeypatch, secret_key=unrelated_secret, encryption_key=unrelated_enc)
    db_session.expire_all()
    broken_cfg = db_session.get(LLMConfig, cfg_id)
    assert broken_cfg is not None

    caplog.clear()
    with caplog.at_level(logging.ERROR):
        assert broken_cfg.decrypted_api_key == ""
        assert broken_cfg.api_key_masked == "****"
    error_messages = [
        record.getMessage() for record in caplog.records if record.levelno == logging.ERROR
    ]
    assert error_messages
    joined = "\n".join(error_messages)
    assert f"config_id={cfg_id}" in joined
    assert llm_plaintext not in joined
    assert raw_cfg_cipher not in joined
    assert "enc:v2:" not in joined
    for secret in (_OLD_KEY, _NEW_KEY, unrelated_secret, unrelated_enc):
        assert secret not in joined

    caplog.clear()
    assert broken_cfg.has_decryption_error is True
    assert [r for r in caplog.records if r.levelno == logging.ERROR] == []

    # 非密文与空值不视为解密错误
    plain_cfg = LLMConfig(
        name="plain-config",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key="".join(["sk-", "not-encrypted-value"]),
        model="deepseek-chat",
    )
    assert plain_cfg.has_decryption_error is False
    empty_cfg = LLMConfig(
        name="empty-config",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key="",
        model="deepseek-chat",
    )
    assert empty_cfg.has_decryption_error is False


@pytest.mark.parametrize("cipher", ["enc:v2:AAAA", "enc:v1:AAAA"])
def test_malformed_encrypted_llm_config_api_key_is_explicit_decryption_error(
    cipher: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """畸形或截断密文必须显式报错并输出脱敏日志，绝不回显密文或掩码部分密文。"""
    cfg = LLMConfig(
        name="malformed-llm-config",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key=cipher,
        model="deepseek-chat",
    )
    caplog.clear()
    with caplog.at_level(logging.ERROR):
        assert cfg.decrypted_api_key == ""
    error_messages = [
        record.getMessage() for record in caplog.records if record.levelno == logging.ERROR
    ]
    assert error_messages
    joined = "\n".join(error_messages)
    assert cipher not in joined
    assert "enc:v2:" not in joined
    assert "enc:v1:" not in joined
    assert "AAAA" not in joined
    assert cfg.api_key_masked == "****"

    caplog.clear()
    assert cfg.has_decryption_error is True
    assert [r for r in caplog.records if r.levelno == logging.ERROR] == []


def test_rotate_encrypted_secrets_closes_upgrade_loop(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """轮转到独立新密钥后，更换旧密钥为第三方随机值仍可仅凭新密钥解密全部密文。"""
    third_party_secret = "third-party-secret-key-for-r0-0123456789abcdef"
    llm_plaintext = "".join(["sk-", "rotate-llm-secret-abcdef123456"])
    env_secret = "rotate-env-secret-11223344"
    hook_secret = "rotate-hook-secret-55667788"

    _configure_keys(monkeypatch, secret_key=_OLD_KEY, encryption_key="")
    cfg, env = _seed_legacy_rows(
        db_session,
        llm_plaintext=llm_plaintext,
        env_secret=env_secret,
        hook_secret=hook_secret,
    )
    cfg_id = cfg.id
    env_id = env.id

    summary = rotate_encrypted_secrets(db_session, old_key=_OLD_KEY, new_key=_NEW_KEY)
    assert summary == {"llm_configs": 1, "environments": 1, "secret_entries": 2}

    _configure_keys(monkeypatch, secret_key=third_party_secret, encryption_key=_NEW_KEY)
    db_session.expire_all()
    rotated_cfg = db_session.get(LLMConfig, cfg_id)
    rotated_env = db_session.get(Environment, env_id)
    assert rotated_cfg is not None
    assert rotated_env is not None
    assert rotated_cfg.api_key.startswith("enc:v2:")
    assert rotated_cfg.decrypted_api_key == llm_plaintext
    assert rotated_cfg.has_decryption_error is False
    assert rotated_env.decrypted_secret_vars == {"API_TOKEN": env_secret}
    rotated_hooks = rotated_env.decrypted_helper_hooks
    assert rotated_hooks["signer"]["secret_headers"] == {"X-Sign": hook_secret}
