"""ORM model and key-masking helper for dynamic LLM configurations."""

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    event,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from api_pilot.core.db import Base
from api_pilot.core.security import (
    SecretDecryptionError,
    decrypt_secret_value,
    encrypt_secret_value,
    is_encrypted_secret,
)
from api_pilot.models.base import utc_now

logger = logging.getLogger(__name__)


def mask_api_key(api_key: str) -> str:
    """Mask an API key, keeping first 3 and last 4 characters when length >= 8."""
    if len(api_key) >= 8:
        return f"{api_key[:3]}****{api_key[-4:]}"
    return "****"


class LLMConfig(Base):
    """Dynamic OpenAI-compatible LLM provider configuration stored in the database."""

    __tablename__ = "llm_configs"
    __table_args__ = (
        Index(
            "uq_llm_configs_single_default",
            "is_default",
            unique=True,
            sqlite_where=text("is_default = 1"),
            postgresql_where=text("is_default IS TRUE"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    api_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    timeout_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reasoning_effort: Mapped[str | None] = mapped_column(String(32), nullable=True)
    max_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    temperature: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    @property
    def decrypted_api_key(self) -> str:
        """Decrypt and return the plaintext API key in memory for outbound LLM calls."""
        try:
            return decrypt_secret_value(self.api_key, strict=True)
        except SecretDecryptionError as exc:
            # 仅记录定位信息与通用错误原因，严禁输出明文、密文或主密钥
            logger.error(
                "Failed to decrypt LLMConfig api_key (config_id=%s, name=%s): %s",
                self.id,
                self.name,
                exc,
            )
            return ""

    @property
    def has_decryption_error(self) -> bool:
        """Return True when a stored encrypted API key cannot be decrypted; never logs."""
        if not self.api_key or not is_encrypted_secret(self.api_key):
            return False
        try:
            decrypt_secret_value(self.api_key, strict=True)
        except SecretDecryptionError:
            return True
        return False

    @property
    def api_key_masked(self) -> str:
        """Return masked representation of the stored API key."""
        plain = self.decrypted_api_key
        return mask_api_key(plain) if plain else "****"


@event.listens_for(LLMConfig, "before_insert")
@event.listens_for(LLMConfig, "before_update")
def _encrypt_llm_config_api_key(_mapper: Any, _connection: Any, target: LLMConfig) -> None:
    """Automatically encrypt LLMConfig.api_key at rest before database write."""
    if target.api_key:
        target.api_key = encrypt_secret_value(target.api_key)


class LLMTaskRoute(Base):
    """任务级 LLM 分层路由与单任务控量覆写配置（未绑定时平滑回退全局默认 LLMConfig）。"""

    __tablename__ = "llm_task_routes"
    __table_args__ = (
        UniqueConstraint("task_type", name="uq_llm_task_routes_task_type"),
        Index("ix_llm_task_routes_llm_config_id", "llm_config_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    llm_config_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("llm_configs.id", ondelete="SET NULL"),
        nullable=True,
    )
    timeout_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reasoning_effort: Mapped[str | None] = mapped_column(String(32), nullable=True)
    max_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    temperature: Mapped[float | None] = mapped_column(Float, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
