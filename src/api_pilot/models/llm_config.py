"""ORM model and key-masking helper for dynamic LLM configurations."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api_pilot.core.db import Base
from api_pilot.models.base import utc_now


def mask_api_key(api_key: str) -> str:
    """Mask an API key, keeping first 3 and last 4 characters when length >= 8."""
    if len(api_key) >= 8:
        return f"{api_key[:3]}****{api_key[-4:]}"
    return "****"


class LLMConfig(Base):
    """Dynamic OpenAI-compatible LLM provider configuration stored in the database."""

    __tablename__ = "llm_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    api_key: Mapped[str] = mapped_column(String(500), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    @property
    def api_key_masked(self) -> str:
        """Return masked representation of the stored API key."""
        return mask_api_key(self.api_key)
