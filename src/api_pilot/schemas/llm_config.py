"""Pydantic schemas for dynamic LLM configuration resources."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ReasoningEffort = Literal["none", "low", "medium", "high"]


class LLMConfigCreate(BaseModel):
    """Payload to register a new LLM provider configuration."""

    name: str = Field(min_length=1, max_length=200)
    provider: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=500)
    api_key: str = Field(min_length=1, max_length=500)
    model: str = Field(min_length=1, max_length=200)
    is_default: bool = False
    timeout_seconds: int | None = Field(default=None, ge=10, le=600)
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=65536)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class LLMConfigUpdate(BaseModel):
    """Payload to update an LLM provider configuration (blank api_key keeps existing)."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    provider: str | None = Field(default=None, min_length=1, max_length=100)
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    api_key: str | None = Field(default=None, max_length=500)
    model: str | None = Field(default=None, min_length=1, max_length=200)
    is_default: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=10, le=600)
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=65536)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class LLMConfigRead(BaseModel):
    """Serialized LLM configuration with masked API key only."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    provider: str
    base_url: str
    api_key_masked: str
    model: str
    is_default: bool
    timeout_seconds: int | None = None
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = None
    temperature: float | None = None
    created_at: datetime


class LLMConfigTestResult(BaseModel):
    """Connectivity check result for an LLM configuration."""

    ok: bool
    mode: str
    provider: str
    model: str
    message: str
