"""ORM models for projects and target test environments."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, event, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api_pilot.core.db import Base
from api_pilot.core.security import (
    decrypt_secret_dict,
    encrypt_secret_dict,
    mask_secret_dict,
)
from api_pilot.models.base import JsonVariant, utc_now

if TYPE_CHECKING:
    from api_pilot.models.endpoint import ApiEndpoint
    from api_pilot.models.test_case import TestCase, TestSuite


class Project(Base):
    """Top-level workspace project containing endpoints, cases, suites, and environments."""

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_approve_on_trial_pass: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    domain_context: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    environments: Mapped[list["Environment"]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    endpoints: Mapped[list["ApiEndpoint"]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    test_cases: Mapped[list["TestCase"]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    test_suites: Mapped[list["TestSuite"]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Environment(Base):
    """Target execution environment holding base URL and global variables."""

    __tablename__ = "environments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    global_vars: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    secret_vars: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    default_headers: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    verify_tls: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )
    service_urls: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    auth_config: Mapped[dict[str, Any] | None] = mapped_column(
        JsonVariant,
        nullable=True,
    )
    auth_profiles: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    data_sources: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        nullable=False,
    )
    pre_var_presets: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    helper_hooks: Mapped[dict[str, Any]] = mapped_column(
        JsonVariant,
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    project: Mapped[Project] = relationship(back_populates="environments")

    @property
    def decrypted_secret_vars(self) -> dict[str, str]:
        """Decrypt stored secret_vars in memory for test execution."""
        return decrypt_secret_dict(self.secret_vars)

    @property
    def secret_vars_masked(self) -> dict[str, str]:
        """Return masked view of secret_vars for safe API responses."""
        return mask_secret_dict(self.secret_vars)

    @property
    def secret_keys(self) -> list[str]:
        """Return sorted list of configured secret variable keys."""
        if not isinstance(self.secret_vars, dict):
            return []
        return sorted(str(k) for k in self.secret_vars)

    @property
    def effective_global_vars(self) -> dict[str, Any]:
        """Return merged global_vars + decrypted secret_vars for runtime execution."""
        merged = dict(self.global_vars or {})
        merged.update(self.decrypted_secret_vars)
        return merged

    @property
    def decrypted_helper_hooks(self) -> dict[str, dict[str, Any]]:
        """返回内存解密 secret_headers 后的 helper_hooks 副本，仅限执行期注入子进程使用。"""
        raw = self.helper_hooks
        if not isinstance(raw, dict):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for name, cfg in raw.items():
            if not isinstance(cfg, dict):
                continue
            item = dict(cfg)
            item["headers"] = dict(cfg.get("headers") or {})
            item["secret_headers"] = decrypt_secret_dict(cfg.get("secret_headers"))
            out[str(name)] = item
        return out

    @property
    def helper_hooks_masked(self) -> dict[str, dict[str, Any]]:
        """返回脱敏后的 helper_hooks 视图（永不暴露 secret_headers 明文或密文）。"""
        raw = self.helper_hooks
        if not isinstance(raw, dict):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for name, cfg in raw.items():
            if not isinstance(cfg, dict):
                continue
            sec_raw = cfg.get("secret_headers")
            sec_dict = sec_raw if isinstance(sec_raw, dict) else {}
            item = {k: v for k, v in cfg.items() if k != "secret_headers"}
            item["headers"] = dict(cfg.get("headers") or {})
            item["secret_headers_masked"] = mask_secret_dict(sec_dict)
            item["secret_header_keys"] = sorted(str(k) for k in sec_dict)
            out[str(name)] = item
        return out

    @property
    def helper_secret_values(self) -> list[str]:
        """提取全部已解密的 helper_hooks.secret_headers 值列表，供全链路脱敏注册。"""
        values: list[str] = []
        for cfg in self.decrypted_helper_hooks.values():
            for v in (cfg.get("secret_headers") or {}).values():
                if isinstance(v, str) and v:
                    values.append(v)
        return values


@event.listens_for(Environment, "before_insert")
@event.listens_for(Environment, "before_update")
def _encrypt_environment_secrets(_mapper: Any, _connection: Any, target: Environment) -> None:
    """Ensure Environment.secret_vars and helper_hooks.*.secret_headers are encrypted at rest."""
    if target.secret_vars:
        target.secret_vars = encrypt_secret_dict(target.secret_vars)
    if isinstance(target.helper_hooks, dict) and target.helper_hooks:
        encrypted_hooks: dict[str, Any] = {}
        changed = False
        for name, cfg in target.helper_hooks.items():
            if not isinstance(cfg, dict):
                encrypted_hooks[name] = cfg
                continue
            item = dict(cfg)
            sec_headers = item.get("secret_headers")
            if isinstance(sec_headers, dict) and sec_headers:
                item["secret_headers"] = encrypt_secret_dict(sec_headers)
                changed = True
            encrypted_hooks[name] = item
        if changed:
            target.helper_hooks = encrypted_hooks
