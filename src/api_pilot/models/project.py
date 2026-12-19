"""ORM models for projects and target test environments."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, event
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


@event.listens_for(Environment, "before_insert")
@event.listens_for(Environment, "before_update")
def _encrypt_environment_secrets(_mapper: Any, _connection: Any, target: Environment) -> None:
    """Ensure Environment.secret_vars values are always encrypted at rest."""
    if target.secret_vars:
        target.secret_vars = encrypt_secret_dict(target.secret_vars)
