"""项目 DDT 参数化数据集持久化模型（数据库唯一事实源）。"""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api_pilot.core.db import Base
from api_pilot.models.base import JsonVariant, utc_now


class ProjectDataFile(Base):
    """存储项目下 DDT 参数化 YAML 数据集的标准化行记录（支持 PostgreSQL JSONB）。"""

    __tablename__ = "project_data_files"
    __table_args__ = (
        UniqueConstraint("project_id", "filename", name="uq_project_data_file_proj_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    rows_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonVariant,
        default=list,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
