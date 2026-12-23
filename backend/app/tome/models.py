"""TOME tables. The task itself is the existing ``tasks`` table (``tasks.id`` is ``task_uid``)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.umcs.identity import uuid7

TOME_TABLES: tuple[str, ...] = (
    "tome_categories",
    "tome_tags",
    "tome_task_tags",
    "tome_saved_filters",
    "tome_task_links",
    "tome_task_history",
)


def _id() -> Any:
    return mapped_column(Uuid, primary_key=True, default=uuid7)


def _now() -> Any:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _task_fk(table: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["task_id", "user_id"],
        ["tasks.id", "tasks.user_id"],
        name=f"fk_{table}_task_owner",
    )


class Category(Base):
    __tablename__ = "tome_categories"
    __table_args__ = (
        UniqueConstraint("user_id", "name_key", name="uq_tome_categories_name"),
        UniqueConstraint("id", "user_id", name="uq_tome_categories_id_user"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    name_key: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = _now()


class Tag(Base):
    __tablename__ = "tome_tags"
    __table_args__ = (
        UniqueConstraint("user_id", "name_key", name="uq_tome_tags_name"),
        UniqueConstraint("id", "user_id", name="uq_tome_tags_id_user"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    name_key: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = _now()


class TaskTag(Base):
    __tablename__ = "tome_task_tags"
    __table_args__ = (
        _task_fk("tome_task_tags"),
        ForeignKeyConstraint(
            ["tag_id", "user_id"],
            ["tome_tags.id", "tome_tags.user_id"],
            name="fk_tome_task_tags_tag_owner",
        ),
        Index("ix_tome_task_tags_user_tag", "user_id", "tag_id"),
    )
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    tag_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)


class SavedFilter(Base):
    __tablename__ = "tome_saved_filters"
    __table_args__ = (UniqueConstraint("user_id", "name_key", name="uq_tome_saved_filters_name"),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    name_key: Mapped[str] = mapped_column(String(160), nullable=False)
    criteria: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class TaskLink(Base):
    """Google sidecar: references and sync metadata only, never Google content."""

    __tablename__ = "tome_task_links"
    __table_args__ = (
        _task_fk("tome_task_links"),
        UniqueConstraint("task_id", name="uq_tome_task_links_task"),
        UniqueConstraint(
            "user_id",
            "provider",
            "account_ref",
            "object_kind",
            "external_id",
            name="uq_tome_task_links_external",
        ),
        CheckConstraint("provider = 'google'", name="provider_valid"),
        CheckConstraint(
            "object_kind IN ('gmail_message', 'gmail_thread', 'drive_file', 'calendar_event')",
            name="object_kind_valid",
        ),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    account_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    object_kind: Mapped[str] = mapped_column(String(30), nullable=False)
    external_id: Mapped[str] = mapped_column(String(512), nullable=False)
    content_hash: Mapped[str | None] = mapped_column(String(64))
    source_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    external_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()


class TaskHistory(Base):
    """Append-only. ``sequence`` is the task version produced by the change."""

    __tablename__ = "tome_task_history"
    __table_args__ = (
        _task_fk("tome_task_history"),
        UniqueConstraint("task_id", "sequence", name="uq_tome_task_history_sequence"),
        CheckConstraint(
            "event_type IN ('created', 'updated', 'deleted', 'synchronized')",
            name="event_type_valid",
        ),
        Index("ix_tome_task_history_user_task", "user_id", "task_id"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(20), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    changed: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    external_ref: Mapped[dict[str, str] | None] = mapped_column(JSON(none_as_null=True))
    content_hash: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    occurred_at: Mapped[datetime] = _now()
