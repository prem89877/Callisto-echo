"""TOME tables. The task itself is the existing ``tasks`` table (``tasks.id`` is ``task_uid``)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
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
    "tome_sync_states",
    "tome_sync_events",
    "tome_sync_conflicts",
    "tome_search_metadata",
    "tome_task_refs",
    "tome_notification_outbox",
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
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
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


class SyncState(Base):
    """Durable checkpoint per user, account and Google resource. Holds no credentials."""

    __tablename__ = "tome_sync_states"
    __table_args__ = (
        UniqueConstraint("user_id", "account_ref", "resource", name="uq_tome_sync_states_scope"),
        UniqueConstraint("id", "user_id", name="uq_tome_sync_states_id_user"),
        UniqueConstraint("channel_ref", name="uq_tome_sync_states_channel"),
        CheckConstraint("resource IN ('gmail', 'drive', 'calendar')", name="resource_valid"),
        CheckConstraint(
            "status IN ('idle', 'running', 'pending', 'waiting', 'error', 'blocked')",
            name="status_valid",
        ),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    account_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    resource: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="idle")
    error_code: Mapped[str | None] = mapped_column(String(40))
    cursor: Mapped[str | None] = mapped_column(String(2048))  # provider sync token
    page_token: Mapped[str | None] = mapped_column(String(2048))
    full_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    push_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    channel_ref: Mapped[str | None] = mapped_column(String(256))
    channel_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    retry_after_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_token: Mapped[str | None] = mapped_column(String(32))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()


class SyncEvent(Base):
    """Seen push events: the CIMS-supplied ``(endpoint_id, event_id)`` is the dedup key."""

    __tablename__ = "tome_sync_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["sync_state_id", "user_id"],
            ["tome_sync_states.id", "tome_sync_states.user_id"],
            name="fk_tome_sync_events_state_owner",
        ),
        UniqueConstraint("endpoint_id", "event_id", name="uq_tome_sync_events_event"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    sync_state_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    endpoint_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str] = mapped_column(String(255), nullable=False)
    received_at: Mapped[datetime] = _now()


class SyncConflict(Base):
    __tablename__ = "tome_sync_conflicts"
    __table_args__ = (
        _task_fk("tome_sync_conflicts"),
        UniqueConstraint("task_id", "kind", "marker", name="uq_tome_sync_conflicts_once"),
        CheckConstraint(
            "kind IN ('divergent_change', 'source_deleted_open_task', "
            "'missing_after_full_resync')",
            name="kind_valid",
        ),
        CheckConstraint("status IN ('open', 'acknowledged', 'dismissed')", name="status_valid"),
        Index("ix_tome_sync_conflicts_user_status", "user_id", "status"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    marker: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    created_at: Mapped[datetime] = _now()
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SearchMetadata(Base):
    """Consented, AISL-cleared title of a linked Google object. Never full content."""

    __tablename__ = "tome_search_metadata"
    __table_args__ = (
        _task_fk("tome_search_metadata"),
        UniqueConstraint("task_id", name="uq_tome_search_metadata_task"),
        Index("ix_tome_search_metadata_user", "user_id"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    indexed_at: Mapped[datetime] = _now()


class TaskRef(Base):
    """Opaque verified WORE ``run_id`` / SREM ``occurrence_id``; lifecycle stays with owners."""

    __tablename__ = "tome_task_refs"
    __table_args__ = (
        _task_fk("tome_task_refs"),
        UniqueConstraint("task_id", "ref_type", "ref_value", name="uq_tome_task_refs_once"),
        CheckConstraint("ref_type IN ('wore_run', 'srem_occurrence')", name="ref_type_valid"),
        Index("ix_tome_task_refs_user_task", "user_id", "task_id"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    ref_type: Mapped[str] = mapped_column(String(20), nullable=False)
    ref_value: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = _now()


class NotificationOutbox(Base):
    """TOME's notification intent. ``id`` is the event identity, not SREM's notification_id."""

    __tablename__ = "tome_notification_outbox"
    __table_args__ = (
        _task_fk("tome_notification_outbox"),
        UniqueConstraint("idempotency_key", name="uq_tome_notification_outbox_key"),
        CheckConstraint(
            "status IN ('pending', 'uncertain', 'accepted', 'rejected', 'quarantined')",
            name="status_valid",
        ),
        Index("ix_tome_notification_outbox_due", "user_id", "status", "created_at"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False)
    consumer: Mapped[str] = mapped_column(String(40), nullable=False)
    recipient_role: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error_code: Mapped[str | None] = mapped_column(String(40))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()
