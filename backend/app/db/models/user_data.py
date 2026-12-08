"""User-owned tables (AASF Prompt 2).

Every table carries ``user_id`` (the verified Supabase ``sub``). In PostgreSQL the migration
adds a foreign key to ``auth.users`` and Row Level Security. Child tables repeat ``user_id``
and use a composite foreign key ``(parent_id, user_id)`` so a child can never point at a
parent owned by another user, even if application code is wrong.

These tables hold ownership-relevant metadata only. They never hold third-party passwords,
cookies, storage dumps or card data. Memory and Sensitive Vault storage boundaries belong to
UMCS (not yet present in this repository); ``memory_records`` and ``sensitive_documents`` are
minimal ownership anchors that UMCS can refine.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

USER_OWNED_TABLES: tuple[str, ...] = (
    "profiles",
    "user_preferences",
    "chat_conversations",
    "chat_messages",
    "tasks",
    "task_checkpoints",
    "browser_profiles",
    "connected_accounts",
    "memory_records",
    "payment_records",
    "booking_orders",
    "sensitive_documents",
    "audit_logs",
)


def _now() -> Any:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _id() -> Any:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _owner() -> Any:
    return mapped_column(Uuid, nullable=False, index=True)


class Profile(Base):
    __tablename__ = "profiles"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    display_name: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class UserPreference(Base):
    __tablename__ = "user_preferences"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    preferences: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    updated_at: Mapped[datetime] = _now()


class ChatConversation(Base):
    __tablename__ = "chat_conversations"
    __table_args__ = (UniqueConstraint("id", "user_id", name="uq_chat_conversations_id_user"),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    title: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["conversation_id", "user_id"],
            ["chat_conversations.id", "chat_conversations.user_id"],
            ondelete="CASCADE",
            name="fk_chat_messages_conversation_owner",
        ),
        CheckConstraint("role IN ('user', 'assistant', 'system')", name="role_valid"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _now()


class Task(Base):
    __tablename__ = "tasks"
    __table_args__ = (UniqueConstraint("id", "user_id", name="uq_tasks_id_user"),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class TaskCheckpoint(Base):
    __tablename__ = "task_checkpoints"
    __table_args__ = (
        ForeignKeyConstraint(
            ["task_id", "user_id"],
            ["tasks.id", "tasks.user_id"],
            ondelete="CASCADE",
            name="fk_task_checkpoints_task_owner",
        ),
        UniqueConstraint("task_id", "sequence", name="uq_task_checkpoints_task_sequence"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    task_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    sequence: Mapped[int] = mapped_column(nullable=False)
    state: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _now()


class BrowserProfile(Base):
    """Metadata about a Local Browser profile. The profile itself stays on the user's device."""

    __tablename__ = "browser_profiles"
    __table_args__ = (
        UniqueConstraint("user_id", "device_id", "site_domain", name="uq_browser_profiles_scope"),
        CheckConstraint(
            "status IN ('active', 'needs_reauth', 'disconnected', 'cleared')",
            name="status_valid",
        ),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    device_id: Mapped[str] = mapped_column(String(128), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    site_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="needs_reauth")
    reauth_reason: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = _now()
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disconnected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ConnectedAccount(Base):
    """A website/account the user connected. Deliberately has NO credential columns."""

    __tablename__ = "connected_accounts"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    account_label: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="connected")
    created_at: Mapped[datetime] = _now()


class MemoryRecord(Base):
    __tablename__ = "memory_records"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _now()


class PaymentRecord(Base):
    """Payment history only. No card numbers or CVV are ever stored here."""

    __tablename__ = "payment_records"
    __table_args__ = (CheckConstraint("amount_minor >= 0", name="amount_non_negative"),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    description: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = _now()


class BookingOrder(Base):
    __tablename__ = "booking_orders"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    total_minor: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = _now()


class SensitiveDocument(Base):
    """Reference to a sensitive document. The content lives in a vault, not in this row."""

    __tablename__ = "sensitive_documents"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    storage_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    classification: Mapped[str] = mapped_column(String(30), nullable=False, default="INTERNAL")
    created_at: Mapped[datetime] = _now()


class AuditLog(Base):
    """Append-only record of sensitive-operation access (RLS grants SELECT and INSERT only)."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint("outcome IN ('success', 'denied', 'error')", name="outcome_valid"),
    )
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = _owner()
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(60), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _now()
