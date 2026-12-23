"""User-owned tables (AASF Prompt 2).

Every table carries ``user_id`` (the verified Supabase ``sub``). In PostgreSQL the migration
adds a foreign key to ``auth.users`` and Row Level Security. Child tables repeat ``user_id``
and use a composite foreign key ``(parent_id, user_id)`` so a child can never point at a
parent owned by another user, even if application code is wrong.

These tables hold ownership-relevant metadata only. They never hold third-party passwords,
cookies, storage dumps or card data. Memory and Sensitive Vault storage boundaries belong to UMCS; ``memory_records`` is the
canonical long-term-memory table refined by UMCS, while ``sensitive_documents`` remains a
separate existing ownership anchor.
"""  # noqa: E501

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, synonym

from app.db.base import Base
from app.tome import models as _tome_models  # noqa: F401  (tasks.category_id target)
from app.umcs.identity import uuid7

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


def _default_tenant_id(context: Any) -> str:
    params = context.get_current_parameters()
    user_id = params.get("user_id")
    if user_id is None:
        raise ValueError("user_id is required to derive tenant_id.")
    return str(user_id)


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
    """A user-facing TOME task; ``id`` is ``task_uid`` (never a WORE run or SREM occurrence)."""

    __table_args__ = (
        UniqueConstraint("id", "user_id", name="uq_tasks_id_user"),
        UniqueConstraint("user_id", "create_key", name="uq_tasks_user_create_key"),
        ForeignKeyConstraint(
            ["category_id", "user_id"],
            ["tome_categories.id", "tome_categories.user_id"],
            name="fk_tasks_category_owner",
        ),
        CheckConstraint("kind IN ('internal', 'google_linked')", name="kind_valid"),
        CheckConstraint("priority IN ('low', 'normal', 'high', 'urgent')", name="priority_valid"),
        # Google content is never stored: linked sidecars have no title/description.
        CheckConstraint(
            "(kind = 'internal' AND title IS NOT NULL) OR "
            "(kind = 'google_linked' AND title IS NULL AND description IS NULL)",
            name="content_by_kind",
        ),
        CheckConstraint(
            "(domain_ref_type IS NULL) = (domain_ref_id IS NULL)", name="domain_ref_pair"
        ),
        Index("ix_tasks_user_status", "user_id", "status"),
        Index("ix_tasks_user_priority", "user_id", "priority"),
        Index("ix_tasks_user_due_on", "user_id", "due_on"),
        Index("ix_tasks_user_kind", "user_id", "kind"),
        Index("ix_tasks_user_category", "user_id", "category_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = _owner()
    title: Mapped[str | None] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()
    kind: Mapped[str] = mapped_column(
        String(20), nullable=False, default="internal", server_default="internal"
    )
    description: Mapped[str | None] = mapped_column(String(4000))
    priority: Mapped[str] = mapped_column(
        String(10), nullable=False, default="normal", server_default="normal"
    )
    category_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    due_on: Mapped[date | None] = mapped_column(Date)
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    create_key: Mapped[str | None] = mapped_column(String(128))
    create_fingerprint: Mapped[str | None] = mapped_column(String(64))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    domain_ref_type: Mapped[str | None] = mapped_column(String(50))
    domain_ref_id: Mapped[str | None] = mapped_column(String(200))

    __mapper_args__ = {"version_id_col": version}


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
    """Canonical UMCS long-term memory; this refines the original ownership anchor."""

    __tablename__ = "memory_records"
    __table_args__ = (
        UniqueConstraint(
            "memory_id", "user_id", "tenant_id", name="uq_memory_records_memory_id_user_tenant"
        ),
        ForeignKeyConstraint(
            ["vault_record_id", "user_id", "tenant_id"],
            [
                "umcs_sensitive_vault_records.id",
                "umcs_sensitive_vault_records.user_id",
                "umcs_sensitive_vault_records.tenant_id",
            ],
            ondelete="RESTRICT",
            name="fk_memory_records_vault_owner",
        ),
        CheckConstraint(
            "status IN ('ACTIVE','OUTDATED','ARCHIVED','DELETED','EXPIRED','CONFLICTED')",
            name="status_valid",
        ),
        CheckConstraint("version_number > 0", name="version_positive"),
        CheckConstraint(
            "retention_class IN ('LONG_TERM','TEMPORARY')", name="retention_class_valid"
        ),
        CheckConstraint(
            "sensitivity IS NULL OR sensitivity IN ('PUBLIC','INTERNAL','CONFIDENTIAL','SECRET')",
            name="sensitivity_valid",
        ),
        CheckConstraint(
            "trust_status IN ('UNVERIFIED','VERIFIED','QUARANTINED')",
            name="trust_status_valid",
        ),
        CheckConstraint(
            "importance IS NULL OR (importance >= 0 AND importance <= 1)",
            name="importance_range",
        ),
        # Prompt 3 finalized vocabulary (migration 0020). Origin says WHERE content came from;
        # it never implies trust. source_trust says how reliable that origin is.
        CheckConstraint(
            "origin_type IN ('USER','WEB','EMAIL','SYSTEM')",
            name="origin_type_valid",
        ),
        CheckConstraint(
            "source_trust IN ('VERIFIED','UNVERIFIED','BLOCKED')",
            name="source_trust_valid",
        ),
        CheckConstraint(
            "conflict_status IN ('NONE','OPEN','RESOLVED','DISMISSED')",
            name="conflict_status_valid",
        ),
        CheckConstraint(
            "embedding_status IN ('PENDING','READY','FAILED')",
            name="embedding_status_valid",
        ),
        Index("ix_memory_records_owner_status", "user_id", "status"),
        Index(
            "ix_memory_records_owner_retention",
            "user_id",
            "tenant_id",
            "retention_class",
            "retention_until",
        ),
        Index("ix_memory_records_owner_updated", "user_id", "updated_at"),
        Index("ix_memory_records_user_task_ref", "user_id", "task_ref"),
        Index("ix_memory_records_user_run_ref", "user_id", "run_ref"),
        Index("ix_memory_records_content_hash_owner", "user_id", "content_sha256"),
        # Prompt 7 (migration 0024): owner-scoped metadata filters for retrieval.
        Index("ix_memory_records_owner_status_kind", "user_id", "tenant_id", "status", "kind"),
        Index("ix_memory_records_owner_category", "user_id", "tenant_id", "category"),
        Index("ix_memory_records_owner_origin", "user_id", "tenant_id", "origin_type"),
        Index(
            "uq_memory_records_user_idempotency",
            "user_id",
            "idempotency_key",
            unique=True,
            sqlite_where=text("idempotency_key IS NOT NULL"),
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )
    memory_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    # Compatibility aliases for legacy internal callers; physical columns remain Prompt 1 names.
    id: Mapped[uuid.UUID] = synonym("memory_id")
    user_id: Mapped[uuid.UUID] = _owner()
    tenant_id: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True, default=_default_tenant_id
    )
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    category: Mapped[str | None] = mapped_column(String(80))
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str | None] = mapped_column(String(64))
    content_hash: Mapped[str | None] = synonym("content_sha256")
    version_number: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    version: Mapped[int] = synonym("version_number")
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="ACTIVE", server_default="ACTIVE"
    )
    # USER / WEB / EMAIL / SYSTEM. Provenance of the content; never a trust signal on its own.
    origin_type: Mapped[str] = mapped_column(
        String(40), nullable=False, default="USER", server_default="USER"
    )
    sensitivity: Mapped[str | None] = mapped_column(String(16))
    # trust_status = AISL assessment of the CURRENT content version (reset on content change).
    trust_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="UNVERIFIED", server_default="UNVERIFIED"
    )
    # source_trust = reliability of the SOURCE/origin (VERIFIED/UNVERIFIED/BLOCKED). Only AISL
    # provenance verification may raise it to VERIFIED; it is reset on content change as well.
    source_trust: Mapped[str] = mapped_column(
        String(16), nullable=False, default="UNVERIFIED", server_default="UNVERIFIED"
    )
    is_instruction_like: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    assessed_version: Mapped[int | None] = mapped_column(Integer)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    taint: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    vault_record_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    task_ref: Mapped[str | None] = mapped_column(String(128))
    run_ref: Mapped[str | None] = mapped_column(String(128))
    source_ref: Mapped[str | None] = mapped_column(String(256))
    embedding_ref: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    embedding_model: Mapped[str | None] = mapped_column(String(160))
    embedding_version: Mapped[str | None] = mapped_column(String(80))
    embedding_dimension: Mapped[int | None] = mapped_column(Integer)
    embedded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    embedding_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="PENDING", server_default="PENDING"
    )
    importance: Mapped[float | None] = mapped_column(Float)
    conflict_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="NONE", server_default="NONE"
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSON, nullable=False, default=dict
    )
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retention_class: Mapped[str] = mapped_column(
        String(16), nullable=False, default="LONG_TERM", server_default="LONG_TERM"
    )
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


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
        CheckConstraint(
            "outcome IN ('success', 'denied', 'error', 'pending')", name="outcome_valid"
        ),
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
