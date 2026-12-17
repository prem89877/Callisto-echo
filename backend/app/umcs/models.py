"""UMCS persistence models. Embeddings are derived data, never the content source of truth."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CHAR,
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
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
from app.umcs.identity import uuid7
from app.umcs.vector_type import EmbeddingVector


class MemoryVersion(Base):
    __tablename__ = "umcs_memory_versions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.memory_id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_versions_memory_owner",
        ),
        UniqueConstraint("memory_id", "version_number", name="uq_umcs_memory_version_number"),
        CheckConstraint("version_number > 0", name="version_positive"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    memory_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    previous_content: Mapped[str | None] = mapped_column(Text)
    source_ref: Mapped[str | None] = mapped_column(String(256))
    change_reason: Mapped[str | None] = mapped_column(String(300))
    current_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="ACTIVE", server_default="ACTIVE"
    )
    embedding_version: Mapped[str | None] = mapped_column(String(80))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EmbeddingMigration(Base):
    __tablename__ = "umcs_embedding_migrations"
    __table_args__ = (
        UniqueConstraint("id", "user_id", "tenant_id", name="uq_umcs_embedding_migration_owner"),
        CheckConstraint(
            "status IN ('PLANNED','RUNNING','PARTIAL','COMPLETED','ACTIVATED','FAILED','ROLLED_BACK')",  # noqa: E501
            name="status_valid",
        ),
        CheckConstraint("target_dimensions > 0", name="dimensions_positive"),
        Index("ix_umcs_embedding_migrations_owner_status", "user_id", "tenant_id", "status"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_model: Mapped[str] = mapped_column(String(160), nullable=False)
    target_version: Mapped[str] = mapped_column(String(80), nullable=False)
    target_dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="PLANNED", server_default="PLANNED"
    )
    total_items: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    processed_items: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    failed_items: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_error_code: Mapped[str | None] = mapped_column(String(80))
    previous_active_model: Mapped[str | None] = mapped_column(String(160))
    previous_active_version: Mapped[str | None] = mapped_column(String(80))
    previous_active_dimensions: Mapped[int | None] = mapped_column(Integer)
    previous_active_migration_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EmbeddingMigrationItem(Base):
    __tablename__ = "umcs_embedding_migration_items"
    __table_args__ = (
        ForeignKeyConstraint(
            ["migration_id", "user_id", "tenant_id"],
            [
                "umcs_embedding_migrations.id",
                "umcs_embedding_migrations.user_id",
                "umcs_embedding_migrations.tenant_id",
            ],
            ondelete="CASCADE",
            name="fk_umcs_embedding_migration_item_owner",
        ),
        UniqueConstraint(
            "migration_id",
            "memory_id",
            "memory_version",
            name="uq_umcs_embedding_migration_item_memory_version",
        ),
        CheckConstraint(
            "status IN ('PENDING','PROCESSING','READY','FAILED','SUPERSEDED','ROLLED_BACK')",
            name="status_valid",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    migration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    memory_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    memory_version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="PENDING", server_default="PENDING"
    )
    embedding_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    previous_embedding_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    previous_embedding_model: Mapped[str | None] = mapped_column(String(160))
    previous_embedding_version: Mapped[str | None] = mapped_column(String(80))
    previous_embedding_dimension: Mapped[int | None] = mapped_column(Integer)
    previous_embedded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    previous_embedding_status: Mapped[str | None] = mapped_column(String(16))
    error_code: Mapped[str | None] = mapped_column(String(80))
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ActiveEmbeddingSpace(Base):
    """Single source of truth for the owner's active retrieval/write embedding space."""

    __tablename__ = "umcs_active_embedding_spaces"
    __table_args__ = (
        UniqueConstraint("user_id", "tenant_id", name="uq_umcs_active_embedding_space_owner"),
        ForeignKeyConstraint(
            ["migration_id"],
            ["umcs_embedding_migrations.id"],
            ondelete="SET NULL",
            name="fk_umcs_active_embedding_space_migration",
        ),
        CheckConstraint("active_dimensions = 1536", name="dimensions_valid"),
        CheckConstraint(
            "length(trim(active_model)) > 0 AND length(trim(active_version)) > 0",
            name="model_version_nonempty",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    active_model: Mapped[str] = mapped_column(String(160), nullable=False)
    active_version: Mapped[str] = mapped_column(String(80), nullable=False)
    active_dimensions: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1536, server_default="1536"
    )
    migration_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MemoryEmbedding(Base):
    __tablename__ = "umcs_memory_embeddings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.memory_id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_embeddings_memory_owner",
        ),
        ForeignKeyConstraint(
            ["migration_id"],
            ["umcs_embedding_migrations.id"],
            ondelete="SET NULL",
            name="fk_umcs_embedding_migration_id",
        ),
        ForeignKeyConstraint(
            ["memory_id", "source_version_number"],
            ["umcs_memory_versions.memory_id", "umcs_memory_versions.version_number"],
            ondelete="CASCADE",
            name="fk_umcs_embedding_memory_version",
        ),
        UniqueConstraint(
            "memory_id",
            "source_version_number",
            "embedding_model",
            "embedding_version",
            name="uq_umcs_embedding_memory_model_version",
        ),
        CheckConstraint("dimensions = 1536", name="dimensions_valid"),
        CheckConstraint("source_version_number > 0", name="source_version_positive"),
        CheckConstraint("embedding_dimension = dimensions", name="embedding_dimension_matches"),
        CheckConstraint("status IN ('READY','STALE','FAILED')", name="status_valid"),
        Index(
            "ix_umcs_embeddings_model_version_dimension",
            "embedding_model",
            "embedding_version",
            "embedding_dimension",
            "status",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    memory_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    embedding_model: Mapped[str] = mapped_column(String(160), nullable=False)
    embedding_version: Mapped[str] = mapped_column(String(80), nullable=False)
    dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    embedding_dimension: Mapped[int] = mapped_column(Integer, nullable=False, default=1536)
    source_version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    memory_version: Mapped[int] = synonym("source_version_number")
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="READY", server_default="READY"
    )
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    migration_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    embedding: Mapped[list[float]] = mapped_column(EmbeddingVector(), nullable=False)
    embedded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ConversationContext(Base):
    __tablename__ = "umcs_conversation_context"
    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="expiry_after_create"),
        CheckConstraint(
            "context_type IN ('message','summary','turn_state','tool_observation','working_note')",
            name="context_type_valid",
        ),
        Index("ix_umcs_context_owner_conversation", "user_id", "conversation_ref", "created_at"),
        Index("ix_umcs_context_user_task_ref", "user_id", "task_ref"),
        Index("ix_umcs_context_user_run_ref", "user_id", "run_ref"),
        Index("ix_umcs_context_expiry_owner", "user_id", "tenant_id", "expires_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    context_type: Mapped[str] = mapped_column(String(40), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source_ref: Mapped[str | None] = mapped_column(String(256))
    task_ref: Mapped[str | None] = mapped_column(String(128))
    run_ref: Mapped[str | None] = mapped_column(String(128))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_relevant_use_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MemoryConflict(Base):
    __tablename__ = "umcs_memory_conflicts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.memory_id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_conflicts_memory_owner",
        ),
        ForeignKeyConstraint(
            ["resulting_memory_id", "user_id", "tenant_id"],
            ["memory_records.memory_id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_conflicts_resulting_memory_owner",
        ),
        CheckConstraint("status IN ('OPEN','RESOLVED','DISMISSED')", name="conflict_status_valid"),
        CheckConstraint(
            "origin_type IN ('USER','WEB','EMAIL','SYSTEM')",
            name="origin_type_valid",
        ),
        CheckConstraint(
            "user_clarification_status IN ('NOT_REQUIRED','PENDING','REQUESTED','CONFIRMED')",
            name="user_clarification_status_valid",
        ),
        Index(
            "uq_umcs_memory_conflicts_one_open",
            "memory_id",
            unique=True,
            postgresql_where=text("status = 'OPEN'"),
            sqlite_where=text("status = 'OPEN'"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    memory_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conflicting_content: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="OPEN", server_default="OPEN"
    )
    resolution: Mapped[str | None] = mapped_column(String(500))
    source_ref: Mapped[str | None] = mapped_column(String(256))
    origin_type: Mapped[str] = mapped_column(
        String(40), nullable=False, default="USER", server_default="USER"
    )
    information_freshness: Mapped[str | None] = mapped_column(String(80))
    requires_user_clarification: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False
    )
    user_clarification_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="PENDING", server_default="PENDING"
    )
    resulting_memory_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SensitiveVaultRecord(Base):
    """Vault pointer only; plaintext and embeddings are prohibited in this table."""

    __tablename__ = "umcs_sensitive_vault_records"
    __table_args__ = (
        UniqueConstraint("id", "user_id", "tenant_id", name="uq_umcs_vault_id_user_tenant"),
        CheckConstraint("classification IN ('CONFIDENTIAL','SECRET')", name="classification_valid"),
        CheckConstraint(
            "deletion_status IN ('ACTIVE','PENDING_DELETE','DELETED')",
            name="deletion_status_valid",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    vault_object_ref: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    classification: Mapped[str] = mapped_column(String(16), nullable=False)
    key_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    # Opaque reference to the user's explicit consent record; never consent text or payload.
    consent_reference: Mapped[str | None] = mapped_column(String(128))
    deletion_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ACTIVE", server_default="ACTIVE"
    )
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MemoryAuditReference(Base):
    __tablename__ = "umcs_memory_audit_refs"
    __table_args__ = (
        CheckConstraint(
            "action IN ('CREATE','UPDATE','ARCHIVE','DELETE','EXPIRE','RETRIEVE','CONFLICT')",
            name="action_valid",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    memory_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    audit_ref: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SensitiveVaultAudit(Base):
    """Append-only Vault access trail. Holds opaque references only - never payload or keys."""

    __tablename__ = "umcs_sensitive_vault_audit"
    __table_args__ = (
        CheckConstraint("outcome IN ('SUCCESS','DENIED','ERROR')", name="outcome_valid"),
        CheckConstraint("action IN ('STORE','RETRIEVE','DELETE')", name="action_valid"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    vault_record_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    authorization_ref: Mapped[str | None] = mapped_column(String(128))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IdempotencyClaim(Base):
    """One claim per (user, idempotency key); insert-only (migration 0027)."""

    __tablename__ = "umcs_idempotency_claims"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    action_fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
