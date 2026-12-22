"""CM4 Capability Registry, the separate LLM Model Registry and Drive evidence references.

No credential column exists in any of these tables.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _now() -> datetime:
    return datetime.now(UTC)


class CapabilityRow(Base):
    """One immutable capability version; only ``status`` and ``security_ref`` change."""

    __tablename__ = "cims_capabilities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_capability_operation",
        ),
        CheckConstraint("status IN ('disabled','available','deprecated')", name="status"),
        Index("ix_cims_capabilities_operation", "provider_id", "operation_id"),
    )

    capability_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    input_schema_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    output_schema_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    route_types: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    scope_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    authorization_ref: Mapped[str | None] = mapped_column(String(500))
    security_ref: Mapped[str | None] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="disabled")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class LlmModelRow(Base):
    """Operational model metadata. A ``NULL`` limit or price reference means unverified."""

    __tablename__ = "cims_llm_models"
    __table_args__ = (
        CheckConstraint(
            "lifecycle IN ('disabled','available','unavailable','deprecated')", name="lifecycle"
        ),
        CheckConstraint(
            "(context_limit IS NULL OR context_limit > 0) AND "
            "(input_limit IS NULL OR input_limit > 0) AND "
            "(output_limit IS NULL OR output_limit > 0)",
            name="limits",
        ),
        CheckConstraint(
            "limits_source_ref IS NOT NULL OR (context_limit IS NULL AND "
            "input_limit IS NULL AND output_limit IS NULL)",
            name="limits_sourced",
        ),
    )

    provider_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("cims_providers.id"), primary_key=True
    )
    model_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    modalities: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    features: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    context_limit: Mapped[int | None] = mapped_column(Integer)
    input_limit: Mapped[int | None] = mapped_column(Integer)
    output_limit: Mapped[int | None] = mapped_column(Integer)
    limits_source_ref: Mapped[str | None] = mapped_column(String(500))
    pricing_ref: Mapped[str | None] = mapped_column(String(500))
    security_ref: Mapped[str | None] = mapped_column(String(500))
    lifecycle: Mapped[str] = mapped_column(String(16), nullable=False, default="disabled")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class RegistryAuditRow(Base):
    """Append-only history for both registries, told apart by ``registry``."""

    __tablename__ = "cims_registry_audit_events"
    __table_args__ = (
        CheckConstraint("registry IN ('capability','llm_model')", name="registry"),
        Index("ix_cims_registry_audit_entry", "registry", "entry_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    # ``registry`` is reserved on DeclarativeBase, so the attribute has another name.
    registry_name: Mapped[str] = mapped_column("registry", String(16), nullable=False)
    entry_key: Mapped[str] = mapped_column(String(400), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class LegalEvidenceRefRow(Base):
    """CM12: a pointer to a document in Google Drive. Never the document itself."""

    __tablename__ = "cims_legal_evidence_refs"
    __table_args__ = (
        UniqueConstraint("provider_id", "drive_file_id", name="uq_cims_legal_evidence_file"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("cims_providers.id"), nullable=False
    )
    operation_id: Mapped[str | None] = mapped_column(String(160))
    drive_file_id: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
