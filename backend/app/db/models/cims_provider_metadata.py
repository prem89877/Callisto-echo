"""Append-only history of provider metadata changes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, DateTime, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ProviderMetadataEventRow(Base):
    __tablename__ = "cims_provider_metadata_events"
    __table_args__ = (
        CheckConstraint("kind IN ('sandbox','browser_permission','residency')", name="kind"),
        Index("ix_cims_provider_metadata_events_provider", "provider_id", "kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("cims_providers.id"), nullable=False
    )
    operation_id: Mapped[str | None] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
