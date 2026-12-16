"""CIMS capability review records for the NEIA browser bridge (Integration decision 2/3).

Global (not user-scoped) records written only by an authorized administrator through the
backend. No row is ever created or marked reviewed automatically, and there are no seed rows.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, DateTime, Index, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

REVIEW_STATUSES = ("reviewed", "pending", "expired")
AUTOMATION_VALUES = ("allowed", "manual_only", "prohibited", "restricted", "unknown")
ROUTE_VALUES = ("api", "browser", "manual", "unsupported")


class CapabilityReviewRow(Base):
    __tablename__ = "cims_capability_reviews"
    __table_args__ = (
        CheckConstraint("review_status IN ('reviewed', 'pending', 'expired')", name="status_valid"),
        CheckConstraint(
            "automation IN ('allowed', 'manual_only', 'prohibited', 'restricted', 'unknown')",
            name="automation_valid",
        ),
        CheckConstraint(
            "route IN ('api', 'browser', 'manual', 'unsupported')", name="route_valid"
        ),
        # A reviewed record always says who reviewed it and when. Never automatic.
        CheckConstraint(
            "review_status <> 'reviewed' OR (reviewed_at IS NOT NULL AND reviewed_by IS NOT NULL)",
            name="reviewed_has_reviewer",
        ),
        # One reviewed record per origin (the handler also denies when it sees two).
        Index(
            "uq_cims_capability_reviews_reviewed_origin",
            "origin",
            unique=True,
            postgresql_where=text("review_status = 'reviewed'"),
            sqlite_where=text("review_status = 'reviewed'"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_ref: Mapped[str] = mapped_column(String(200), nullable=False)
    origin: Mapped[str] = mapped_column(String(300), nullable=False, index=True)
    automation: Mapped[str] = mapped_column(String(20), nullable=False)
    route: Mapped[str] = mapped_column(String(20), nullable=False)
    allowed_operations: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    restricted_operations: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    required_authentication: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    human_steps: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    limitations: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    policy_reference: Mapped[str | None] = mapped_column(String(300))
    review_status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending")
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
