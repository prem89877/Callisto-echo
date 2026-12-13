"""AISL Prompt 3 persistence models.

Mirrors migration ``20261209_0010_aisl_prompt3.py`` exactly (revision 0010); change the
schema only through a new migration. Backend-only security tables.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    Uuid,
    func,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AislJailbreakSignatureRecord(Base):
    __tablename__ = "aisl_jailbreak_signatures"
    __table_args__ = (
        CheckConstraint("severity IN ('LOW','MEDIUM','HIGH','CRITICAL')", name="severity_valid"),
    )

    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    version: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    pattern: Mapped[str] = mapped_column(String(1000), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=true())
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AislJailbreakFeedbackRecord(Base):
    """Append-only (enforced by a PostgreSQL trigger in migration 0010)."""

    __tablename__ = "aisl_jailbreak_feedback"
    __table_args__ = (
        CheckConstraint(
            "disposition IN ('CONFIRMED','FALSE_POSITIVE','NEEDS_REVIEW')", name="disposition_valid"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    signature_id: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    signature_version: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    disposition: Mapped[str] = mapped_column(String(20), nullable=False)
    reviewer: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AislConversationRiskTurn(Base):
    """Append-only, privacy-preserving risk history (hashed conversation id only)."""

    __tablename__ = "aisl_conversation_risk_turns"
    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="score_range"),
        Index("ix_aisl_risk_conversation_created", "conversation_hash", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    conversation_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    finding_ids: Mapped[list[Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
