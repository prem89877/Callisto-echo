"""Action Intent Ledger table. Rows are retained: the API role has no DELETE."""

import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, DateTime, Index, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

_LIVE = text("state <> 'FAILED'")
_OPEN = text("state IN ('INTENDED','SENT','UNKNOWN')")


class ActionLedgerEntry(Base):
    __tablename__ = "action_intent_ledger"
    __table_args__ = (
        CheckConstraint(
            "state IN ('INTENDED','SENT','CONFIRMED','FAILED','UNKNOWN')", name="state_valid"
        ),
        Index(
            "uq_ledger_run_action",
            "user_id",
            "run_id",
            "provider",
            "action_type",
            "parameter_hash",
            unique=True,
            postgresql_where=_LIVE,
            sqlite_where=_LIVE,
        ),
        Index(
            "uq_ledger_open_action",
            "user_id",
            "provider",
            "action_type",
            "parameter_hash",
            unique=True,
            postgresql_where=_OPEN,
            sqlite_where=_OPEN,
        ),
        Index("ix_ledger_user_run_step", "user_id", "run_id", "step_id"),
    )
    action_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    run_id: Mapped[str] = mapped_column(String(128), nullable=False)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    provider: Mapped[str] = mapped_column(String(255), nullable=False)
    route: Mapped[str] = mapped_column(String(512), nullable=False)
    action_type: Mapped[str] = mapped_column(String(100), nullable=False)
    intent: Mapped[str] = mapped_column(String(4000), nullable=False)
    parameter_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_ref: Mapped[str | None] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    external_reference: Mapped[str | None] = mapped_column(String(256))
    evidence: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
