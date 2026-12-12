"""Shared AISL tool-gateway rate, budget and idempotency state (hashes only)."""
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AislToolExecutionState(Base):
    __tablename__ = "aisl_tool_execution_state"
    __table_args__ = (
        CheckConstraint("namespace IN ('idem','rate','budget')", name="namespace_valid"),
        CheckConstraint("counter > 0", name="counter_positive"),
        CheckConstraint("status IN ('RESERVED','COMPLETED','FAILED')", name="status_valid"),
        Index("ix_aisl_tool_execution_state_expiry", "expires_at"),
    )

    namespace: Mapped[str] = mapped_column(String(16), primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    counter: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload_hash: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="RESERVED")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                               nullable=False)
