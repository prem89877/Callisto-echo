"""PostgreSQL rate-limit state. ``operation_id = '*'`` means provider-wide."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, Float, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

PROVIDER_WIDE = "*"


class RateLimitPolicyRow(Base):
    """One per limited key; also the lock that serializes reservations for that key."""

    __tablename__ = "cims_rate_limit_policies"
    __table_args__ = (
        CheckConstraint("max_concurrency IS NULL OR max_concurrency > 0", name="concurrency"),
        CheckConstraint("strikes >= 0", name="strikes"),
    )

    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), primary_key=True
    )
    operation_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    max_concurrency: Mapped[int | None] = mapped_column(Integer)
    blocked_until: Mapped[float] = mapped_column(Float, nullable=False, default=0)
    strikes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source: Mapped[str | None] = mapped_column(String(500))


class RateLimitWindowRow(Base):
    """A fixed window (60 = RPM, 86400 = per day, any other quota period)."""

    __tablename__ = "cims_rate_limit_windows"
    __table_args__ = (
        CheckConstraint("max_calls > 0 AND window_seconds > 0 AND used >= 0", name="bounds"),
    )

    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), primary_key=True
    )
    operation_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    window_seconds: Mapped[int] = mapped_column(Integer, primary_key=True)
    max_calls: Mapped[int] = mapped_column(Integer, nullable=False)
    window_start: Mapped[float] = mapped_column(Float, nullable=False, default=0)
    used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class RateLimitLeaseRow(Base):
    """An in-flight call. Expiry frees the slot if a worker dies."""

    __tablename__ = "cims_rate_limit_leases"
    __table_args__ = (Index("ix_cims_rate_limit_leases_key", "provider_id", "operation_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False)
