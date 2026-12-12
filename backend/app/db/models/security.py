"""Prompt 7 security persistence: verification windows and configurable policy history."""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Integer,
    String,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _tenant_from_user(context: Any) -> str:
    """MVP tenant model: tenant_id is the owning user's UUID (no cross-user tenants)."""
    user_id = context.get_current_parameters().get("user_id")
    if user_id is None:
        raise ValueError("user_id is required to derive tenant_id.")
    return str(user_id)


class EmailOtpChallenge(Base):
    __tablename__ = "email_otp_challenges"
    __table_args__ = (CheckConstraint("attempts >= 0 AND attempts <= 5", name="attempts_range"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    code_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)


class SensitiveVerification(Base):
    __tablename__ = "sensitive_verifications"
    __table_args__ = (CheckConstraint("status IN ('ACTIVE','EXPIRED','REVOKED')",
                                      name="status_valid"),
        CheckConstraint("expires_at > verified_at", name="expiry_after_verified"))
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE")
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    verification_method: Mapped[str] = mapped_column(String(40), nullable=False)
    verification_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    audit_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class HighValueThresholdPolicy(Base):
    __tablename__ = "high_value_threshold_policies"
    __table_args__ = (CheckConstraint("threshold_minor >= 0", name="threshold_nonnegative"),
        CheckConstraint("length(currency) = 3", name="currency_iso_code"))
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="INR")
    threshold_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    user_scope: Mapped[str | None] = mapped_column(String(128))
    action_category: Mapped[str] = mapped_column(String(80), nullable=False)
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    configured_by: Mapped[str] = mapped_column(String(128), nullable=False)
    authorized_change: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    audit_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)


class DataClassificationRecord(Base):
    """UMCS metadata only: classification supplied by AISL; no document plaintext."""
    __tablename__ = "data_classification_records"
    __table_args__ = (CheckConstraint(
            "classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL','SECRET')",
            name="classification_canonical"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True, default=_tenant_from_user
    )
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    classification: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(String(1000), nullable=False)
    classified_by: Mapped[str] = mapped_column(String(40), nullable=False, default="AISL")
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    classified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)
