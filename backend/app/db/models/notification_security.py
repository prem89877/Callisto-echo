"""AASF-owned notification intent, privacy consent and privileged-access evidence.

This module stores notification *requests*, never deliveries. SREM owns delivery;
CIMS owns provider adapters. All records are user scoped and contain opaque references only.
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
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AASFNotificationIntent(Base):
    __tablename__ = "aasf_notification_intents"
    __table_args__ = (
        UniqueConstraint("user_id", "event_id", name="uq_aasf_notification_event_user"),
        UniqueConstraint(
            "user_id", "idempotency_key", name="uq_aasf_notification_idempotency_user"
        ),
        Index("ix_aasf_notification_business_reference", "user_id", "business_reference"),
        CheckConstraint(
            "priority_class IN ('P0','P1','P2','P3')", name="ck_aasf_notification_priority"
        ),
        CheckConstraint(
            "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
            "'CANCELLED','SUPERSEDED','EXPIRED')",
            name="ck_aasf_notification_status",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0")
    source_architecture: Mapped[str] = mapped_column(String(32), nullable=False, default="AASF")
    notification_type: Mapped[str] = mapped_column(String(64), nullable=False)
    priority_class: Mapped[str] = mapped_column(String(2), nullable=False)
    safe_title: Mapped[str] = mapped_column(String(160), nullable=False)
    safe_message: Mapped[str] = mapped_column(String(500), nullable=False)
    action_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    business_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(160), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="PENDING")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_code: Mapped[str | None] = mapped_column(String(80))
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    quarantine_reason: Mapped[str | None] = mapped_column(String(240))
    consumer_ack_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancellation_reason: Mapped[str | None] = mapped_column(String(240))
    supersedes_event_id: Mapped[str | None] = mapped_column(String(128))
    superseded_by_event_id: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class NotificationDeliveryFeedback(Base):
    __tablename__ = "aasf_notification_delivery_feedback"
    __table_args__ = (
        CheckConstraint(
            "state IN ('ACCEPTED','PROVIDER_ACCEPTED','FAILED_FINAL','SUPPRESSED','EXPIRED',"
            "'CANCELLED')",
            name="ck_aasf_notification_feedback_state",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    provider_reference: Mapped[str | None] = mapped_column(String(128))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    informational_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class SecurityConsent(Base):
    __tablename__ = "security_consents"
    __table_args__ = (UniqueConstraint("consent_event_id", name="uq_security_consent_event_id"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source: Mapped[str] = mapped_column(String(40), nullable=False)
    consent_event_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, default=uuid.uuid4)


class AdministrativeAccessEvent(Base):
    __tablename__ = "administrative_access_events"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    actor_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    subject_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    role: Mapped[str] = mapped_column(String(64), nullable=False)
    operation: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    emergency_access: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    approval_reference: Mapped[str | None] = mapped_column(String(128))
    access_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityAuditEvent(Base):
    """Structured user audit envelope; details are sanitized by the audit service."""

    __tablename__ = "security_audit_events"
    __table_args__ = (
        UniqueConstraint("user_id", "event_sequence", name="uq_security_audit_user_sequence"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    event_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    architecture: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    wore_run_id: Mapped[str | None] = mapped_column(String(128))
    step_id: Mapped[str | None] = mapped_column(String(128))
    action_id: Mapped[str | None] = mapped_column(String(128))
    target_system: Mapped[str | None] = mapped_column(String(128))
    approval_reference: Mapped[str | None] = mapped_column(String(128))
    policy_version: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    execution_result: Mapped[str | None] = mapped_column(String(32))
    verification_result: Mapped[str | None] = mapped_column(String(32))
    failure_code: Mapped[str | None] = mapped_column(String(80))
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retention_policy_version: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AASFNotificationTypeRegistry(Base):
    __tablename__ = "aasf_notification_type_registry"
    notification_type: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    maximum_priority: Mapped[str] = mapped_column(String(2), nullable=False, default="P3")
    registered_by: Mapped[str] = mapped_column(String(32), nullable=False)


class WebhookEvent(Base):
    """Provider webhook event IDs; UNIQUE (provider, event_id) makes duplicates detectable."""

    __tablename__ = "webhook_events"
    __table_args__ = (
        UniqueConstraint("provider", "event_id", name="uq_webhook_events_provider_event"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
