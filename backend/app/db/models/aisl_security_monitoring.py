"""Prompt 11 security events, deduplicated alerts, incidents and response audit."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AislSecurityEvent(Base):
    __tablename__ = "aisl_security_events"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('INFO','LOW','MEDIUM','HIGH','CRITICAL')", name="severity_valid"
        ),
        CheckConstraint(
            "length(event_hash) = 64 AND length(previous_hash) = 64", name="hash_lengths"
        ),
        Index("ix_aisl_security_events_tenant_created", "tenant_id", "occurred_at"),
        Index("ix_aisl_security_events_threat_created", "threat_type", "occurred_at"),
    )
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(String(128), index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), index=True)
    task_id: Mapped[str | None] = mapped_column(String(128), index=True)
    agent_id: Mapped[str | None] = mapped_column(String(128))
    session_id: Mapped[str | None] = mapped_column(String(128))
    trace_id: Mapped[str | None] = mapped_column(String(128), index=True)
    tool_execution_id: Mapped[str | None] = mapped_column(String(128))
    source_component: Mapped[str] = mapped_column(String(96), nullable=False)
    component_id: Mapped[str | None] = mapped_column(String(96))
    model_version: Mapped[str | None] = mapped_column(String(96))
    policy_version: Mapped[str | None] = mapped_column(String(96))
    threat_type: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    threat_category: Mapped[str | None] = mapped_column(String(96))
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    retention_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    evidence_refs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    action_taken: Mapped[str] = mapped_column(String(500), nullable=False)
    safe_attributes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    chain_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AislSecurityAlert(Base):
    __tablename__ = "aisl_security_alerts"
    __table_args__ = (
        CheckConstraint(
            "status IN ('OPEN','ACKNOWLEDGED','RESOLVED','SUPPRESSED')", name="alert_status_valid"
        ),
        CheckConstraint("severity IN ('P1','P2','P3','P4')", name="alert_severity_valid"),
    )
    alert_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    dedupe_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), index=True)
    threat_type: Mapped[str] = mapped_column(String(96), nullable=False)
    severity: Mapped[str] = mapped_column(String(2), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="OPEN", index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(String(1000), nullable=False)
    event_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AislSecurityIncident(Base):
    __tablename__ = "aisl_security_incidents"
    __table_args__ = (
        CheckConstraint("severity IN ('P1','P2','P3','P4')", name="incident_severity_valid"),
        CheckConstraint(
            "status IN ('TRIAGE','CONTAINING','CONTAINED','NOTIFYING',"
            "'FORENSICS','RECOVERING','VERIFYING','CLOSED')",
            name="incident_status_valid",
        ),
    )
    incident_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), index=True)
    severity: Mapped[str] = mapped_column(String(2), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="TRIAGE", index=True)
    threat_confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    impact: Mapped[str] = mapped_column(String(24), nullable=False)
    blast_radius: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    affected_users: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    affected_agents: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    affected_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    data_exposure: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    active_workflow_risk: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN")
    assessment: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AislIncidentAction(Base):
    __tablename__ = "aisl_incident_actions"
    action_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    owner_system: Mapped[str] = mapped_column(String(16), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    request_ref: Mapped[str | None] = mapped_column(String(256))
    safe_details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AislForensicEvidence(Base):
    __tablename__ = "aisl_forensic_evidence"
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), index=True)
    encrypted_payload: Mapped[str] = mapped_column(Text, nullable=False)
    encryption_key_id: Mapped[str] = mapped_column(String(96), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    access_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="INCIDENT_RESPONDERS"
    )
    retention_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AislEventChainHead(Base):
    __tablename__ = "aisl_event_chain_heads"
    tenant_key: Mapped[str] = mapped_column(String(256), primary_key=True)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    anchor_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="0000000000000000000000000000000000000000000000000000000000000000",
    )
    anchor_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class AislSecurityReview(Base):
    """Append-only, privileged ground-truth labels for detector quality metrics."""

    __tablename__ = "aisl_security_reviews"
    __table_args__ = (
        CheckConstraint("review_label IN ('TP','FP','TN','FN')", name="review_label_valid"),
        Index("ix_aisl_security_reviews_threat_created", "threat_type", "created_at"),
    )
    review_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    event_id: Mapped[str | None] = mapped_column(String(36), index=True)
    threat_type: Mapped[str] = mapped_column(String(96), nullable=False)
    review_label: Mapped[str] = mapped_column(String(2), nullable=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(256))
    reviewer_user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    retention_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
