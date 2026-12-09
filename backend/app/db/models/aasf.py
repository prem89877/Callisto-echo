"""AASF approval evidence and append-only action intent state."""
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Float,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class HumanApproval(Base):
    __tablename__ = "aasf_human_approvals"
    __table_args__ = (CheckConstraint("expires_at > approved_at",
                                      name="ck_aasf_human_approvals_approval_expiry_after_issue"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(128), nullable=False)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    parameter_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)

class ActionIntent(Base):
    __tablename__ = "aasf_action_intents"
    __table_args__ = (UniqueConstraint("user_id", "run_id", "step_id", "parameter_fingerprint",
                                       name="uq_aasf_intent_scope"),
        CheckConstraint(
                "status IN ('NEW','AUTHORIZED','EXECUTING','COMPLETED','FAILED','UNKNOWN_OUTCOME',"
                "'CANCELLED')", name="ck_aasf_action_intents_intent_status_valid"))
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(128), nullable=False)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    parameter_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="NEW")
    decision: Mapped[str | None] = mapped_column(String(40))
    side_effects: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recovery_options: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)

class AuthorizationGrant(Base):
    """Authenticated user's task/run/step/target-bound action scope."""
    __tablename__ = "aasf_authorization_grants"
    __table_args__ = (CheckConstraint("expires_at > issued_at",
            name="ck_aasf_authorization_grants_grant_expiry_after_issue"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(128), nullable=False)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    original_instruction: Mapped[str] = mapped_column(String(4000), nullable=False)
    authorized_actions: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    authorized_parameters: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    flow: Mapped[str | None] = mapped_column(String(80))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

class ApprovalRecord(Base):
    """Signed, single-use approval with its lifecycle status."""
    __tablename__ = "aasf_approval_records"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(128), nullable=False)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    parameters: Mapped[dict] = mapped_column(JSON, nullable=False)
    parameter_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    signature: Mapped[str | None] = mapped_column(String(64))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class StandingApproval(Base):
    __tablename__ = "aasf_standing_approvals"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    actions: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    account: Mapped[str | None] = mapped_column(String(256))
    max_amount: Mapped[float | None] = mapped_column(Float)
    currency: Mapped[str | None] = mapped_column(String(3))
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False)
    used_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 nullable=False)
