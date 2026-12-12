"""Append-only audit records for AISL security-rule evaluations and PEP enforcement."""
from datetime import datetime

from sqlalchemy import DateTime, JSON, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AislPolicyEvaluationAudit(Base):
    __tablename__ = "aisl_policy_evaluation_audit"

    audit_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    context_ref_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    aisl_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    aasf_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    permitted_for_execution: Mapped[bool] = mapped_column(nullable=False)
    reason_code: Mapped[str] = mapped_column(String(96), nullable=False)
    finding_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    evidence_refs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    obligations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                  server_default=func.now(), nullable=False)
