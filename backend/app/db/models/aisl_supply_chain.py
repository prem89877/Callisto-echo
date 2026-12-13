"""AISL model security validation metadata; provider identity remains owned by CIMS."""

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AislModelSecurityRecord(Base):
    __tablename__ = "aisl_model_security_registry"
    record_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider_ref: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(160), nullable=False)
    hosting_type: Mapped[str] = mapped_column(String(32), nullable=False)
    capabilities: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    deployment_location: Mapped[str] = mapped_column(String(256), nullable=False)
    data_processing_terms: Mapped[str] = mapped_column(String(2000), nullable=False)
    security_configuration: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    configuration_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    context_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    supports_tool_calling: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="NOT_VALIDATED"
    )
    approved_use_case_recommendations: Mapped[list] = mapped_column(
        JSON, nullable=False, default=list
    )
    evaluation_results: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64))
    dependency_findings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    provider_risk: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN")
    last_validation_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class AislSupplyChainReview(Base):
    __tablename__ = "aisl_supply_chain_reviews"
    review_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider_ref: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    event: Mapped[str] = mapped_column(String(48), nullable=False)
    previous_value: Mapped[str | None] = mapped_column(String(2000))
    observed_value: Mapped[str | None] = mapped_column(String(2000))
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    requires_regression: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AislClassifierEvaluation(Base):
    __tablename__ = "aisl_classifier_evaluations"
    evaluation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(160), nullable=False)
    licence: Mapped[str] = mapped_column(String(256), nullable=False)
    evaluation_dataset: Mapped[str] = mapped_column(String(256), nullable=False)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    false_negative_rate: Mapped[float] = mapped_column(Float, nullable=False)
    latency_ms_p95: Mapped[float] = mapped_column(Float, nullable=False)
    resource_usage: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    update_history: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
