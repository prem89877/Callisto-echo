"""CM9 webhook and CM10 usage/cost tables.

Money is stored as integer nano-units (1e-9 of the currency) and quantities as integer
micro-units, so sums are exact on PostgreSQL and on the SQLite test database. ``NULL`` money
means unknown and is never read as zero.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class WebhookEndpointRow(Base):
    __tablename__ = "cims_webhook_endpoints"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("cims_providers.id"), nullable=False
    )
    verifier: Mapped[str] = mapped_column(String(64), nullable=False)
    secret_ref: Mapped[str | None] = mapped_column(String(128))
    previous_secret_ref: Mapped[str | None] = mapped_column(String(128))
    target_module: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    updated_by: Mapped[str] = mapped_column(String(128), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class WebhookReceiptRow(Base):
    __tablename__ = "cims_webhook_receipts"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "event_id", name="uq_cims_webhook_receipts_event"),
        UniqueConstraint("endpoint_id", "dedup_hash", name="uq_cims_webhook_receipts_dedup"),
        CheckConstraint("status IN ('accepted','quarantined','processed','dead')", name="status"),
        Index("ix_cims_webhook_receipts_entity", "endpoint_id", "entity_ref"),
        Index("ix_cims_webhook_receipts_received_at", "received_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("cims_webhook_endpoints.id"), nullable=False
    )
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_ref: Mapped[str | None] = mapped_column(String(128))
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64))
    out_of_order: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class WebhookOutboxRow(Base):
    __tablename__ = "cims_webhook_outbox"
    __table_args__ = (
        CheckConstraint("status IN ('pending','leased','delivered','dead')", name="status"),
        Index("ix_cims_webhook_outbox_due", "status", "next_attempt_at"),
    )

    receipt_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("cims_webhook_receipts.id", ondelete="CASCADE"), primary_key=True
    )
    target_module: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    lease_token: Mapped[str | None] = mapped_column(String(36))
    last_error_code: Mapped[str | None] = mapped_column(String(64))


class PriceConfigRow(Base):
    __tablename__ = "cims_price_configs"
    __table_args__ = (
        UniqueConstraint(
            "provider_id", "operation_id", "unit", "version", name="uq_cims_price_configs_version"
        ),
        CheckConstraint("model IN ('per_unit','flat_per_event')", name="model"),
        CheckConstraint("price_nanos >= 0 AND per_quantity_micros > 0", name="amounts"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    unit: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(24), nullable=False)
    price_nanos: Mapped[int] = mapped_column(BigInteger, nullable=False)
    per_quantity_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    effective_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    effective_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)


class UsageEventRow(Base):
    """``usage_event``: append-only. Invoice actuals live in a separate table."""

    __tablename__ = "cims_usage_events"
    __table_args__ = (
        CheckConstraint("cost_state IN ('estimated','unknown')", name="cost_state"),
        CheckConstraint(
            "(cost_state = 'unknown' AND estimated_nanos IS NULL) OR "
            "(cost_state = 'estimated' AND estimated_nanos IS NOT NULL "
            "AND currency IS NOT NULL)",
            name="cost_known",
        ),
        CheckConstraint("quantity_micros >= 0", name="quantity"),
        Index("ix_cims_usage_events_period", "billing_period", "provider_id"),
        Index("ix_cims_usage_events_correlation", "correlation_id"),
        Index("ix_cims_usage_events_subject", "subject_ref", "billing_period"),
    )

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    route_type: Mapped[str] = mapped_column(String(16), nullable=False)
    service_category: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_ref: Mapped[str | None] = mapped_column(String(128))
    quantity_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    unit: Mapped[str] = mapped_column(String(32), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    billing_period: Mapped[str] = mapped_column(String(7), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    dispatch_id: Mapped[str | None] = mapped_column(String(128))
    provider_reference: Mapped[str | None] = mapped_column(String(128))
    cost_state: Mapped[str] = mapped_column(String(16), nullable=False)
    estimated_nanos: Mapped[int | None] = mapped_column(BigInteger)
    currency: Mapped[str | None] = mapped_column(String(3))
    price_config_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cims_price_configs.id")
    )
    pricing_version: Mapped[str | None] = mapped_column(String(64))
    pricing_source_ref: Mapped[str | None] = mapped_column(String(500))
    details: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)


class UsageReconciliationRow(Base):
    __tablename__ = "cims_usage_reconciliations"

    event_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("cims_usage_events.event_id"), primary_key=True
    )
    invoice_ref: Mapped[str] = mapped_column(String(128), primary_key=True)
    actual_nanos: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    reconciled_by: Mapped[str] = mapped_column(String(128), nullable=False)
    reconciled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class UsageBudgetRow(Base):
    __tablename__ = "cims_usage_budgets"
    __table_args__ = (CheckConstraint("limit_nanos > 0", name="limit"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    limit_nanos: Mapped[int] = mapped_column(BigInteger, nullable=False)
    thresholds: Mapped[list[int]] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(128), nullable=False)


class BudgetAlertRow(Base):
    __tablename__ = "cims_budget_alerts"

    budget_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("cims_usage_budgets.id"), primary_key=True
    )
    billing_period: Mapped[str] = mapped_column(String(7), primary_key=True)
    threshold_percent: Mapped[int] = mapped_column(Integer, primary_key=True)
    observed_nanos: Mapped[int] = mapped_column(BigInteger, nullable=False)
    lower_bound: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
