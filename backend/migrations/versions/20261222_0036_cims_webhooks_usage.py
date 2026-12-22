"""CIMS webhook gateway and unified usage/cost ledger.

Backend-only tables: RLS forced, service_role policy, nothing for anon/authenticated.
Ledger, price and alert tables are append-only for service_role.

Revision ID: 0036
Revises: 0035
"""

import sqlalchemy as sa
from alembic import op

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None

_GRANTS = {
    "cims_webhook_endpoints": "SELECT, INSERT, UPDATE",
    "cims_webhook_receipts": "SELECT, INSERT, UPDATE, DELETE",
    "cims_webhook_outbox": "SELECT, INSERT, UPDATE, DELETE",
    "cims_price_configs": "SELECT, INSERT",
    "cims_usage_events": "SELECT, INSERT",
    "cims_usage_reconciliations": "SELECT, INSERT",
    "cims_usage_budgets": "SELECT, INSERT, UPDATE",
    "cims_budget_alerts": "SELECT, INSERT",
}


def _s(name: str, length: int, nullable: bool = False, **kw: object) -> sa.Column:
    return sa.Column(name, sa.String(length), nullable=nullable, **kw)


def _t(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _n(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.BigInteger(), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "cims_webhook_endpoints",
        _s("id", 64, primary_key=True),
        sa.Column(
            "provider_id", sa.String(128), sa.ForeignKey("cims_providers.id"), nullable=False
        ),
        _s("verifier", 64),
        _s("secret_ref", 128, True),
        _s("previous_secret_ref", 128, True),
        _s("target_module", 32),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        _s("updated_by", 128),
        _t("updated_at"),
    )
    op.create_table(
        "cims_webhook_receipts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "endpoint_id",
            sa.String(64),
            sa.ForeignKey("cims_webhook_endpoints.id"),
            nullable=False,
        ),
        _s("provider_id", 128),
        _s("event_id", 128),
        _s("dedup_hash", 64),
        _s("payload_sha256", 64),
        _s("event_type", 64),
        _s("entity_ref", 128, True),
        _t("occurred_at", True),
        _t("received_at"),
        _s("status", 16),
        _s("reason_code", 64, True),
        sa.Column("out_of_order", sa.Boolean(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.UniqueConstraint("endpoint_id", "event_id", name="uq_cims_webhook_receipts_event"),
        sa.UniqueConstraint("endpoint_id", "dedup_hash", name="uq_cims_webhook_receipts_dedup"),
        sa.CheckConstraint(
            "status IN ('accepted','quarantined','processed','dead')", name="status"
        ),
    )
    op.create_index(
        "ix_cims_webhook_receipts_entity", "cims_webhook_receipts", ["endpoint_id", "entity_ref"]
    )
    op.create_index(
        "ix_cims_webhook_receipts_received_at", "cims_webhook_receipts", ["received_at"]
    )
    op.create_table(
        "cims_webhook_outbox",
        sa.Column(
            "receipt_id",
            sa.Uuid(),
            sa.ForeignKey("cims_webhook_receipts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        _s("target_module", 32),
        _s("status", 16),
        sa.Column("attempts", sa.Integer(), nullable=False),
        _t("next_attempt_at"),
        _s("lease_token", 36, True),
        _s("last_error_code", 64, True),
        sa.CheckConstraint("status IN ('pending','leased','delivered','dead')", name="status"),
    )
    op.create_index(
        "ix_cims_webhook_outbox_due", "cims_webhook_outbox", ["status", "next_attempt_at"]
    )
    op.create_table(
        "cims_price_configs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _s("provider_id", 128),
        _s("operation_id", 160),
        _s("unit", 32),
        _s("version", 64),
        _s("model", 24),
        _n("price_nanos"),
        _n("per_quantity_micros"),
        _s("currency", 3),
        _s("source_ref", 500),
        _t("effective_from"),
        _t("effective_to", True),
        _s("created_by", 128),
        sa.UniqueConstraint(
            "provider_id", "operation_id", "unit", "version", name="uq_cims_price_configs_version"
        ),
        sa.CheckConstraint("model IN ('per_unit','flat_per_event')", name="model"),
        sa.CheckConstraint("price_nanos >= 0 AND per_quantity_micros > 0", name="amounts"),
    )
    op.create_table(
        "cims_usage_events",
        _s("event_id", 128, primary_key=True),
        _s("fingerprint", 64),
        _s("provider_id", 128),
        _s("operation_id", 160),
        _s("route_type", 16),
        _s("service_category", 24),
        _s("subject_ref", 128, True),
        _n("quantity_micros"),
        _s("unit", 32),
        _t("occurred_at"),
        _t("recorded_at"),
        _s("billing_period", 7),
        _s("status", 16),
        _s("correlation_id", 128),
        _s("dispatch_id", 128, True),
        _s("provider_reference", 128, True),
        _s("cost_state", 16),
        _n("estimated_nanos", True),
        _s("currency", 3, True),
        sa.Column("price_config_id", sa.Uuid(), sa.ForeignKey("cims_price_configs.id")),
        _s("pricing_version", 64, True),
        _s("pricing_source_ref", 500, True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.CheckConstraint("cost_state IN ('estimated','unknown')", name="cost_state"),
        sa.CheckConstraint(
            "(cost_state = 'unknown' AND estimated_nanos IS NULL) OR "
            "(cost_state = 'estimated' AND estimated_nanos IS NOT NULL "
            "AND currency IS NOT NULL)",
            name="cost_known",
        ),
        sa.CheckConstraint("quantity_micros >= 0", name="quantity"),
    )
    for name, columns in (
        ("ix_cims_usage_events_period", ["billing_period", "provider_id"]),
        ("ix_cims_usage_events_correlation", ["correlation_id"]),
        ("ix_cims_usage_events_subject", ["subject_ref", "billing_period"]),
    ):
        op.create_index(name, "cims_usage_events", columns)
    op.create_table(
        "cims_usage_reconciliations",
        sa.Column(
            "event_id",
            sa.String(128),
            sa.ForeignKey("cims_usage_events.event_id"),
            primary_key=True,
        ),
        _s("invoice_ref", 128, primary_key=True),
        _n("actual_nanos"),
        _s("currency", 3),
        _s("reconciled_by", 128),
        _t("reconciled_at"),
    )
    op.create_table(
        "cims_usage_budgets",
        _s("id", 64, primary_key=True),
        _s("provider_id", 128),
        _s("currency", 3),
        _n("limit_nanos"),
        sa.Column("thresholds", sa.JSON(), nullable=False),
        _s("updated_by", 128),
        sa.CheckConstraint("limit_nanos > 0", name="limit"),
    )
    op.create_table(
        "cims_budget_alerts",
        sa.Column(
            "budget_id", sa.String(64), sa.ForeignKey("cims_usage_budgets.id"), primary_key=True
        ),
        _s("billing_period", 7, primary_key=True),
        sa.Column("threshold_percent", sa.Integer(), primary_key=True, autoincrement=False),
        _n("observed_nanos"),
        sa.Column("lower_bound", sa.Boolean(), nullable=False),
        _t("created_at"),
    )
    if op.get_context().dialect.name != "postgresql":
        return
    for table, grants in _GRANTS.items():
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM PUBLIC")
        op.execute(
            "DO $$ BEGIN "
            "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
            f"REVOKE ALL ON TABLE public.{table} FROM anon; END IF; "
            "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
            f"REVOKE ALL ON TABLE public.{table} FROM authenticated; END IF; "
            "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
            f"REVOKE ALL ON TABLE public.{table} FROM service_role; "
            f"GRANT {grants} ON TABLE public.{table} TO service_role; "
            f"CREATE POLICY {table}_service ON public.{table} TO service_role "
            "USING (true) WITH CHECK (true); END IF; END $$;"
        )


def downgrade() -> None:
    for table in reversed(tuple(_GRANTS)):
        op.drop_table(table)
