"""CIMS provider, operation-level route registry, status audit and routing decision audit.

Revision ID: 0033
Revises: 0032

PostgreSQL: ENABLE + FORCE RLS; PUBLIC/anon/authenticated have nothing; only ``service_role``
(the app role) has grants and a policy. The two audit tables are SELECT/INSERT only.
"""

import sqlalchemy as sa
from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

_STATUSES = "'discovered','configured','verifying','active','degraded','suspended','disabled'"
_LEGAL = "'allowed','pending','restricted','prohibited','unknown'"
_AUDIT = ("cims_provider_status_events", "cims_route_decisions")
_TABLES = (
    "cims_providers",
    "cims_provider_operations",
    "cims_operation_routes",
    "cims_rate_limits",
    *_AUDIT,
)


def _json(name: str) -> sa.Column:
    return sa.Column(name, sa.JSON(), nullable=False)


def _text(name: str, length: int, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.String(length), nullable=nullable)


def _id() -> sa.Column:
    return sa.Column("id", sa.Uuid(), primary_key=True)


def _provider_fk() -> sa.Column:
    return sa.Column(
        "provider_id",
        sa.String(128),
        sa.ForeignKey("cims_providers.id", ondelete="CASCADE"),
        nullable=False,
    )


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "cims_providers",
        sa.Column("id", sa.String(128), primary_key=True),
        _text("name", 200),
        _text("category", 80),
        sa.Column("status", sa.String(20), nullable=False, server_default="discovered"),
        _json("supported_route_types"),
        _text("api_documentation_ref", 500, True),
        _json("authentication_metadata"),
        _json("scopes_permissions"),
        _json("approval_requirements"),
        _json("restrictions"),
        _text("pricing_reference", 500, True),
        _text("limits_reference", 500, True),
        _json("sandbox_metadata"),
        _json("legal_metadata"),
        _json("residency_metadata"),
        sa.Column("last_verified_at", sa.DateTime(timezone=True)),
        _created(),
        sa.CheckConstraint(f"status IN ({_STATUSES})", name="status"),
    )
    op.create_table(
        "cims_provider_operations",
        _id(),
        _provider_fk(),
        _text("operation_id", 160),
        sa.Column("side_effecting", sa.Boolean(), nullable=False),
        _json("required_scopes"),
        _json("metadata_json"),
        sa.UniqueConstraint("provider_id", "operation_id", name="uq_cims_provider_operation"),
    )
    flags = (
        "available",
        "authorized",
        "compatible",
        "healthy",
        "credentials_ready",
        "approval_satisfied",
    )
    op.create_table(
        "cims_operation_routes",
        _id(),
        _text("provider_id", 128),
        _text("operation_id", 160),
        _text("route_type", 16),
        *[sa.Column(c, sa.Boolean(), nullable=False, server_default=sa.false()) for c in flags],
        sa.Column("legal_status", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("browser_permission", sa.String(16), nullable=False, server_default="unknown"),
        *[
            sa.Column(c, sa.Float(), nullable=False, server_default="0.5")
            for c in ("suitability", "reliability", "cost_score")
        ],
        _json("metadata_json"),
        sa.ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_route_operation",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("route_type IN ('api','browser')", name="route_type"),
        sa.CheckConstraint(f"legal_status IN ({_LEGAL})", name="legal"),
        sa.CheckConstraint(f"browser_permission IN ({_LEGAL})", name="browser_permission"),
        sa.CheckConstraint(
            "suitability BETWEEN 0 AND 1 AND reliability BETWEEN 0 AND 1 "
            "AND cost_score BETWEEN 0 AND 1",
            name="scores",
        ),
        sa.UniqueConstraint(
            "provider_id", "operation_id", "route_type", name="uq_cims_provider_operation_route"
        ),
    )
    op.create_index(
        "ix_cims_operation_routes_operation_id", "cims_operation_routes", ["operation_id"]
    )
    op.create_table(
        "cims_rate_limits",
        sa.Column("provider_id", sa.String(128), primary_key=True),
        sa.Column("operation_id", sa.String(160), primary_key=True),
        sa.Column("max_calls", sa.Integer(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
        sa.ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_rate_limit_operation",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("max_calls > 0 AND window_seconds > 0 AND used >= 0", name="bounds"),
    )
    op.create_table(
        "cims_provider_status_events",
        _id(),
        _provider_fk(),
        _text("from_status", 20),
        _text("to_status", 20),
        _text("actor_id", 128),
        _text("correlation_id", 128),
        _created(),
    )
    op.create_index(
        "ix_cims_provider_status_events_provider_id",
        "cims_provider_status_events",
        ["provider_id"],
    )
    op.create_table(
        "cims_route_decisions",
        _id(),
        _text("correlation_id", 128),
        _text("subject_id", 128),
        _text("operation_id", 160),
        _text("outcome", 24),
        _text("provider_id", 128, True),
        _text("route_type", 16, True),
        _json("reason_codes"),
        _json("rejected_candidates"),
        _created(),
        sa.CheckConstraint("outcome IN ('selected','manual_required')", name="outcome"),
    )
    op.create_index(
        "ix_cims_route_decisions_correlation_id", "cims_route_decisions", ["correlation_id"]
    )
    if op.get_context().dialect.name == "postgresql":
        for table in _TABLES:
            _lock_down(table)


def _lock_down(table: str) -> None:
    grants = "SELECT, INSERT" if table in _AUDIT else "SELECT, INSERT, UPDATE"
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
    for table in reversed(_TABLES):
        op.drop_table(table)
