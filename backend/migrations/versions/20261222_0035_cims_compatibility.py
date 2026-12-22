"""CIMS route compatibility state and its append-only event log.

Backend-only tables: RLS forced, service_role policy, nothing for anon/authenticated.

Revision ID: 0035
Revises: 0034
"""

import sqlalchemy as sa
from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None

_STATES = "state IN ('healthy','degraded','unsafe','unknown','revalidation_required')"
_GRANTS = {
    "cims_route_compatibility": "SELECT, INSERT, UPDATE",
    "cims_compatibility_events": "SELECT, INSERT",
}


def _route_columns(primary_key: bool) -> list[sa.Column]:
    return [
        sa.Column("provider_id", sa.String(128), primary_key=primary_key, nullable=False),
        sa.Column("operation_id", sa.String(160), primary_key=primary_key, nullable=False),
        sa.Column("route_type", sa.String(16), primary_key=primary_key, nullable=False),
    ]


def _route_fk(name: str) -> sa.ForeignKeyConstraint:
    columns = ["provider_id", "operation_id", "route_type"]
    return sa.ForeignKeyConstraint(
        columns,
        [f"cims_operation_routes.{c}" for c in columns],
        name=name,
        ondelete="CASCADE",
    )


def upgrade() -> None:
    op.create_table(
        "cims_route_compatibility",
        *_route_columns(True),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("contract_version", sa.String(64)),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        _route_fk("fk_cims_compat_route"),
        sa.CheckConstraint(_STATES, name="state"),
    )
    op.create_table(
        "cims_compatibility_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *_route_columns(False),
        sa.Column("from_state", sa.String(24), nullable=False),
        sa.Column("to_state", sa.String(24), nullable=False),
        sa.Column("contract_version", sa.String(64)),
        sa.Column("findings", sa.JSON(), nullable=False),
        sa.Column("actor_id", sa.String(128), nullable=False),
        sa.Column("correlation_id", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        _route_fk("fk_cims_compat_event_route"),
    )
    op.create_index(
        "ix_cims_compatibility_events_route",
        "cims_compatibility_events",
        ["provider_id", "operation_id"],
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
