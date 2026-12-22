"""CIMS capability registry, LLM model registry and legal evidence references.

Backend-only tables: RLS forced, service_role policy, nothing for anon/authenticated.
Audit history and evidence references are append-only for service_role.

Revision ID: 0037
Revises: 0036
"""

import sqlalchemy as sa
from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None

_GRANTS = {
    "cims_capabilities": "SELECT, INSERT, UPDATE",
    "cims_llm_models": "SELECT, INSERT, UPDATE",
    "cims_registry_audit_events": "SELECT, INSERT",
    "cims_legal_evidence_refs": "SELECT, INSERT",
}


def _s(name: str, length: int, nullable: bool = False, **kw: object) -> sa.Column:
    return sa.Column(name, sa.String(length), nullable=nullable, **kw)


def _j(name: str) -> sa.Column:
    return sa.Column(name, sa.JSON(), nullable=False)


def _created() -> sa.Column:
    return sa.Column("created_at", sa.DateTime(timezone=True), nullable=False)


def _provider(**kw: object) -> sa.Column:
    return sa.Column(
        "provider_id", sa.String(128), sa.ForeignKey("cims_providers.id"), nullable=False, **kw
    )


def upgrade() -> None:
    op.create_table(
        "cims_capabilities",
        _s("capability_id", 128, primary_key=True),
        _s("version", 64, primary_key=True),
        _s("name", 200),
        _s("provider_id", 128),
        _s("operation_id", 160),
        _s("input_schema_ref", 500),
        _s("output_schema_ref", 500),
        _j("route_types"),
        _j("scope_refs"),
        _s("authorization_ref", 500, True),
        _s("security_ref", 500, True),
        _s("status", 16),
        _created(),
        sa.ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_capability_operation",
        ),
        sa.CheckConstraint("status IN ('disabled','available','deprecated')", name="status"),
    )
    op.create_index(
        "ix_cims_capabilities_operation", "cims_capabilities", ["provider_id", "operation_id"]
    )
    op.create_table(
        "cims_llm_models",
        _provider(primary_key=True),
        _s("model_id", 128, primary_key=True),
        _s("version", 64, primary_key=True),
        _j("modalities"),
        _j("features"),
        sa.Column("context_limit", sa.Integer()),
        sa.Column("input_limit", sa.Integer()),
        sa.Column("output_limit", sa.Integer()),
        _s("limits_source_ref", 500, True),
        _s("pricing_ref", 500, True),
        _s("security_ref", 500, True),
        _s("lifecycle", 16),
        _created(),
        sa.CheckConstraint(
            "lifecycle IN ('disabled','available','unavailable','deprecated')", name="lifecycle"
        ),
        sa.CheckConstraint(
            "(context_limit IS NULL OR context_limit > 0) AND "
            "(input_limit IS NULL OR input_limit > 0) AND "
            "(output_limit IS NULL OR output_limit > 0)",
            name="limits",
        ),
        sa.CheckConstraint(
            "limits_source_ref IS NOT NULL OR (context_limit IS NULL AND "
            "input_limit IS NULL AND output_limit IS NULL)",
            name="limits_sourced",
        ),
    )
    op.create_table(
        "cims_registry_audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _s("registry", 16),
        _s("entry_key", 400),
        _s("action", 32),
        _j("details"),
        _s("actor_id", 128),
        _created(),
        sa.CheckConstraint("registry IN ('capability','llm_model')", name="registry"),
    )
    op.create_index(
        "ix_cims_registry_audit_entry", "cims_registry_audit_events", ["registry", "entry_key"]
    )
    op.create_table(
        "cims_legal_evidence_refs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _provider(),
        _s("operation_id", 160, True),
        _s("drive_file_id", 200),
        _s("evidence_type", 64),
        _s("actor_id", 128),
        _created(),
        sa.UniqueConstraint("provider_id", "drive_file_id", name="uq_cims_legal_evidence_file"),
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
