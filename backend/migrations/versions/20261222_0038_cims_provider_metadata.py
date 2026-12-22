"""CIMS provider metadata history and the service_account platform credential type.

The new table is backend-only (RLS forced, service_role policy) and append-only for
service_role. Downgrade fails while a service_account credential row still exists.

Revision ID: 0038
Revises: 0037
"""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None

_TABLE = "cims_provider_metadata_events"
_CHECK = "ck_cims_platform_credentials_auth_type"


def _auth_types(values: str) -> None:
    with op.batch_alter_table("cims_platform_credentials") as batch:
        batch.drop_constraint(op.f(_CHECK), type_="check")
        batch.create_check_constraint(op.f(_CHECK), f"auth_type IN ({values})")


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "provider_id", sa.String(128), sa.ForeignKey("cims_providers.id"), nullable=False
        ),
        sa.Column("operation_id", sa.String(160)),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("actor_id", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind IN ('sandbox','browser_permission','residency')", name="kind"),
    )
    op.create_index("ix_cims_provider_metadata_events_provider", _TABLE, ["provider_id", "kind"])
    _auth_types("'api_key','oauth2_client','service_account'")
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"ALTER TABLE public.{_TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{_TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE public.{_TABLE} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE public.{_TABLE} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON TABLE public.{_TABLE} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"REVOKE ALL ON TABLE public.{_TABLE} FROM service_role; "
        f"GRANT SELECT, INSERT ON TABLE public.{_TABLE} TO service_role; "
        f"CREATE POLICY {_TABLE}_service ON public.{_TABLE} TO service_role "
        "USING (true) WITH CHECK (true); END IF; END $$;"
    )


def downgrade() -> None:
    _auth_types("'api_key','oauth2_client'")
    op.drop_table(_TABLE)
