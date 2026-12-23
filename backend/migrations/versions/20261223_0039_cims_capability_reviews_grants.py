"""CIMS capability reviews: least-privilege grants for ``service_role``.

Migration 0025 granted SELECT, INSERT, UPDATE without revoking first, so privileges that
Supabase default privileges give to ``service_role`` (TRUNCATE, REFERENCES, TRIGGER, ...)
stayed on the table. Revoke everything, then grant only what 0025 intended.

Revision ID: 0039
Revises: 0038
"""

from alembic import op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return  # role grants are PostgreSQL/Supabase-only
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        "REVOKE ALL ON TABLE public.cims_capability_reviews FROM service_role; "
        "GRANT SELECT, INSERT, UPDATE ON TABLE public.cims_capability_reviews TO service_role; "
        "END IF; END $$;"
    )


def downgrade() -> None:
    """Nothing to restore: the wider privileges were never intended."""
