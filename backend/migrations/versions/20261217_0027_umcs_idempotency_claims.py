"""Problem 2 Prompt 7, approval 1: ``umcs_idempotency_claims``.

Revision ID: 0027
Revises: 0026

One row per (user, idempotency key). Claims are never released or updated.

PostgreSQL: RLS enabled and forced, owner-scoped. ``authenticated`` (the API role) may only
SELECT and INSERT its own rows. SQLite (tests) has no roles, so only the table exists.

Downgrade drops the table and every claim in it: run it only while BBPS is inactive.
"""

import sqlalchemy as sa
from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None

TABLE = "umcs_idempotency_claims"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("action_fingerprint", sa.CHAR(64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("user_id", "idempotency_key", name="pk_umcs_idempotency_claims"),
    )
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
        f"REVOKE ALL ON TABLE {TABLE} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN "
        f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE {TABLE} FROM service_role; END IF; END $$;"
    )
    op.execute(f"GRANT SELECT, INSERT ON TABLE {TABLE} TO authenticated")
    op.execute(
        f"CREATE POLICY {TABLE}_owner_select ON {TABLE} FOR SELECT TO authenticated "
        "USING ((SELECT auth.uid()) = user_id)"
    )
    op.execute(
        f"CREATE POLICY {TABLE}_owner_insert ON {TABLE} FOR INSERT TO authenticated "
        "WITH CHECK ((SELECT auth.uid()) = user_id)"
    )


def downgrade() -> None:
    op.drop_table(TABLE)  # policies and grants are dropped with the table
