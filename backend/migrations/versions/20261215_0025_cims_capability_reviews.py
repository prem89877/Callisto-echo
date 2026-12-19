"""NEIA Integration decisions 2 and 3: ``cims_capability_reviews``.

Revision ID: 0025
Revises: 0024

Owner-controlled CIMS capability review records. This migration creates the table EMPTY:
no seed rows, no default trusted provider, nothing is ever marked reviewed automatically.

PostgreSQL: RLS enabled and forced, every privilege revoked from PUBLIC / ``authenticated`` /
``anon``. Only the backend service role (``service_role``) can read and write; a signed-in user
has no direct access. SQLite (tests) has no roles, so only the table and constraints exist.
"""

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

TABLE = "cims_capability_reviews"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider_ref", sa.String(200), nullable=False),
        sa.Column("origin", sa.String(300), nullable=False),
        sa.Column("automation", sa.String(20), nullable=False),
        sa.Column("route", sa.String(20), nullable=False),
        sa.Column("allowed_operations", sa.JSON(), nullable=False),
        sa.Column("restricted_operations", sa.JSON(), nullable=False),
        sa.Column("required_authentication", sa.JSON(), nullable=False),
        sa.Column("human_steps", sa.JSON(), nullable=False),
        sa.Column("limitations", sa.JSON(), nullable=False),
        sa.Column("policy_reference", sa.String(300), nullable=True),
        sa.Column("review_status", sa.String(10), nullable=False, server_default="pending"),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewed_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_cims_capability_reviews"),
        sa.CheckConstraint(
            "review_status IN ('reviewed', 'pending', 'expired')",
            name="ck_cims_capability_reviews_status_valid",
        ),
        sa.CheckConstraint(
            "automation IN ('allowed', 'manual_only', 'prohibited', 'restricted', 'unknown')",
            name="ck_cims_capability_reviews_automation_valid",
        ),
        sa.CheckConstraint(
            "route IN ('api', 'browser', 'manual', 'unsupported')",
            name="ck_cims_capability_reviews_route_valid",
        ),
        sa.CheckConstraint(
            "review_status <> 'reviewed' OR (reviewed_at IS NOT NULL AND reviewed_by IS NOT NULL)",
            name="ck_cims_capability_reviews_reviewed_has_reviewer",
        ),
    )
    op.create_index("ix_cims_capability_reviews_origin", TABLE, ["origin"])
    op.create_index(
        "uq_cims_capability_reviews_reviewed_origin",
        TABLE,
        ["origin"],
        unique=True,
        postgresql_where=sa.text("review_status = 'reviewed'"),
        sqlite_where=sa.text("review_status = 'reviewed'"),
    )
    if op.get_context().dialect.name != "postgresql":
        return  # RLS and role grants are PostgreSQL/Supabase-only (SQLite is used for tests)
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE {TABLE} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"GRANT SELECT, INSERT, UPDATE ON TABLE {TABLE} TO service_role; "
        "END IF; END $$;"
    )
    # No policy for authenticated/anon: with RLS forced they see and change nothing.
    # service_role carries BYPASSRLS in Supabase, so it is the only path to these rows.


def downgrade() -> None:
    op.drop_index("uq_cims_capability_reviews_reviewed_origin", table_name=TABLE)
    op.drop_index("ix_cims_capability_reviews_origin", table_name=TABLE)
    op.drop_table(TABLE)
