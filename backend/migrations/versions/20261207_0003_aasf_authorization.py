"""Persist AASF user grants, human approvals and action intent state.

Revision ID: 0003
Revises: 0002
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("aasf_human_approvals", "aasf_authorization_grants", "aasf_action_intents")
# Approvals and grants are evidence: the API role may create and read them, never edit them.
IMMUTABLE_TABLES = ("aasf_human_approvals", "aasf_authorization_grants")


def _require_supabase() -> None:
    op.execute("""
        DO $$ BEGIN
          IF to_regprocedure('auth.uid()') IS NULL THEN
            RAISE EXCEPTION 'auth.uid() not found: AASF migration requires Supabase.';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
            RAISE EXCEPTION 'Role authenticated not found: AASF migration requires Supabase.';
          END IF;
          IF to_regclass('auth.users') IS NULL THEN
            RAISE EXCEPTION 'auth.users not found: AASF migration requires Supabase.';
          END IF;
        END $$;
    """)


def upgrade() -> None:
    dialect = op.get_context().dialect.name
    if dialect == "postgresql":
        _require_supabase()

    op.create_table(
        "aasf_human_approvals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.String(128), nullable=False),
        sa.Column("step_id", sa.String(128), nullable=False),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("target", sa.String(512), nullable=False),
        sa.Column("parameter_fingerprint", sa.String(64), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.CheckConstraint("expires_at > approved_at",
                           name="ck_aasf_human_approvals_approval_expiry_after_issue"),
    )
    op.create_index("ix_aasf_human_approvals_user_id", "aasf_human_approvals", ["user_id"])

    op.create_table(
        "aasf_authorization_grants",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.String(128), nullable=False),
        sa.Column("step_id", sa.String(128), nullable=False),
        sa.Column("original_instruction", sa.String(4000), nullable=False),
        sa.Column("authorized_actions", sa.JSON(), nullable=False),
        sa.Column("authorized_parameters", sa.JSON(), nullable=False),
        sa.Column("target", sa.String(512), nullable=False),
        sa.Column("flow", sa.String(80)),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("expires_at > issued_at",
                           name="ck_aasf_authorization_grants_grant_expiry_after_issue"),
    )
    op.create_index("ix_aasf_authorization_grants_user_id", "aasf_authorization_grants",
                    ["user_id"])

    op.create_table(
        "aasf_action_intents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.String(128), nullable=False),
        sa.Column("step_id", sa.String(128), nullable=False),
        sa.Column("parameter_fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="NEW"),
        sa.Column("decision", sa.String(40)),
        sa.Column("side_effects", sa.JSON(), nullable=False),
        sa.Column("recovery_options", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.UniqueConstraint("user_id", "run_id", "step_id", "parameter_fingerprint",
                            name="uq_aasf_intent_scope"),
        sa.CheckConstraint(
            "status IN ('NEW','AUTHORIZED','EXECUTING','COMPLETED','FAILED','UNKNOWN_OUTCOME',"
            "'CANCELLED')",
            name="ck_aasf_action_intents_intent_status_valid",
        ),
    )
    op.create_index("ix_aasf_action_intents_user_id", "aasf_action_intents", ["user_id"])

    if dialect == "postgresql":
        for table in TABLES:
            op.execute(
                f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_user_id_users "
                "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE"
            )
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
            op.execute(f"REVOKE ALL ON {table} FROM authenticated")
            privileges = "SELECT, INSERT" if table in IMMUTABLE_TABLES else "SELECT, INSERT, UPDATE"
            op.execute(f"GRANT {privileges} ON {table} TO authenticated")
            op.execute(
                f"CREATE POLICY {table}_select_own ON {table} FOR SELECT TO authenticated "
                "USING (user_id = (SELECT auth.uid()))"
            )
            op.execute(
                f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated "
                "WITH CHECK (user_id = (SELECT auth.uid()))"
            )
            if table not in IMMUTABLE_TABLES:
                op.execute(
                    f"CREATE POLICY {table}_update_own ON {table} FOR UPDATE TO authenticated "
                    "USING (user_id = (SELECT auth.uid())) WITH CHECK (user_id = (SELECT "
                    "auth.uid()))"
                )
            op.execute(
                "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
                f"REVOKE ALL ON {table} FROM anon; END IF; END $$;"
            )


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        for table in reversed(TABLES):
            op.execute(f'DROP POLICY IF EXISTS "{table}_select_own" ON "{table}"')
            op.execute(f'DROP POLICY IF EXISTS "{table}_insert_own" ON "{table}"')
            op.execute(f'DROP POLICY IF EXISTS "{table}_update_own" ON "{table}"')
    op.drop_index("ix_aasf_action_intents_user_id", table_name="aasf_action_intents")
    op.drop_table("aasf_action_intents")
    op.drop_index("ix_aasf_authorization_grants_user_id", table_name="aasf_authorization_grants")
    op.drop_table("aasf_authorization_grants")
    op.drop_index("ix_aasf_human_approvals_user_id", table_name="aasf_human_approvals")
    op.drop_table("aasf_human_approvals")
