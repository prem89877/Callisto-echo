"""Prompt 6 AISL policy evaluation audit trail; append-only service-role access."""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "aisl_policy_evaluation_audit",
        sa.Column("audit_id", sa.String(length=36), primary_key=True),
        sa.Column("context_ref_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("aisl_outcome", sa.String(length=32), nullable=False),
        sa.Column("aasf_decision", sa.String(length=32), nullable=False),
        sa.Column("permitted_for_execution", sa.Boolean(), nullable=False),
        sa.Column("reason_code", sa.String(length=96), nullable=False),
        sa.Column("finding_ids", sa.JSON(), nullable=False),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("obligations", sa.JSON(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index(
        "ix_aisl_policy_audit_context_ref_hash",
        "aisl_policy_evaluation_audit",
        ["context_ref_hash"],
    )
    if op.get_context().dialect.name != "postgresql":
        return  # RLS/role grants are PostgreSQL/Supabase-only (SQLite is used for tests)
    op.execute("ALTER TABLE aisl_policy_evaluation_audit ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE aisl_policy_evaluation_audit FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON TABLE aisl_policy_evaluation_audit FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        "REVOKE ALL ON TABLE aisl_policy_evaluation_audit FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        "GRANT INSERT, SELECT ON TABLE aisl_policy_evaluation_audit TO service_role; "
        "END IF; END $$;"
    )


def downgrade() -> None:
    op.drop_index(
        "ix_aisl_policy_audit_context_ref_hash", table_name="aisl_policy_evaluation_audit"
    )
    op.drop_table("aisl_policy_evaluation_audit")
