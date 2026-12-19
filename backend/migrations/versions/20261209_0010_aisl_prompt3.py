"""AISL Prompt 3 versioned signatures, feedback and privacy-preserving risk history.

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "aisl_jailbreak_signatures",
        sa.Column("id", sa.String(96), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("category", sa.String(64), nullable=False),
        sa.Column("pattern", sa.String(1000), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("severity IN ('LOW','MEDIUM','HIGH','CRITICAL')", name="severity_valid"),
        sa.PrimaryKeyConstraint("id", "version", name="pk_aisl_jailbreak_signatures"),
    )
    op.create_index(
        "ix_aisl_jailbreak_signatures_version", "aisl_jailbreak_signatures", ["version"]
    )
    op.create_table(
        "aisl_jailbreak_feedback",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("signature_id", sa.String(96), nullable=False),
        sa.Column("signature_version", sa.String(64), nullable=False),
        sa.Column("evidence_ref", sa.String(256), nullable=False),
        sa.Column("disposition", sa.String(20), nullable=False),
        sa.Column("reviewer", sa.String(128), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "disposition IN ('CONFIRMED','FALSE_POSITIVE','NEEDS_REVIEW')", name="disposition_valid"
        ),
    )
    op.create_index(
        "ix_aisl_jailbreak_feedback_signature_id", "aisl_jailbreak_feedback", ["signature_id"]
    )
    op.create_table(
        "aisl_conversation_risk_turns",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("conversation_hash", sa.String(64), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(16), nullable=False),
        sa.Column("finding_ids", sa.JSON(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="score_range"),
    )
    op.create_index(
        "ix_aisl_risk_conversation_created",
        "aisl_conversation_risk_turns",
        ["conversation_hash", "created_at"],
    )
    if op.get_context().dialect.name == "postgresql":
        # Backend-only security tables: no Supabase Data API role can read/write them.
        for table in (
            "aisl_jailbreak_signatures",
            "aisl_jailbreak_feedback",
            "aisl_conversation_risk_turns",
        ):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"REVOKE ALL ON TABLE {table} FROM PUBLIC, anon, authenticated")
        op.execute(
            "GRANT SELECT, INSERT, UPDATE ON TABLE aisl_jailbreak_signatures TO service_role"
        )
        op.execute(
            "GRANT SELECT, INSERT ON TABLE aisl_jailbreak_feedback, aisl_conversation_risk_turns TO service_role"
        )
        op.execute("""
            CREATE FUNCTION deny_aisl_feedback_mutation() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'AISL feedback is append-only'; END $$
        """)
        op.execute(
            "CREATE TRIGGER aisl_feedback_append_only BEFORE UPDATE OR DELETE ON aisl_jailbreak_feedback FOR EACH ROW EXECUTE FUNCTION deny_aisl_feedback_mutation()"
        )
        op.execute(
            "CREATE TRIGGER aisl_risk_turns_append_only BEFORE UPDATE OR DELETE ON aisl_conversation_risk_turns FOR EACH ROW EXECUTE FUNCTION deny_aisl_feedback_mutation()"
        )


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(
            "DROP TRIGGER IF EXISTS aisl_risk_turns_append_only ON aisl_conversation_risk_turns"
        )
        op.execute("DROP TRIGGER IF EXISTS aisl_feedback_append_only ON aisl_jailbreak_feedback")
        op.execute("DROP FUNCTION IF EXISTS deny_aisl_feedback_mutation()")
    op.drop_index("ix_aisl_risk_conversation_created", table_name="aisl_conversation_risk_turns")
    op.drop_table("aisl_conversation_risk_turns")
    op.drop_index("ix_aisl_jailbreak_feedback_signature_id", table_name="aisl_jailbreak_feedback")
    op.drop_table("aisl_jailbreak_feedback")
    op.drop_index("ix_aisl_jailbreak_signatures_version", table_name="aisl_jailbreak_signatures")
    op.drop_table("aisl_jailbreak_signatures")
