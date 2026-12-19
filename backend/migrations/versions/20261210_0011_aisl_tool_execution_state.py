"""Prompt 5: shared AISL tool-gateway rate, budget and idempotency state.

Revision ID: 0011
Revises: 0010

System table (digests/counters only, no prompts, arguments or credentials). On PostgreSQL
RLS is enabled/forced with all client roles revoked, so only the backend can touch it.
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "aisl_tool_execution_state",
        sa.Column("namespace", sa.String(16), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("window_start", sa.BigInteger(), nullable=False),
        sa.Column("counter", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("payload_hash", sa.String(64)),
        sa.Column("status", sa.String(16), nullable=False, server_default="RESERVED"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint(
            "namespace", "key_hash", "window_start", name="pk_aisl_tool_execution_state"
        ),
        sa.CheckConstraint(
            "namespace IN ('idem','rate','budget')",
            name="ck_aisl_tool_execution_state_namespace_valid",
        ),
        sa.CheckConstraint("counter > 0", name="ck_aisl_tool_execution_state_counter_positive"),
        sa.CheckConstraint(
            "status IN ('RESERVED','COMPLETED','FAILED')",
            name="ck_aisl_tool_execution_state_status_valid",
        ),
    )
    op.create_index(
        "ix_aisl_tool_execution_state_expiry", "aisl_tool_execution_state", ["expires_at"]
    )
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE aisl_tool_execution_state ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE aisl_tool_execution_state FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON aisl_tool_execution_state FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        "REVOKE ALL ON aisl_tool_execution_state FROM anon; END IF; END $$;"
    )


def downgrade() -> None:
    op.drop_index("ix_aisl_tool_execution_state_expiry", table_name="aisl_tool_execution_state")
    op.drop_table("aisl_tool_execution_state")
