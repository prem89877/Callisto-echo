"""UMCS Prompt 6: separate permanent memory from eligible temporary retention.

Revision ID: 0023
Revises: 0022

* ``memory_records.retention_class`` (``LONG_TERM`` | ``TEMPORARY``) - only TEMPORARY rows are
  ever expired by the retention sweep; stable long-term memory never auto-expires.
* ``umcs_conversation_context.last_relevant_use_at`` / ``source_ref`` - 30-day inactivity anchor
  and source reference for short-term context.
* Backfill: rows that already carried an explicit ``retention_until`` before this revision were
  expiring records, so they are classified TEMPORARY to preserve their existing behaviour.
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("memory_records") as batch:
        batch.add_column(
            sa.Column(
                "retention_class", sa.String(16), nullable=False, server_default="LONG_TERM"
            )
        )
        batch.create_check_constraint(
            "ck_memory_records_retention_class_valid",
            "retention_class IN ('LONG_TERM','TEMPORARY')",
        )
    op.execute(
        "UPDATE memory_records SET retention_class = 'TEMPORARY' WHERE retention_until IS NOT NULL"
    )
    op.create_index(
        "ix_memory_records_owner_retention",
        "memory_records",
        ["user_id", "tenant_id", "retention_class", "retention_until"],
    )

    with op.batch_alter_table("umcs_conversation_context") as batch:
        batch.add_column(
            sa.Column(
                "last_relevant_use_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch.add_column(sa.Column("source_ref", sa.String(256), nullable=True))
    op.execute("UPDATE umcs_conversation_context SET last_relevant_use_at = created_at")
    op.create_index(
        "ix_umcs_context_expiry_owner",
        "umcs_conversation_context",
        ["user_id", "tenant_id", "expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_umcs_context_expiry_owner", table_name="umcs_conversation_context")
    with op.batch_alter_table("umcs_conversation_context") as batch:
        batch.drop_column("source_ref")
        batch.drop_column("last_relevant_use_at")

    op.drop_index("ix_memory_records_owner_retention", table_name="memory_records")
    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("ck_memory_records_retention_class_valid", type_="check")
        batch.drop_column("retention_class")
