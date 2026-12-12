"""UMCS Prompt 2: UUIDv7 memory_id, metadata, versioning, assessment invalidation and conflicts.

Revision ID: 0019
Revises: 0018
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"

    # Rename PK id -> memory_id in place so dependent FKs update cleanly.
    op.alter_column("memory_records", "id", new_column_name="memory_id", existing_type=sa.Uuid())

    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("ck_memory_records_status_valid", type_="check")
        batch.create_check_constraint(
            "ck_memory_records_status_valid",
            "status IN ('ACTIVE','OUTDATED','ARCHIVED','DELETED','EXPIRED','CONFLICTED')",
        )
        batch.add_column(sa.Column("category", sa.String(80), nullable=True))
        batch.add_column(
            sa.Column("origin_type", sa.String(40), nullable=False, server_default="user_input")
        )
        batch.add_column(
            sa.Column(
                "is_instruction_like", sa.Boolean(), nullable=False, server_default=sa.false()
            )
        )
        batch.add_column(sa.Column("assessed_version", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("embedding_ref", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("embedding_model", sa.String(160), nullable=True))
        batch.add_column(sa.Column("embedding_version", sa.String(80), nullable=True))
        batch.add_column(sa.Column("embedding_dimension", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("embedded_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("importance", sa.Float(), nullable=True))
        batch.add_column(
            sa.Column("conflict_status", sa.String(24), nullable=False, server_default="NONE")
        )
        batch.create_check_constraint(
            "importance_range", "importance IS NULL OR (importance >= 0 AND importance <= 1)"
        )
        batch.create_check_constraint(
            "origin_type_valid",
            "origin_type IN ('user_input','conversation','document','system_import','external_reference')",
        )
        batch.create_check_constraint(
            "conflict_status_valid",
            "conflict_status IN ('NONE','OPEN','RESOLVED','DISMISSED')",
        )

    if pg:
        op.execute(
            "ALTER TABLE memory_records RENAME CONSTRAINT "
            "uq_memory_records_id_user_tenant TO uq_memory_records_memory_id_user_tenant"
        )

    op.create_index(
        "ix_memory_records_content_hash_owner",
        "memory_records",
        ["user_id", "content_sha256"],
    )

    with op.batch_alter_table("umcs_memory_versions") as batch:
        batch.add_column(sa.Column("previous_content", sa.Text(), nullable=True))
        batch.add_column(sa.Column("source_ref", sa.String(256), nullable=True))
        batch.add_column(
            sa.Column("current_status", sa.String(16), nullable=False, server_default="ACTIVE")
        )
        batch.add_column(sa.Column("embedding_version", sa.String(80), nullable=True))
        batch.add_column(
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )

    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.add_column(sa.Column("source_ref", sa.String(256), nullable=True))
        batch.add_column(
            sa.Column(
                "origin_type", sa.String(40), nullable=False, server_default="conversation"
            )
        )
        batch.add_column(sa.Column("information_freshness", sa.String(80), nullable=True))
        batch.add_column(
            sa.Column(
                "requires_user_clarification",
                sa.Boolean(),
                nullable=False,
                server_default=sa.true(),
            )
        )
        batch.add_column(
            sa.Column(
                "user_clarification_status",
                sa.String(24),
                nullable=False,
                server_default="PENDING",
            )
        )
        batch.add_column(sa.Column("resulting_memory_id", sa.Uuid(), nullable=True))
        batch.create_check_constraint(
            "origin_type_valid",
            "origin_type IN ('user_input','conversation','document','system_import','external_reference')",
        )
        batch.create_check_constraint(
            "user_clarification_status_valid",
            "user_clarification_status IN ('NOT_REQUIRED','PENDING','REQUESTED','CONFIRMED')",
        )
        batch.create_foreign_key(
            "fk_umcs_conflicts_resulting_memory_owner",
            "memory_records",
            ["resulting_memory_id", "user_id", "tenant_id"],
            ["memory_id", "user_id", "tenant_id"],
            ondelete="CASCADE",
        )

    op.create_index(
        "uq_umcs_memory_conflicts_one_open",
        "umcs_memory_conflicts",
        ["memory_id"],
        unique=True,
        postgresql_where=sa.text("status = 'OPEN'"),
        sqlite_where=sa.text("status = 'OPEN'"),
    )

    if pg:
        # Backfill deterministic SHA-256 hashes only for non-tombstoned records missing a hash.
        op.execute(
            "UPDATE memory_records "
            "SET content_sha256 = encode(sha256(convert_to(content, 'UTF8')), 'hex') "
            "WHERE content_sha256 IS NULL AND status NOT IN ('DELETED', 'EXPIRED')"
        )
        # Reconstruct prior-content links for Prompt 1 snapshots without mutating snapshot content.
        op.execute(
            """
            UPDATE umcs_memory_versions current_version
            SET previous_content = (
                SELECT prior_version.content
                FROM umcs_memory_versions prior_version
                WHERE prior_version.memory_id = current_version.memory_id
                  AND prior_version.user_id = current_version.user_id
                  AND prior_version.tenant_id = current_version.tenant_id
                  AND prior_version.version_number < current_version.version_number
                ORDER BY prior_version.version_number DESC
                LIMIT 1
            )
            WHERE current_version.version_number > 1
              AND current_version.previous_content IS NULL
            """
        )
        op.execute(
            """
            UPDATE memory_records m
            SET version_number = COALESCE(
                (
                    SELECT MAX(v.version_number)
                    FROM umcs_memory_versions v
                    WHERE v.memory_id = m.memory_id
                      AND v.user_id = m.user_id
                      AND v.tenant_id = m.tenant_id
                ),
                m.version_number
            )
            """
        )
        op.execute("ALTER TABLE memory_records ALTER COLUMN memory_id SET DEFAULT public.umcs_uuidv7()")
        # Preserve a baseline immutable snapshot for non-tombstoned memories created before Prompt 2.
        op.execute(
            """
            INSERT INTO umcs_memory_versions
                (id, memory_id, user_id, tenant_id, version_number, content, previous_content,
                 source_ref, change_reason, current_status, updated_at, created_at)
            SELECT public.umcs_uuidv7(), m.memory_id, m.user_id, m.tenant_id, 1, m.content, NULL,
                   m.source_ref, 'Prompt 2 baseline snapshot', m.status, m.updated_at, m.created_at
            FROM memory_records m
            WHERE m.status NOT IN ('DELETED', 'EXPIRED')
              AND NOT EXISTS (
                  SELECT 1 FROM umcs_memory_versions v
                  WHERE v.memory_id = m.memory_id AND v.version_number = 1
              )
            """
        )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"

    op.drop_index("uq_umcs_memory_conflicts_one_open", table_name="umcs_memory_conflicts")

    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.drop_constraint("fk_umcs_conflicts_resulting_memory_owner", type_="foreignkey")
        batch.drop_constraint("user_clarification_status_valid", type_="check")
        batch.drop_constraint("origin_type_valid", type_="check")
        for col in (
            "resulting_memory_id",
            "user_clarification_status",
            "requires_user_clarification",
            "information_freshness",
            "origin_type",
            "source_ref",
        ):
            batch.drop_column(col)

    with op.batch_alter_table("umcs_memory_versions") as batch:
        for col in (
            "updated_at",
            "embedding_version",
            "current_status",
            "source_ref",
            "previous_content",
        ):
            batch.drop_column(col)

    op.drop_index("ix_memory_records_content_hash_owner", table_name="memory_records")

    # Prompt 1 did not define OUTDATED; preserve those records as ARCHIVED on downgrade.
    op.execute("UPDATE memory_records SET status='ARCHIVED' WHERE status='OUTDATED'")

    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("conflict_status_valid", type_="check")
        batch.drop_constraint("origin_type_valid", type_="check")
        batch.drop_constraint("importance_range", type_="check")
        for col in (
            "conflict_status",
            "importance",
            "embedded_at",
            "embedding_dimension",
            "embedding_version",
            "embedding_model",
            "embedding_ref",
            "assessed_version",
            "is_instruction_like",
            "origin_type",
            "category",
        ):
            batch.drop_column(col)
        batch.drop_constraint("ck_memory_records_status_valid", type_="check")
        batch.create_check_constraint(
            "ck_memory_records_status_valid",
            "status IN ('ACTIVE','ARCHIVED','DELETED','EXPIRED','CONFLICTED')",
        )

    if pg:
        op.execute(
            "ALTER TABLE memory_records RENAME CONSTRAINT "
            "uq_memory_records_memory_id_user_tenant TO uq_memory_records_id_user_tenant"
        )

    op.alter_column("memory_records", "memory_id", new_column_name="id", existing_type=sa.Uuid())
