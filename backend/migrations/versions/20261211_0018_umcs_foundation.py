"""UMCS foundation: owner-scoped memory, versions, embeddings, context, conflicts and vault refs.

Revision ID: 0018
Revises: 0017
PostgreSQL enables pgvector and Supabase RLS. SQLite remains a test-only analogue.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _uuid_id() -> sa.Column:
    return sa.Column("id", sa.Uuid(), primary_key=True, nullable=False)


def _owner() -> sa.Column:
    return sa.Column("user_id", sa.Uuid(), nullable=False)


def _created() -> sa.Column:
    return sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.now(),
    )


def _secure(table: str, *, append_only: bool = False) -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {table} FROM PUBLIC")
    op.execute(
        f"""
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
            REVOKE ALL ON TABLE {table} FROM anon;
          END IF;
        END $$;
        """
    )
    op.execute(f"REVOKE ALL ON TABLE {table} FROM authenticated")
    op.execute(
        f"GRANT SELECT, INSERT{'' if append_only else ', UPDATE, DELETE'} ON TABLE {table} TO authenticated"
    )
    owner_scope = "user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text"
    write_marker = "COALESCE(current_setting('app.umcs_internal_write', true), '') = 'on'"
    op.execute(
        f"CREATE POLICY {table}_owner_select ON {table} FOR SELECT TO authenticated USING ({owner_scope})"
    )
    op.execute(
        f"CREATE POLICY {table}_owner_insert ON {table} FOR INSERT TO authenticated WITH CHECK ({owner_scope})"
    )
    op.execute(
        f"CREATE POLICY {table}_insert_internal ON {table} AS RESTRICTIVE FOR INSERT TO authenticated WITH CHECK ({write_marker})"
    )
    if not append_only:
        op.execute(
            f"CREATE POLICY {table}_owner_update ON {table} FOR UPDATE TO authenticated USING ({owner_scope}) WITH CHECK ({owner_scope})"
        )
        op.execute(
            f"CREATE POLICY {table}_update_internal ON {table} AS RESTRICTIVE FOR UPDATE TO authenticated USING ({write_marker}) WITH CHECK ({write_marker})"
        )
        op.execute(
            f"CREATE POLICY {table}_owner_delete ON {table} FOR DELETE TO authenticated USING ({owner_scope})"
        )
        op.execute(
            f"CREATE POLICY {table}_delete_internal ON {table} AS RESTRICTIVE FOR DELETE TO authenticated USING ({write_marker})"
        )


def _add_auth_fk(table: str) -> None:
    if op.get_context().dialect.name == "postgresql":
        op.create_foreign_key(
            f"fk_{table}_user_auth",
            table,
            "users",
            ["user_id"],
            ["id"],
            source_schema="public",
            referent_schema="auth",
            ondelete="CASCADE",
        )


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    if pg:
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
        # Hardened UUIDv7 generator using core gen_random_uuid() and pinned search_path.
        op.execute(
            """
            CREATE OR REPLACE FUNCTION public.umcs_uuidv7()
            RETURNS uuid
            LANGUAGE plpgsql
            VOLATILE
            SET search_path = pg_catalog
            AS $$
            DECLARE
              ts text;
              rnd text;
              h text;
            BEGIN
              ts := lpad(to_hex((floor(extract(epoch FROM clock_timestamp()) * 1000))::bigint), 12, '0');
              rnd := replace(gen_random_uuid()::text, '-', '');
              h := ts || '7' || substr(rnd, 1, 3) || substr(rnd, 17, 1) || substr(rnd, 18, 15);
              RETURN (
                substr(h, 1, 8) || '-' ||
                substr(h, 9, 4) || '-' ||
                substr(h, 13, 4) || '-' ||
                substr(h, 17, 4) || '-' ||
                substr(h, 21, 12)
              )::uuid;
            END
            $$
            """
        )

    # Create vault pointer table before adding composite FK on memory_records.
    op.create_table(
        "umcs_sensitive_vault_records",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("vault_object_ref", sa.String(512), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("key_reference", sa.String(256), nullable=False),
        sa.Column("deletion_status", sa.String(20), nullable=False, server_default="ACTIVE"),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        _created(),
        sa.UniqueConstraint("id", "user_id", "tenant_id", name="uq_umcs_vault_id_user_tenant"),
        sa.UniqueConstraint(
            "vault_object_ref",
            name="uq_umcs_sensitive_vault_records_vault_object_ref",
        ),
        sa.CheckConstraint(
            "classification IN ('CONFIDENTIAL','SECRET')",
            name="ck_umcs_sensitive_vault_records_classification_valid",
        ),
        sa.CheckConstraint(
            "deletion_status IN ('ACTIVE','PENDING_DELETE','DELETED')",
            name="ck_umcs_sensitive_vault_records_deletion_status_valid",
        ),
    )
    op.create_index(
        "ix_umcs_sensitive_vault_records_user_id",
        "umcs_sensitive_vault_records",
        ["user_id"],
    )
    op.create_index(
        "ix_umcs_sensitive_vault_records_tenant_id",
        "umcs_sensitive_vault_records",
        ["tenant_id"],
    )

    # Reuse the pre-existing memory_records ownership anchor (0002 already enabled RLS).
    op.add_column("memory_records", sa.Column("tenant_id", sa.String(128), nullable=True))
    op.execute(
        "UPDATE memory_records SET tenant_id = CAST(user_id AS VARCHAR) WHERE tenant_id IS NULL"
    )
    with op.batch_alter_table("memory_records") as batch:
        batch.alter_column("tenant_id", existing_type=sa.String(128), nullable=False)
        batch.add_column(sa.Column("content_sha256", sa.String(64), nullable=True))
        batch.add_column(
            sa.Column("version_number", sa.Integer(), nullable=False, server_default="1")
        )
        batch.add_column(
            sa.Column("status", sa.String(16), nullable=False, server_default="ACTIVE")
        )
        batch.add_column(sa.Column("sensitivity", sa.String(16), nullable=True))
        batch.add_column(
            sa.Column("trust_status", sa.String(16), nullable=False, server_default="UNVERIFIED")
        )
        batch.add_column(sa.Column("provenance", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("taint", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("idempotency_key", sa.String(128), nullable=True))
        batch.add_column(sa.Column("vault_record_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("task_ref", sa.String(128), nullable=True))
        batch.add_column(sa.Column("run_ref", sa.String(128), nullable=True))
        batch.add_column(sa.Column("source_ref", sa.String(256), nullable=True))
        batch.add_column(
            sa.Column("metadata", sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )
        batch.add_column(sa.Column("retention_until", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch.add_column(sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_unique_constraint(
            "uq_memory_records_id_user_tenant", ["id", "user_id", "tenant_id"]
        )
        batch.create_foreign_key(
            "fk_memory_records_vault_owner",
            "umcs_sensitive_vault_records",
            ["vault_record_id", "user_id", "tenant_id"],
            ["id", "user_id", "tenant_id"],
            ondelete="RESTRICT",
        )
        batch.create_check_constraint(
            "ck_memory_records_status_valid",
            "status IN ('ACTIVE','ARCHIVED','DELETED','EXPIRED','CONFLICTED')",
        )
        batch.create_check_constraint("ck_memory_records_version_positive", "version_number > 0")
        batch.create_check_constraint(
            "ck_memory_records_sensitivity_valid",
            "sensitivity IS NULL OR sensitivity IN ('PUBLIC','INTERNAL','CONFIDENTIAL','SECRET')",
        )
        batch.create_check_constraint(
            "ck_memory_records_trust_status_valid",
            "trust_status IN ('UNVERIFIED','VERIFIED','QUARANTINED')",
        )

    op.create_index("ix_memory_records_tenant_id", "memory_records", ["tenant_id"])
    op.create_index("ix_memory_records_owner_status", "memory_records", ["user_id", "status"])
    op.create_index("ix_memory_records_owner_updated", "memory_records", ["user_id", "updated_at"])
    op.create_index("ix_memory_records_user_task_ref", "memory_records", ["user_id", "task_ref"])
    op.create_index("ix_memory_records_user_run_ref", "memory_records", ["user_id", "run_ref"])
    op.create_index(
        "uq_memory_records_user_idempotency",
        "memory_records",
        ["user_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL"),
        sqlite_where=sa.text("idempotency_key IS NOT NULL"),
    )
    if pg:
        op.execute("ALTER TABLE memory_records ALTER COLUMN id SET DEFAULT public.umcs_uuidv7()")
        write_marker = "COALESCE(current_setting('app.umcs_internal_write', true), '') = 'on'"
        op.execute(
            "CREATE POLICY memory_records_umcs_tenant_scope ON memory_records AS RESTRICTIVE FOR ALL TO authenticated "
            "USING (user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text) "
            "WITH CHECK (user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text)"
        )
        op.execute(
            f"CREATE POLICY memory_records_umcs_insert_internal ON memory_records AS RESTRICTIVE FOR INSERT TO authenticated WITH CHECK ({write_marker})"
        )
        op.execute(
            f"CREATE POLICY memory_records_umcs_update_internal ON memory_records AS RESTRICTIVE FOR UPDATE TO authenticated USING ({write_marker}) WITH CHECK ({write_marker})"
        )
        op.execute(
            f"CREATE POLICY memory_records_umcs_delete_internal ON memory_records AS RESTRICTIVE FOR DELETE TO authenticated USING ({write_marker})"
        )

    op.create_table(
        "umcs_memory_versions",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("change_reason", sa.String(300)),
        _created(),
        sa.ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_versions_memory_owner",
        ),
        sa.UniqueConstraint("memory_id", "version_number", name="uq_umcs_memory_version_number"),
        sa.CheckConstraint("version_number > 0", name="ck_umcs_memory_versions_version_positive"),
    )
    op.create_index("ix_umcs_memory_versions_user_id", "umcs_memory_versions", ["user_id"])
    op.create_index("ix_umcs_memory_versions_tenant_id", "umcs_memory_versions", ["tenant_id"])

    op.create_table(
        "umcs_memory_embeddings",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("embedding_model", sa.String(160), nullable=False),
        sa.Column("embedding_version", sa.String(80), nullable=False),
        sa.Column("dimensions", sa.Integer(), nullable=False),
        sa.Column("source_version_number", sa.Integer(), nullable=False),
        sa.Column("embedding", sa.Text(), nullable=False),
        _created(),
        sa.ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_embeddings_memory_owner",
        ),
        sa.UniqueConstraint(
            "memory_id",
            "embedding_model",
            "embedding_version",
            name="uq_umcs_embedding_model_version",
        ),
        sa.CheckConstraint("dimensions = 1536", name="ck_umcs_memory_embeddings_dimensions_valid"),
        sa.CheckConstraint(
            "source_version_number > 0",
            name="ck_umcs_memory_embeddings_source_version_positive",
        ),
    )
    if pg:
        op.execute(
            "ALTER TABLE umcs_memory_embeddings ALTER COLUMN embedding TYPE vector(1536) USING embedding::vector(1536)"
        )
        op.execute(
            "CREATE INDEX ix_umcs_embeddings_vector_hnsw ON umcs_memory_embeddings USING hnsw (embedding vector_cosine_ops)"
        )
    op.create_index("ix_umcs_memory_embeddings_user_id", "umcs_memory_embeddings", ["user_id"])
    op.create_index("ix_umcs_memory_embeddings_tenant_id", "umcs_memory_embeddings", ["tenant_id"])

    op.create_table(
        "umcs_conversation_context",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_ref", sa.String(256), nullable=False),
        sa.Column("context_type", sa.String(40), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("task_ref", sa.String(128)),
        sa.Column("run_ref", sa.String(128)),
        sa.Column("metadata", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        _created(),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="ck_umcs_conversation_context_expiry_after_create",
        ),
        sa.CheckConstraint(
            "context_type IN ('message','summary','turn_state','tool_observation','working_note')",
            name="ck_umcs_conversation_context_context_type_valid",
        ),
    )
    op.create_index(
        "ix_umcs_conversation_context_user_id", "umcs_conversation_context", ["user_id"]
    )
    op.create_index(
        "ix_umcs_conversation_context_tenant_id", "umcs_conversation_context", ["tenant_id"]
    )
    op.create_index(
        "ix_umcs_context_owner_conversation",
        "umcs_conversation_context",
        ["user_id", "conversation_ref", "created_at"],
    )
    op.create_index("ix_umcs_context_expiry", "umcs_conversation_context", ["expires_at"])
    op.create_index(
        "ix_umcs_context_user_task_ref", "umcs_conversation_context", ["user_id", "task_ref"]
    )
    op.create_index(
        "ix_umcs_context_user_run_ref", "umcs_conversation_context", ["user_id", "run_ref"]
    )

    op.create_table(
        "umcs_memory_conflicts",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("conflicting_content", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="OPEN"),
        sa.Column("resolution", sa.String(500)),
        _created(),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["memory_id", "user_id", "tenant_id"],
            ["memory_records.id", "memory_records.user_id", "memory_records.tenant_id"],
            ondelete="CASCADE",
            name="fk_umcs_conflicts_memory_owner",
        ),
        sa.CheckConstraint(
            "status IN ('OPEN','RESOLVED','DISMISSED')",
            name="ck_umcs_memory_conflicts_conflict_status_valid",
        ),
    )
    op.create_index("ix_umcs_memory_conflicts_user_id", "umcs_memory_conflicts", ["user_id"])
    op.create_index("ix_umcs_memory_conflicts_tenant_id", "umcs_memory_conflicts", ["tenant_id"])

    op.create_table(
        "umcs_memory_audit_refs",
        _uuid_id(),
        _owner(),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("memory_id", sa.Uuid()),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("audit_ref", sa.String(256)),
        _created(),
        sa.CheckConstraint(
            "action IN ('CREATE','UPDATE','ARCHIVE','DELETE','EXPIRE','RETRIEVE','CONFLICT')",
            name="ck_umcs_memory_audit_refs_action_valid",
        ),
    )
    op.create_index("ix_umcs_memory_audit_refs_user_id", "umcs_memory_audit_refs", ["user_id"])
    op.create_index("ix_umcs_memory_audit_refs_tenant_id", "umcs_memory_audit_refs", ["tenant_id"])

    for table in (
        "umcs_sensitive_vault_records",
        "umcs_memory_versions",
        "umcs_memory_embeddings",
        "umcs_conversation_context",
        "umcs_memory_conflicts",
        "umcs_memory_audit_refs",
    ):
        if pg:
            op.execute(f"ALTER TABLE {table} ALTER COLUMN id SET DEFAULT public.umcs_uuidv7()")
        _add_auth_fk(table)
        _secure(table, append_only=(table in {"umcs_memory_versions", "umcs_memory_audit_refs"}))

    if pg:
        # Version rows are immutable to normal callers. Owner-scoped erasure requires both
        # app.umcs_internal_write and app.umcs_lifecycle_delete transaction-local markers.
        write_marker = "COALESCE(current_setting('app.umcs_internal_write', true), '') = 'on'"
        op.execute("GRANT DELETE ON TABLE umcs_memory_versions TO authenticated")
        op.execute(
            "CREATE POLICY umcs_memory_versions_lifecycle_delete ON umcs_memory_versions FOR DELETE TO authenticated "
            "USING (user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text "
            "AND COALESCE(current_setting('app.umcs_lifecycle_delete', true), '') = 'on')"
        )
        op.execute(
            f"CREATE POLICY umcs_memory_versions_delete_internal ON umcs_memory_versions AS RESTRICTIVE FOR DELETE TO authenticated USING ({write_marker})"
        )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    # 1. Drop policies and column defaults on memory_records before dropping dependent columns/function.
    #    Migration 0002's ENABLE/FORCE RLS and *_own policies remain intact.
    if pg:
        op.execute("DROP POLICY IF EXISTS memory_records_umcs_delete_internal ON memory_records")
        op.execute("DROP POLICY IF EXISTS memory_records_umcs_update_internal ON memory_records")
        op.execute("DROP POLICY IF EXISTS memory_records_umcs_insert_internal ON memory_records")
        op.execute("DROP POLICY IF EXISTS memory_records_umcs_tenant_scope ON memory_records")
        op.execute("ALTER TABLE memory_records ALTER COLUMN id DROP DEFAULT")

    # 2. Drop child UMCS tables referencing memory_records first.
    for table in (
        "umcs_memory_audit_refs",
        "umcs_memory_conflicts",
        "umcs_conversation_context",
        "umcs_memory_embeddings",
        "umcs_memory_versions",
    ):
        op.drop_table(table)

    # 3. Drop memory_records indexes, constraints, FK to vault table, and added columns.
    op.drop_index("uq_memory_records_user_idempotency", table_name="memory_records")
    op.drop_index("ix_memory_records_user_run_ref", table_name="memory_records")
    op.drop_index("ix_memory_records_user_task_ref", table_name="memory_records")
    op.drop_index("ix_memory_records_owner_updated", table_name="memory_records")
    op.drop_index("ix_memory_records_owner_status", table_name="memory_records")
    op.drop_index("ix_memory_records_tenant_id", table_name="memory_records")
    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("fk_memory_records_vault_owner", type_="foreignkey")
        batch.drop_constraint("ck_memory_records_trust_status_valid", type_="check")
        batch.drop_constraint("ck_memory_records_sensitivity_valid", type_="check")
        batch.drop_constraint("ck_memory_records_version_positive", type_="check")
        batch.drop_constraint("ck_memory_records_status_valid", type_="check")
        batch.drop_constraint("uq_memory_records_id_user_tenant", type_="unique")
        for column in (
            "deleted_at",
            "updated_at",
            "retention_until",
            "metadata",
            "source_ref",
            "run_ref",
            "task_ref",
            "vault_record_id",
            "idempotency_key",
            "taint",
            "provenance",
            "trust_status",
            "sensitivity",
            "status",
            "version_number",
            "content_sha256",
            "tenant_id",
        ):
            batch.drop_column(column)

    # 4. Drop vault pointer table now that memory_records no longer references it.
    op.drop_table("umcs_sensitive_vault_records")

    # 5. Finally drop the UUIDv7 helper function once no column defaults depend on it.
    if pg:
        op.execute("DROP FUNCTION IF EXISTS public.umcs_uuidv7()")
