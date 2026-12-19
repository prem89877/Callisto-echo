"""UMCS embedding metadata, active embedding space, CIMS migration tracking and pgvector lifecycle.

Revision ID: 0022
Revises: 0021

Legacy backfill & safety policy:
1. Deletes orphan ``umcs_memory_embeddings`` rows that lack a matching
   ``(memory_id, source_version_number)`` in ``umcs_memory_versions``, as well as any embeddings
   belonging to ``DELETED`` or ``EXPIRED`` memories, before adding ``NOT NULL`` / FK constraints.
2. Marks pre-existing embeddings as ``STALE`` when the parent memory is ``DELETED``/``EXPIRED`` (rows
   are deleted earlier) or its ``version_number`` differs from ``source_version_number``, derives
   ``memory_records.embedding_status`` only afterwards (READY iff the pointed-at embedding is READY
   for the current version; dangling pointers are cleared), and coalesces ``content_sha256``
   (using built-in PostgreSQL ``sha256`` on ``umcs_memory_versions.content`` without ``pgcrypto``).
3. Initializes ``umcs_active_embedding_spaces`` for owners with existing ``READY`` embeddings.
4. The 0018 HNSW index ``ix_umcs_embeddings_vector_hnsw`` is reused; no duplicate index is added.
5. Storage dimension is fixed at 1536 (``vector(1536)`` + HNSW cosine index). Different dimensions
   require a separately reviewed schema and index migration.

Lossy downgrade notice:
Downgrading from 0022 to 0021 collapses multiple ``source_version_number`` rows sharing the same
``(memory_id, embedding_model, embedding_version)`` down to the latest row so
``uq_umcs_embedding_model_version`` can be recreated cleanly.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _secure(table: str) -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"ALTER TABLE {table} ALTER COLUMN id SET DEFAULT public.umcs_uuidv7()")
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {table} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
        f"REVOKE ALL ON TABLE {table} FROM anon; "
        "END IF; END $$"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO authenticated")
    scope = "user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text"
    marker = "nullif(current_setting('app.umcs_internal_write', true), '') = 'on'"
    op.execute(
        f"CREATE POLICY {table}_owner_all ON {table} FOR ALL TO authenticated "
        f"USING ({scope}) WITH CHECK ({scope})"
    )
    op.execute(
        f"CREATE POLICY {table}_umcs_write_insert ON {table} AS RESTRICTIVE "
        f"FOR INSERT TO authenticated WITH CHECK ({marker})"
    )
    op.execute(
        f"CREATE POLICY {table}_umcs_write_update ON {table} AS RESTRICTIVE "
        f"FOR UPDATE TO authenticated USING ({marker}) WITH CHECK ({marker})"
    )
    op.execute(
        f"CREATE POLICY {table}_umcs_write_delete ON {table} AS RESTRICTIVE "
        f"FOR DELETE TO authenticated USING ({marker})"
    )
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

    op.add_column(
        "memory_records",
        sa.Column("embedding_status", sa.String(16), nullable=False, server_default="PENDING"),
    )
    with op.batch_alter_table("memory_records") as batch:
        batch.create_check_constraint(
            "ck_memory_records_embedding_status_valid",
            "embedding_status IN ('PENDING','READY','FAILED')",
        )
    op.create_table(
        "umcs_embedding_migrations",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("target_model", sa.String(160), nullable=False),
        sa.Column("target_version", sa.String(80), nullable=False),
        sa.Column("target_dimensions", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="PLANNED"),
        sa.Column("total_items", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("processed_items", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_items", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error_code", sa.String(80)),
        sa.Column("previous_active_model", sa.String(160)),
        sa.Column("previous_active_version", sa.String(80)),
        sa.Column("previous_active_dimensions", sa.Integer()),
        sa.Column("previous_active_migration_id", sa.Uuid()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("activated_at", sa.DateTime(timezone=True)),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("id", "user_id", "tenant_id", name="uq_umcs_embedding_migration_owner"),
        sa.CheckConstraint(
            "status IN ('PLANNED','RUNNING','PARTIAL','COMPLETED','ACTIVATED','FAILED','ROLLED_BACK')",
            name="ck_umcs_embedding_migrations_status_valid",
        ),
        sa.CheckConstraint(
            "target_dimensions > 0",
            name="ck_umcs_embedding_migrations_dimensions_positive",
        ),
    )
    op.create_index(
        "ix_umcs_embedding_migrations_user_id", "umcs_embedding_migrations", ["user_id"]
    )
    op.create_index(
        "ix_umcs_embedding_migrations_tenant_id", "umcs_embedding_migrations", ["tenant_id"]
    )
    op.create_index(
        "ix_umcs_embedding_migrations_owner_status",
        "umcs_embedding_migrations",
        ["user_id", "tenant_id", "status"],
    )
    _secure("umcs_embedding_migrations")

    op.create_table(
        "umcs_embedding_migration_items",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("migration_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("memory_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="PENDING"),
        sa.Column("embedding_id", sa.Uuid()),
        sa.Column("previous_embedding_id", sa.Uuid()),
        sa.Column("previous_embedding_model", sa.String(160)),
        sa.Column("previous_embedding_version", sa.String(80)),
        sa.Column("previous_embedding_dimension", sa.Integer()),
        sa.Column("previous_embedded_at", sa.DateTime(timezone=True)),
        sa.Column("previous_embedding_status", sa.String(16)),
        sa.Column("error_code", sa.String(80)),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["migration_id", "user_id", "tenant_id"],
            [
                "umcs_embedding_migrations.id",
                "umcs_embedding_migrations.user_id",
                "umcs_embedding_migrations.tenant_id",
            ],
            ondelete="CASCADE",
            name="fk_umcs_embedding_migration_item_owner",
        ),
        sa.UniqueConstraint(
            "migration_id",
            "memory_id",
            "memory_version",
            name="uq_umcs_embedding_migration_item_memory_version",
        ),
        sa.CheckConstraint(
            "status IN ('PENDING','PROCESSING','READY','FAILED','SUPERSEDED','ROLLED_BACK')",
            name="ck_umcs_embedding_migration_items_status_valid",
        ),
    )
    op.create_index(
        "ix_umcs_embedding_migration_items_user_id", "umcs_embedding_migration_items", ["user_id"]
    )
    op.create_index(
        "ix_umcs_embedding_migration_items_tenant_id",
        "umcs_embedding_migration_items",
        ["tenant_id"],
    )
    _secure("umcs_embedding_migration_items")

    op.create_table(
        "umcs_active_embedding_spaces",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("active_model", sa.String(160), nullable=False),
        sa.Column("active_version", sa.String(80), nullable=False),
        sa.Column("active_dimensions", sa.Integer(), nullable=False, server_default="1536"),
        sa.Column("migration_id", sa.Uuid()),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("user_id", "tenant_id", name="uq_umcs_active_embedding_space_owner"),
        sa.ForeignKeyConstraint(
            ["migration_id"],
            ["umcs_embedding_migrations.id"],
            ondelete="SET NULL",
            name="fk_umcs_active_embedding_space_migration",
        ),
        sa.CheckConstraint(
            "active_dimensions = 1536",
            name="ck_umcs_active_embedding_spaces_dimensions_valid",
        ),
        sa.CheckConstraint(
            "length(trim(active_model)) > 0 AND length(trim(active_version)) > 0",
            name="ck_umcs_active_embedding_spaces_model_version_nonempty",
        ),
    )
    op.create_index(
        "ix_umcs_active_embedding_spaces_user_id", "umcs_active_embedding_spaces", ["user_id"]
    )
    op.create_index(
        "ix_umcs_active_embedding_spaces_tenant_id", "umcs_active_embedding_spaces", ["tenant_id"]
    )
    _secure("umcs_active_embedding_spaces")

    op.execute(
        "DELETE FROM umcs_memory_embeddings "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM umcs_memory_versions v "
        "WHERE v.memory_id = umcs_memory_embeddings.memory_id "
        "AND v.version_number = umcs_memory_embeddings.source_version_number)"
    )
    op.execute(
        "DELETE FROM umcs_memory_embeddings "
        "WHERE EXISTS ("
        "SELECT 1 FROM memory_records m "
        "WHERE m.memory_id = umcs_memory_embeddings.memory_id "
        "AND m.status IN ('DELETED','EXPIRED'))"
    )

    with op.batch_alter_table("umcs_memory_embeddings") as batch:
        batch.add_column(sa.Column("embedding_dimension", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("status", sa.String(16), nullable=False, server_default="READY"))
        batch.add_column(sa.Column("content_sha256", sa.String(64), nullable=True))
        batch.add_column(sa.Column("migration_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("embedded_at", sa.DateTime(timezone=True), nullable=True))

    if pg:
        hash_expr = (
            "COALESCE("
            "(SELECT m.content_sha256 FROM memory_records m "
            "WHERE m.memory_id = umcs_memory_embeddings.memory_id "
            "AND m.user_id = umcs_memory_embeddings.user_id "
            "AND m.tenant_id = umcs_memory_embeddings.tenant_id "
            "AND m.version_number = umcs_memory_embeddings.source_version_number), "
            "(SELECT encode(sha256(convert_to(v.content, 'UTF8')), 'hex') FROM umcs_memory_versions v "
            "WHERE v.memory_id = umcs_memory_embeddings.memory_id "
            "AND v.version_number = umcs_memory_embeddings.source_version_number), "
            "'')"
        )
    else:
        hash_expr = (
            "COALESCE("
            "(SELECT m.content_sha256 FROM memory_records m "
            "WHERE m.memory_id = umcs_memory_embeddings.memory_id "
            "AND m.user_id = umcs_memory_embeddings.user_id "
            "AND m.tenant_id = umcs_memory_embeddings.tenant_id), "
            "'')"
        )

    op.execute(
        f"UPDATE umcs_memory_embeddings SET "
        f"embedding_dimension = dimensions, "
        f"embedded_at = created_at, "
        f"content_sha256 = {hash_expr}, "
        f"status = CASE WHEN EXISTS ("
        f"SELECT 1 FROM memory_records m "
        f"WHERE m.memory_id = umcs_memory_embeddings.memory_id "
        f"AND m.user_id = umcs_memory_embeddings.user_id "
        f"AND m.tenant_id = umcs_memory_embeddings.tenant_id "
        f"AND m.status IN ('ACTIVE','OUTDATED','ARCHIVED','CONFLICTED') "
        f"AND m.version_number = umcs_memory_embeddings.source_version_number "
        f"AND m.content_sha256 IS NOT NULL) THEN 'READY' ELSE 'STALE' END"
    )

    # memory_records.embedding_status is derived only AFTER legacy embeddings were cleaned/classified:
    # READY iff the pointed-at embedding is READY for the memory's current version. Dangling
    # pointers (embedding deleted or STALE) are cleared so no memory claims a vector it lacks.
    op.execute(
        "UPDATE memory_records SET embedding_status = 'READY' "
        "WHERE status IN ('ACTIVE','OUTDATED','ARCHIVED','CONFLICTED') "
        "AND embedding_ref IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM umcs_memory_embeddings e "
        "WHERE e.id = memory_records.embedding_ref "
        "AND e.memory_id = memory_records.memory_id "
        "AND e.user_id = memory_records.user_id "
        "AND e.tenant_id = memory_records.tenant_id "
        "AND e.source_version_number = memory_records.version_number "
        "AND e.status = 'READY')"
    )
    op.execute(
        "UPDATE memory_records SET embedding_ref = NULL, embedding_model = NULL, "
        "embedding_version = NULL, embedding_dimension = NULL, embedded_at = NULL "
        "WHERE embedding_status <> 'READY' AND embedding_ref IS NOT NULL"
    )

    with op.batch_alter_table("umcs_memory_embeddings") as batch:
        batch.alter_column("embedding_dimension", existing_type=sa.Integer(), nullable=False)
        batch.alter_column("content_sha256", existing_type=sa.String(64), nullable=False)
        batch.alter_column("embedded_at", existing_type=sa.DateTime(timezone=True), nullable=False)
        batch.drop_constraint("uq_umcs_embedding_model_version", type_="unique")
        batch.create_unique_constraint(
            "uq_umcs_embedding_memory_model_version",
            ["memory_id", "source_version_number", "embedding_model", "embedding_version"],
        )
        batch.create_check_constraint(
            "ck_umcs_memory_embeddings_embedding_dimension_matches",
            "embedding_dimension = dimensions",
        )
        batch.create_check_constraint(
            "ck_umcs_memory_embeddings_status_valid",
            "status IN ('READY','STALE','FAILED')",
        )
        batch.create_foreign_key(
            "fk_umcs_embedding_migration_id",
            "umcs_embedding_migrations",
            ["migration_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_foreign_key(
            "fk_umcs_embedding_memory_version",
            "umcs_memory_versions",
            ["memory_id", "source_version_number"],
            ["memory_id", "version_number"],
            ondelete="CASCADE",
        )

    op.create_index(
        "ix_umcs_embeddings_model_version_dimension",
        "umcs_memory_embeddings",
        ["embedding_model", "embedding_version", "embedding_dimension", "status"],
    )
    if pg:
        # The HNSW cosine index ix_umcs_embeddings_vector_hnsw already exists since 0018; it is kept
        # as-is (no duplicate index is created here and none is dropped on downgrade).
        op.execute(
            "INSERT INTO umcs_active_embedding_spaces "
            "(id, user_id, tenant_id, active_model, active_version, active_dimensions, updated_at) "
            "SELECT DISTINCT ON (e.user_id, e.tenant_id) "
            "public.umcs_uuidv7(), e.user_id, e.tenant_id, e.embedding_model, "
            "e.embedding_version, e.embedding_dimension, now() "
            "FROM umcs_memory_embeddings e "
            "WHERE e.status = 'READY' "
            "ORDER BY e.user_id, e.tenant_id, e.embedded_at DESC, e.id DESC "
            "ON CONFLICT (user_id, tenant_id) DO NOTHING"
        )


def downgrade() -> None:
    op.drop_index("ix_umcs_embeddings_model_version_dimension", table_name="umcs_memory_embeddings")

    op.execute(
        "DELETE FROM umcs_memory_embeddings "
        "WHERE id <> ("
        "SELECT e2.id FROM umcs_memory_embeddings e2 "
        "WHERE e2.memory_id = umcs_memory_embeddings.memory_id "
        "AND e2.embedding_model = umcs_memory_embeddings.embedding_model "
        "AND e2.embedding_version = umcs_memory_embeddings.embedding_version "
        "ORDER BY e2.source_version_number DESC, e2.embedded_at DESC, e2.id DESC "
        "LIMIT 1)"
    )

    with op.batch_alter_table("umcs_memory_embeddings") as batch:
        batch.drop_constraint("fk_umcs_embedding_memory_version", type_="foreignkey")
        batch.drop_constraint("fk_umcs_embedding_migration_id", type_="foreignkey")
        batch.drop_constraint(
            "ck_umcs_memory_embeddings_embedding_dimension_matches", type_="check"
        )
        batch.drop_constraint("ck_umcs_memory_embeddings_status_valid", type_="check")
        batch.drop_constraint("uq_umcs_embedding_memory_model_version", type_="unique")
        batch.create_unique_constraint(
            "uq_umcs_embedding_model_version",
            ["memory_id", "embedding_model", "embedding_version"],
        )
        batch.drop_column("embedded_at")
        batch.drop_column("migration_id")
        batch.drop_column("content_sha256")
        batch.drop_column("status")
        batch.drop_column("embedding_dimension")

    op.drop_index(
        "ix_umcs_active_embedding_spaces_tenant_id", table_name="umcs_active_embedding_spaces"
    )
    op.drop_index(
        "ix_umcs_active_embedding_spaces_user_id", table_name="umcs_active_embedding_spaces"
    )
    op.drop_table("umcs_active_embedding_spaces")

    op.drop_index(
        "ix_umcs_embedding_migration_items_tenant_id", table_name="umcs_embedding_migration_items"
    )
    op.drop_index(
        "ix_umcs_embedding_migration_items_user_id", table_name="umcs_embedding_migration_items"
    )
    op.drop_table("umcs_embedding_migration_items")

    op.drop_index(
        "ix_umcs_embedding_migrations_owner_status", table_name="umcs_embedding_migrations"
    )
    op.drop_index("ix_umcs_embedding_migrations_tenant_id", table_name="umcs_embedding_migrations")
    op.drop_index("ix_umcs_embedding_migrations_user_id", table_name="umcs_embedding_migrations")
    op.drop_table("umcs_embedding_migrations")

    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("ck_memory_records_embedding_status_valid", type_="check")
        batch.drop_column("embedding_status")
