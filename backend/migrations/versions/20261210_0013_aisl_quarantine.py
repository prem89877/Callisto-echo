"""Prompt 7 Component 8 tenant-owned quarantine metadata.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "aisl_quarantine_objects",
        sa.Column("quarantine_id", sa.String(36), primary_key=True),
        sa.Column("owner_user_id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("object_key", sa.String(512), nullable=False, unique=True),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("original_filename", sa.String(255), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("detected_media_type", sa.String(160)),
        sa.Column("scan_results", sa.JSON(), nullable=False),
        sa.Column("security_evidence", sa.JSON(), nullable=False),
        sa.Column("quarantine_reason", sa.String(500), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="QUARANTINED"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("released_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("size_bytes > 0", name="quarantine_size_positive"),
        sa.CheckConstraint(
            "status IN ('QUARANTINED','RELEASED','EXPIRED')", name="quarantine_status_valid"
        ),
        sa.CheckConstraint("length(content_sha256) = 64", name="quarantine_hash_length"),
    )
    op.create_index(
        "ix_aisl_quarantine_objects_owner_user_id", "aisl_quarantine_objects", ["owner_user_id"]
    )
    op.create_index(
        "ix_aisl_quarantine_objects_tenant_id", "aisl_quarantine_objects", ["tenant_id"]
    )
    op.create_index(
        "ix_aisl_quarantine_objects_content_sha256", "aisl_quarantine_objects", ["content_sha256"]
    )
    if op.get_context().dialect.name != "postgresql":
        return  # RLS/role grants are PostgreSQL/Supabase-only (SQLite is used for tests)
    # All access is through the authenticated backend repository. No direct Data API access.
    op.execute("ALTER TABLE aisl_quarantine_objects ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE aisl_quarantine_objects FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON TABLE aisl_quarantine_objects FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        "REVOKE ALL ON TABLE aisl_quarantine_objects FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE aisl_quarantine_objects TO service_role; "
        "END IF; END $$;"
    )


def downgrade() -> None:
    op.drop_index("ix_aisl_quarantine_objects_content_sha256", table_name="aisl_quarantine_objects")
    op.drop_index("ix_aisl_quarantine_objects_tenant_id", table_name="aisl_quarantine_objects")
    op.drop_index("ix_aisl_quarantine_objects_owner_user_id", table_name="aisl_quarantine_objects")
    op.drop_table("aisl_quarantine_objects")
