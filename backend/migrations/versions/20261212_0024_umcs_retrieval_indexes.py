"""0024 — UMCS Prompt 7 retrieval indexes.

Adds composite indexes for filtered retrieval.

Exact-match lookups reuse ``ix_memory_records_content_hash_owner`` (user_id, content_sha256)
from 0019: a btree on the raw ``content`` column is deliberately NOT created because content may
be up to 20,000 characters and would exceed PostgreSQL's btree index-row size limit.
Does NOT modify the existing HNSW index (0018/0022).
"""

from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_memory_records_owner_status_kind",
        "memory_records",
        ["user_id", "tenant_id", "status", "kind"],
    )
    op.create_index(
        "ix_memory_records_owner_category",
        "memory_records",
        ["user_id", "tenant_id", "category"],
    )
    op.create_index(
        "ix_memory_records_owner_origin",
        "memory_records",
        ["user_id", "tenant_id", "origin_type"],
    )


def downgrade() -> None:
    op.drop_index("ix_memory_records_owner_origin", table_name="memory_records")
    op.drop_index("ix_memory_records_owner_category", table_name="memory_records")
    op.drop_index("ix_memory_records_owner_status_kind", table_name="memory_records")
