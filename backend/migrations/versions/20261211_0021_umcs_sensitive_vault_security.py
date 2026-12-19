"""UMCS Prompt 4: Sensitive Vault access audit, consent reference, classification tenant scope.

Revision ID: 0021
Revises: 0020

* umcs_sensitive_vault_audit: append-only Vault access trail (opaque references only).
* umcs_sensitive_vault_records.consent_reference: opaque pointer to the user's explicit consent.
* data_classification_records.tenant_id: UMCS tenant scope + restrictive RLS policy.

The canonical four-level classification already exists (0018 CHECK constraints); no legacy
"SENSITIVE" mapping is invented here. Nothing in this revision touches memory content.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "umcs_sensitive_vault_audit"
_OWNER_SCOPE = "user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text"
_WRITE_MARKER = "COALESCE(current_setting('app.umcs_internal_write', true), '') = 'on'"


def _secure_audit_table() -> None:
    """RLS + FORCE RLS; authenticated users may only SELECT and INSERT (append-only)."""
    op.execute(f"ALTER TABLE {_TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {_TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {_TABLE} FROM PUBLIC")
    op.execute(
        f"""
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
            REVOKE ALL ON TABLE {_TABLE} FROM anon;
          END IF;
        END $$;
        """
    )
    op.execute(f"REVOKE ALL ON TABLE {_TABLE} FROM authenticated")
    op.execute(f"GRANT SELECT, INSERT ON TABLE {_TABLE} TO authenticated")
    op.execute(
        f"CREATE POLICY {_TABLE}_owner_select ON {_TABLE} FOR SELECT TO authenticated "
        f"USING ({_OWNER_SCOPE})"
    )
    op.execute(
        f"CREATE POLICY {_TABLE}_owner_insert ON {_TABLE} FOR INSERT TO authenticated "
        f"WITH CHECK ({_OWNER_SCOPE})"
    )
    op.execute(
        f"CREATE POLICY {_TABLE}_insert_internal ON {_TABLE} AS RESTRICTIVE FOR INSERT "
        f"TO authenticated WITH CHECK ({_WRITE_MARKER})"
    )


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"

    op.add_column(
        "umcs_sensitive_vault_records",
        sa.Column("consent_reference", sa.String(128), nullable=True),
    )

    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("vault_record_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("actor_ref", sa.String(128), nullable=False),
        sa.Column("authorization_ref", sa.String(128), nullable=True),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "outcome IN ('SUCCESS','DENIED','ERROR')",
            name="ck_umcs_sensitive_vault_audit_outcome_valid",
        ),
        sa.CheckConstraint(
            "action IN ('STORE','RETRIEVE','DELETE')",
            name="ck_umcs_sensitive_vault_audit_action_valid",
        ),
    )
    op.create_index(f"ix_{_TABLE}_user_id", _TABLE, ["user_id"])
    op.create_index(f"ix_{_TABLE}_tenant_id", _TABLE, ["tenant_id"])
    op.create_index(f"ix_{_TABLE}_vault_record_id", _TABLE, ["vault_record_id"])

    op.add_column(
        "data_classification_records", sa.Column("tenant_id", sa.String(128), nullable=True)
    )
    op.execute(
        "UPDATE data_classification_records SET tenant_id = CAST(user_id AS VARCHAR) "
        "WHERE tenant_id IS NULL"
    )
    with op.batch_alter_table("data_classification_records") as batch:
        batch.alter_column("tenant_id", existing_type=sa.String(128), nullable=False)
    op.create_index(
        "ix_data_classification_records_tenant_id", "data_classification_records", ["tenant_id"]
    )

    if pg:
        op.execute(f"ALTER TABLE {_TABLE} ALTER COLUMN id SET DEFAULT public.umcs_uuidv7()")
        op.create_foreign_key(
            f"fk_{_TABLE}_user_auth",
            _TABLE,
            "users",
            ["user_id"],
            ["id"],
            source_schema="public",
            referent_schema="auth",
            ondelete="CASCADE",
        )
        _secure_audit_table()
        op.execute(
            "CREATE POLICY data_classification_records_umcs_tenant_scope ON "
            "data_classification_records AS RESTRICTIVE FOR ALL TO authenticated "
            "USING (user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text) "
            "WITH CHECK (user_id = (SELECT auth.uid()) AND tenant_id = (SELECT auth.uid())::text)"
        )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    if pg:
        op.execute(
            "DROP POLICY IF EXISTS data_classification_records_umcs_tenant_scope "
            "ON data_classification_records"
        )
    op.drop_index(
        "ix_data_classification_records_tenant_id", table_name="data_classification_records"
    )
    with op.batch_alter_table("data_classification_records") as batch:
        batch.drop_column("tenant_id")
    op.drop_table(_TABLE)  # drops its indexes/policies; audit history is intentionally discarded
    with op.batch_alter_table("umcs_sensitive_vault_records") as batch:
        batch.drop_column("consent_reference")
