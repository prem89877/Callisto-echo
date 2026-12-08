"""Require a trusted transaction-local marker for all AASF evidence writes.

Revision ID: 0009
Revises: 0008

A user JWT may read only its own AASF records. INSERT/UPDATE operations on grants,
approvals, standing approvals and action intents must pass through the backend, which
sets app.aasf_internal_write transaction-locally after binding the verified user.
"""
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

WRITE_TABLES = (
    "aasf_authorization_grants",
    "aasf_action_intents",
    "aasf_approval_records",
    "aasf_standing_approvals",
    "action_intent_ledger",
)


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    marker = "COALESCE(current_setting('app.aasf_internal_write', true), '') = 'on'"
    owner = "user_id = (SELECT auth.uid())"
    for table in WRITE_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_insert_own ON {table}")
        op.execute(f"DROP POLICY IF EXISTS {table}_update_own ON {table}")
        op.execute(
            f"CREATE POLICY {table}_insert_internal ON {table} FOR INSERT TO authenticated "
            f"WITH CHECK ({owner} AND {marker})"
        )
        op.execute(
            f"CREATE POLICY {table}_update_internal ON {table} FOR UPDATE TO authenticated "
            f"USING ({owner} AND {marker}) WITH CHECK ({owner} AND {marker})"
        )
    # Grants are immutable after issuance; no authenticated direct UPDATE is required.
    op.execute("REVOKE UPDATE ON aasf_authorization_grants FROM authenticated")
    op.execute("GRANT SELECT, INSERT ON aasf_authorization_grants TO authenticated")
    # Legacy approval table is not consumed by the current gateway, but prevent clients
    # from inserting forged approval evidence there either.
    op.execute("DROP POLICY IF EXISTS aasf_human_approvals_insert_own ON aasf_human_approvals")
    op.execute(
        "CREATE POLICY aasf_human_approvals_insert_internal ON aasf_human_approvals "
        "FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()) AND "
        + marker + ")"
    )


def downgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    for table in WRITE_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_insert_internal ON {table}")
        op.execute(f"DROP POLICY IF EXISTS {table}_update_internal ON {table}")
        op.execute(
            f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated "
            "WITH CHECK (user_id = (SELECT auth.uid()))"
        )
        op.execute(
            f"CREATE POLICY {table}_update_own ON {table} FOR UPDATE TO authenticated "
            "USING (user_id = (SELECT auth.uid())) "
            "WITH CHECK (user_id = (SELECT auth.uid()))"
        )
    op.execute("GRANT UPDATE ON aasf_authorization_grants TO authenticated")
    op.execute("DROP POLICY IF EXISTS aasf_human_approvals_insert_internal ON aasf_human_approvals")
    op.execute(
        "CREATE POLICY aasf_human_approvals_insert_own ON aasf_human_approvals "
        "FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()))"
    )
