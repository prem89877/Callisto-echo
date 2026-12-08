"""User data isolation: user-owned tables, ownership constraints and PostgreSQL RLS.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-07

Tables are created on every dialect (SQLite is used by the isolated test suite). The
foreign keys to ``auth.users`` and all Row Level Security statements run on PostgreSQL only
and REQUIRE Supabase (``auth.uid()`` and the ``authenticated`` role must exist); the
migration stops with a clear error otherwise. Existing data is untouched: this revision
only adds new tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# table -> privileges granted to the ``authenticated`` role (RLS then limits them to own rows)
PRIVILEGES: dict[str, tuple[str, ...]] = {
    "profiles": ("SELECT", "INSERT", "UPDATE"),
    "user_preferences": ("SELECT", "INSERT", "UPDATE"),
    "chat_conversations": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "chat_messages": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "tasks": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "task_checkpoints": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "browser_profiles": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "connected_accounts": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "memory_records": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    # Financial history is retained: users cannot delete it through the API role.
    "payment_records": ("SELECT", "INSERT", "UPDATE"),
    "booking_orders": ("SELECT", "INSERT", "UPDATE"),
    "sensitive_documents": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    # Append-only: no UPDATE or DELETE for anyone using the API role.
    "audit_logs": ("SELECT", "INSERT"),
}
# creation order (parents first)
TABLE_ORDER = tuple(PRIVILEGES)


def _created() -> sa.Column[sa.DateTime]:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
    )


def _pk() -> sa.Column[sa.Uuid]:
    return sa.Column("id", sa.Uuid(), nullable=False)


def _owner() -> sa.Column[sa.Uuid]:
    return sa.Column("user_id", sa.Uuid(), nullable=False)


def _ix(table: str, column: str = "user_id") -> None:
    op.create_index(f"ix_{table}_{column}", table, [column])


def upgrade() -> None:
    dialect = op.get_context().dialect.name  # also works in offline (--sql) mode
    if dialect == "postgresql":
        _require_supabase()

    op.create_table(
        "profiles",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("display_name", sa.String(200)),
        _created(),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("user_id", name="pk_profiles"),
    )
    op.create_table(
        "user_preferences",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("preferences", sa.JSON(), nullable=False),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("user_id", name="pk_user_preferences"),
    )
    op.create_table(
        "chat_conversations",
        _pk(),
        _owner(),
        sa.Column("title", sa.String(300)),
        _created(),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_chat_conversations"),
        sa.UniqueConstraint("id", "user_id", name="uq_chat_conversations_id_user"),
    )
    _ix("chat_conversations")
    op.create_table(
        "chat_messages",
        _pk(),
        _owner(),
        sa.Column("conversation_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(20), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_chat_messages"),
        sa.ForeignKeyConstraint(
            ["conversation_id", "user_id"],
            ["chat_conversations.id", "chat_conversations.user_id"],
            ondelete="CASCADE",
            name="fk_chat_messages_conversation_owner",
        ),
        sa.CheckConstraint(
            "role IN ('user', 'assistant', 'system')", name="ck_chat_messages_role_valid"
        ),
    )
    _ix("chat_messages")
    _ix("chat_messages", "conversation_id")
    op.create_table(
        "tasks",
        _pk(),
        _owner(),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        _created(),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tasks"),
        sa.UniqueConstraint("id", "user_id", name="uq_tasks_id_user"),
    )
    _ix("tasks")
    op.create_table(
        "task_checkpoints",
        _pk(),
        _owner(),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_task_checkpoints"),
        sa.ForeignKeyConstraint(
            ["task_id", "user_id"],
            ["tasks.id", "tasks.user_id"],
            ondelete="CASCADE",
            name="fk_task_checkpoints_task_owner",
        ),
        sa.UniqueConstraint("task_id", "sequence", name="uq_task_checkpoints_task_sequence"),
    )
    _ix("task_checkpoints")
    _ix("task_checkpoints", "task_id")
    op.create_table(
        "browser_profiles",
        _pk(),
        _owner(),
        sa.Column("device_id", sa.String(128), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("site_domain", sa.String(255), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("reauth_reason", sa.String(40)),
        _created(),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("disconnected_at", sa.DateTime(timezone=True)),
        sa.Column("cleared_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id", name="pk_browser_profiles"),
        sa.UniqueConstraint(
            "user_id", "device_id", "site_domain", name="uq_browser_profiles_scope"
        ),
        sa.CheckConstraint(
            "status IN ('active', 'needs_reauth', 'disconnected', 'cleared')",
            name="ck_browser_profiles_status_valid",
        ),
    )
    _ix("browser_profiles")
    op.create_table(
        "connected_accounts",
        _pk(),
        _owner(),
        sa.Column("provider", sa.String(100), nullable=False),
        sa.Column("account_label", sa.String(200)),
        sa.Column("status", sa.String(20), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_connected_accounts"),
    )
    _ix("connected_accounts")
    op.create_table(
        "memory_records",
        _pk(),
        _owner(),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_memory_records"),
    )
    _ix("memory_records")
    op.create_table(
        "payment_records",
        _pk(),
        _owner(),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("description", sa.String(300)),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_payment_records"),
        sa.CheckConstraint("amount_minor >= 0", name="ck_payment_records_amount_non_negative"),
    )
    _ix("payment_records")
    op.create_table(
        "booking_orders",
        _pk(),
        _owner(),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("total_minor", sa.BigInteger()),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_booking_orders"),
    )
    _ix("booking_orders")
    op.create_table(
        "sensitive_documents",
        _pk(),
        _owner(),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("storage_ref", sa.String(500), nullable=False),
        sa.Column("classification", sa.String(30), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_sensitive_documents"),
    )
    _ix("sensitive_documents")
    op.create_table(
        "audit_logs",
        _pk(),
        _owner(),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(60), nullable=False),
        sa.Column("resource_id", sa.String(64)),
        sa.Column("outcome", sa.String(20), nullable=False),
        sa.Column("request_id", sa.String(64)),
        sa.Column("details", sa.JSON(), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
        sa.CheckConstraint(
            "outcome IN ('success', 'denied', 'error')", name="ck_audit_logs_outcome_valid"
        ),
    )
    _ix("audit_logs")

    if dialect == "postgresql":
        _apply_postgres_security()


def downgrade() -> None:
    for table in reversed(TABLE_ORDER):
        op.drop_table(table)  # policies, grants and indexes go with the table


# --- PostgreSQL / Supabase only ----------------------------------------------------------


def _require_supabase() -> None:
    op.execute(
        """
        DO $$
        BEGIN
          IF to_regprocedure('auth.uid()') IS NULL THEN
            RAISE EXCEPTION 'auth.uid() not found: migration 0002 requires Supabase.';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
            RAISE EXCEPTION 'Role "authenticated" not found: migration 0002 requires Supabase.';
          END IF;
          IF to_regclass('auth.users') IS NULL THEN
            RAISE EXCEPTION 'auth.users not found: migration 0002 requires Supabase.';
          END IF;
        END $$;
        """
    )


def _apply_postgres_security() -> None:
    for table in TABLE_ORDER:
        # Every row belongs to a real Supabase user and disappears when the user is deleted.
        op.execute(
            f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_user_id_users "
            "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE"
        )
        # RLS on, and also for the table owner.
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        # Supabase default privileges hand out ALL; replace them with least privilege.
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON {table} FROM authenticated")
        op.execute(
            f"""
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
                REVOKE ALL ON {table} FROM anon;
              END IF;
            END $$;
            """
        )
        privileges = PRIVILEGES[table]
        op.execute(f"GRANT {', '.join(privileges)} ON {table} TO authenticated")

        owner = "(SELECT auth.uid())"
        if "SELECT" in privileges:
            op.execute(
                f"CREATE POLICY {table}_select_own ON {table} FOR SELECT TO authenticated "
                f"USING (user_id = {owner})"
            )
        if "INSERT" in privileges:
            op.execute(
                f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated "
                f"WITH CHECK (user_id = {owner})"
            )
        if "UPDATE" in privileges:
            op.execute(
                f"CREATE POLICY {table}_update_own ON {table} FOR UPDATE TO authenticated "
                f"USING (user_id = {owner}) WITH CHECK (user_id = {owner})"
            )
        if "DELETE" in privileges:
            op.execute(
                f"CREATE POLICY {table}_delete_own ON {table} FOR DELETE TO authenticated "
                f"USING (user_id = {owner})"
            )
