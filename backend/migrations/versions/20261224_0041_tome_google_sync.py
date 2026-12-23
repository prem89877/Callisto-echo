"""TOME Google sync: checkpoints, push-event dedup, conflicts and sidecar last-seen.

PostgreSQL: forced RLS with own-row policies; nothing is deletable through the API role.
Downgrade drops the three tables and the column (sync state is lost; a later upgrade
starts with a full resynchronization). Tasks and sidecars are untouched.

Revision ID: 0041
Revises: 0040
"""

import sqlalchemy as sa
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None

PRIVILEGES = {
    "tome_sync_states": ("SELECT", "INSERT", "UPDATE"),
    "tome_sync_events": ("SELECT", "INSERT"),
    "tome_sync_conflicts": ("SELECT", "INSERT", "UPDATE"),
}


def _id(name: str = "id") -> sa.Column:
    return sa.Column(name, sa.Uuid(), nullable=False)


def _at(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True))


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade() -> None:
    op.add_column("tome_task_links", _at("last_seen_at"))
    op.create_table(
        "tome_sync_states",
        _id(),
        _id("user_id"),
        sa.Column("account_ref", sa.String(128), nullable=False),
        sa.Column("resource", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("error_code", sa.String(40)),
        sa.Column("cursor", sa.String(2048)),
        sa.Column("page_token", sa.String(2048)),
        _at("full_started_at"),
        sa.Column("push_pending", sa.Boolean(), nullable=False),
        sa.Column("channel_ref", sa.String(256)),
        _at("channel_expires_at"),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        _at("retry_after_at"),
        sa.Column("lease_token", sa.String(32)),
        _at("lease_until"),
        _at("last_attempt_at"),
        _at("last_success_at"),
        _now("created_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_sync_states"),
        sa.UniqueConstraint("user_id", "account_ref", "resource", name="uq_tome_sync_states_scope"),
        sa.UniqueConstraint("id", "user_id", name="uq_tome_sync_states_id_user"),
        sa.UniqueConstraint("channel_ref", name="uq_tome_sync_states_channel"),
        sa.CheckConstraint(
            "resource IN ('gmail', 'drive', 'calendar')",
            name=op.f("ck_tome_sync_states_resource_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('idle', 'running', 'pending', 'waiting', 'error', 'blocked')",
            name=op.f("ck_tome_sync_states_status_valid"),
        ),
    )
    op.create_table(
        "tome_sync_events",
        _id(),
        _id("user_id"),
        _id("sync_state_id"),
        sa.Column("endpoint_id", sa.String(64), nullable=False),
        sa.Column("event_id", sa.String(255), nullable=False),
        _now("received_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_sync_events"),
        sa.ForeignKeyConstraint(
            ["sync_state_id", "user_id"],
            ["tome_sync_states.id", "tome_sync_states.user_id"],
            name="fk_tome_sync_events_state_owner",
        ),
        sa.UniqueConstraint("endpoint_id", "event_id", name="uq_tome_sync_events_event"),
    )
    op.create_table(
        "tome_sync_conflicts",
        _id(),
        _id("user_id"),
        _id("task_id"),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("marker", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        _now("created_at"),
        _at("resolved_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_sync_conflicts"),
        sa.ForeignKeyConstraint(
            ["task_id", "user_id"],
            ["tasks.id", "tasks.user_id"],
            name="fk_tome_sync_conflicts_task_owner",
        ),
        sa.UniqueConstraint("task_id", "kind", "marker", name="uq_tome_sync_conflicts_once"),
        sa.CheckConstraint(
            "kind IN ('divergent_change', 'source_deleted_open_task', "
            "'missing_after_full_resync')",
            name=op.f("ck_tome_sync_conflicts_kind_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'dismissed')",
            name=op.f("ck_tome_sync_conflicts_status_valid"),
        ),
    )
    op.create_index(
        "ix_tome_sync_conflicts_user_status", "tome_sync_conflicts", ["user_id", "status"]
    )
    if op.get_context().dialect.name == "postgresql":
        _apply_postgres_security()


def _apply_postgres_security() -> None:
    owner = "(SELECT auth.uid())"
    for table, privileges in PRIVILEGES.items():
        op.execute(
            f"ALTER TABLE public.{table} ADD CONSTRAINT fk_{table}_user_id_users "
            "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE"
        )
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM authenticated")
        for role in ("anon", "service_role"):
            op.execute(
                f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{role}') THEN "
                f"REVOKE ALL ON TABLE public.{table} FROM {role}; END IF; END $$;"
            )
        op.execute(f"GRANT {', '.join(privileges)} ON TABLE public.{table} TO authenticated")
        for privilege in privileges:
            clause = {
                "SELECT": f"USING (user_id = {owner})",
                "INSERT": f"WITH CHECK (user_id = {owner})",
                "UPDATE": f"USING (user_id = {owner}) WITH CHECK (user_id = {owner})",
            }[privilege]
            op.execute(
                f"CREATE POLICY {table}_{privilege.lower()}_own ON public.{table} "
                f"FOR {privilege} TO authenticated {clause}"
            )


def downgrade() -> None:
    for table in ("tome_sync_conflicts", "tome_sync_events", "tome_sync_states"):
        op.drop_table(table)
    with op.batch_alter_table("tome_task_links") as batch:
        batch.drop_column("last_seen_at")
