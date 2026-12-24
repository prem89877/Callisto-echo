"""TOME search metadata, task references and notification outbox.

PostgreSQL: pg_trgm, FTS/trigram expression indexes and forced own-row RLS. The indexes are
built non-concurrently (writes to ``tasks`` block while building). Downgrade drops the three
tables and the two ``tasks`` indexes; unsent notification intents are lost. pg_trgm is left
installed because other objects may use it.

Revision ID: 0042
Revises: 0041
"""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None

PRIVILEGES = {
    "tome_search_metadata": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "tome_task_refs": ("SELECT", "INSERT", "DELETE"),
    "tome_notification_outbox": ("SELECT", "INSERT", "UPDATE"),
}
_TASK_DOC = "(coalesce(title, '') || ' ' || coalesce(description, ''))"
_META_DOC = "(coalesce(title, ''))"
INDEXES = (
    ("ix_tasks_search_fts", "tasks", f"gin (to_tsvector('simple'::regconfig, {_TASK_DOC}))"),
    ("ix_tasks_search_trgm", "tasks", f"gin ({_TASK_DOC} gin_trgm_ops)"),
    (
        "ix_tome_search_metadata_fts",
        "tome_search_metadata",
        f"gin (to_tsvector('simple'::regconfig, {_META_DOC}))",
    ),
    (
        "ix_tome_search_metadata_trgm",
        "tome_search_metadata",
        f"gin ({_META_DOC} gin_trgm_ops)",
    ),
)


def _col(name: str, kind: sa.types.TypeEngine, nullable: bool = False) -> sa.Column:
    return sa.Column(name, kind, nullable=nullable)


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _common(table: str) -> tuple:
    return (
        _col("id", sa.Uuid()),
        _col("user_id", sa.Uuid()),
        _col("task_id", sa.Uuid()),
        sa.PrimaryKeyConstraint("id", name=f"pk_{table}"),
        sa.ForeignKeyConstraint(
            ["task_id", "user_id"],
            ["tasks.id", "tasks.user_id"],
            name=f"fk_{table}_task_owner",
        ),
    )


def upgrade() -> None:
    table = "tome_search_metadata"
    op.create_table(
        table,
        *_common(table),
        _col("title", sa.String(300)),
        _now("indexed_at"),
        sa.UniqueConstraint("task_id", name="uq_tome_search_metadata_task"),
    )
    op.create_index("ix_tome_search_metadata_user", table, ["user_id"])
    table = "tome_task_refs"
    op.create_table(
        table,
        *_common(table),
        _col("ref_type", sa.String(20)),
        _col("ref_value", sa.String(200)),
        _now("created_at"),
        sa.UniqueConstraint("task_id", "ref_type", "ref_value", name="uq_tome_task_refs_once"),
        sa.CheckConstraint(
            "ref_type IN ('wore_run', 'srem_occurrence')",
            name=op.f("ck_tome_task_refs_ref_type_valid"),
        ),
    )
    op.create_index("ix_tome_task_refs_user_task", table, ["user_id", "task_id"])
    table = "tome_notification_outbox"
    op.create_table(
        table,
        *_common(table),
        _col("event_type", sa.String(40)),
        _col("schema_version", sa.Integer()),
        _col("idempotency_key", sa.String(64)),
        _col("consumer", sa.String(40)),
        _col("recipient_role", sa.String(20)),
        _col("status", sa.String(20)),
        _col("attempts", sa.Integer()),
        _col("last_error_code", sa.String(40), True),
        _col("acknowledged_at", sa.DateTime(timezone=True), True),
        _now("created_at"),
        _now("updated_at"),
        sa.UniqueConstraint("idempotency_key", name="uq_tome_notification_outbox_key"),
        sa.CheckConstraint(
            "status IN ('pending', 'uncertain', 'accepted', 'rejected', 'quarantined')",
            name=op.f("ck_tome_notification_outbox_status_valid"),
        ),
    )
    op.create_index("ix_tome_notification_outbox_due", table, ["user_id", "status", "created_at"])
    if op.get_bind().dialect.name == "postgresql":
        _apply_postgres()


def _apply_postgres() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    for name, table, using in INDEXES:
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON public.{table} USING {using}")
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
                "DELETE": f"USING (user_id = {owner})",
            }[privilege]
            op.execute(
                f"CREATE POLICY {table}_{privilege.lower()}_own ON public.{table} "
                f"FOR {privilege} TO authenticated {clause}"
            )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for name in ("ix_tasks_search_fts", "ix_tasks_search_trgm"):
            op.execute(f"DROP INDEX IF EXISTS public.{name}")
    for table in ("tome_notification_outbox", "tome_task_refs", "tome_search_metadata"):
        op.drop_table(table)
