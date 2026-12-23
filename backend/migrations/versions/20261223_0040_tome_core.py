"""TOME core: extend ``tasks``; add categories, tags, saved filters, sidecars and history.

Existing task rows stay valid (they become ``internal`` tasks with ``normal`` priority).
PostgreSQL: new tables get forced RLS with own-row policies; history and links are not
deletable, and history is not updatable, through the API role.

Downgrade removes TOME tables and columns (their data is lost). Linked sidecars keep a
placeholder title so ``tasks.title`` can become NOT NULL again without deleting rows.

Revision ID: 0040
Revises: 0039
"""

import sqlalchemy as sa
from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

PRIVILEGES = {
    "tome_categories": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "tome_tags": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "tome_task_tags": ("SELECT", "INSERT", "DELETE"),
    "tome_saved_filters": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "tome_task_links": ("SELECT", "INSERT", "UPDATE"),
    "tome_task_history": ("SELECT", "INSERT"),
}
TASK_CHECKS = {
    "kind_valid": "kind IN ('internal', 'google_linked')",
    "priority_valid": "priority IN ('low', 'normal', 'high', 'urgent')",
    "content_by_kind": "(kind = 'internal' AND title IS NOT NULL) OR "
    "(kind = 'google_linked' AND title IS NULL AND description IS NULL)",
    "domain_ref_pair": "(domain_ref_type IS NULL) = (domain_ref_id IS NULL)",
}
TASK_INDEXES = {
    "ix_tasks_user_status": "status",
    "ix_tasks_user_priority": "priority",
    "ix_tasks_user_due_on": "due_on",
    "ix_tasks_user_kind": "kind",
    "ix_tasks_user_category": "category_id",
}


def _id(name: str = "id") -> sa.Column:
    return sa.Column(name, sa.Uuid(), nullable=False)


def _time(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _task_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["task_id", "user_id"], ["tasks.id", "tasks.user_id"], name=f"fk_{table}_task_owner"
    )


def upgrade() -> None:
    for table in ("tome_categories", "tome_tags"):
        op.create_table(
            table,
            _id(),
            _id("user_id"),
            sa.Column("name", sa.String(80), nullable=False),
            sa.Column("name_key", sa.String(160), nullable=False),
            _time("created_at"),
            sa.PrimaryKeyConstraint("id", name=f"pk_{table}"),
            sa.UniqueConstraint("user_id", "name_key", name=f"uq_{table}_name"),
            sa.UniqueConstraint("id", "user_id", name=f"uq_{table}_id_user"),
        )

    with op.batch_alter_table("tasks") as batch:
        batch.alter_column("title", existing_type=sa.String(300), nullable=True)
        batch.add_column(
            sa.Column("kind", sa.String(20), nullable=False, server_default="internal")
        )
        batch.add_column(sa.Column("description", sa.String(4000)))
        batch.add_column(
            sa.Column("priority", sa.String(10), nullable=False, server_default="normal")
        )
        batch.add_column(sa.Column("category_id", sa.Uuid()))
        batch.add_column(sa.Column("due_on", sa.Date()))
        batch.add_column(sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("create_key", sa.String(128)))
        batch.add_column(sa.Column("create_fingerprint", sa.String(64)))
        batch.add_column(sa.Column("completed_at", sa.DateTime(timezone=True)))
        batch.add_column(sa.Column("archived_at", sa.DateTime(timezone=True)))
        batch.add_column(sa.Column("deleted_at", sa.DateTime(timezone=True)))
        batch.add_column(sa.Column("domain_ref_type", sa.String(50)))
        batch.add_column(sa.Column("domain_ref_id", sa.String(200)))
        batch.create_unique_constraint("uq_tasks_user_create_key", ["user_id", "create_key"])
        batch.create_foreign_key(
            "fk_tasks_category_owner",
            "tome_categories",
            ["category_id", "user_id"],
            ["id", "user_id"],
        )
        for name, condition in TASK_CHECKS.items():
            batch.create_check_constraint(op.f(f"ck_tasks_{name}"), condition)
    for index, column in TASK_INDEXES.items():
        op.create_index(index, "tasks", ["user_id", column])

    op.create_table(
        "tome_task_tags",
        _id("task_id"),
        _id("tag_id"),
        _id("user_id"),
        sa.PrimaryKeyConstraint("task_id", "tag_id", name="pk_tome_task_tags"),
        _task_fk("tome_task_tags"),
        sa.ForeignKeyConstraint(
            ["tag_id", "user_id"],
            ["tome_tags.id", "tome_tags.user_id"],
            name="fk_tome_task_tags_tag_owner",
        ),
    )
    op.create_index("ix_tome_task_tags_user_tag", "tome_task_tags", ["user_id", "tag_id"])
    op.create_table(
        "tome_saved_filters",
        _id(),
        _id("user_id"),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("name_key", sa.String(160), nullable=False),
        sa.Column("criteria", sa.JSON(), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_saved_filters"),
        sa.UniqueConstraint("user_id", "name_key", name="uq_tome_saved_filters_name"),
    )
    op.create_table(
        "tome_task_links",
        _id(),
        _id("user_id"),
        _id("task_id"),
        sa.Column("provider", sa.String(20), nullable=False),
        sa.Column("account_ref", sa.String(128), nullable=False),
        sa.Column("object_kind", sa.String(30), nullable=False),
        sa.Column("external_id", sa.String(512), nullable=False),
        sa.Column("content_hash", sa.String(64)),
        sa.Column("source_changed_at", sa.DateTime(timezone=True)),
        sa.Column("external_deleted_at", sa.DateTime(timezone=True)),
        _time("created_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_task_links"),
        _task_fk("tome_task_links"),
        sa.UniqueConstraint("task_id", name="uq_tome_task_links_task"),
        sa.UniqueConstraint(
            "user_id",
            "provider",
            "account_ref",
            "object_kind",
            "external_id",
            name="uq_tome_task_links_external",
        ),
        sa.CheckConstraint(
            "provider = 'google'", name=op.f("ck_tome_task_links_provider_valid")
        ),
        sa.CheckConstraint(
            "object_kind IN ('gmail_message', 'gmail_thread', 'drive_file', 'calendar_event')",
            name=op.f("ck_tome_task_links_object_kind_valid"),
        ),
    )
    op.create_table(
        "tome_task_history",
        _id(),
        _id("user_id"),
        _id("task_id"),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(20), nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("changed", sa.JSON(), nullable=False),
        sa.Column("external_ref", sa.JSON()),
        sa.Column("content_hash", sa.String(64)),
        sa.Column("source", sa.String(20), nullable=False),
        _time("occurred_at"),
        sa.PrimaryKeyConstraint("id", name="pk_tome_task_history"),
        _task_fk("tome_task_history"),
        sa.UniqueConstraint("task_id", "sequence", name="uq_tome_task_history_sequence"),
        sa.CheckConstraint(
            "event_type IN ('created', 'updated', 'deleted', 'synchronized')",
            name=op.f("ck_tome_task_history_event_type_valid"),
        ),
    )
    op.create_index("ix_tome_task_history_user_task", "tome_task_history", ["user_id", "task_id"])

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
                "DELETE": f"USING (user_id = {owner})",
            }[privilege]
            op.execute(
                f"CREATE POLICY {table}_{privilege.lower()}_own ON public.{table} "
                f"FOR {privilege} TO authenticated {clause}"
            )


def downgrade() -> None:
    for table in (
        "tome_task_history",
        "tome_task_links",
        "tome_saved_filters",
        "tome_task_tags",
    ):
        op.drop_table(table)
    # The content check forbids a title on linked rows: drop the checks before the placeholder.
    with op.batch_alter_table("tasks") as batch:
        for name in TASK_CHECKS:
            batch.drop_constraint(op.f(f"ck_tasks_{name}"), type_="check")
    op.execute("UPDATE tasks SET title = 'Linked item' WHERE title IS NULL")
    for index in TASK_INDEXES:
        op.drop_index(index, table_name="tasks")
    with op.batch_alter_table("tasks") as batch:
        batch.drop_constraint("fk_tasks_category_owner", type_="foreignkey")
        batch.drop_constraint("uq_tasks_user_create_key", type_="unique")
        for column in (
            "kind",
            "description",
            "priority",
            "category_id",
            "due_on",
            "version",
            "create_key",
            "create_fingerprint",
            "completed_at",
            "archived_at",
            "deleted_at",
            "domain_ref_type",
            "domain_ref_id",
        ):
            batch.drop_column(column)
        batch.alter_column("title", existing_type=sa.String(300), nullable=False)
    op.drop_table("tome_tags")
    op.drop_table("tome_categories")
