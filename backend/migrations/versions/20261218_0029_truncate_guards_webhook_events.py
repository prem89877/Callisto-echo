"""TRUNCATE guards for append-only audit tables; unique webhook event IDs.

Revision ID: 0029
Revises: 0028

Findings 4 and 5 (18 Dec 2026). The nine append-only tables only had row-level UPDATE/DELETE
triggers, so the table owner could still TRUNCATE them; a statement-level BEFORE TRUNCATE trigger
now refuses it. ``webhook_events`` stores provider event IDs under a UNIQUE constraint so a
duplicate webhook is detected by the database, not by process memory.
"""

import sqlalchemy as sa
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None

APPEND_ONLY = (
    "aasf_notification_delivery_feedback",
    "administrative_access_events",
    "aisl_conversation_risk_turns",
    "aisl_jailbreak_feedback",
    "aisl_security_events",
    "aisl_security_policy_audit",
    "aisl_security_reviews",
    "security_audit_events",
    "security_consents",
)


def upgrade() -> None:
    op.create_table(
        "webhook_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("event_id", sa.String(128), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "event_id", name="uq_webhook_events_provider_event"),
    )
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(
        "CREATE OR REPLACE FUNCTION public.deny_append_only_truncate() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'append-only table: TRUNCATE is not allowed'; END $$"
    )
    op.execute(
        "CREATE OR REPLACE FUNCTION public.deny_webhook_events_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'webhook_events is append-only'; END $$"
    )
    op.execute(
        "CREATE TRIGGER webhook_events_append_only BEFORE UPDATE OR DELETE ON public.webhook_events "
        "FOR EACH ROW EXECUTE FUNCTION public.deny_webhook_events_mutation()"
    )
    for table in (*APPEND_ONLY, "webhook_events"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only_no_truncate BEFORE TRUNCATE ON public.{table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.deny_append_only_truncate()"
        )
    op.execute("ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE webhook_events FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON webhook_events FROM PUBLIC, anon, authenticated")


def downgrade() -> None:
    postgres = op.get_context().dialect.name == "postgresql"
    op.drop_table("webhook_events")  # also drops its triggers
    if postgres:
        for table in APPEND_ONLY:
            op.execute(f"DROP TRIGGER {table}_append_only_no_truncate ON public.{table}")
        op.execute("DROP FUNCTION public.deny_append_only_truncate()")
        op.execute("DROP FUNCTION public.deny_webhook_events_mutation()")
