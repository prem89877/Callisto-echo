"""Prompt 8: AASF notification intent, delivery audit, consent and admin evidence.

Revision ID: 0007
Revises: 0006
"""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def _user_rls(table: str, *, append_only: bool = False) -> None:
    own = "user_id = (SELECT auth.uid())"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, authenticated")
    op.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
               f"REVOKE ALL ON {table} FROM anon; END IF; END $$;")
    op.execute(f"GRANT SELECT, INSERT ON {table} TO authenticated")
    op.execute(
            f"CREATE POLICY {table}_select_own ON {table} FOR SELECT TO authenticated "
            f"USING ({own})")
    op.execute(
            f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated WITH CHECK "
            f"({own})")
    if append_only:
        op.execute(
                f"CREATE FUNCTION deny_{table}_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ "
                f"BEGIN RAISE EXCEPTION 'append-only audit evidence'; END $$")
        op.execute(
                f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} FOR EACH "
                f"ROW EXECUTE FUNCTION deny_{table}_mutation()")


def upgrade() -> None:
    op.create_table("aasf_notification_intents",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("event_id", sa.String(128), nullable=False), sa.Column("schema_version",
                sa.String(32), nullable=False),
        sa.Column("source_architecture", sa.String(32), nullable=False),
        sa.Column("notification_type", sa.String(64), nullable=False),
        sa.Column("priority_class", sa.String(2), nullable=False), sa.Column("safe_title",
                sa.String(160), nullable=False),
        sa.Column("safe_message", sa.String(500), nullable=False), sa.Column("action_reference",
                sa.String(128), nullable=False),
        sa.Column("business_reference", sa.String(128), nullable=False),
        sa.Column("idempotency_key", sa.String(160), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False), sa.Column("status",
                sa.String(20), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("consumer_ack_at", sa.DateTime(timezone=True)),
        sa.Column("supersedes_event_id", sa.String(128)), sa.Column("created_at",
                sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("user_id", "event_id", name="uq_aasf_notification_event_user"),
        sa.UniqueConstraint("user_id", "idempotency_key",
                            name="uq_aasf_notification_idempotency_user"),
        sa.CheckConstraint("priority_class IN ('P0','P1','P2','P3')",
                           name="ck_aasf_notification_priority"),
        sa.CheckConstraint(
                "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
                "'CANCELLED','SUPERSEDED')", name="ck_aasf_notification_status"))
    op.create_index("ix_aasf_notification_intents_user_id", "aasf_notification_intents",
                    ["user_id"])
    op.create_table("aasf_notification_delivery_feedback",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("event_id", sa.String(128), nullable=False), sa.Column("state", sa.String(24),
                                                                         nullable=False),
        sa.Column("provider_reference", sa.String(128)), sa.Column("received_at",
                sa.DateTime(timezone=True), nullable=False),
        sa.Column("informational_only", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.CheckConstraint(
                "state IN ('ACCEPTED','PROVIDER_ACCEPTED','FAILED_FINAL','SUPPRESSED','EXPIRED',"
                "'CANCELLED')", name="ck_aasf_notification_feedback_state"))
    op.create_index("ix_aasf_notification_delivery_feedback_user_id",
                    "aasf_notification_delivery_feedback", ["user_id"])
    op.create_index("ix_aasf_notification_delivery_feedback_event_id",
                    "aasf_notification_delivery_feedback", ["event_id"])
    op.create_table("security_consents",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("purpose", sa.String(100), nullable=False), sa.Column("version", sa.String(64),
                                                                        nullable=False),
        sa.Column("granted", sa.Boolean(), nullable=False), sa.Column("recorded_at",
                sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(40), nullable=False),
        sa.UniqueConstraint("user_id", "purpose", "version",
                            name="uq_security_consent_user_purpose_version"))
    op.create_index("ix_security_consents_user_id", "security_consents", ["user_id"])
    op.create_table("administrative_access_events",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("actor_user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("subject_user_id", sa.Uuid()), sa.Column("role", sa.String(64), nullable=False),
        sa.Column("operation", sa.String(100), nullable=False), sa.Column("reason", sa.String(500),
                                                                          nullable=False),
        sa.Column("emergency_access", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("mfa_verified", sa.Boolean(), nullable=False), sa.Column("occurred_at",
                sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.String(24), nullable=False))
    op.create_index("ix_administrative_access_events_actor_user_id", "administrative_access_events",
                    ["actor_user_id"])
    op.create_index("ix_administrative_access_events_subject_user_id",
                    "administrative_access_events", ["subject_user_id"])
    op.create_table("aasf_notification_type_registry",
        sa.Column("notification_type", sa.String(64), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("maximum_priority", sa.String(2), nullable=False),
        sa.Column("registered_by", sa.String(32), nullable=False))
    op.create_table("security_audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("event_sequence", sa.Integer(), nullable=False), sa.Column("architecture",
                sa.String(32), nullable=False),
        sa.Column("event_type", sa.String(100), nullable=False), sa.Column("wore_run_id",
                                                                           sa.String(128)),
        sa.Column("step_id", sa.String(128)), sa.Column("action_id", sa.String(128)),
        sa.Column("target_system", sa.String(128)), sa.Column("approval_reference", sa.String(128)),
        sa.Column("policy_version", sa.String(64)), sa.Column("outcome", sa.String(32),
                                                              nullable=False),
        sa.Column("details", sa.JSON(), nullable=False), sa.Column("occurred_at",
                sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_id", "event_sequence", name="uq_security_audit_user_sequence"))
    op.create_index("ix_security_audit_events_user_id", "security_audit_events", ["user_id"])
    for notification_type in ("APPROVAL_REQUIRED", "STANDING_APPROVAL_REQUIRED", "REAUTH_REQUIRED",
                              "SECURITY_CRITICAL", "ACCOUNT_SECURITY_CHANGE"):
        op.execute(
                f"INSERT INTO aasf_notification_type_registry (notification_type, enabled, "
                f"maximum_priority, registered_by) VALUES ('{notification_type}', true, 'P0', "
                f"'AASF')")
    if op.get_context().dialect.name != "postgresql":
        return
    for table in ("aasf_notification_intents", "aasf_notification_delivery_feedback",
                  "security_consents"):
        op.execute(
                f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_user_id_users FOREIGN KEY "
                f"(user_id) REFERENCES auth.users(id) ON DELETE CASCADE")
        _user_rls(table, append_only=(table == "aasf_notification_delivery_feedback"))
        op.execute(f"DROP POLICY {table}_insert_own ON {table}")
        op.execute(
                f"CREATE POLICY {table}_insert_trusted_backend ON {table} FOR INSERT TO "
                f"authenticated WITH CHECK (user_id = (SELECT auth.uid()) AND "
                f"current_setting('app.aasf_internal_write', true) = 'on')")
    # Trusted server-side AASF/SREM ingestion sets a transaction-local marker; clients cannot
    # set this marker through the public API. UPDATE/DELETE remain unavailable to authenticated.
    op.execute(
            "ALTER TABLE security_audit_events ADD CONSTRAINT "
            "fk_security_audit_events_user_id_users FOREIGN KEY (user_id) REFERENCES "
            "auth.users(id) ON DELETE CASCADE")
    _user_rls("security_audit_events", append_only=True)
    op.execute("DROP POLICY security_audit_events_insert_own ON security_audit_events")
    op.execute(
            "CREATE POLICY security_audit_events_insert_trusted_backend ON security_audit_events "
            "FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()) AND "
            "current_setting('app.aasf_internal_write', true) = 'on')")
    op.execute("ALTER TABLE aasf_notification_type_registry ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE aasf_notification_type_registry FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON aasf_notification_type_registry FROM PUBLIC, authenticated")
    op.execute("ALTER TABLE administrative_access_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE administrative_access_events FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON administrative_access_events FROM PUBLIC, authenticated")
    # Only a dedicated backend role may write; no blanket administrator read policy is granted.


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(
                "DROP TRIGGER IF EXISTS aasf_notification_delivery_feedback_append_only ON "
                "aasf_notification_delivery_feedback")
        op.execute("DROP FUNCTION IF EXISTS deny_aasf_notification_delivery_feedback_mutation()")
        op.execute(
                "DROP TRIGGER IF EXISTS security_audit_events_append_only ON security_audit_events")
        op.execute("DROP FUNCTION IF EXISTS deny_security_audit_events_mutation()")
    op.drop_table("security_audit_events")
    op.drop_table("aasf_notification_type_registry")
    op.drop_table("administrative_access_events")
    op.drop_table("security_consents")
    op.drop_table("aasf_notification_delivery_feedback")
    op.drop_table("aasf_notification_intents")
