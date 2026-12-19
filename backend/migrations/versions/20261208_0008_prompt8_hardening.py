"""Prompt 8 hardening: complete outbox state and immutable consent/admin evidence.

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Durable retry/quarantine/cancellation evidence for the AASF producer-owned outbox.
    if op.get_context().dialect.name == "postgresql":
        op.drop_constraint(
            "ck_aasf_notification_status", "aasf_notification_intents", type_="check"
        )
        op.create_check_constraint(
            "ck_aasf_notification_status",
            "aasf_notification_intents",
            "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
            "'CANCELLED','SUPERSEDED','EXPIRED')",
        )
        for name, type_ in (
            ("last_attempt_at", sa.DateTime(timezone=True)),
            ("next_attempt_at", sa.DateTime(timezone=True)),
            ("last_error_code", sa.String(80)),
            ("quarantined_at", sa.DateTime(timezone=True)),
            ("quarantine_reason", sa.String(240)),
            ("cancelled_at", sa.DateTime(timezone=True)),
            ("cancellation_reason", sa.String(240)),
            ("superseded_by_event_id", sa.String(128)),
        ):
            op.add_column("aasf_notification_intents", sa.Column(name, type_, nullable=True))
    elif op.get_context().as_sql:
        # SQLite offline SQL is a smoke-test artifact only; SQLite cannot ALTER CHECKs.
        for name, type_ in (
            ("last_attempt_at", sa.DateTime(timezone=True)),
            ("next_attempt_at", sa.DateTime(timezone=True)),
            ("last_error_code", sa.String(80)),
            ("quarantined_at", sa.DateTime(timezone=True)),
            ("quarantine_reason", sa.String(240)),
            ("cancelled_at", sa.DateTime(timezone=True)),
            ("cancellation_reason", sa.String(240)),
            ("superseded_by_event_id", sa.String(128)),
        ):
            op.add_column("aasf_notification_intents", sa.Column(name, type_, nullable=True))
    else:
        with op.batch_alter_table("aasf_notification_intents") as batch:
            batch.drop_constraint("ck_aasf_notification_status", type_="check")
            batch.create_check_constraint(
                "ck_aasf_notification_status",
                "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
                "'CANCELLED','SUPERSEDED','EXPIRED')",
            )
            batch.add_column(
                sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True)
            )
            batch.add_column(
                sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True)
            )
            batch.add_column(sa.Column("last_error_code", sa.String(80), nullable=True))
            batch.add_column(sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=True))
            batch.add_column(sa.Column("quarantine_reason", sa.String(240), nullable=True))
            batch.add_column(sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True))
            batch.add_column(sa.Column("cancellation_reason", sa.String(240), nullable=True))
            batch.add_column(sa.Column("superseded_by_event_id", sa.String(128), nullable=True))
    op.create_index(
        "ix_aasf_notification_business_reference",
        "aasf_notification_intents",
        ["user_id", "business_reference"],
    )

    op.add_column(
        "administrative_access_events",
        sa.Column("approval_reference", sa.String(128), nullable=True),
    )
    op.add_column(
        "administrative_access_events",
        sa.Column("access_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    for name, type_ in (
        ("execution_result", sa.String(32)),
        ("verification_result", sa.String(32)),
        ("failure_code", sa.String(80)),
        ("retention_until", sa.DateTime(timezone=True)),
        ("retention_policy_version", sa.String(64)),
    ):
        op.add_column("security_audit_events", sa.Column(name, type_, nullable=True))

    # Consent is an append-only event stream: a withdrawal must not overwrite its grant.
    if op.get_context().dialect.name == "postgresql":
        op.drop_constraint(
            "uq_security_consent_user_purpose_version", "security_consents", type_="unique"
        )
        op.add_column("security_consents", sa.Column("consent_event_id", sa.Uuid(), nullable=True))
    elif op.get_context().as_sql:
        op.add_column("security_consents", sa.Column("consent_event_id", sa.Uuid(), nullable=True))
    else:
        with op.batch_alter_table("security_consents") as batch:
            batch.drop_constraint("uq_security_consent_user_purpose_version", type_="unique")
            batch.add_column(sa.Column("consent_event_id", sa.Uuid(), nullable=True))

    if op.get_context().dialect.name == "postgresql":
        op.execute(
            "UPDATE security_consents SET consent_event_id = gen_random_uuid() WHERE "
            "consent_event_id IS NULL"
        )
        op.alter_column("security_consents", "consent_event_id", nullable=False)
        op.create_unique_constraint(
            "uq_security_consent_event_id", "security_consents", ["consent_event_id"]
        )
        op.execute("""
            CREATE FUNCTION deny_security_consents_mutation() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'consent evidence is append-only'; END $$
        """)
        op.execute(
            "CREATE TRIGGER security_consents_append_only BEFORE UPDATE OR DELETE ON "
            "security_consents FOR EACH ROW EXECUTE FUNCTION deny_security_consents_mutation()"
        )
        # Outbox mutations are possible only in a trusted AASF backend transaction.
        op.execute("GRANT UPDATE ON aasf_notification_intents TO authenticated")
        op.execute("""
            CREATE POLICY aasf_notification_intents_update_trusted
            ON aasf_notification_intents FOR UPDATE TO authenticated
            USING (user_id = (SELECT auth.uid())
                   AND current_setting('app.aasf_internal_write', true) = 'on')
            WITH CHECK (user_id = (SELECT auth.uid())
                        AND current_setting('app.aasf_internal_write', true) = 'on')
        """)
        # Admin access evidence is immutable and intentionally has no broad authenticated grant.
        op.execute("""
            CREATE FUNCTION deny_administrative_access_events_mutation() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
              RAISE EXCEPTION 'administrative access evidence is append-only'; END $$
        """)
        op.execute(
            "CREATE TRIGGER administrative_access_events_append_only BEFORE UPDATE OR DELETE "
            "ON administrative_access_events FOR EACH ROW EXECUTE FUNCTION "
            "deny_administrative_access_events_mutation()"
        )


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(
            "DROP POLICY IF EXISTS aasf_notification_intents_update_trusted ON "
            "aasf_notification_intents"
        )
        op.execute("REVOKE UPDATE ON aasf_notification_intents FROM authenticated")
        op.execute("DROP TRIGGER IF EXISTS security_consents_append_only ON security_consents")
        op.execute("DROP FUNCTION IF EXISTS deny_security_consents_mutation()")
        op.execute(
            "DROP TRIGGER IF EXISTS administrative_access_events_append_only ON "
            "administrative_access_events"
        )
        op.execute("DROP FUNCTION IF EXISTS deny_administrative_access_events_mutation()")
        op.drop_constraint("uq_security_consent_event_id", "security_consents", type_="unique")
        op.create_unique_constraint(
            "uq_security_consent_user_purpose_version",
            "security_consents",
            ["user_id", "purpose", "version"],
        )
    op.drop_index("ix_aasf_notification_business_reference", table_name="aasf_notification_intents")
    if op.get_context().dialect.name == "postgresql" or op.get_context().as_sql:
        op.drop_column("administrative_access_events", "access_expires_at")
        op.drop_column("administrative_access_events", "approval_reference")
        for name in (
            "retention_policy_version",
            "retention_until",
            "failure_code",
            "verification_result",
            "execution_result",
        ):
            op.drop_column("security_audit_events", name)
        op.drop_column("security_consents", "consent_event_id")
        for name in (
            "superseded_by_event_id",
            "cancellation_reason",
            "cancelled_at",
            "quarantine_reason",
            "quarantined_at",
            "last_error_code",
            "next_attempt_at",
            "last_attempt_at",
        ):
            op.drop_column("aasf_notification_intents", name)
        if op.get_context().dialect.name == "postgresql":
            op.drop_constraint(
                "ck_aasf_notification_status", "aasf_notification_intents", type_="check"
            )
            op.create_check_constraint(
                "ck_aasf_notification_status",
                "aasf_notification_intents",
                "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
                "'CANCELLED','SUPERSEDED')",
            )
    else:
        with op.batch_alter_table("administrative_access_events") as batch:
            batch.drop_column("access_expires_at")
            batch.drop_column("approval_reference")
        with op.batch_alter_table("security_audit_events") as batch:
            for name in (
                "retention_policy_version",
                "retention_until",
                "failure_code",
                "verification_result",
                "execution_result",
            ):
                batch.drop_column(name)
        with op.batch_alter_table("security_consents") as batch:
            batch.drop_column("consent_event_id")
            batch.create_unique_constraint(
                "uq_security_consent_user_purpose_version", ["user_id", "purpose", "version"]
            )
        with op.batch_alter_table("aasf_notification_intents") as batch:
            for name in (
                "superseded_by_event_id",
                "cancellation_reason",
                "cancelled_at",
                "quarantine_reason",
                "quarantined_at",
                "last_error_code",
                "next_attempt_at",
                "last_attempt_at",
            ):
                batch.drop_column(name)
            batch.drop_constraint("ck_aasf_notification_status", type_="check")
            batch.create_check_constraint(
                "ck_aasf_notification_status",
                "status IN ('PENDING','DISPATCHING','ACKNOWLEDGED','UNCERTAIN','QUARANTINED',"
                "'CANCELLED','SUPERSEDED')",
            )
