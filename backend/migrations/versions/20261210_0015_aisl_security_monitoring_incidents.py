# ruff: noqa: E501  (long literal SQL/DDL strings)
"""Prompt 11 Components 14/15: monitoring, alerts and incident response.

Revision ID: 0015
Revises: 0013
"""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0013"
branch_labels = None
depends_on = None


def _secure_table(name: str, *, append_only: bool = False) -> None:
    op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {name} FROM PUBLIC")
    grants = "SELECT, INSERT" if append_only else "SELECT, INSERT, UPDATE"
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE {name} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON TABLE {name} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"GRANT {grants} ON TABLE {name} TO service_role; END IF; END $$;"
    )


def upgrade() -> None:
    op.create_table(
        "aisl_event_chain_heads",
        sa.Column("tenant_key", sa.String(256), primary_key=True),
        sa.Column("head_hash", sa.String(64), nullable=False),
        sa.Column("sequence_no", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "anchor_hash",
            sa.String(64),
            nullable=False,
            server_default="0000000000000000000000000000000000000000000000000000000000000000",
        ),
        sa.Column("anchor_sequence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "aisl_security_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(128)),
        sa.Column("tenant_id", sa.String(128)),
        sa.Column("task_id", sa.String(128)),
        sa.Column("agent_id", sa.String(128)),
        sa.Column("session_id", sa.String(128)),
        sa.Column("trace_id", sa.String(128)),
        sa.Column("tool_execution_id", sa.String(128)),
        sa.Column("source_component", sa.String(96), nullable=False),
        sa.Column("component_id", sa.String(96)),
        sa.Column("model_version", sa.String(96)),
        sa.Column("policy_version", sa.String(96)),
        sa.Column("threat_type", sa.String(96), nullable=False),
        sa.Column("threat_category", sa.String(96)),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("verdict", sa.String(32), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("action_taken", sa.String(500), nullable=False),
        sa.Column("safe_attributes", sa.JSON(), nullable=False),
        sa.Column("chain_sequence", sa.Integer(), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("event_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "severity IN ('INFO','LOW','MEDIUM','HIGH','CRITICAL')", name="severity_valid"
        ),
        sa.CheckConstraint(
            "length(event_hash)=64 AND length(previous_hash)=64", name="hash_lengths"
        ),
    )
    for col in (
        "user_id",
        "tenant_id",
        "task_id",
        "trace_id",
        "threat_type",
        "occurred_at",
        "retention_expires_at",
    ):
        op.create_index(f"ix_aisl_security_events_{col}", "aisl_security_events", [col])
    op.create_index(
        "ix_aisl_security_events_tenant_created",
        "aisl_security_events",
        ["tenant_id", "occurred_at"],
    )
    op.create_index(
        "ix_aisl_security_events_threat_created",
        "aisl_security_events",
        ["threat_type", "occurred_at"],
    )

    op.create_table(
        "aisl_security_alerts",
        sa.Column("alert_id", sa.String(36), primary_key=True),
        sa.Column("dedupe_key", sa.String(64), nullable=False, unique=True),
        sa.Column("tenant_id", sa.String(128)),
        sa.Column("threat_type", sa.String(96), nullable=False),
        sa.Column("severity", sa.String(2), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("summary", sa.String(1000), nullable=False),
        sa.Column("event_ids", sa.JSON(), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "status IN ('OPEN','ACKNOWLEDGED','RESOLVED','SUPPRESSED')", name="alert_status_valid"
        ),
        sa.CheckConstraint("severity IN ('P1','P2','P3','P4')", name="alert_severity_valid"),
    )
    op.create_index("ix_aisl_security_alerts_tenant_id", "aisl_security_alerts", ["tenant_id"])
    op.create_index("ix_aisl_security_alerts_status", "aisl_security_alerts", ["status"])
    op.create_index("ix_aisl_security_alerts_created_at", "aisl_security_alerts", ["created_at"])

    op.create_table(
        "aisl_security_incidents",
        sa.Column("incident_id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(128)),
        sa.Column("severity", sa.String(2), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("threat_confidence", sa.Integer(), nullable=False),
        sa.Column("impact", sa.String(24), nullable=False),
        sa.Column("blast_radius", sa.JSON(), nullable=False),
        sa.Column("affected_users", sa.JSON(), nullable=False),
        sa.Column("affected_agents", sa.JSON(), nullable=False),
        sa.Column("affected_tools", sa.JSON(), nullable=False),
        sa.Column("data_exposure", sa.Boolean(), nullable=False),
        sa.Column("active_workflow_risk", sa.String(24), nullable=False),
        sa.Column("assessment", sa.JSON(), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("severity IN ('P1','P2','P3','P4')", name="incident_severity_valid"),
        sa.CheckConstraint(
            "status IN ('TRIAGE','CONTAINING','CONTAINED','NOTIFYING','FORENSICS','RECOVERING','VERIFYING','CLOSED')",
            name="incident_status_valid",
        ),
    )
    op.create_index("ix_aisl_security_incidents_alert_id", "aisl_security_incidents", ["alert_id"])
    op.create_index(
        "ix_aisl_security_incidents_tenant_id", "aisl_security_incidents", ["tenant_id"]
    )
    op.create_index("ix_aisl_security_incidents_status", "aisl_security_incidents", ["status"])

    op.create_table(
        "aisl_incident_actions",
        sa.Column("action_id", sa.String(36), primary_key=True),
        sa.Column("incident_id", sa.String(36), nullable=False),
        sa.Column("action_type", sa.String(64), nullable=False),
        sa.Column("owner_system", sa.String(16), nullable=False),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("request_ref", sa.String(256)),
        sa.Column("safe_details", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_aisl_incident_actions_incident_id", "aisl_incident_actions", ["incident_id"]
    )

    op.create_table(
        "aisl_forensic_evidence",
        sa.Column("evidence_id", sa.String(36), primary_key=True),
        sa.Column("incident_id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(128)),
        sa.Column("encrypted_payload", sa.Text(), nullable=False),
        sa.Column("encryption_key_id", sa.String(96), nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("access_scope", sa.String(32), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index(
        "ix_aisl_forensic_evidence_incident_id", "aisl_forensic_evidence", ["incident_id"]
    )
    op.create_index("ix_aisl_forensic_evidence_tenant_id", "aisl_forensic_evidence", ["tenant_id"])

    op.create_table(
        "aisl_security_reviews",
        sa.Column("review_id", sa.String(36), primary_key=True),
        sa.Column("event_id", sa.String(36)),
        sa.Column("threat_type", sa.String(96), nullable=False),
        sa.Column("review_label", sa.String(2), nullable=False),
        sa.Column("evidence_ref", sa.String(256)),
        sa.Column("reviewer_user_id", sa.String(128), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("review_label IN ('TP','FP','TN','FN')", name="review_label_valid"),
    )
    op.create_index("ix_aisl_security_reviews_event_id", "aisl_security_reviews", ["event_id"])
    op.create_index("ix_aisl_security_reviews_created_at", "aisl_security_reviews", ["created_at"])
    op.create_index(
        "ix_aisl_security_reviews_retention_expires_at",
        "aisl_security_reviews",
        ["retention_expires_at"],
    )
    op.create_index(
        "ix_aisl_security_reviews_threat_created",
        "aisl_security_reviews",
        ["threat_type", "created_at"],
    )

    if op.get_context().dialect.name != "postgresql":
        return  # RLS, triggers and retention function are PostgreSQL/Supabase-only
    for table, append_only in (
        ("aisl_event_chain_heads", False),
        ("aisl_security_events", True),
        ("aisl_security_alerts", False),
        ("aisl_security_incidents", False),
        ("aisl_incident_actions", True),
        ("aisl_forensic_evidence", True),
        ("aisl_security_reviews", True),
    ):
        _secure_table(table, append_only=append_only)
    # Prevent tampering with immutable event history at the database boundary.
    op.execute("""CREATE OR REPLACE FUNCTION aisl_reject_security_event_mutation() RETURNS trigger AS $$
    BEGIN IF current_setting('aisl.retention_purge', true) = 'on' AND TG_OP = 'DELETE' THEN RETURN OLD; END IF; RAISE EXCEPTION 'AISL security events are append-only'; END; $$ LANGUAGE plpgsql""")
    op.execute(
        "CREATE TRIGGER trg_aisl_security_events_immutable BEFORE UPDATE OR DELETE ON aisl_security_events FOR EACH ROW EXECUTE FUNCTION aisl_reject_security_event_mutation()"
    )
    op.execute(
        "CREATE TRIGGER trg_aisl_security_reviews_immutable BEFORE UPDATE OR DELETE ON aisl_security_reviews FOR EACH ROW EXECUTE FUNCTION aisl_reject_security_event_mutation()"
    )
    op.execute("""CREATE OR REPLACE FUNCTION aisl_purge_expired_security_data() RETURNS TABLE(events_deleted bigint, evidence_deleted bigint, actions_deleted bigint, incidents_deleted bigint, alerts_deleted bigint, reviews_deleted bigint)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
    DECLARE deleted_events bigint := 0; deleted_evidence bigint := 0; deleted_actions bigint := 0; deleted_incidents bigint := 0; deleted_alerts bigint := 0; deleted_reviews bigint := 0; rec record;
    BEGIN
      -- Move each tenant's chain anchor to the last expired event before deleting it.
      FOR rec IN SELECT tenant_id, max(chain_sequence) AS max_seq FROM aisl_security_events
                 WHERE retention_expires_at <= now() GROUP BY tenant_id LOOP
        UPDATE aisl_event_chain_heads h SET
          anchor_sequence = GREATEST(h.anchor_sequence, rec.max_seq),
          anchor_hash = COALESCE((SELECT event_hash FROM aisl_security_events e
             WHERE e.tenant_id IS NOT DISTINCT FROM rec.tenant_id AND e.chain_sequence = rec.max_seq LIMIT 1), h.anchor_hash)
          WHERE h.tenant_key = CASE WHEN rec.tenant_id IS NULL THEN '__GLOBAL__' ELSE 'tenant:' || rec.tenant_id END;
      END LOOP;
      PERFORM set_config('aisl.retention_purge', 'on', true);
      DELETE FROM aisl_security_events WHERE retention_expires_at <= now();
      GET DIAGNOSTICS deleted_events = ROW_COUNT;
      DELETE FROM aisl_forensic_evidence WHERE retention_expires_at <= now();
      GET DIAGNOSTICS deleted_evidence = ROW_COUNT;
      DELETE FROM aisl_incident_actions a USING aisl_security_incidents i
        WHERE a.incident_id = i.incident_id AND i.closed_at IS NOT NULL AND i.closed_at <= now() - interval '730 days';
      GET DIAGNOSTICS deleted_actions = ROW_COUNT;
      DELETE FROM aisl_security_incidents WHERE closed_at IS NOT NULL AND closed_at <= now() - interval '730 days';
      GET DIAGNOSTICS deleted_incidents = ROW_COUNT;
      DELETE FROM aisl_security_alerts a WHERE a.status IN ('RESOLVED','SUPPRESSED')
        AND a.resolved_at IS NOT NULL AND a.resolved_at <= now() - interval '730 days'
        AND NOT EXISTS (SELECT 1 FROM aisl_security_incidents i WHERE i.alert_id = a.alert_id);
      GET DIAGNOSTICS deleted_alerts = ROW_COUNT;
      DELETE FROM aisl_security_reviews WHERE retention_expires_at <= now();
      GET DIAGNOSTICS deleted_reviews = ROW_COUNT;
      RETURN QUERY SELECT deleted_events, deleted_evidence, deleted_actions, deleted_incidents, deleted_alerts, deleted_reviews;
    END; $$""")
    op.execute("REVOKE ALL ON FUNCTION aisl_purge_expired_security_data() FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        "REVOKE ALL ON FUNCTION aisl_purge_expired_security_data() FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        "REVOKE ALL ON FUNCTION aisl_purge_expired_security_data() FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        "GRANT EXECUTE ON FUNCTION aisl_purge_expired_security_data() TO service_role; END IF; END $$;"
    )


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(
            "DROP TRIGGER IF EXISTS trg_aisl_security_reviews_immutable ON aisl_security_reviews"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_aisl_security_events_immutable ON aisl_security_events"
        )
        op.execute("DROP FUNCTION IF EXISTS aisl_purge_expired_security_data()")
        op.execute("DROP FUNCTION IF EXISTS aisl_reject_security_event_mutation()")
    for table in (
        "aisl_security_reviews",
        "aisl_forensic_evidence",
        "aisl_incident_actions",
        "aisl_security_incidents",
        "aisl_security_alerts",
        "aisl_security_events",
        "aisl_event_chain_heads",
    ):
        op.drop_table(table)
