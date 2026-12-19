"""AISL hardening after the 2026-12-11 PostgreSQL review (findings 1, 2 and 4).

Revision ID: 0017
Revises: 0016

- Finding 1 (HIGH): retention purge no longer deletes forensic evidence of an open incident.
- Finding 2 (MEDIUM): the database now enforces one event per (tenant chain, chain_sequence).
- Finding 4 (LOW): the purge function resets its transaction-local bypass marker.

PostgreSQL only; SQLite (tests) has no purge function and the chain lock is PostgreSQL-only.
Pre-check before applying to a database that already holds events:
  SELECT tenant_id, chain_sequence, count(*) FROM aisl_security_events
  GROUP BY 1, 2 HAVING count(*) > 1;   -- must return no rows
"""

from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

_NEW_PURGE = """CREATE OR REPLACE FUNCTION aisl_purge_expired_security_data() RETURNS TABLE(events_deleted bigint, evidence_deleted bigint, actions_deleted bigint, incidents_deleted bigint, alerts_deleted bigint, reviews_deleted bigint)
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
      -- Never purge evidence of an incident that is still open.
      DELETE FROM aisl_forensic_evidence f WHERE f.retention_expires_at <= now()
        AND NOT EXISTS (SELECT 1 FROM aisl_security_incidents i
                        WHERE i.incident_id = f.incident_id AND i.closed_at IS NULL);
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
      -- Do not leave the purge bypass marker on for the rest of the transaction.
      PERFORM set_config('aisl.retention_purge', 'off', true);
      RETURN QUERY SELECT deleted_events, deleted_evidence, deleted_actions, deleted_incidents, deleted_alerts, deleted_reviews;
    END; $$"""

_OLD_PURGE_0015 = """CREATE OR REPLACE FUNCTION aisl_purge_expired_security_data() RETURNS TABLE(events_deleted bigint, evidence_deleted bigint, actions_deleted bigint, incidents_deleted bigint, alerts_deleted bigint, reviews_deleted bigint)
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
    END; $$"""


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    # Same key the application uses for the chain head: NULL tenant -> '__GLOBAL__'.
    op.execute(
        "CREATE UNIQUE INDEX uq_aisl_security_events_chain_sequence ON aisl_security_events "
        "((CASE WHEN tenant_id IS NULL THEN '__GLOBAL__' ELSE 'tenant:' || tenant_id END), chain_sequence)"
    )
    op.execute(_NEW_PURGE)  # CREATE OR REPLACE keeps the existing owner and grants


def downgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(_OLD_PURGE_0015)
    op.execute("DROP INDEX IF EXISTS uq_aisl_security_events_chain_sequence")
