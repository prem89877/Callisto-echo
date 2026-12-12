# AISL Round 2 - Migration proposals (WRITE ONLY, 2026-12-11)

Status: PROPOSALS. Nothing here is implemented, applied, stamped or tested against PostgreSQL (decision D2: HOLD).
Never edit 0001-0016; each item below would be a NEW revision (0017+) after owner approval.
Note: revision 0014 is absent from `migrations/versions/` (0013 -> 0015); owner must confirm before choosing a down_revision.

## P7 / item 1.6 - Event idempotency (needed first; makes 1.3 retries safe)
- Upgrade: `ALTER TABLE aisl_security_events ADD COLUMN idempotency_key varchar(64);`
  `CREATE UNIQUE INDEX uq_aisl_security_events_idem ON aisl_security_events (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;`
  (PostgreSQL treats NULL tenant_id as distinct: add a second partial index `ON (idempotency_key) WHERE tenant_id IS NULL AND idempotency_key IS NOT NULL`.)
- Downgrade: drop both indexes, drop column.
- ORM: `AislSecurityEvent.idempotency_key: Mapped[str|None]`; `record_security_event` returns the existing event_id on conflict (INSERT ... ON CONFLICT DO NOTHING, then SELECT).
- Callers: AISL events derive key = sha256(event_id from orchestrator/gate). Tests: duplicate append yields one row and one chain link; retry after rule failure does not duplicate.
- Risk: MEDIUM. Hash chain must not advance on conflict.

## P1 (HIGH) - Retention purge must skip held data
- Needs owner decision: no legal-hold store exists. Proposed table `aisl_legal_holds(hold_id pk, tenant_id, scope_type, scope_id, reason, created_by, created_at, released_at)`.
- Change `aisl_purge_expired_security_data()` (CREATE OR REPLACE): add to each DELETE
  `AND NOT EXISTS (SELECT 1 FROM aisl_legal_holds h WHERE h.released_at IS NULL AND h.tenant_id IS NOT DISTINCT FROM <row>.tenant_id)`
  and for events/evidence also skip rows tied to an incident with `closed_at IS NULL`
  (evidence: `incident_id`; events: via alert `event_ids` JSON - verify column type before using `::jsonb ? event_id`).
- Chain anchor: compute max_seq only over events that WILL be deleted (i.e. below the lowest held sequence per tenant); anchor must never move past a held event, otherwise `verify_event_chain` breaks.
- Downgrade: restore the 0015 function body. Tests (PG only): held event survives purge, anchor stays, chain verifies. Risk: HIGH (evidence loss if wrong).

## P2 (MEDIUM) - Unique chain sequence per tenant
- `CREATE UNIQUE INDEX uq_aisl_events_tenant_seq ON aisl_security_events (tenant_id, chain_sequence) WHERE tenant_id IS NOT NULL;`
  `CREATE UNIQUE INDEX uq_aisl_events_global_seq ON aisl_security_events (chain_sequence) WHERE tenant_id IS NULL;`
- Downgrade: drop both. Pre-check: `SELECT tenant_id, chain_sequence, count(*) ... HAVING count(*)>1` must return 0 or the upgrade fails. Risk: MEDIUM.

## P3 (MEDIUM) - Append-only triggers
- Reuse `aisl_reject_security_event_mutation()` (already allows DELETE when `aisl.retention_purge='on'`).
  `CREATE TRIGGER trg_aisl_forensic_evidence_immutable BEFORE UPDATE OR DELETE ON aisl_forensic_evidence FOR EACH ROW EXECUTE FUNCTION aisl_reject_security_event_mutation();`
  same for `aisl_incident_actions` and `aisl_policy_evaluation_audit` (confirm exact table name in 0012).
- Open question: do any code paths UPDATE these rows (e.g. evidence access counters)? grep before approving.
- Downgrade: DROP TRIGGER x3. Risk: MEDIUM (can break legitimate updates).

## P4 (LOW) - Reset purge flag
- In the purge function, after the last DELETE: `PERFORM set_config('aisl.retention_purge','off',true);` (transaction-local already; this closes the window inside the same transaction). Downgrade: restore 0015 body. Test: flag is 'off' after call.

## P5 (CHECK) - aisl_tool_execution_state grants
- 0011 revokes PUBLIC/authenticated/anon but grants nothing to service_role (unlike 0015). If the backend connects as a non-owner role, access fails; if as owner, RLS FORCE still applies and needs a policy.
- Verify first (PG): `SELECT grantee, privilege_type FROM information_schema.role_table_grants WHERE table_name='aisl_tool_execution_state';` and `SELECT * FROM pg_policies WHERE tablename='aisl_tool_execution_state';`
- If missing: `GRANT SELECT, INSERT, UPDATE, DELETE ON aisl_tool_execution_state TO service_role;` (+ policy for the connecting role). Not proven either way.

## P6 (MEDIUM, design only) - Protect chain heads / external anchoring
- Risk: anyone with UPDATE on `aisl_event_chain_heads` can rewrite head/anchor and hide tampering.
- Options: (a) trigger rejecting UPDATE except from the SECURITY DEFINER writer and purge function; (b) periodic signed export of (tenant_key, head_hash, sequence_no) to WORM/object-lock storage owned by platform; (c) external timestamping/transparency log. Needs owner choice and key custody; no code proposed.
