"""Shared AISL provenance store (G5, D-147).

Revision ID: 0032
Revises: 0031

Table ``public.aisl_provenance_records``: signed ``ProvenanceMetadata`` (jsonb) + content_sha256,
never content. Primary key (owner, source_id). ENABLE + FORCE RLS; PUBLIC/anon/authenticated have
nothing; ``service_role`` (the app role) has SELECT only (plus a SELECT policy so FORCE RLS lets it
read). All writes go through the SECURITY DEFINER function ``public.aisl_provenance_put``.

Write-protection trigger (row-level UPDATE/DELETE, statement-level TRUNCATE):
- DELETE passes only while ``aisl.provenance_purge`` is ``on`` AND the row's ``retention_until`` has
  passed (re-checked per row; the marker alone is never enough), like 0030/0031.
- UPDATE passes only while ``aisl.provenance_replace`` is ``on`` AND the key (owner, source_id) is
  unchanged. DESIGN CHOICE (locked, approved decision D5): replacing a still-valid record for the
  same key is a marker-based in-place replace. Both markers are transaction-local, are only set
  inside the two SECURITY DEFINER functions, and are reset to ``off`` before they return. The app
  role has no UPDATE/DELETE grant, so it cannot reach the trigger path directly at all.
- TRUNCATE is always rejected.

``aisl_provenance_put`` validates its arguments, serialises per owner (advisory lock), drops that
owner's expired rows, enforces the per-owner quota (live rows) and upserts.
``aisl_provenance_purge_expired`` deletes expired rows; it is called manually/externally (no
scheduler). PostgreSQL only.
"""

from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None

_TABLE = "public.aisl_provenance_records"
_PUT = "public.aisl_provenance_put(text, text, jsonb, text, integer, integer)"
_PURGE = "public.aisl_provenance_purge_expired()"
_TRIGGER_FN = "public.aisl_provenance_reject_mutation()"

_CREATE_TABLE = f"""CREATE TABLE {_TABLE} (
  owner text NOT NULL CHECK (char_length(owner) BETWEEN 1 AND 256),
  source_id text NOT NULL CHECK (char_length(source_id) BETWEEN 1 AND 256),
  record jsonb NOT NULL,
  content_sha256 text NOT NULL CHECK (char_length(content_sha256) BETWEEN 1 AND 128),
  created_at timestamptz NOT NULL DEFAULT now(),
  retention_until timestamptz NOT NULL,
  PRIMARY KEY (owner, source_id)
)"""

_TRIGGER_FN_SQL = f"""CREATE FUNCTION {_TRIGGER_FN} RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('aisl.provenance_purge', true) = 'on'
     AND OLD.retention_until <= now() THEN
    RETURN OLD;
  END IF;
  IF TG_OP = 'UPDATE'
     AND current_setting('aisl.provenance_replace', true) = 'on'
     AND NEW.owner = OLD.owner AND NEW.source_id = OLD.source_id THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'AISL provenance records are write-protected';
END $$"""

_PUT_SQL = """CREATE FUNCTION public.aisl_provenance_put(
  p_owner text, p_source_id text, p_record jsonb, p_sha text, p_ttl_seconds integer, p_max integer
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_count bigint;
  v_exists boolean;
BEGIN
  IF p_owner IS NULL OR char_length(p_owner) < 1 OR char_length(p_owner) > 256
     OR p_source_id IS NULL OR char_length(p_source_id) < 1 OR char_length(p_source_id) > 256
     OR p_sha IS NULL OR char_length(p_sha) < 1 OR char_length(p_sha) > 128
     OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 604800
     OR p_max IS NULL OR p_max < 1 THEN
    RAISE EXCEPTION 'invalid provenance arguments';
  END IF;
  IF p_record IS NULL OR jsonb_typeof(p_record) <> 'object'
     OR p_record->>'owner' IS DISTINCT FROM p_owner
     OR p_record->>'source_id' IS DISTINCT FROM p_source_id
     OR p_record->>'content_sha256' IS DISTINCT FROM p_sha
     OR coalesce(p_record->>'signature', '') = '' THEN
    RAISE EXCEPTION 'provenance record does not match its key or is unsigned';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('aisl_provenance:' || p_owner, 0));

  -- Drop this owner's expired rows first (purge marker, expired rows only; trigger re-checks).
  PERFORM set_config('aisl.provenance_purge', 'on', true);
  DELETE FROM public.aisl_provenance_records WHERE owner = p_owner AND retention_until <= now();
  PERFORM set_config('aisl.provenance_purge', 'off', true);

  SELECT count(*) INTO v_count FROM public.aisl_provenance_records WHERE owner = p_owner;
  SELECT EXISTS (SELECT 1 FROM public.aisl_provenance_records
                 WHERE owner = p_owner AND source_id = p_source_id) INTO v_exists;
  IF NOT v_exists AND v_count >= p_max THEN
    RAISE EXCEPTION 'provenance quota exceeded';
  END IF;

  -- Same-key replace of a still-valid record: only this function sets the replace marker.
  PERFORM set_config('aisl.provenance_replace', 'on', true);
  INSERT INTO public.aisl_provenance_records
    (owner, source_id, record, content_sha256, retention_until)
  VALUES (p_owner, p_source_id, p_record, p_sha, now() + make_interval(secs => p_ttl_seconds))
  ON CONFLICT (owner, source_id) DO UPDATE SET
    record = EXCLUDED.record,
    content_sha256 = EXCLUDED.content_sha256,
    created_at = now(),
    retention_until = EXCLUDED.retention_until;
  PERFORM set_config('aisl.provenance_replace', 'off', true);
END $$"""

_PURGE_SQL = f"""CREATE FUNCTION {_PURGE} RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE deleted bigint := 0;
BEGIN
  PERFORM set_config('aisl.provenance_purge', 'on', true);
  DELETE FROM public.aisl_provenance_records WHERE retention_until <= now();
  GET DIAGNOSTICS deleted = ROW_COUNT;
  PERFORM set_config('aisl.provenance_purge', 'off', true);
  RETURN deleted;
END $$"""


def _guarded_function_grants(signature: str) -> None:
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON FUNCTION {signature} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON FUNCTION {signature} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"GRANT EXECUTE ON FUNCTION {signature} TO service_role; END IF; END $$;"
    )


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(_CREATE_TABLE)
    op.execute("CREATE INDEX ix_aisl_provenance_retention ON " + _TABLE + " (retention_until)")
    op.execute(f"ALTER TABLE {_TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {_TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {_TABLE} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE {_TABLE} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON TABLE {_TABLE} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        # Supabase default privileges hand service_role more than SELECT: strip all, keep SELECT.
        f"REVOKE ALL ON TABLE {_TABLE} FROM service_role; "
        f"GRANT SELECT ON TABLE {_TABLE} TO service_role; "
        "CREATE POLICY aisl_provenance_service_select ON "
        f"{_TABLE} FOR SELECT TO service_role USING (true); END IF; END $$;"
    )
    op.execute(_TRIGGER_FN_SQL)
    op.execute(
        "CREATE TRIGGER aisl_provenance_reject_mutation BEFORE UPDATE OR DELETE ON "
        f"{_TABLE} FOR EACH ROW EXECUTE FUNCTION {_TRIGGER_FN}"
    )
    op.execute(
        "CREATE TRIGGER aisl_provenance_reject_truncate BEFORE TRUNCATE ON "
        f"{_TABLE} FOR EACH STATEMENT EXECUTE FUNCTION {_TRIGGER_FN}"
    )
    op.execute(_PUT_SQL)
    op.execute(_PURGE_SQL)
    _guarded_function_grants(_PUT)
    _guarded_function_grants(_PURGE)


def downgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"DROP FUNCTION IF EXISTS {_PUT}")
    op.execute(f"DROP FUNCTION IF EXISTS {_PURGE}")
    op.execute(f"DROP TABLE IF EXISTS {_TABLE}")  # drops its policy and triggers
    op.execute(f"DROP FUNCTION IF EXISTS {_TRIGGER_FN}")
