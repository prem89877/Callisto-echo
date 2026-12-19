"""Policy-gated purge for security_audit_events (G1).

Revision ID: 0030
Revises: 0029

``security_audit_events`` stays append-only. The only DELETE the trigger lets through is one made
while the transaction-local marker ``app.security_audit_purge`` is ``on`` AND for a row whose
``retention_until`` is set and already passed (re-checked per row inside the trigger, so the
marker alone is never enough). Rows with ``retention_until IS NULL`` are never purged.
The purge function is SECURITY DEFINER with a fixed search_path (user-approved, option B), so
``service_role`` needs NO table grant; only ``service_role`` may execute it. UPDATE and TRUNCATE
stay blocked. No scheduler: the function is called externally / manually.
"""

from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

_OLD_TRIGGER_FN = (
    "CREATE OR REPLACE FUNCTION public.deny_security_audit_events_mutation() RETURNS trigger "
    "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only audit evidence'; END $$"
)

_NEW_TRIGGER_FN = """CREATE OR REPLACE FUNCTION public.deny_security_audit_events_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('app.security_audit_purge', true) = 'on'
     AND OLD.retention_until IS NOT NULL
     AND OLD.retention_until <= now() THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'append-only audit evidence';
END $$"""

_PURGE_FN = """CREATE FUNCTION public.security_audit_events_purge_expired() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE deleted bigint := 0;
BEGIN
  PERFORM set_config('app.security_audit_purge', 'on', true);
  DELETE FROM public.security_audit_events
   WHERE retention_until IS NOT NULL AND retention_until <= now();
  GET DIAGNOSTICS deleted = ROW_COUNT;
  PERFORM set_config('app.security_audit_purge', 'off', true);
  RETURN deleted;
END $$"""

_FN = "public.security_audit_events_purge_expired()"


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(_NEW_TRIGGER_FN)
    op.execute(_PURGE_FN)
    op.execute(f"REVOKE ALL ON FUNCTION {_FN} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON FUNCTION {_FN} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON FUNCTION {_FN} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"GRANT EXECUTE ON FUNCTION {_FN} TO service_role; END IF; END $$;"
    )


def downgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(f"DROP FUNCTION IF EXISTS {_FN}")
    op.execute(_OLD_TRIGGER_FN)
