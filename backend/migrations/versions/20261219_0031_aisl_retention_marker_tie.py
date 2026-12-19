"""Tie the AISL retention-purge marker to retention_expires_at (G2).

Revision ID: 0031
Revises: 0030

Trigger ``aisl_reject_security_event_mutation`` (on ``aisl_security_events`` and
``aisl_security_reviews``) used to let ANY DELETE through while the plain setting
``aisl.retention_purge`` was ``on``. Now a DELETE passes only if the marker is ``on`` AND the row's
``retention_expires_at`` is set and already passed (re-checked per row in the trigger), so the
marker alone is never enough. UPDATE and TRUNCATE stay blocked. The purge function, its grants and
its marker reset (0017) are unchanged.
"""

from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

_NEW_FN = """CREATE OR REPLACE FUNCTION public.aisl_reject_security_event_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('aisl.retention_purge', true) = 'on'
     AND OLD.retention_expires_at IS NOT NULL
     AND OLD.retention_expires_at <= now() THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'AISL security events are append-only';
END $$"""

_OLD_FN = """CREATE OR REPLACE FUNCTION public.aisl_reject_security_event_mutation() RETURNS trigger AS $$
BEGIN IF current_setting('aisl.retention_purge', true) = 'on' AND TG_OP = 'DELETE' THEN RETURN OLD; END IF; RAISE EXCEPTION 'AISL security events are append-only'; END; $$ LANGUAGE plpgsql"""


def upgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(_NEW_FN)


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute(_OLD_FN)
