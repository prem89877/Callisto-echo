"""Signed approval records and standing approvals.

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None
TABLES = ("aasf_approval_records", "aasf_standing_approvals")


def _ts(name, **kw):
    return sa.Column(name, sa.DateTime(timezone=True), **kw)


def _base():
    return [sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                    nullable=False)]


def _text(name, size, nullable=False, **kw):
    return sa.Column(name, sa.String(size), nullable=nullable, **kw)


def upgrade() -> None:
    op.create_table(TABLES[0], *_base(), _text("run_id", 128), _text("step_id", 128),
        _text("action", 100), _text("target", 512), sa.Column("parameters", sa.JSON(),
                                                              nullable=False),
        _text("parameter_fingerprint", 64), _text("nonce", 64, unique=True), _text("status", 16),
        _text("signature", 64, True), _ts("issued_at", nullable=False), _ts("expires_at",
                                                                            nullable=False))
    op.create_table(TABLES[1], *_base(), sa.Column("actions", sa.JSON(), nullable=False),
        _text("target", 512), _text("account", 256, True), sa.Column("max_amount", sa.Float()),
        _text("currency", 3, True), sa.Column("max_uses", sa.Integer(), nullable=False),
        sa.Column("used_count", sa.Integer(), nullable=False), _ts("expires_at", nullable=False),
        _ts("revoked_at"), _ts("created_at", server_default=sa.func.now(), nullable=False))
    for table in TABLES:
        op.create_index(f"ix_{table}_user_id", table, ["user_id"])
    if op.get_context().dialect.name != "postgresql":
        return
    own = "user_id = (SELECT auth.uid())"
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_user_id_users "
                   "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, authenticated")
        op.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
                   f"REVOKE ALL ON {table} FROM anon; END IF; END $$;")
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON {table} TO authenticated")
        op.execute(
                f"CREATE POLICY {table}_select_own ON {table} FOR SELECT TO authenticated USING "
                f"({own})")
        op.execute(
                f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated WITH "
                f"CHECK ({own})")
        op.execute(f"CREATE POLICY {table}_update_own ON {table} FOR UPDATE TO authenticated "
                   f"USING ({own}) WITH CHECK ({own})")
    # Block replay via direct database/REST updates: no status rollback, no usage reset.
    op.execute("""
        CREATE FUNCTION aasf_guard_approval() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF NOT ((OLD.status = 'PENDING'
                   AND NEW.status IN ('APPROVED','REJECTED','REVOKED','SUPERSEDED'))
              OR (OLD.status = 'APPROVED' AND NEW.status IN ('CONSUMED','REVOKED','SUPERSEDED')))
          THEN RAISE EXCEPTION 'illegal approval transition'; END IF;
          RETURN NEW; END $$""")
    op.execute("""
        CREATE FUNCTION aasf_guard_standing() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF NEW.used_count < OLD.used_count
             OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
             OR (to_jsonb(NEW) - 'used_count' - 'revoked_at') IS DISTINCT FROM
                (to_jsonb(OLD) - 'used_count' - 'revoked_at')
          THEN RAISE EXCEPTION 'standing approval scope is immutable'; END IF;
          RETURN NEW; END $$""")
    for table, fn in zip(TABLES, ("aasf_guard_approval", "aasf_guard_standing"), strict=True):
        op.execute(
                f"CREATE TRIGGER {fn} BEFORE UPDATE ON {table} FOR EACH ROW "
                f"EXECUTE FUNCTION {fn}()")


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table)
    if op.get_context().dialect.name == "postgresql":
        op.execute("DROP FUNCTION IF EXISTS aasf_guard_approval()")
        op.execute("DROP FUNCTION IF EXISTS aasf_guard_standing()")
