"""Shared Action Intent Ledger.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None
T = "action_intent_ledger"


def upgrade() -> None:
    def text_col(name, size, nullable=False):
        return sa.Column(name, sa.String(size), nullable=nullable)

    def time_col(name):
        return sa.Column(
            name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        )

    op.create_table(
        T,
        sa.Column("action_id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        text_col("run_id", 128),
        text_col("step_id", 128),
        text_col("provider", 255),
        text_col("route", 512),
        text_col("action_type", 100),
        text_col("intent", 4000),
        text_col("parameter_hash", 64),
        text_col("approval_ref", 64, True),
        text_col("state", 16),
        text_col("external_reference", 256, True),
        sa.Column("evidence", sa.JSON(), nullable=False),
        time_col("created_at"),
        time_col("updated_at"),
        sa.CheckConstraint(
            "state IN ('INTENDED','SENT','CONFIRMED','FAILED','UNKNOWN')",
            name="ck_action_intent_ledger_state_valid",
        ),
    )
    for name, columns, where in (
        (
            "uq_ledger_run_action",
            ["user_id", "run_id", "provider", "action_type", "parameter_hash"],
            "state <> 'FAILED'",
        ),
        (
            "uq_ledger_open_action",
            ["user_id", "provider", "action_type", "parameter_hash"],
            "state IN ('INTENDED','SENT','UNKNOWN')",
        ),
    ):
        op.create_index(
            name,
            T,
            columns,
            unique=True,
            postgresql_where=sa.text(where),
            sqlite_where=sa.text(where),
        )
    op.create_index("ix_ledger_user_run_step", T, ["user_id", "run_id", "step_id"])
    if op.get_context().dialect.name != "postgresql":
        return
    own = "user_id = (SELECT auth.uid())"
    op.execute(
        f"ALTER TABLE {T} ADD CONSTRAINT fk_{T}_user_id_users "
        "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE"
    )
    op.execute(f"ALTER TABLE {T} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {T} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {T} FROM PUBLIC, authenticated")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
        f"REVOKE ALL ON {T} FROM anon; END IF; END $$;"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {T} TO authenticated")
    op.execute(f"CREATE POLICY {T}_select_own ON {T} FOR SELECT TO authenticated USING ({own})")
    op.execute(
        f"CREATE POLICY {T}_insert_own ON {T} FOR INSERT TO authenticated WITH CHECK ({own})"
    )
    op.execute(
        f"CREATE POLICY {T}_update_own ON {T} FOR UPDATE TO authenticated "
        f"USING ({own}) WITH CHECK ({own})"
    )
    op.execute("""
        CREATE FUNCTION guard_action_ledger() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.state <> 'INTENDED' THEN RAISE EXCEPTION 'ledger rows start as INTENDED'; END IF;
          ELSIF NOT ((OLD.state = 'INTENDED' AND NEW.state IN ('SENT','FAILED'))
              OR (OLD.state = 'SENT' AND NEW.state IN ('CONFIRMED','FAILED','UNKNOWN'))
              OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('CONFIRMED','FAILED')))
            OR (to_jsonb(NEW) - '{state,evidence,external_reference,updated_at}'::text[])
               IS DISTINCT FROM
               (to_jsonb(OLD) - '{state,evidence,external_reference,updated_at}'::text[])
          THEN RAISE EXCEPTION 'illegal ledger change';
          END IF;
          RETURN NEW; END $$""")
    op.execute(
        f"CREATE TRIGGER guard_action_ledger BEFORE INSERT OR UPDATE ON {T} "
        "FOR EACH ROW EXECUTE FUNCTION guard_action_ledger()"
    )


def downgrade() -> None:
    op.drop_table(T)
    if op.get_context().dialect.name == "postgresql":
        op.execute("DROP FUNCTION IF EXISTS guard_action_ledger()")
