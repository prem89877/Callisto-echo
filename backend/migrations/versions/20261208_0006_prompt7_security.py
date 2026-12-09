"""Prompt 7: sensitive verification and configurable high-value policies.

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _rls(table: str, *, write: bool) -> None:
    own = "user_id = (SELECT auth.uid())"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, authenticated")
    op.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN "
               f"REVOKE ALL ON {table} FROM anon; END IF; END $$;")
    grants = "SELECT" if not write else "SELECT, INSERT, UPDATE"
    op.execute(f"GRANT {grants} ON {table} TO authenticated")
    op.execute(
            f"CREATE POLICY {table}_select_own ON {table} FOR SELECT TO authenticated "
            f"USING ({own})")
    if write:
        op.execute(
                f"CREATE POLICY {table}_insert_own ON {table} FOR INSERT TO authenticated WITH "
                f"CHECK ({own})")
        op.execute(
                f"CREATE POLICY {table}_update_own ON {table} FOR UPDATE TO authenticated USING "
                f"({own}) WITH CHECK ({own})")


def upgrade() -> None:
    op.create_table("email_otp_challenges",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False), sa.Column("code_digest", sa.String(64),
                                                                      nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.CheckConstraint("attempts >= 0 AND attempts <= 5",
                           name="ck_email_otp_challenges_attempts_range"))
    op.create_index("ix_email_otp_challenges_user_id", "email_otp_challenges", ["user_id"])
    op.create_index("ix_email_otp_challenges_session_id", "email_otp_challenges", ["session_id"])

    op.create_table("sensitive_verifications",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False), sa.Column("session_id", sa.Uuid(),
                                                                      nullable=False),
        sa.Column("verification_method", sa.String(40), nullable=False),
        sa.Column("verification_reference", sa.String(128), nullable=False),
        sa.Column("audit_metadata", sa.JSON(), nullable=False),
        sa.CheckConstraint("status IN ('ACTIVE','EXPIRED','REVOKED')",
                           name="ck_sensitive_verifications_status_valid"),
        sa.CheckConstraint("expires_at > verified_at",
                           name="ck_sensitive_verifications_expiry_after_verified"))
    op.create_index("ix_sensitive_verifications_user_id", "sensitive_verifications", ["user_id"])
    op.create_index("ix_sensitive_verifications_session_id", "sensitive_verifications",
                    ["session_id"])

    op.create_table("data_classification_records",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("resource_type", sa.String(80), nullable=False), sa.Column("resource_id",
                sa.String(128), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False), sa.Column("reason",
                sa.String(1000), nullable=False),
        sa.Column("classified_by", sa.String(40), nullable=False, server_default="AISL"),
        sa.Column("policy_version", sa.String(64), nullable=False),
        sa.Column("classified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.CheckConstraint("classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL','SECRET')",
                           name="ck_data_classification_records_classification_canonical"))
    op.create_index("ix_data_classification_records_user_id", "data_classification_records",
                    ["user_id"])
    op.create_index("ix_data_classification_resource", "data_classification_records", ["user_id",
            "resource_type", "resource_id"])

    op.create_table("high_value_threshold_policies",
        sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("user_id", sa.Uuid(),
                                                                nullable=False),
        sa.Column("currency", sa.String(3), nullable=False, server_default="INR"),
        sa.Column("threshold_minor", sa.BigInteger(), nullable=False), sa.Column("user_scope",
                                                                                 sa.String(128)),
        sa.Column("action_category", sa.String(80), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("policy_version", sa.String(64), nullable=False), sa.Column("configured_by",
                sa.String(128), nullable=False),
        sa.Column("authorized_change", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("audit_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.CheckConstraint("threshold_minor >= 0",
                           name="ck_high_value_threshold_policies_threshold_nonnegative"),
        sa.CheckConstraint("length(currency) = 3",
                           name="ck_high_value_threshold_policies_currency_iso_code"))
    op.create_index("ix_high_value_threshold_policies_user_id", "high_value_threshold_policies",
                    ["user_id"])
    op.create_index("ix_threshold_currency_action_effective", "high_value_threshold_policies",
                    ["currency", "action_category", "effective_at"])

    if op.get_context().dialect.name != "postgresql":
        return
    for table in ("email_otp_challenges", "sensitive_verifications",
                  "high_value_threshold_policies", "data_classification_records"):
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_user_id_users "
                   "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE")
    _rls("email_otp_challenges", write=True)
    _rls("sensitive_verifications", write=True)
    _rls("high_value_threshold_policies", write=True)
    _rls("data_classification_records", write=True)
    op.execute(
            "DROP POLICY high_value_threshold_policies_select_own ON high_value_threshold_policies")
    op.execute(
            "CREATE POLICY high_value_threshold_policies_select_applicable ON "
            "high_value_threshold_policies "
               "FOR SELECT TO authenticated USING (user_scope IS NULL OR user_scope = (SELECT "
               "auth.uid())::text)")
    # RLS alone is insufficient for OTP/session proof: only the trusted backend transaction
    # sets this transaction-local marker before writes. PostgREST users cannot set arbitrary GUCs.
    op.execute("""
      CREATE FUNCTION guard_sensitive_verification_write() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog AS $$ BEGIN
        IF current_setting('app.callisto_internal', true) IS DISTINCT FROM 'true' THEN
          RAISE EXCEPTION 'sensitive verification writes require trusted backend';
        END IF;
        RETURN NEW;
      END $$
    """)
    for table in ("email_otp_challenges", "sensitive_verifications",
                  "high_value_threshold_policies", "data_classification_records"):
        op.execute(f"CREATE TRIGGER guard_{table}_write BEFORE INSERT OR UPDATE ON {table} "
                   "FOR EACH ROW EXECUTE FUNCTION guard_sensitive_verification_write()")


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        for table in ("email_otp_challenges", "sensitive_verifications",
                      "high_value_threshold_policies", "data_classification_records"):
            op.execute(f"DROP TRIGGER IF EXISTS guard_{table}_write ON {table}")
        op.execute("DROP FUNCTION IF EXISTS guard_sensitive_verification_write()")
    op.drop_table("high_value_threshold_policies")
    op.drop_table("data_classification_records")
    op.drop_table("sensitive_verifications")
    op.drop_table("email_otp_challenges")
