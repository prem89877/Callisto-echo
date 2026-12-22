"""CIMS credentials (three CM2 categories) and multi-window PostgreSQL rate limits.

Backend-only tables: RLS forced, service_role policy, nothing for anon/authenticated.
Existing ``cims_rate_limits`` rows move to the policy and window tables.

Revision ID: 0034
Revises: 0033
"""

import sqlalchemy as sa
from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None

_STATUS = "status IN ('active','revoked','reauth_required')"
_ENV = "environment IN ('sandbox','production')"
_USER_TABLES = ("cims_user_oauth_grants", "cims_user_browser_sessions")
_GRANTS = {
    "cims_platform_credentials": "SELECT, INSERT, UPDATE",
    "cims_user_oauth_grants": "SELECT, INSERT, UPDATE",
    "cims_user_browser_sessions": "SELECT, INSERT, UPDATE",
    "cims_credential_audit_events": "SELECT, INSERT",
    "cims_rate_limit_policies": "SELECT, INSERT, UPDATE",
    "cims_rate_limit_windows": "SELECT, INSERT, UPDATE, DELETE",
    "cims_rate_limit_leases": "SELECT, INSERT, DELETE",
}


def _provider(primary_key: bool = False) -> sa.Column:
    return sa.Column(
        "provider_id",
        sa.String(128),
        sa.ForeignKey("cims_providers.id", ondelete="CASCADE"),
        primary_key=primary_key,
        nullable=False,
    )


def _credential(name: str, unique: tuple[str, ...], unique_name: str, *extra: object) -> None:
    op.create_table(
        name,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _provider(),
        sa.Column("environment", sa.String(16), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("expires_at", sa.Float()),
        sa.Column("rotated_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        *extra,
        sa.UniqueConstraint(*unique, name=unique_name),
        sa.CheckConstraint(_STATUS, name="status"),
        sa.CheckConstraint(_ENV, name="environment"),
    )


def upgrade() -> None:
    _credential(
        "cims_platform_credentials",
        ("provider_id", "environment", "auth_type"),
        "uq_cims_platform_cred",
        sa.Column("auth_type", sa.String(20), nullable=False),
        sa.Column("secret_ciphertext", sa.Text(), nullable=False),
        sa.CheckConstraint("auth_type IN ('api_key','oauth2_client')", name="auth_type"),
    )
    _credential(
        "cims_user_oauth_grants",
        ("user_id", "provider_id", "environment"),
        "uq_cims_oauth_grant",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("access_ciphertext", sa.Text(), nullable=False),
        sa.Column("refresh_ciphertext", sa.Text()),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("refresh_lease", sa.String(36)),
        sa.Column("refresh_lease_until", sa.Float(), nullable=False, server_default="0"),
    )
    _credential(
        "cims_user_browser_sessions",
        ("user_id", "provider_id", "environment"),
        "uq_cims_browser_session",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("ref_ciphertext", sa.Text(), nullable=False),
    )
    op.create_table(
        "cims_credential_audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(64)),
        sa.Column("provider_id", sa.String(128), nullable=False),
        sa.Column("subject_id", sa.String(128)),
        sa.Column("correlation_id", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index(
        "ix_cims_credential_audit_events_provider_id",
        "cims_credential_audit_events",
        ["provider_id"],
    )
    op.create_table(
        "cims_rate_limit_policies",
        _provider(primary_key=True),
        sa.Column("operation_id", sa.String(160), primary_key=True),
        sa.Column("max_concurrency", sa.Integer()),
        sa.Column("blocked_until", sa.Float(), nullable=False, server_default="0"),
        sa.Column("strikes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source", sa.String(500)),
        sa.CheckConstraint("max_concurrency IS NULL OR max_concurrency > 0", name="concurrency"),
        sa.CheckConstraint("strikes >= 0", name="strikes"),
    )
    op.create_table(
        "cims_rate_limit_windows",
        _provider(primary_key=True),
        sa.Column("operation_id", sa.String(160), primary_key=True),
        sa.Column("window_seconds", sa.Integer(), primary_key=True),
        sa.Column("max_calls", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.Float(), nullable=False, server_default="0"),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
        sa.CheckConstraint("max_calls > 0 AND window_seconds > 0 AND used >= 0", name="bounds"),
    )
    op.create_table(
        "cims_rate_limit_leases",
        sa.Column("id", sa.String(36), primary_key=True),
        _provider(),
        sa.Column("operation_id", sa.String(160), nullable=False),
        sa.Column("expires_at", sa.Float(), nullable=False),
    )
    op.create_index(
        "ix_cims_rate_limit_leases_key",
        "cims_rate_limit_leases",
        ["provider_id", "operation_id"],
    )
    postgres = op.get_context().dialect.name == "postgresql"
    if postgres:
        for table, grants in _GRANTS.items():
            _lock_down(table, grants)
        for table in _USER_TABLES:
            op.execute(
                f"ALTER TABLE public.{table} ADD CONSTRAINT fk_{table}_user "
                "FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE"
            )
        # 0033 forces RLS with a service_role-only policy; lift FORCE so the owner can copy.
        op.execute("ALTER TABLE public.cims_rate_limits NO FORCE ROW LEVEL SECURITY")
        for table in ("cims_rate_limit_policies", "cims_rate_limit_windows"):
            op.execute(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY")
    op.execute(
        "INSERT INTO cims_rate_limit_policies (provider_id, operation_id, source) "
        "SELECT provider_id, operation_id, 'migrated_from_0033' FROM cims_rate_limits"
    )
    op.execute(
        "INSERT INTO cims_rate_limit_windows "
        "(provider_id, operation_id, window_seconds, max_calls, window_start, used) "
        "SELECT provider_id, operation_id, window_seconds, max_calls, window_start, used "
        "FROM cims_rate_limits"
    )
    if postgres:
        for table in ("cims_rate_limit_policies", "cims_rate_limit_windows"):
            op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.drop_table("cims_rate_limits")


def _lock_down(table: str, grants: str) -> None:
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE public.{table} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE public.{table} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON TABLE public.{table} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"REVOKE ALL ON TABLE public.{table} FROM service_role; "
        f"GRANT {grants} ON TABLE public.{table} TO service_role; "
        f"CREATE POLICY {table}_service ON public.{table} TO service_role "
        "USING (true) WITH CHECK (true); END IF; END $$;"
    )


def downgrade() -> None:
    """Restores the 0033 table (empty: unconfigured limits deny, which is the safe state)."""
    op.create_table(
        "cims_rate_limits",
        sa.Column("provider_id", sa.String(128), primary_key=True),
        sa.Column("operation_id", sa.String(160), primary_key=True),
        sa.Column("max_calls", sa.Integer(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
        sa.ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_rate_limit_operation",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("max_calls > 0 AND window_seconds > 0 AND used >= 0", name="bounds"),
    )
    if op.get_context().dialect.name == "postgresql":
        _lock_down("cims_rate_limits", "SELECT, INSERT, UPDATE")
    for table in reversed(tuple(_GRANTS)):
        op.drop_table(table)
