"""Block direct API-role writes to financial records.

Revision ID: 0028
Revises: 0027

``authenticated`` could INSERT/UPDATE its own ``payment_records`` and ``booking_orders``
through PostgREST, including status and amounts. Writes now require the trusted-backend
marker ``app.callisto_internal`` (same guard as the sensitive verification tables).
Reads and RLS policies are unchanged.
"""

from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None

TABLES = ("payment_records", "booking_orders")


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    for table in TABLES:
        op.execute(
            f"CREATE TRIGGER guard_{table}_write BEFORE INSERT OR UPDATE ON public.{table} "
            "FOR EACH ROW EXECUTE FUNCTION public.guard_sensitive_verification_write()"
        )


def downgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    for table in TABLES:
        op.execute(f"DROP TRIGGER guard_{table}_write ON public.{table}")
