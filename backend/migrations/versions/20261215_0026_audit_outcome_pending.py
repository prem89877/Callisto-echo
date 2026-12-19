"""NEIA Integration decision 9: add a genuine ``pending`` audit outcome.

Revision ID: 0026
Revises: 0025

``audit_logs.outcome`` allowed ``success | denied | error``. NEIA's ``pending`` (approval
requested, human step required) was mapped to ``denied`` and lost information. This migration
only WIDENS the CHECK constraint to ``success | denied | error | pending``:

* existing rows stay valid and are never rewritten (``audit_logs`` is append-only history);
* every other audit writer keeps using the three old values unchanged;
* the constraint name ``ck_audit_logs_outcome_valid`` stays the same.

Downgrade restores the three-value constraint, but refuses to run while ``pending`` rows exist,
because they would violate it and historical audit data is never overwritten or deleted.
"""

import sqlalchemy as sa
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None

_NAME = "ck_audit_logs_outcome_valid"
_NEW = "outcome IN ('success', 'denied', 'error', 'pending')"
_OLD = "outcome IN ('success', 'denied', 'error')"


def _swap(expression: str) -> None:
    context = op.get_context()
    if context.dialect.name == "postgresql":
        op.drop_constraint(_NAME, "audit_logs", type_="check")
        op.create_check_constraint(_NAME, "audit_logs", expression)
    elif context.as_sql:
        # SQLite offline SQL is a smoke-test artifact only; SQLite cannot ALTER CHECKs.
        return
    else:
        with op.batch_alter_table("audit_logs") as batch:
            batch.drop_constraint(_NAME, type_="check")
            batch.create_check_constraint(_NAME, expression)


def upgrade() -> None:
    _swap(_NEW)


def downgrade() -> None:
    if not op.get_context().as_sql:
        pending = (
            op.get_bind()
            .execute(sa.text("SELECT COUNT(*) FROM audit_logs WHERE outcome = 'pending'"))
            .scalar()
        )
        if pending:
            raise RuntimeError(
                "Cannot downgrade 0026: audit_logs has 'pending' rows. "
                "Audit history is never rewritten; keep this revision."
            )
    _swap(_OLD)
