"""Binds the authenticated user to a database session so PostgreSQL RLS applies.

Why: the backend connects with a privileged database role that can bypass Row Level
Security. For every transaction of a user-scoped session we therefore (1) publish the
verified user id the way Supabase's ``auth.uid()`` expects and (2) ``SET LOCAL ROLE
authenticated`` so RLS policies are enforced even if application code forgets a filter.
Application-level ``user_id`` filters are kept as a second, independent layer.

The listener runs on ``after_begin``, so it also applies to every new transaction after a
``commit()``. Both settings are transaction-local (``set_config(..., true)`` and
``SET LOCAL``), which is also safe with the Supabase transaction pooler.
"""

import json
import uuid
from typing import Final

from sqlalchemy import event, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, SessionTransaction

RLS_ROLE: Final = "authenticated"

_SET_CLAIMS: Final = text(
    "SELECT set_config('request.jwt.claim.sub', :sub, true), "
    "set_config('request.jwt.claim.role', :role, true), "
    "set_config('request.jwt.claims', :claims, true)"
)
_SET_ROLE: Final = text(f"SET LOCAL ROLE {RLS_ROLE}")


def attach_user_context(session: AsyncSession, user_id: uuid.UUID) -> bool:
    """Make every transaction of ``session`` run as ``user_id`` under RLS.

    Returns ``True`` on PostgreSQL. On other dialects (the SQLite test database) RLS does
    not exist, so nothing is attached and ``False`` is returned; ownership filters in the
    queries remain the only protection there.

    Must be called before the session executes anything.
    """
    sync_session = session.sync_session
    if sync_session.get_bind().dialect.name != "postgresql":
        return False
    if sync_session.in_transaction():
        raise RuntimeError("attach_user_context must be called before the session is used.")

    params = {
        "sub": str(user_id),
        "role": RLS_ROLE,
        "claims": json.dumps({"sub": str(user_id), "role": RLS_ROLE}),
    }

    def _apply(_session: Session, _transaction: SessionTransaction, connection: Connection) -> None:
        connection.execute(_SET_CLAIMS, params)
        connection.execute(_SET_ROLE)

    event.listen(sync_session, "after_begin", _apply)
    sync_session.info["callisto_user_context_attached"] = True
    sync_session.info["callisto_user_id"] = str(user_id)
    return True


async def attach_aasf_write_context(session: AsyncSession) -> None:
    """Mark the current authenticated transaction as a trusted AASF backend write.

    Call only from server-side AASF/SREM-authenticated service code after
    ``attach_user_context``. PostgREST/user request handlers must never call this.
    The transaction-local marker is cleared automatically at commit/rollback.
    """
    if session.sync_session.get_bind().dialect.name != "postgresql":
        return
    if not session.sync_session.info.get("callisto_user_context_attached"):
        raise RuntimeError("AASF writes require attach_user_context with a verified user first")
    # Starting the transaction here fires the attach_user_context after_begin listener
    # before the privileged marker is set. The marker is transaction-local and disappears
    # automatically on commit/rollback; never accept it from a request parameter/header.
    if not session.sync_session.in_transaction():
        await session.execute(text("SELECT 1"))
    await session.execute(text("SELECT set_config('app.aasf_internal_write', 'on', true)"))


async def attach_umcs_write_context(session: AsyncSession) -> None:
    """Mark the current authenticated transaction as a trusted UMCS backend write.

    Call only from server-side UMCS repository/lifecycle code after
    ``attach_user_context``. PostgREST/user request handlers must never call this.
    The transaction-local marker is cleared automatically at commit/rollback.
    """
    if session.sync_session.get_bind().dialect.name != "postgresql":
        return
    if not session.sync_session.info.get("callisto_user_context_attached"):
        raise RuntimeError("UMCS writes require attach_user_context with a verified user first")
    if not session.sync_session.in_transaction():
        await session.execute(text("SELECT 1"))
    await session.execute(text("SELECT set_config('app.umcs_internal_write', 'on', true)"))
