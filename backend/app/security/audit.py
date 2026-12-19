"""Sensitive-operation access logging.

Two ways to write an audit row:

* ``stage``: adds the row to the CALLER's session, so a successful change and its audit row
  commit together or not at all (fail closed).
* ``record_access``: writes in its OWN short transaction (bound to the same user, so RLS
  applies) so that a *denied* or *failed* attempt is still recorded although the request
  transaction is rolled back. A failure here is logged and does not hide the real response.

Details are stripped of forbidden keys and redacted first.
"""

import logging
import uuid
from typing import TYPE_CHECKING, Any, Final, Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.user_data import AuditLog
from app.db.rls import attach_user_context
from app.security.forbidden_fields import strip_forbidden_keys
from app.security.redaction import redact_value

if TYPE_CHECKING:
    from app.db.models.notification_security import SecurityAuditEvent

logger = logging.getLogger("callisto.audit")

# "pending": an action waits for a human (approval / handoff). Not a denial, not a success.
Outcome = Literal["success", "denied", "error", "pending"]
_MAX_DETAILS_CHARS: Final = 4000


def sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    cleaned = redact_value(strip_forbidden_keys(details or {}))
    if not isinstance(cleaned, dict) or len(repr(cleaned)) > _MAX_DETAILS_CHARS:
        return {"truncated": True}
    return cleaned


def stage(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    action: str,
    resource_type: str,
    outcome: Outcome,
    resource_id: uuid.UUID | str | None = None,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Add an audit row to ``session`` (committed together with the caller's change)."""
    row = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        outcome=outcome,
        request_id=request_id,
        details=sanitize_details(details),
    )
    session.add(row)
    return row


async def record_access(
    session_factory: async_sessionmaker[AsyncSession] | None,
    *,
    user_id: uuid.UUID,
    action: str,
    resource_type: str,
    outcome: Outcome,
    resource_id: uuid.UUID | str | None = None,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> bool:
    """Write one audit row in its own transaction. Returns ``False`` (and logs) on failure."""
    try:
        if session_factory is None:
            raise RuntimeError("database not configured")
        async with session_factory() as session:
            attach_user_context(session, user_id)
            stage(
                session,
                user_id=user_id,
                action=action,
                resource_type=resource_type,
                outcome=outcome,
                resource_id=resource_id,
                request_id=request_id,
                details=details,
            )
            await session.commit()
    except Exception:
        logger.error("Failed to write audit record for action=%s", action)
        return False
    return True


async def stage_security_event(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    architecture: str,
    event_type: str,
    outcome: str,
    occurred_at: Any,
    wore_run_id: str | None = None,
    step_id: str | None = None,
    action_id: str | None = None,
    target_system: str | None = None,
    approval_reference: str | None = None,
    policy_version: str | None = None,
    execution_result: str | None = None,
    verification_result: str | None = None,
    failure_code: str | None = None,
    retention_until: Any | None = None,
    retention_policy_version: str | None = None,
    details: dict[str, Any] | None = None,
) -> "SecurityAuditEvent":
    """Append a structured audit event in the caller transaction.

    The unique (user_id,event_sequence) constraint detects concurrent sequence races;
    callers must retry the audit transaction, never silently overwrite an event.
    """
    from sqlalchemy import func, select

    from app.db.models.notification_security import SecurityAuditEvent

    current = await session.scalar(
        select(func.max(SecurityAuditEvent.event_sequence)).where(
            SecurityAuditEvent.user_id == user_id
        )
    )
    row = SecurityAuditEvent(
        user_id=user_id,
        event_sequence=(current or 0) + 1,
        architecture=architecture,
        event_type=event_type,
        outcome=outcome,
        occurred_at=occurred_at,
        wore_run_id=wore_run_id,
        step_id=step_id,
        action_id=action_id,
        target_system=target_system,
        approval_reference=approval_reference,
        policy_version=policy_version,
        execution_result=execution_result,
        verification_result=verification_result,
        failure_code=failure_code,
        retention_until=retention_until,
        retention_policy_version=retention_policy_version,
        details=sanitize_details(details),
    )
    session.add(row)
    return row


async def purge_expired_security_audit_events(session: AsyncSession) -> int:
    """Delete expired ``security_audit_events`` rows via the DB-owned purge function.

    PostgreSQL only. Rows with ``retention_until IS NULL`` are never purged. The caller's DB role
    must be ``service_role`` (EXECUTE is granted to nobody else). Run externally/manually: there
    is no scheduler. Returns the number of deleted rows; commits the session.
    """
    if session.get_bind().dialect.name != "postgresql":
        raise RuntimeError("audit_purge_requires_postgresql")
    result = await session.execute(text("SELECT public.security_audit_events_purge_expired()"))
    deleted = int(result.scalar_one())
    await session.commit()
    return deleted
