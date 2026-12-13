"""Append-only, versioned consent evidence. Withdrawal is a new event, never an update."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.notification_security import SecurityConsent
from app.db.rls import attach_aasf_write_context
from app.security.audit import stage_security_event


async def record_consent_event(
    session: AsyncSession,
    *,
    user_id: UUID,
    purpose: str,
    version: str,
    granted: bool,
    source: str,
    recorded_at: datetime | None = None,
) -> SecurityConsent:
    if not purpose or not version or not source:
        raise ValueError("consent purpose, version and source are required")
    if not session.in_transaction():
        await session.begin()
    await attach_aasf_write_context(session)
    instant = recorded_at or datetime.now(UTC)
    event = SecurityConsent(
        user_id=user_id,
        purpose=purpose[:100],
        version=version[:64],
        granted=granted,
        recorded_at=instant,
        source=source[:40],
    )
    session.add(event)
    await session.flush()
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="consent_granted" if granted else "consent_withdrawn",
        outcome="success",
        occurred_at=instant,
        details={"purpose": purpose[:100], "version": version[:64], "source": source[:40]},
    )
    return event
