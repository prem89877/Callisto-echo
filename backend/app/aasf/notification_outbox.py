"""AASF producer-owned notification outbox persistence.

This module stages intent/state changes in the caller's transaction. It deliberately
contains no dispatcher, delivery retry engine, provider adapter, or worker loop: the
existing Shared Job Runner must call the dispatch boundary once that dependency is wired.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.aasf.notifications import NotificationRequest, feedback_is_audit_only, outbox_values
from app.db.models.notification_security import AASFNotificationIntent, NotificationDeliveryFeedback
from app.db.rls import attach_aasf_write_context
from app.security.audit import stage_security_event

TERMINAL = frozenset({"ACKNOWLEDGED", "CANCELLED", "SUPERSEDED", "EXPIRED", "QUARANTINED"})


class SREMFeedbackVerifier(Protocol):
    async def verify(
        self,
        *,
        envelope: bytes,
        expected_user_id: UUID,
        expected_event_id: str,
        expected_state: str,
    ) -> bool: ...


async def _trusted_write(session: AsyncSession) -> None:
    if not session.in_transaction():
        await session.begin()
    await attach_aasf_write_context(session)


async def stage_intent(
    session: AsyncSession,
    *,
    user_id: UUID,
    event_id: str,
    request: NotificationRequest,
    supersedes_event_id: str | None = None,
) -> AASFNotificationIntent:
    """Add an intent in the same transaction as its AASF business-state change."""
    values = outbox_values(request, event_id=event_id)
    await _trusted_write(session)
    row = AASFNotificationIntent(user_id=user_id, **values, supersedes_event_id=supersedes_event_id)
    session.add(row)
    await session.flush()
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="aasf_notification_requested",
        outcome="success",
        occurred_at=datetime.now(UTC),
        action_id=event_id,
        target_system="SREM",
        details={
            "notification_type": request.notification_type,
            "priority_class": request.priority_class,
            "business_reference": request.business_reference,
        },
    )
    return row


async def mark_dispatching(
    session: AsyncSession, *, user_id: UUID, event_id: str, now: datetime | None = None
) -> AASFNotificationIntent:
    await _trusted_write(session)
    row = await session.scalar(
        select(AASFNotificationIntent)
        .where(
            AASFNotificationIntent.user_id == user_id,
            AASFNotificationIntent.event_id == event_id,
        )
        .with_for_update()
    )
    if row is None:
        raise LookupError("notification intent not found")
    if row.status not in {"PENDING", "UNCERTAIN"}:
        raise ValueError("notification intent is not dispatchable")
    instant = now or datetime.now(UTC)
    if row.expires_at <= instant:
        row.status = "EXPIRED"
        await stage_security_event(
            session,
            user_id=user_id,
            architecture="AASF",
            event_type="aasf_notification_expired",
            outcome="denied",
            occurred_at=instant,
            action_id=event_id,
            target_system="SREM",
        )
        return row
    row.status = "DISPATCHING"
    row.attempts += 1
    row.last_attempt_at = instant
    row.next_attempt_at = None
    row.last_error_code = None
    return row


async def mark_uncertain(
    session: AsyncSession,
    *,
    user_id: UUID,
    event_id: str,
    error_code: str,
    retry_at: datetime | None = None,
) -> AASFNotificationIntent:
    """Record uncertain transport outcome; caller must reuse the same idempotency key."""
    await _trusted_write(session)
    row = await _get_locked(session, user_id, event_id)
    if row.status not in {"DISPATCHING", "UNCERTAIN"}:
        raise ValueError("only an in-flight/uncertain intent can become uncertain")
    row.status = "UNCERTAIN"
    row.last_error_code = error_code[:80]
    row.next_attempt_at = retry_at
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="aasf_notification_dispatch_uncertain",
        outcome="error",
        occurred_at=datetime.now(UTC),
        action_id=event_id,
        target_system="SREM",
        details={"error_code": error_code[:80], "idempotency_key": row.idempotency_key},
    )
    return row


async def acknowledge_consumer(
    session: AsyncSession, *, user_id: UUID, event_id: str, acknowledged_at: datetime | None = None
) -> AASFNotificationIntent:
    await _trusted_write(session)
    row = await _get_locked(session, user_id, event_id)
    if row.status not in {"DISPATCHING", "UNCERTAIN"}:
        raise ValueError("consumer acknowledgement is not valid for this state")
    row.status = "ACKNOWLEDGED"
    row.consumer_ack_at = acknowledged_at or datetime.now(UTC)
    row.next_attempt_at = None
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="aasf_notification_consumer_acknowledged",
        outcome="success",
        occurred_at=row.consumer_ack_at,
        action_id=event_id,
        target_system="SREM",
    )
    return row


async def quarantine(
    session: AsyncSession, *, user_id: UUID, event_id: str, reason: str, now: datetime | None = None
) -> AASFNotificationIntent:
    await _trusted_write(session)
    row = await _get_locked(session, user_id, event_id)
    if row.status in TERMINAL:
        raise ValueError("terminal notification intent cannot be quarantined")
    row.status = "QUARANTINED"
    row.quarantined_at = now or datetime.now(UTC)
    row.quarantine_reason = reason[:240]
    row.next_attempt_at = None
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="aasf_notification_quarantined",
        outcome="error",
        occurred_at=row.quarantined_at,
        action_id=event_id,
        target_system="SREM",
        details={"reason": reason[:240]},
    )
    return row


async def cancel_by_business_reference(
    session: AsyncSession,
    *,
    user_id: UUID,
    business_reference: str,
    reason: str,
    now: datetime | None = None,
) -> int:
    """Cancel notifications only; this never touches the underlying business action."""
    if not business_reference:
        raise ValueError("business_reference required")
    await _trusted_write(session)
    rows = (
        await session.scalars(
            select(AASFNotificationIntent)
            .where(
                AASFNotificationIntent.user_id == user_id,
                AASFNotificationIntent.business_reference == business_reference,
                AASFNotificationIntent.status.not_in(TERMINAL),
            )
            .with_for_update()
        )
    ).all()
    instant = now or datetime.now(UTC)
    for row in rows:
        row.status = "CANCELLED"
        row.cancelled_at = instant
        row.cancellation_reason = reason[:240]
        row.next_attempt_at = None
        await stage_security_event(
            session,
            user_id=user_id,
            architecture="AASF",
            event_type="aasf_notification_cancelled",
            outcome="success",
            occurred_at=instant,
            action_id=row.event_id,
            target_system="SREM",
            details={
                "business_reference": business_reference,
                "reason": reason[:240],
                "business_action_cancelled": False,
            },
        )
    return len(rows)


async def supersede_by_business_reference(
    session: AsyncSession,
    *,
    user_id: UUID,
    business_reference: str,
    replacement_event_id: str,
    reason: str = "superseded",
    now: datetime | None = None,
) -> int:
    """Mark old notices superseded; replacement intent must be staged by the caller."""
    if not business_reference or not replacement_event_id:
        raise ValueError("business_reference and replacement_event_id are required")
    await _trusted_write(session)
    rows = (
        await session.scalars(
            select(AASFNotificationIntent)
            .where(
                AASFNotificationIntent.user_id == user_id,
                AASFNotificationIntent.business_reference == business_reference,
                AASFNotificationIntent.event_id != replacement_event_id,
                AASFNotificationIntent.status.not_in(TERMINAL),
            )
            .with_for_update()
        )
    ).all()
    instant = now or datetime.now(UTC)
    for row in rows:
        row.status = "SUPERSEDED"
        row.superseded_by_event_id = replacement_event_id
        row.cancelled_at = instant
        row.cancellation_reason = reason[:240]
        row.next_attempt_at = None
        await stage_security_event(
            session,
            user_id=user_id,
            architecture="AASF",
            event_type="aasf_notification_superseded",
            outcome="success",
            occurred_at=instant,
            action_id=row.event_id,
            target_system="SREM",
            details={
                "business_reference": business_reference,
                "replacement_event_id": replacement_event_id,
            },
        )
    return len(rows)


async def stage_delivery_feedback(
    session: AsyncSession,
    *,
    user_id: UUID,
    event_id: str,
    state: str,
    received_at: datetime | None = None,
    provider_reference: str | None = None,
    envelope: bytes,
    verifier: SREMFeedbackVerifier,
) -> NotificationDeliveryFeedback:
    """Persist verified SREM feedback as evidence only; never changes approval/action state.

    The SREM envelope schema and signature algorithm are deliberately owned by SREM;
    AASF requires an injected verifier and does not invent a wire format.
    """
    feedback_is_audit_only(state)
    if not await verifier.verify(
        envelope=envelope,
        expected_user_id=user_id,
        expected_event_id=event_id,
        expected_state=state,
    ):
        raise PermissionError("SREM feedback authentication failed")
    await _trusted_write(session)
    row = NotificationDeliveryFeedback(
        user_id=user_id,
        event_id=event_id,
        state=state,
        received_at=received_at or datetime.now(UTC),
        provider_reference=provider_reference,
        informational_only=True,
    )
    session.add(row)
    await session.flush()
    intent = await session.scalar(
        select(AASFNotificationIntent).where(
            AASFNotificationIntent.user_id == user_id, AASFNotificationIntent.event_id == event_id
        )
    )
    details = {"event_id": event_id, "delivery_state": state}
    if intent is not None:
        details["priority_class"] = intent.priority_class
        details["notification_type"] = intent.notification_type
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="SREM",
        event_type="notification_delivery_state",
        outcome="error" if state == "FAILED_FINAL" else "success",
        occurred_at=row.received_at,
        action_id=event_id,
        target_system="SREM",
        details=details,
    )
    return row


async def stage_p0_push_suppressed(
    session: AsyncSession, *, user_id: UUID, business_reference: str, reason: str
) -> None:
    """Record D44 suppression evidence; in-app eligibility is handled by SREM."""
    if not business_reference:
        raise ValueError("business_reference required")
    await _trusted_write(session)
    await stage_security_event(
        session,
        user_id=user_id,
        architecture="AASF",
        event_type="p0_push_suppressed",
        outcome="success",
        occurred_at=datetime.now(UTC),
        target_system="SREM",
        details={
            "business_reference": business_reference,
            "reason": reason[:120],
            "in_app_eligibility_unchanged": True,
            "automatic_escalation": False,
        },
    )


async def _get_locked(
    session: AsyncSession, user_id: UUID, event_id: str
) -> AASFNotificationIntent:
    row = await session.scalar(
        select(AASFNotificationIntent)
        .where(
            AASFNotificationIntent.user_id == user_id,
            AASFNotificationIntent.event_id == event_id,
        )
        .with_for_update()
    )
    if row is None:
        raise LookupError("notification intent not found")
    return row
