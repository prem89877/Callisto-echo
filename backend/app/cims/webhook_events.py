"""Database-backed webhook event dedup (UNIQUE provider + event_id).

``record_webhook_event`` returns True for the first delivery and False for a duplicate, in one
atomic INSERT, so concurrent duplicate deliveries have exactly one winner. No payment route is
enabled by this module.
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.razorpay_contract import valid_event_id


async def record_webhook_event(
    session: AsyncSession, *, provider: str, event_id: str, event_type: str
) -> bool:
    if not provider or len(provider) > 32 or not valid_event_id(event_id):
        raise ValueError("invalid webhook provider or event id")
    if not event_type or len(event_type) > 64:
        raise ValueError("invalid webhook event type")
    result = await session.execute(
        text(
            "INSERT INTO webhook_events (id, provider, event_id, event_type) "
            "VALUES (:id, :provider, :event_id, :event_type) "
            "ON CONFLICT (provider, event_id) DO NOTHING"
        ),
        {
            "id": uuid.uuid4(),
            "provider": provider,
            "event_id": event_id,
            "event_type": event_type,
        },
    )
    return bool(result.rowcount == 1)  # type: ignore[attr-defined]
