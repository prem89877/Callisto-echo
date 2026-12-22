"""Outbox delivery of verified events to their owning module.

Delivery is at-least-once: handlers must be idempotent on ``(endpoint_id, event_id)``.
CIMS starts no background loop; a scheduler calls ``dispatch_due``. A module without a
registered handler is not wired, so its rows stay pending and keep their attempts.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.db_util import as_utc
from app.db.models.cims_webhooks_usage import WebhookOutboxRow, WebhookReceiptRow

log = logging.getLogger("callisto.audit")

MAX_ATTEMPTS: Final = 5
LEASE_SECONDS: Final = 60
MIN_RETENTION_DAYS: Final = 7


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    receipt_id: uuid.UUID
    endpoint_id: str
    provider_id: str
    event_id: str
    event_type: str
    entity_ref: str | None
    occurred_at: datetime | None
    received_at: datetime
    out_of_order: bool
    data: dict[str, Any]


Handler = Callable[[NormalizedEvent], Awaitable[None]]


def _envelope(row: WebhookReceiptRow) -> NormalizedEvent:
    return NormalizedEvent(
        receipt_id=row.id,
        endpoint_id=row.endpoint_id,
        provider_id=row.provider_id,
        event_id=row.event_id,
        event_type=row.event_type,
        entity_ref=row.entity_ref,
        occurred_at=as_utc(row.occurred_at) if row.occurred_at else None,
        received_at=as_utc(row.received_at),
        out_of_order=row.out_of_order,
        data=dict(row.data),
    )


async def dispatch_due(
    factory: async_sessionmaker[AsyncSession],
    handlers: Mapping[str, Handler],
    *,
    limit: int = 20,
    now: datetime | None = None,
) -> int:
    """Deliver due rows and return how many were delivered."""
    if not handlers:
        return 0
    now = now or datetime.now(UTC)
    async with factory() as session:
        due = (
            await session.execute(
                select(
                    WebhookOutboxRow.receipt_id,
                    WebhookOutboxRow.status,
                    WebhookOutboxRow.attempts,
                    WebhookOutboxRow.target_module,
                )
                .where(
                    WebhookOutboxRow.status.in_(("pending", "leased")),
                    WebhookOutboxRow.next_attempt_at <= now,
                    WebhookOutboxRow.target_module.in_(tuple(handlers)),
                )
                .order_by(WebhookOutboxRow.next_attempt_at)
                .limit(limit)
            )
        ).all()
    delivered = 0
    for receipt_id, status, attempts, module in due:
        token = str(uuid.uuid4())
        async with factory() as session:
            claim = await session.execute(
                update(WebhookOutboxRow)
                .where(
                    WebhookOutboxRow.receipt_id == receipt_id,
                    WebhookOutboxRow.status == status,
                    WebhookOutboxRow.attempts == attempts,
                )
                .values(
                    status="leased",
                    lease_token=token,
                    attempts=attempts + 1,
                    next_attempt_at=now + timedelta(seconds=LEASE_SECONDS),
                )
            )
            if claim.rowcount != 1:  # type: ignore[attr-defined]
                await session.rollback()
                continue
            receipt = await session.get(WebhookReceiptRow, receipt_id)
            assert receipt is not None
            event = _envelope(receipt)
            await session.commit()
        error = None
        try:
            await handlers[module](event)
        except Exception as exc:  # the handler is another module's code
            error = type(exc).__name__[:64]
            log.warning("cims webhook delivery failed module=%s code=%s", module, error)
        dead = error is not None and attempts + 1 >= MAX_ATTEMPTS
        values: dict[str, Any] = {"lease_token": None, "last_error_code": error}
        if error is None:
            values["status"] = "delivered"
        else:
            values["status"] = "dead" if dead else "pending"
            values["next_attempt_at"] = now + timedelta(seconds=min(3600, 30 * 2**attempts))
        async with factory() as session:
            done = await session.execute(
                update(WebhookOutboxRow)
                .where(
                    WebhookOutboxRow.receipt_id == receipt_id,
                    WebhookOutboxRow.lease_token == token,
                )
                .values(**values)
            )
            if done.rowcount == 1:  # type: ignore[attr-defined]
                if error is None or dead:
                    await session.execute(
                        update(WebhookReceiptRow)
                        .where(WebhookReceiptRow.id == receipt_id)
                        .values(status="dead" if dead else "processed")
                    )
                delivered += error is None
            await session.commit()
    return delivered


async def purge_receipts(
    session: AsyncSession, *, retention_days: int, now: datetime | None = None
) -> int:
    """Delete old processed or quarantined receipts. The caller commits.

    Replay protection only lasts as long as the receipt: keep the retention longer than the
    provider's redelivery window.
    """
    if retention_days < MIN_RETENTION_DAYS:
        raise ValueError(f"retention_days must be at least {MIN_RETENTION_DAYS}")
    cutoff = (now or datetime.now(UTC)) - timedelta(days=retention_days)
    old = select(WebhookReceiptRow.id).where(
        WebhookReceiptRow.received_at < cutoff,
        WebhookReceiptRow.status.in_(("processed", "quarantined")),
    )
    await session.execute(delete(WebhookOutboxRow).where(WebhookOutboxRow.receipt_id.in_(old)))
    result = await session.execute(delete(WebhookReceiptRow).where(WebhookReceiptRow.id.in_(old)))
    return int(result.rowcount)  # type: ignore[attr-defined]
