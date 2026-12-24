"""TOME notification intent/outbox (NR-M08, NR-M14/NR-M17).

TOME owns event identity, idempotency key, acknowledgement, retry state and quarantine. SREM
owns notification identity, delivery, inbox and preferences; none of that is stored here.

[IMPLEMENTATION-PENDING] Shared Job Runner and SREM Notification Service are not in the
repository: nothing schedules ``OutboxDispatcher.run`` and no live adapter exists.
[VALIDATE WITH TOME] recipient mapping fields: only the task owner can be resolved, because
TOME has no task membership. Shared/assigned types are registered but cannot be enqueued.
"""

import hashlib
import logging
import uuid
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.db.models.user_data import Task
from app.security.ownership import get_owned, owned_select
from app.tome.models import NotificationOutbox
from app.tome.ports import NotificationIntent, SremNotificationPort, SubmitOutcome

logger = logging.getLogger("callisto.tome.outbox")

SCHEMA_VERSION = 1
CONSUMER = "srem.notification"
MAX_ATTEMPTS = 5  # NOT_SPECIFIED_IN_DOCUMENT: implementation default
REGISTERED = {
    "task.sync_conflict": "task_owner",
    "task.shared": "task_member",
    "task.assigned": "task_member",
}


async def enqueue(
    session: AsyncSession,
    user_id: uuid.UUID,
    task_id: uuid.UUID,
    event_type: str,
    source_marker: str,
) -> NotificationOutbox:
    """Add the intent to the caller's transaction; the caller commits.

    There is deliberately no recipient argument: the recipient comes from task ownership.
    """
    role = REGISTERED.get(event_type)
    if role is None:
        raise AppError("Unknown notification type.", status_code=422, code="unknown_type")
    if role != "task_owner":
        raise AppError(
            "Recipient mapping is not available yet.",
            status_code=503,
            code="recipient_mapping_unresolved",
        )
    if await get_owned(session, Task, task_id, user_id) is None:
        raise AppError("Task not found.", status_code=404, code="not_found")
    key = hashlib.sha256(
        f"tome:{SCHEMA_VERSION}:{CONSUMER}:{event_type}:{task_id}:{source_marker}".encode()
    ).hexdigest()
    query = owned_select(NotificationOutbox, user_id).where(
        NotificationOutbox.idempotency_key == key
    )
    if existing := (await session.execute(query)).scalar_one_or_none():
        return existing
    row = NotificationOutbox(
        user_id=user_id,
        task_id=task_id,
        event_type=event_type,
        schema_version=SCHEMA_VERSION,
        idempotency_key=key,
        consumer=CONSUMER,
        recipient_role=role,
        status="pending",
        attempts=0,
    )
    session.add(row)
    return row


class OutboxDispatcher:
    """Handler for a Shared Job Runner job. Disabled unless enabled AND an adapter exists.

    ``uncertain`` means "may have been sent" and is written before the call, so a crash or a
    timeout is never blindly resent; only a supported lookup can move it on.
    """

    def __init__(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        port: SremNotificationPort | None = None,
        *,
        enabled: bool = False,
        max_attempts: int = MAX_ATTEMPTS,
    ) -> None:
        self.session = session
        self.user_id = user_id
        self.port = port if enabled else None
        self.max_attempts = max_attempts

    async def _row(self, event_id: uuid.UUID) -> NotificationOutbox:
        row = await get_owned(self.session, NotificationOutbox, event_id, self.user_id)
        if row is None:
            raise AppError("Event not found.", status_code=404, code="not_found")
        await self.session.refresh(row)
        return row

    async def run(self, limit: int = 25) -> dict[str, str]:
        if self.port is None:
            return {}
        query = (
            select(NotificationOutbox.id)
            .where(
                NotificationOutbox.user_id == self.user_id, NotificationOutbox.status == "pending"
            )
            .order_by(NotificationOutbox.created_at, NotificationOutbox.id)
            .limit(limit)
        )
        ids = list((await self.session.execute(query)).scalars())
        return {str(i): await self.dispatch(i) for i in ids}

    async def dispatch(self, event_id: uuid.UUID) -> str:
        if self.port is None:
            return "disabled"
        row = await self._row(event_id)
        if row.status != "pending":
            return row.status
        if row.schema_version != SCHEMA_VERSION or REGISTERED.get(row.event_type) != "task_owner":
            return await self._set(row, "quarantined", "unsupported_event")
        task = await get_owned(self.session, Task, row.task_id, self.user_id)
        if task is None:
            return await self._set(row, "quarantined", "recipient_unresolved")
        intent = NotificationIntent(
            event_id=row.id,
            schema_version=row.schema_version,
            idempotency_key=row.idempotency_key,
            event_type=row.event_type,
            recipient_ref=task.user_id,
            task_uid=task.id,
        )
        # Atomic claim: only one caller moves pending -> uncertain.
        claimed = await self.session.execute(
            update(NotificationOutbox)
            .where(
                NotificationOutbox.id == row.id,
                NotificationOutbox.user_id == self.user_id,
                NotificationOutbox.status == "pending",
            )
            .values(
                status="uncertain",
                attempts=NotificationOutbox.attempts + 1,
                updated_at=datetime.now(UTC),
            )
        )
        await self.session.commit()
        row = await self._row(event_id)
        if cast(CursorResult[Any], claimed).rowcount != 1:
            return row.status
        try:
            outcome = await self.port.submit(intent)
        except Exception as exc:
            logger.warning("tome integration_failure port=srem error=%s", type(exc).__name__)
            outcome = "uncertain"
        return await self.acknowledge(event_id, outcome)

    async def acknowledge(self, event_id: uuid.UUID, outcome: SubmitOutcome) -> str:
        """Apply this consumer's response. Final states never change (replay safe)."""
        row = await self._row(event_id)
        if row.status not in ("pending", "uncertain"):
            return row.status
        if outcome == "accepted":
            row.acknowledged_at = datetime.now(UTC)
            return await self._set(row, "accepted", None)
        if outcome == "rejected":
            return await self._set(row, "rejected", "rejected")
        if outcome == "transient":
            if row.attempts >= self.max_attempts:
                return await self._set(row, "quarantined", "attempts_exhausted")
            return await self._set(row, "pending", "transient")
        return await self._set(row, "uncertain", "uncertain")

    async def reconcile(self, event_id: uuid.UUID) -> str:
        row = await self._row(event_id)
        if self.port is None or row.status != "uncertain":
            return row.status
        try:
            outcome = await self.port.lookup(row.idempotency_key)
        except Exception as exc:
            logger.warning("tome integration_failure port=srem error=%s", type(exc).__name__)
            return row.status
        return row.status if outcome is None else await self.acknowledge(event_id, outcome)

    async def _set(self, row: NotificationOutbox, status: str, error: str | None) -> str:
        row.status, row.last_error_code, row.updated_at = status, error, datetime.now(UTC)
        created = row.created_at
        age = datetime.now(UTC) - (created if created.tzinfo else created.replace(tzinfo=UTC))
        await self.session.commit()
        logger.info(
            "tome outbox state=%s attempts=%d age_s=%d", status, row.attempts, age.total_seconds()
        )
        return status
