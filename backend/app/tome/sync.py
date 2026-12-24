"""Hybrid Google sync: push signal, polling fallback, incremental and full recovery.

No scheduler or event bus lives here. The shared job runner calls :meth:`SyncEngine.due`,
:meth:`SyncEngine.run` and :meth:`SyncEngine.ensure_watch`; that hookup is
[IMPLEMENTATION-PENDING] because the runner is not in the repository. Only sidecar metadata
of already linked objects is updated; unlinked Google objects are never imported.
"""

import logging
import uuid
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.webhooks.dispatch import Handler, NormalizedEvent
from app.core.exceptions import AppError
from app.db.models.user_data import Task
from app.db.rls import attach_user_context
from app.security.ownership import owned_select
from app.tome import outbox
from app.tome.connector import (
    BLOCKING,
    RESOURCES,
    Capability,
    ConnectorError,
    GoogleConnector,
    ObjectMeta,
    parse_time,
    text_field,
)
from app.tome.models import SyncConflict, SyncEvent, SyncState, TaskLink
from app.tome.service import TomeService

logger = logging.getLogger("callisto.tome.sync")

MAX_FAILURES = 5
MAX_PAGE_ITEMS = 1000

Sessions = async_sessionmaker[AsyncSession]


@dataclass(frozen=True, slots=True)
class RunResult:
    status: str  # idle | pending | waiting | error | blocked | busy
    applied: int = 0
    error_code: str | None = None


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class SyncEngine:
    def __init__(
        self,
        sessions: Sessions,
        connector: GoogleConnector,
        *,
        max_pages: int = 20,
        lease_seconds: int = 300,
        max_backoff_seconds: int = 3600,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._sessions, self._connector = sessions, connector
        self._max_pages, self._lease = max_pages, timedelta(seconds=lease_seconds)
        self._max_backoff, self._now = max_backoff_seconds, clock

    @asynccontextmanager
    async def _session(self, user_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
        async with self._sessions() as session:
            attach_user_context(session, user_id)
            yield session

    async def _state(
        self, session: AsyncSession, user_id: uuid.UUID, state_id: uuid.UUID
    ) -> SyncState:
        query = owned_select(SyncState, user_id).where(SyncState.id == state_id)
        state = (await session.execute(query)).scalar_one_or_none()
        if state is None:
            raise ConnectorError("not_available")
        return state

    async def ensure_state(self, user_id: uuid.UUID, account_ref: str, resource: str) -> uuid.UUID:
        """Idempotent per user, account and resource."""
        if resource not in RESOURCES:
            raise ValueError("unknown resource")
        query = owned_select(SyncState, user_id).where(
            SyncState.account_ref == account_ref, SyncState.resource == resource
        )
        async with self._session(user_id) as session:
            if found := (await session.execute(query)).scalar_one_or_none():
                return found.id
            state = SyncState(user_id=user_id, account_ref=account_ref, resource=resource)
            session.add(state)
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
            return (await session.execute(query)).scalar_one().id

    async def unblock(self, user_id: uuid.UUID, state_id: uuid.UUID) -> None:
        """Call after the person reconnects or the deployment enables the capability."""
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            state.status, state.error_code = "idle", None
            state.failure_count, state.retry_after_at = 0, None
            await session.commit()

    async def due(self, user_id: uuid.UUID, poll_interval: timedelta) -> list[uuid.UUID]:
        """Polling fallback and pending push signals. The interval is the runner's choice."""
        now = self._now()
        async with self._session(user_id) as session:
            rows = (await session.execute(owned_select(SyncState, user_id))).scalars().all()
        return [
            s.id
            for s in rows
            if s.status != "blocked"
            and (s.retry_after_at is None or _utc(s.retry_after_at) <= now)
            and (
                s.push_pending
                or s.last_attempt_at is None
                or now - _utc(s.last_attempt_at) >= poll_interval
            )
        ]

    # --- sync run ---------------------------------------------------------------------

    async def run(self, user_id: uuid.UUID, state_id: uuid.UUID) -> RunResult:
        now = self._now()
        token = uuid.uuid4().hex
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            if state.status == "blocked":
                return RunResult("blocked", error_code=state.error_code)
            if state.retry_after_at and _utc(state.retry_after_at) > now:
                return RunResult("waiting", error_code=state.error_code)
            claimed = await session.execute(
                update(SyncState)
                .where(
                    SyncState.id == state_id,
                    SyncState.user_id == user_id,
                    or_(SyncState.lease_until.is_(None), SyncState.lease_until < now),
                )
                .values(
                    lease_token=token,
                    lease_until=now + self._lease,
                    last_attempt_at=now,
                    push_pending=False,
                    status="running",
                )
                .execution_options(synchronize_session=False)
            )
            await session.commit()
        if claimed.rowcount != 1:  # type: ignore[attr-defined]
            return RunResult("busy")

        applied = 0
        try:
            for _ in range(self._max_pages):
                count, done = await self._page(user_id, state_id, token)
                applied += count
                if done:
                    return await self._finish(user_id, state_id, token, "idle", applied)
            return await self._finish(user_id, state_id, token, "pending", applied)
        except ConnectorError as exc:
            return await self._fail(user_id, state_id, token, exc, applied)
        except AppError:  # a concurrent task edit; the page is replayed next time
            return await self._fail(user_id, state_id, token, ConnectorError("failed"), applied)
        except Exception as exc:
            logger.error("tome sync failed: %s", type(exc).__name__)
            return await self._fail(user_id, state_id, token, ConnectorError("failed"), applied)

    async def _page(self, user_id: uuid.UUID, state_id: uuid.UUID, token: str) -> tuple[int, bool]:
        """Fetch, apply and checkpoint one page. Replaying a page is harmless."""
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            if state.lease_token != token:
                raise ConnectorError("failed")
            full_started = state.full_started_at
            account_ref, resource = state.account_ref, state.resource
            cursor, page_token = state.cursor, state.page_token
            if full_started is None and cursor is None:
                full_started, page_token = self._now(), None
                state.full_started_at, state.page_token = full_started, None
                await session.commit()

        capability = Capability.LIST_ALL if full_started else Capability.LIST_CHANGES
        payload = {"page_token": page_token}
        if not full_started:
            payload["cursor"] = cursor
        try:
            data = await self._connector.call(
                user_id=user_id,
                account_ref=account_ref,
                resource=resource,
                capability=capability,
                payload=payload,
            )
        except ConnectorError as exc:
            if exc.state != "cursor_invalid" or full_started:
                raise
            await self._checkpoint(
                user_id, state_id, token, cursor=None, page_token=None, full_started_at=None
            )
            return 0, False  # the next page starts a full resynchronization

        changes = data.get("changes")
        if not isinstance(changes, list) or len(changes) > MAX_PAGE_ITEMS:
            raise ConnectorError("invalid_response")
        next_page = text_field(data, "next_page_token", 2048, required=False)
        next_cursor = text_field(data, "next_cursor", 2048, required=False)
        # Parse the whole page before applying any of it.
        parsed = [ObjectMeta.parse(item, require_time=True) for item in changes]
        applied = 0
        for meta in parsed:
            if meta.object_kind in RESOURCES[resource]:
                applied += await self._apply(
                    user_id, account_ref, meta, "synchronized" if full_started else "updated"
                )

        if next_page:
            await self._checkpoint(user_id, state_id, token, page_token=next_page)
            return applied, False
        if full_started:
            await self._reconcile(user_id, account_ref, resource, _utc(full_started))
        await self._checkpoint(
            user_id, state_id, token, cursor=next_cursor, page_token=None, full_started_at=None
        )
        return applied, True

    async def _checkpoint(
        self, user_id: uuid.UUID, state_id: uuid.UUID, token: str, **values: object
    ) -> None:
        async with self._session(user_id) as session:
            done = await session.execute(
                update(SyncState)
                .where(
                    SyncState.id == state_id,
                    SyncState.user_id == user_id,
                    SyncState.lease_token == token,
                )
                .values(lease_until=self._now() + self._lease, **values)
                .execution_options(synchronize_session=False)
            )
            await session.commit()
        if done.rowcount != 1:  # type: ignore[attr-defined]
            raise ConnectorError("failed")  # another worker took over

    async def _finish(
        self,
        user_id: uuid.UUID,
        state_id: uuid.UUID,
        token: str,
        status: str,
        applied: int,
    ) -> RunResult:
        values: dict[str, object] = {
            "status": status,
            "error_code": None,
            "failure_count": 0,
            "retry_after_at": None,
            "lease_token": None,
        }
        if status == "pending":  # page budget used up; resume from the checkpoint
            values["push_pending"] = True
        else:
            values["last_success_at"] = self._now()
        await self._checkpoint(user_id, state_id, token, **values)
        await self._release(user_id, state_id)
        return RunResult(status, applied)

    async def _release(self, user_id: uuid.UUID, state_id: uuid.UUID) -> None:
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            if state.lease_token is None:
                state.lease_until = None
                await session.commit()

    async def _fail(
        self,
        user_id: uuid.UUID,
        state_id: uuid.UUID,
        token: str,
        exc: ConnectorError,
        applied: int,
    ) -> RunResult:
        now = self._now()
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            if state.lease_token != token:
                return RunResult("busy", applied)
            code = exc.state
            state.lease_token, state.lease_until = None, None
            if code in BLOCKING:
                status = "blocked"
            elif code == "rate_limited":
                status = "waiting"
                delay = exc.retry_after_seconds or 60.0
                state.retry_after_at = now + timedelta(seconds=delay)
            else:
                state.failure_count += 1
                status = "blocked" if state.failure_count >= MAX_FAILURES else "error"
                if status == "blocked":
                    code = "retries_exhausted"
                else:
                    delay = min(self._max_backoff, 30 * 2**state.failure_count)
                    state.retry_after_at = now + timedelta(seconds=delay)
            state.status, state.error_code = status, code
            await session.commit()
        return RunResult(status, applied, code)

    # --- applying changes and conflicts -----------------------------------------------

    async def _apply(
        self,
        user_id: uuid.UUID,
        account_ref: str,
        meta: ObjectMeta,
        found_as: Literal["updated", "synchronized"],
    ) -> int:
        assert meta.changed_at is not None
        async with self._session(user_id) as session:
            query = owned_select(TaskLink, user_id).where(
                TaskLink.account_ref == account_ref,
                TaskLink.object_kind == meta.object_kind,
                TaskLink.external_id == meta.external_id,
            )
            link = (await session.execute(query)).scalar_one_or_none()
            if link is None:
                return 0
            task_id = link.task_id
            previous = link.source_changed_at
            if (
                previous
                and _utc(previous) == meta.changed_at
                and meta.content_hash
                and meta.content_hash != link.content_hash
            ):
                await self._conflict(session, user_id, task_id, "divergent_change", meta)
            event: Literal["updated", "deleted", "synchronized"] = (
                "deleted" if meta.deleted else found_as
            )
            changed = await TomeService(session, user_id).apply_external_change(
                task_id, event, meta.content_hash, meta.changed_at
            )
        async with self._session(user_id) as session:
            await session.execute(
                update(TaskLink)
                .where(TaskLink.user_id == user_id, TaskLink.task_id == task_id)
                .values(last_seen_at=self._now())
            )
            if changed and meta.deleted:
                task = await session.get(Task, task_id)
                if task and task.status in ("pending", "in_progress") and not task.deleted_at:
                    await self._conflict(
                        session, user_id, task_id, "source_deleted_open_task", meta
                    )
            await session.commit()
        return int(changed)

    async def _conflict(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        task_id: uuid.UUID,
        kind: str,
        meta: ObjectMeta | None = None,
        marker: str | None = None,
    ) -> None:
        """Record once; no automatic resolution (policy NOT_SPECIFIED_IN_DOCUMENT)."""
        if marker is None:
            assert meta is not None and meta.changed_at is not None
            marker = meta.changed_at.isoformat()
        query = owned_select(SyncConflict, user_id).where(
            SyncConflict.task_id == task_id,
            SyncConflict.kind == kind,
            SyncConflict.marker == marker,
        )
        if (await session.execute(query)).scalar_one_or_none() is None:
            session.add(SyncConflict(user_id=user_id, task_id=task_id, kind=kind, marker=marker))
            # Same transaction as the conflict: both are stored or neither.
            await outbox.enqueue(
                session, user_id, task_id, "task.sync_conflict", f"{kind}:{marker}"
            )
            await session.commit()

    async def _reconcile(
        self, user_id: uuid.UUID, account_ref: str, resource: str, started: datetime
    ) -> None:
        """Absence from a full listing is not proof of deletion: raise a conflict only."""
        async with self._session(user_id) as session:
            query = owned_select(TaskLink, user_id).where(
                TaskLink.account_ref == account_ref,
                TaskLink.object_kind.in_(RESOURCES[resource]),
                TaskLink.external_deleted_at.is_(None),
            )
            missing = [
                link.task_id
                for link in (await session.execute(query)).scalars()
                if _utc(link.created_at) < started
                and (link.last_seen_at is None or _utc(link.last_seen_at) < started)
            ]
            for task_id in missing:
                await self._conflict(
                    session,
                    user_id,
                    task_id,
                    "missing_after_full_resync",
                    marker=started.isoformat(),
                )

    # --- watch channels ---------------------------------------------------------------

    async def ensure_watch(
        self, user_id: uuid.UUID, state_id: uuid.UUID, renew_before: timedelta
    ) -> str:
        """Register or renew the push channel: renewed | not_due | pending_unsupported |
        a connector state. Polling keeps working whatever this returns."""
        async with self._session(user_id) as session:
            state = await self._state(session, user_id, state_id)
            expires = state.channel_expires_at
            if state.channel_ref and expires and _utc(expires) - self._now() > renew_before:
                return "not_due"
            if not self._connector.supports(state.resource, Capability.WATCH):
                return "pending_unsupported"
            marker = _utc(expires).isoformat() if expires else "new"
            try:
                data = await self._connector.call(
                    user_id=user_id,
                    account_ref=state.account_ref,
                    resource=state.resource,
                    capability=Capability.WATCH,
                    payload={"channel_ref": state.channel_ref},
                    idempotency_key=f"tome-watch:{state.id}:{marker}",
                )
                channel = text_field(data, "channel_ref", 256, required=True)
                new_expiry = parse_time(data.get("expires_at"))
            except ConnectorError as exc:
                state.error_code = exc.state
                await session.commit()
                return exc.state
            state.channel_ref, state.channel_expires_at = channel, new_expiry
            state.error_code = None
            await session.commit()
            return "renewed"


def webhook_handlers(
    sessions: Sessions,
    *,
    provider_id: str,
    channel_ref_of: Callable[[NormalizedEvent], str | None] | None,
) -> Mapping[str, Handler]:
    """Handlers for CIMS ``dispatch_due``. CIMS has already verified the notification.

    [VALIDATE] CIMS defines no channel reference field and has no Google verifier, so
    ``channel_ref_of`` has no default: without it nothing is registered and CIMS rows stay
    pending. The user comes only from TOME's own channel record, never from the payload.
    The lookup needs a server session that can read ``tome_sync_states`` across users.
    """
    if channel_ref_of is None:
        return {}

    async def handle(event: NormalizedEvent) -> None:
        if event.provider_id != provider_id:
            raise LookupError("unexpected provider")
        channel = channel_ref_of(event)
        async with sessions() as session:
            state = None
            if channel:
                query = select(SyncState).where(SyncState.channel_ref == channel)
                state = (await session.execute(query)).scalar_one_or_none()
            if state is None:  # CIMS retries, then dead-letters: visible, not dropped
                raise LookupError("unknown channel")
            seen = select(SyncEvent.id).where(
                SyncEvent.endpoint_id == event.endpoint_id,
                SyncEvent.event_id == event.event_id,
            )
            if (await session.execute(seen)).first():
                return
            session.add(
                SyncEvent(
                    user_id=state.user_id,
                    sync_state_id=state.id,
                    endpoint_id=event.endpoint_id,
                    event_id=event.event_id,
                )
            )
            # Only a signal: the changes are pulled later, so delivery order is irrelevant.
            state.push_pending = True
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()  # a concurrent duplicate won
                if not (await session.execute(seen)).first():
                    raise

    return {"tome": handle}
