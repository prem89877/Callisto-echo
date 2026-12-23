"""TOME Google sync: routing, connector boundary, recovery, push, polling and isolation."""

import asyncio
import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.cims.foundation.domain import TransportOutcome
from app.cims.webhooks.dispatch import NormalizedEvent
from app.core import config as config_module
from app.db.base import Base
from app.db.models.user_data import Task
from app.db.rls import attach_user_context
from app.shared_types.failures import FailureClass
from app.tome.connector import Capability, ConnectorError, GoogleConnector
from app.tome.models import SyncConflict, SyncEvent, SyncState, TaskHistory, TaskLink
from app.tome.routing import RoutingItem, Store, TaskRouter, classify
from app.tome.schemas import LinkedTaskCreate, TaskCreate
from app.tome.service import TomeService
from app.tome.sync import MAX_FAILURES, SyncEngine, webhook_handlers
from tests.test_migrations import make_config, migration_db  # noqa: F401
from tests.test_rls_postgres import STUBS
from tests.test_tome import BASE, app, auth, client, db_url  # noqa: F401

USER_A = uuid.UUID("7c9e6679-7425-40de-944b-e07fc1f90ae7")
USER_B = uuid.UUID("9a1f2b3c-4d5e-4f60-8a7b-0c1d2e3f4a5b")
OPERATIONS = {
    (resource, capability): f"test.{resource}.{capability}"
    for resource in ("gmail", "drive", "calendar")
    for capability in Capability
}


@dataclass
class _Error:
    failure: FailureClass


@dataclass
class Reply:
    data: dict[str, Any] = field(default_factory=dict)
    status: TransportOutcome = TransportOutcome.ACCEPTED
    reason: str | None = None
    error: _Error | None = None
    retry_after_seconds: float | None = None


def refused(reason: str, failure: FailureClass, **extra: Any) -> Reply:
    return Reply(
        status=TransportOutcome.REJECTED, reason=reason, error=_Error(failure), **extra
    )


class Port:
    """Deterministic stand-in for CIMS; replies are consumed in order."""

    def __init__(self) -> None:
        self.replies: list[Any] = []
        self.calls: list[dict[str, Any]] = []

    async def call(self, **kwargs: Any) -> Reply:
        self.calls.append(kwargs)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC) + timedelta(seconds=5)

    def __call__(self) -> datetime:
        return self.now

    def forward(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@dataclass
class World:
    sessions: async_sessionmaker[AsyncSession]
    port: Port
    clock: Clock
    engine: SyncEngine

    async def link(self, user: uuid.UUID = USER_A, **extra: str) -> uuid.UUID:
        body = {"account_ref": "acct-1", "object_kind": "drive_file", "external_id": "f1"}
        async with self.sessions() as session:
            task = await TomeService(session, user).link_google(
                LinkedTaskCreate(**{**body, **extra})
            )
            return task.task_uid

    async def state(self, state_id: uuid.UUID) -> SyncState:
        async with self.sessions() as session:
            row = await session.get(SyncState, state_id)
            assert row is not None
            return row

    async def rows(self, model: Any) -> list[Any]:
        async with self.sessions() as session:
            return list((await session.execute(select(model))).scalars())


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'sync.db').as_posix()}")

    async def create() -> None:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    loop = asyncio.new_event_loop()
    loop.run_until_complete(create())
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    port, clock = Port(), Clock()
    sync = SyncEngine(sessions, GoogleConnector(port, OPERATIONS), clock=clock)
    holder = World(sessions, port, clock, sync)
    holder.loop = loop  # type: ignore[attr-defined]
    yield holder
    loop.run_until_complete(engine.dispose())
    loop.close()


def run(world: World, coroutine: Any) -> Any:
    return world.loop.run_until_complete(coroutine)  # type: ignore[attr-defined]


def change(external_id: str = "f1", at: datetime | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "external_id": external_id,
        "object_kind": "drive_file",
        "changed_at": (at or datetime.now(UTC)).isoformat(),
        **extra,
    }


def page(*changes: dict[str, Any], **extra: Any) -> Reply:
    return Reply({"changes": list(changes), **extra})


# --- routing and source of truth ----------------------------------------------------------


@pytest.mark.parametrize(
    ("origin", "scheduled", "store"),
    [
        ("gmail", False, Store.GMAIL),
        ("gmail", True, Store.GMAIL),
        ("drive", False, Store.DRIVE),
        ("calendar", False, Store.CALENDAR),
        ("custom", True, Store.CALENDAR),
        ("custom", False, Store.INTERNAL),
    ],
)
def test_routing(origin: Any, scheduled: bool, store: Store) -> None:
    when = datetime.now(UTC) if scheduled else None
    assert classify(RoutingItem(origin, when)) is store


def test_google_item_keeps_content_out_of_tome(world: World) -> None:
    async def flow() -> None:
        world.port.replies.append(
            Reply(
                {
                    "external_id": "m1",
                    "object_kind": "gmail_message",
                    "body": "SECRET BODY",
                    "access_token": "ya29.secret",
                }
            )
        )
        async with world.sessions() as session:
            router = TaskRouter(
                TomeService(session, USER_A), GoogleConnector(world.port, OPERATIONS)
            )
            task = await router.create(
                RoutingItem("gmail"),
                TaskCreate(title="private subject"),
                idempotency_key="key-gmail-1",
                account_ref="acct-1",
                content={"note": "x"},
            )
        assert task.kind == "google_linked" and task.title is None
        stored = repr(
            [vars(r) for r in await world.rows(TaskLink)]
            + [vars(r) for r in await world.rows(TaskHistory)]
            + [vars(r) for r in await world.rows(Task)]
        )
        for secret in ("SECRET BODY", "ya29", "private subject"):
            assert secret not in stored

    run(world, flow())


def test_unavailable_connector_never_falls_back_to_internal(world: World) -> None:
    async def flow() -> None:
        async with world.sessions() as session:
            router = TaskRouter(TomeService(session, USER_A), GoogleConnector())
            with pytest.raises(ConnectorError) as caught:
                await router.create(
                    RoutingItem("drive"),
                    TaskCreate(title="t"),
                    idempotency_key="key-drive-1",
                    account_ref="acct-1",
                )
        assert caught.value.state == "not_available"
        assert await world.rows(Task) == []

    run(world, flow())


def test_google_update_and_delete_go_through_cims(world: World) -> None:
    async def flow() -> None:
        task_id = await world.link()
        later = datetime.now(UTC) + timedelta(minutes=1)
        world.port.replies += [
            Reply(change(at=later, content_hash="a" * 64)),
            Reply(change(at=later + timedelta(minutes=1), deleted=True)),
        ]
        async with world.sessions() as session:
            router = TaskRouter(
                TomeService(session, USER_A), GoogleConnector(world.port, OPERATIONS)
            )
            assert await router.change_google_object(task_id, idempotency_key="u1")
            assert await router.change_google_object(task_id, idempotency_key="d1", delete=True)
        assert [c["operation_id"] for c in world.port.calls] == [
            "test.drive.update",
            "test.drive.delete",
        ]
        assert (await world.rows(TaskLink))[0].external_deleted_at is not None

    run(world, flow())


@pytest.mark.parametrize(
    ("reply", "state"),
    [
        (refused("insufficient_scope", FailureClass.AUTHORIZATION), "scope_missing"),
        (refused("reauth_required", FailureClass.AUTHORIZATION), "reauth_required"),
        (refused("authorization_denied", FailureClass.AUTHORIZATION), "not_permitted"),
        (refused("service_not_configured", FailureClass.DEPENDENCY_UNAVAILABLE), "not_available"),
    ],
)
def test_revoked_or_missing_access_blocks_sync(world: World, reply: Reply, state: str) -> None:
    async def flow() -> None:
        world.port.replies.append(reply)
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        result = await world.engine.run(USER_A, state_id)
        assert (result.status, result.error_code) == ("blocked", state)
        assert (await world.engine.run(USER_A, state_id)).status == "blocked"
        assert len(world.port.calls) == 1  # stopped: no further provider calls
        assert await world.engine.due(USER_A, timedelta(0)) == []
        await world.engine.unblock(USER_A, state_id)
        assert await world.engine.due(USER_A, timedelta(0)) == [state_id]

    run(world, flow())


# --- incremental, full recovery and checkpoints -------------------------------------------


def test_interrupted_full_sync_resumes_then_goes_incremental(world: World) -> None:
    async def flow() -> None:
        task_id = await world.link()
        world.port.replies += [page(next_page_token="p2"), RuntimeError("boom")]
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        assert await world.engine.ensure_state(USER_A, "acct-1", "drive") == state_id
        assert (await world.engine.run(USER_A, state_id)).status == "error"
        assert (await world.engine.run(USER_A, state_id)).status == "waiting"
        world.clock.forward(3600)
        world.port.replies.append(page(change(content_hash="b" * 64), next_cursor="c1"))
        result = await world.engine.run(USER_A, state_id)
        assert (result.status, result.applied) == ("idle", 1)
        assert world.port.calls[-1]["payload"]["page_token"] == "p2"
        state = await world.state(state_id)
        assert (state.cursor, state.page_token, state.full_started_at) == ("c1", None, None)
        history = [h for h in await world.rows(TaskHistory) if h.task_id == task_id]
        assert history[-1].event_type == "synchronized"
        assert history[-1].content_hash == "b" * 64

        world.port.replies.append(page(next_cursor="c2"))
        await world.engine.run(USER_A, state_id)
        assert world.port.calls[-1]["operation_id"] == "test.drive.list_changes"
        assert world.port.calls[-1]["payload"]["cursor"] == "c1"

    run(world, flow())


def test_invalid_cursor_triggers_full_resync_and_missing_conflict(world: World) -> None:
    async def flow() -> None:
        await world.link()
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        world.port.replies.append(page(change(), next_cursor="old"))
        await world.engine.run(USER_A, state_id)
        world.clock.forward(60)
        world.port.replies += [Reply({"cursor_invalid": True}), page(next_cursor="new")]
        assert (await world.engine.run(USER_A, state_id)).status == "idle"
        assert world.port.calls[-1]["operation_id"] == "test.drive.list_all"
        assert (await world.state(state_id)).cursor == "new"
        assert [c.kind for c in await world.rows(SyncConflict)] == ["missing_after_full_resync"]
        assert (await world.rows(TaskLink))[0].external_deleted_at is None  # not assumed

    run(world, flow())


def test_duplicate_and_out_of_order_changes_and_conflicts(world: World) -> None:
    async def flow() -> None:
        task_id = await world.link()
        now = datetime.now(UTC)
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        newest = change(at=now, content_hash="c" * 64)
        world.port.replies.append(
            page(
                newest,
                newest,
                change(at=now - timedelta(hours=1), content_hash="d" * 64),
                change(at=now, content_hash="e" * 64),
                change("unlinked"),
                next_cursor="c1",
            )
        )
        assert (await world.engine.run(USER_A, state_id)).applied == 1
        deletion = change(at=now + timedelta(minutes=1), deleted=True)
        world.port.replies.append(page(deletion, deletion, next_cursor="c2"))
        assert (await world.engine.run(USER_A, state_id)).applied == 1
        assert sorted(c.kind for c in await world.rows(SyncConflict)) == [
            "divergent_change",
            "source_deleted_open_task",
        ]
        link = (await world.rows(TaskLink))[0]
        assert link.content_hash == "c" * 64 and link.external_deleted_at is not None
        assert len(await world.rows(Task)) == 1
        async with world.sessions() as session:
            service = TomeService(session, USER_A)
            assert (await service.get(task_id)).status == "pending"  # TOME data untouched
            conflict = (await service.list_conflicts(10, 0))[0]
            resolved = await service.resolve_conflict(conflict.id, "acknowledged")
            assert resolved.status == "acknowledged"
            assert len(await service.list_conflicts(10, 0)) == 1

    run(world, flow())


def test_rate_limit_backoff_and_bounded_retries(world: World) -> None:
    async def flow() -> None:
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        world.port.replies.append(
            refused("rate_limited", FailureClass.RATE_LIMIT, retry_after_seconds=120.0)
        )
        assert (await world.engine.run(USER_A, state_id)).status == "waiting"
        assert await world.engine.due(USER_A, timedelta(0)) == []
        world.clock.forward(121)
        assert await world.engine.due(USER_A, timedelta(0)) == [state_id]
        results = []
        for _ in range(MAX_FAILURES):
            world.port.replies.append(Reply({"changes": "bad"}))
            results.append(await world.engine.run(USER_A, state_id))
            world.clock.forward(3601)
        assert results[-1].error_code == "retries_exhausted"
        assert results[-1].status == "blocked"

    run(world, flow())


# --- push, polling, watch and isolation ---------------------------------------------------


def event(event_id: str = "evt-1", channel: str = "chan-1") -> NormalizedEvent:
    now = datetime.now(UTC)
    return NormalizedEvent(
        uuid.uuid4(), "google", "google-test", event_id, "changed", channel, None, now, False,
        {"user_id": str(USER_B)},  # ignored: identity comes from TOME's channel record
    )


def test_push_events_are_idempotent_and_only_signal(world: World) -> None:
    async def flow() -> None:
        assert webhook_handlers(world.sessions, provider_id="p", channel_ref_of=None) == {}
        handle = webhook_handlers(
            world.sessions, provider_id="google-test", channel_ref_of=lambda e: e.entity_ref
        )["tome"]
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        world.port.replies.append(page(next_cursor="c1"))
        await world.engine.run(USER_A, state_id)
        world.port.replies.append(
            Reply({"channel_ref": "chan-1", "expires_at": world.clock.now.isoformat()})
        )
        assert await world.engine.ensure_watch(USER_A, state_id, timedelta(hours=1)) == "renewed"
        await handle(event())
        await handle(event())
        assert len(await world.rows(SyncEvent)) == 1
        assert await world.engine.due(USER_A, timedelta(days=1)) == [state_id]
        assert (await world.rows(SyncEvent))[0].user_id == USER_A
        assert len(world.port.calls) == 2  # the handler calls no provider
        with pytest.raises(LookupError):
            await handle(event("evt-2", "unknown"))

    run(world, flow())


def test_watch_states_and_polling_fallback(world: World) -> None:
    async def flow() -> None:
        state_id = await world.engine.ensure_state(USER_A, "acct-1", "calendar")
        no_watch = SyncEngine(world.sessions, GoogleConnector(world.port, {}))
        hour = timedelta(hours=1)
        assert await no_watch.ensure_watch(USER_A, state_id, hour) == "pending_unsupported"
        expiry = (world.clock.now + timedelta(days=1)).isoformat()
        world.port.replies.append(Reply({"channel_ref": "c", "expires_at": expiry}))
        assert await world.engine.ensure_watch(USER_A, state_id, hour) == "renewed"
        assert await world.engine.ensure_watch(USER_A, state_id, hour) == "not_due"
        assert await world.engine.due(USER_A, hour) == [state_id]  # never synced: poll
        world.port.replies.append(page(next_cursor="c1"))
        await world.engine.run(USER_A, state_id)
        assert await world.engine.due(USER_A, hour) == []
        world.clock.forward(3601)
        assert await world.engine.due(USER_A, hour) == [state_id]

    run(world, flow())


def test_users_and_accounts_are_isolated(world: World) -> None:
    async def flow() -> None:
        mine = await world.link()
        theirs = await world.link(USER_B)
        other_account = await world.link(account_ref="acct-2")
        a = await world.engine.ensure_state(USER_A, "acct-1", "drive")
        b = await world.engine.ensure_state(USER_B, "acct-1", "drive")
        assert a != b
        with pytest.raises(ConnectorError):
            await world.engine.run(USER_B, a)
        world.port.replies.append(page(change(deleted=True), next_cursor="only-a"))
        await world.engine.run(USER_A, a)
        deleted = {r.task_id: r.external_deleted_at for r in await world.rows(TaskLink)}
        assert deleted[mine] and not deleted[theirs] and not deleted[other_account]
        assert (await world.state(b)).cursor is None
        async with world.sessions() as session:
            assert await session.scalar(select(func.count()).select_from(SyncState)) == 2
            assert await TomeService(session, USER_B).list_conflicts(10, 0) == []

    run(world, flow())


def test_sync_status_and_conflict_api(client: TestClient, db_url: str) -> None:  # noqa: F811
    async def seed() -> uuid.UUID:
        engine = create_async_engine(db_url)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            task = await TomeService(session, USER_A).link_google(
                LinkedTaskCreate(account_ref="acct-1", object_kind="drive_file", external_id="f1")
            )
            session.add(
                SyncState(
                    user_id=USER_A,
                    account_ref="acct-secret",
                    resource="drive",
                    status="blocked",
                    error_code="scope_missing",
                    cursor="cursor-secret",
                )
            )
            conflict = SyncConflict(
                user_id=USER_A, task_id=task.task_uid, kind="divergent_change", marker="m"
            )
            session.add(conflict)
            await session.commit()
        await engine.dispose()
        return conflict.id

    conflict_id = asyncio.run(seed())
    status = client.get(f"{BASE}/sync-status", headers=auth())
    assert status.json()[0]["state"] == "reconnect_required"
    assert "secret" not in status.text
    other = str(USER_B)
    assert client.get(f"{BASE}/sync-status", headers=auth(other)).json() == []
    path = f"{BASE}/conflicts/{conflict_id}/resolve"
    body = {"status": "dismissed"}
    assert client.post(path, json=body, headers=auth(other)).status_code == 404
    assert len(client.get(f"{BASE}/conflicts", headers=auth()).json()) == 1
    assert client.post(path, json=body, headers=auth()).json()["status"] == "dismissed"
    assert client.get(f"{BASE}/conflicts", headers=auth()).json() == []


def test_migration_0041_round_trip(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    command.downgrade(make_config(), "0040")
    command.upgrade(make_config(), "head")


@pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"), reason="TEST_POSTGRES_URL not set (needs PostgreSQL)"
)
def test_postgres_sync_under_rls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    url = os.environ["TEST_POSTGRES_URL"]
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", url)
    user, other = uuid.uuid4(), uuid.uuid4()  # the database is shared with other tests

    async def statements(items: list[str]) -> None:
        engine = create_async_engine(url)
        async with engine.begin() as connection:
            for item in items:
                await connection.execute(text(item))
        await engine.dispose()

    asyncio.run(statements(STUBS))
    command.upgrade(make_config(), "head")
    asyncio.run(statements([f"INSERT INTO auth.users VALUES ('{user}'), ('{other}')"]))

    async def flow() -> None:
        engine = create_async_engine(url)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        port = Port()
        sync = SyncEngine(factory, GoogleConnector(port, OPERATIONS), clock=Clock())
        async with factory() as session:
            attach_user_context(session, user)
            linked = await TomeService(session, user).link_google(
                LinkedTaskCreate(account_ref="acct-1", object_kind="drive_file", external_id="f1")
            )
        state_id = await sync.ensure_state(user, "acct-1", "drive")
        port.replies.append(page(change(deleted=True), next_cursor="c1"))
        result = await sync.run(user, state_id)
        assert (result.status, result.applied) == ("idle", 1)
        async with factory() as session:
            attach_user_context(session, user)
            conflicts = await TomeService(session, user).list_conflicts(10, 0)
            assert [c.task_id for c in conflicts] == [linked.task_uid]
        with pytest.raises(ConnectorError):  # RLS and owner filter hide the other user's state
            await sync.run(other, state_id)
        async with factory() as session:
            attach_user_context(session, other)
            assert await session.scalar(text("SELECT count(*) FROM tome_sync_states")) == 0
        await engine.dispose()

    asyncio.run(flow())
