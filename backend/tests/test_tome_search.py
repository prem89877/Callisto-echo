"""TOME search, security boundaries, references and notification outbox."""

import asyncio
import logging
import os
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core import config as config_module
from app.core.exceptions import AppError
from app.db.rls import attach_user_context
from app.tome import outbox
from app.tome.models import (
    NotificationOutbox,
    SearchMetadata,
    SyncConflict,
    SyncState,
    TaskHistory,
    TaskRef,
)
from app.tome.ports import NotificationIntent
from app.tome.references import ReferenceService
from app.tome.schemas import LinkedTaskCreate, TaskCreate
from app.tome.search import SearchPage, SearchQuery, SearchService, clean_query
from app.tome.service import TomeService
from app.tome.sync import SyncEngine
from tests.test_migrations import make_config, migration_db  # noqa: F401
from tests.test_rls_postgres import STUBS
from tests.test_tome import (  # noqa: F401
    BASE,
    USER_A,
    USER_B,
    Deny,
    app,
    auth,
    client,
    db_url,
    new_task,
)

A, B = uuid.UUID(USER_A), uuid.UUID(USER_B)
PAIR = ("acct-1", "drive_file")


class Allow:
    async def allows(self, user_id: uuid.UUID, action: str) -> bool:
        return True


class Broken:
    async def allows(self, user_id: uuid.UUID, action: str) -> bool:
        raise RuntimeError("secret upstream detail")


class Consent:
    def __init__(self, *pairs: tuple[str, str]) -> None:
        self.pairs = set(pairs)

    async def permitted(self, user_id: uuid.UUID) -> set[tuple[str, str]]:
        return self.pairs


class Aisl:
    async def classify(self, user_id: uuid.UUID, value: str) -> str:
        return "sensitive" if "secret" in value else "clear"


class Cims:
    def __init__(self) -> None:
        self.calls = 0

    async def fetch(self, *args: Any) -> str:
        self.calls += 1
        return "full body"


class Srem:
    def __init__(self, outcome: str = "accepted", found: str | None = None) -> None:
        self.outcome, self.found = outcome, found
        self.sent: list[NotificationIntent] = []

    async def submit(self, intent: NotificationIntent) -> Any:
        self.sent.append(intent)
        if self.outcome == "raise":
            raise TimeoutError
        return self.outcome

    async def lookup(self, key: str) -> Any:
        return self.found


class Verify:
    async def verify(self, user_id: uuid.UUID, ref_type: str, ref_value: str) -> bool:
        return not ref_value.startswith("foreign")


def run(url: str, body: Callable[[async_sessionmaker[AsyncSession]], Awaitable[None]]) -> None:
    async def main() -> None:
        engine = create_async_engine(url)
        try:
            await body(async_sessionmaker(engine, expire_on_commit=False))
        finally:
            await engine.dispose()

    asyncio.run(main())


def linked(external_id: str = "file-1", **extra: Any) -> LinkedTaskCreate:
    return LinkedTaskCreate(
        account_ref="acct-1", object_kind="drive_file", external_id=external_id, **extra
    )


def service(
    session: AsyncSession, user: uuid.UUID = A, *, google: bool = True, **extra: Any
) -> SearchService:
    ports: dict[str, Any] = (
        {"authorizer": Allow(), "consent": Consent(PAIR), "aisl": Aisl()} if google else {}
    )
    return SearchService(session, user, **{**ports, **extra})


async def find(search: SearchService, **query: Any) -> SearchPage:
    return await search.search(SearchQuery(**query))


# --- search -------------------------------------------------------------------------------


def test_search_ranks_filters_paginates_and_isolates_users(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            tome = TomeService(session, A)
            first_data = TaskCreate(title="Grocery list", priority="high")
            titled = await tome.create(first_data, "key-0001")
            await tome.create(TaskCreate(title="Other", description="buy grocery"), "key-0002")
            await tome.create(TaskCreate(title="दूध खरीदना"), "key-0003")
            await TomeService(session, B).create(TaskCreate(title="Grocery secret B"), "key-0004")

            page = await find(service(session), q="grocery")
            assert page.total == 2 and page.items[0].task_uid == titled.task_uid
            assert (await find(service(session), q="grocery", priority=["high"])).total == 1
            first = await find(service(session), q="grocery", limit=1)
            second = await find(service(session), q="grocery", limit=1, offset=1)
            assert {first.items[0].task_uid, second.items[0].task_uid} == {
                i.task_uid for i in page.items
            }
            assert (await find(service(session), q="दूध")).total == 1
            assert (await find(service(session), q="doodh")).total == 0  # no transliteration
            assert (await find(service(session), q="%")).total == 0
            assert (await find(service(session), source=["drive"])).total == 0
            tomorrow = datetime.now(UTC) + timedelta(days=1)
            assert (await find(service(session), created_from=tomorrow)).total == 0
            assert (await find(service(session, B), q="grocery")).total == 1

    run(db_url, body)
    assert clean_query("  a\x00b \n c ") == "a b c"


def test_google_metadata_is_gated_deduplicated_and_marked_stale(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            tome = TomeService(session, A)
            task = await tome.link_google(linked())
            again = await tome.link_google(linked())
            assert again.task_uid == task.task_uid
            assert not await service(session, google=False).index_metadata(task.task_uid, "Budget")
            assert not await service(session, aisl=None).index_metadata(task.task_uid, "Budget")
            assert not await service(session).index_metadata(task.task_uid, "secret plan")
            assert await service(session).index_metadata(task.task_uid, "Budget sheet")

            page = await find(service(session), q="budget")
            assert page.total == 1 and page.items[0].title == "Budget sheet"
            assert page.items[0].source == "drive" and page.items[0].freshness == "unknown"
            assert "file-1" not in page.model_dump_json()
            assert "acct-1" not in page.model_dump_json()
            # No AASF, AASF refusing or failing, or revoked consent: not matched, not shown.
            for extra in (
                {"authorizer": None},
                {"authorizer": Deny()},
                {"authorizer": Broken()},
                {"consent": Consent()},
            ):
                blocked = service(session, **extra)
                assert (await find(blocked, q="budget")).total == 0
                assert [i.title for i in (await find(blocked)).items] == [None]
            assert (await find(service(session, B), q="budget")).total == 0

            session.add(
                SyncState(
                    user_id=A,
                    account_ref="acct-1",
                    resource="drive",
                    status="error",
                    last_success_at=datetime.now(UTC),
                )
            )
            await session.commit()
            down = await find(service(session), q="budget")
            assert down.items[0].freshness == "unavailable"
            assert down.sources_unavailable == ["Google Drive"]
            assert not await service(session).index_metadata(task.task_uid, "secret now")
            assert await session.scalar(select(func.count()).select_from(SearchMetadata)) == 0

    run(db_url, body)


def test_full_content_is_fetched_only_when_authorized(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task = await TomeService(session, A).link_google(linked())
            cims = Cims()
            for extra in ({"authorizer": None}, {"consent": Consent()}, {"aisl": None}):
                assert (
                    await service(session, **extra).fetch_source_content(task.task_uid, cims)
                    is None
                )
            assert cims.calls == 0
            assert await service(session).fetch_source_content(task.task_uid, cims) == "full body"

    run(db_url, body)


def test_logs_never_contain_query_or_titles(
    db_url: str, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(logging.getLogger("callisto"), "propagate", True)

    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            await TomeService(session, A).create(TaskCreate(title="zebra private"), "key-0001")
            caplog.clear()
            await find(service(session, authorizer=Broken()), q="zebra")

    with caplog.at_level(logging.INFO, logger="callisto"):
        run(db_url, body)
    assert "tome search latency_ms=" in caplog.text
    assert "zebra" not in caplog.text and "secret upstream" not in caplog.text


# --- API ----------------------------------------------------------------------------------


def test_open_rechecks_authorization_and_writes_nothing(
    client: TestClient, app: FastAPI, db_url: str  # noqa: F811
) -> None:
    task = new_task(client)
    path = f"{BASE}/tasks/{task['task_uid']}/open"
    hidden = {"state": "unavailable", "task": None}
    assert client.get(path, headers=auth()).json() == hidden  # no AASF adapter
    app.state.tome_authorizer = Allow()
    for _ in range(2):
        assert client.get(path, headers=auth()).json()["state"] == "available"
    assert client.get(path, headers=auth(USER_B)).json() == hidden
    app.state.tome_authorizer = Broken()
    assert client.get(path, headers=auth()).json() == hidden

    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(TaskHistory)) == 1

    run(db_url, body)


def test_search_and_reference_routes(client: TestClient) -> None:  # noqa: F811
    task = new_task(client, domain_ref_type="grocery_order", domain_ref_id="order-77")
    found = client.get(f"{BASE}/search", params={"q": "milk"}, headers=auth())
    assert found.status_code == 200 and found.json()["total"] == 1
    assert client.get(f"{BASE}/search", params={"nope": "1"}, headers=auth()).status_code == 422
    assert client.get(f"{BASE}/search", params={"q": "x" * 201}, headers=auth()).status_code == 422
    assert client.get(f"{BASE}/search").status_code == 401
    path = f"{BASE}/tasks/{task['task_uid']}/references"
    refs = client.get(path, headers=auth())
    assert refs.json() == [
        {"ref_type": "domain", "domain_type": "grocery_order", "state": "unverified"}
    ]
    assert "order-77" not in refs.text
    assert client.get(path, headers=auth(USER_B)).status_code == 404


def test_run_and_occurrence_references_stay_distinct(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task = await TomeService(session, A).create(TaskCreate(title="t"), "key-0001")
            with pytest.raises(AppError) as blocked:
                await ReferenceService(session, A).add(task.task_uid, "wore_run", "r1")
            assert blocked.value.status_code == 503
            refs = ReferenceService(session, A, verifier=Verify())
            for _ in range(2):
                await refs.add(task.task_uid, "wore_run", "r1")
            await refs.add(task.task_uid, "wore_run", "r2")
            await refs.add(task.task_uid, "srem_occurrence", "r1")
            with pytest.raises(AppError):
                await refs.add(task.task_uid, "wore_run", "foreign-1")
            assert await session.scalar(select(func.count()).select_from(TaskRef)) == 3
            assert [r.ref_type for r in await refs.list_refs(task.task_uid)] == [
                "srem_occurrence",
                "wore_run",
                "wore_run",
            ]

    run(db_url, body)


# --- outbox -------------------------------------------------------------------------------


async def _intent(session: AsyncSession, marker: str) -> tuple[uuid.UUID, uuid.UUID]:
    task = await TomeService(session, A).create(TaskCreate(title="t"), f"key-{marker}-000")
    row = await outbox.enqueue(session, A, task.task_uid, "task.sync_conflict", marker)
    await session.commit()
    return task.task_uid, row.id


def test_outbox_is_atomic_idempotent_and_maps_recipient(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task_id, event_id = await _intent(session, "m1")
            again = await outbox.enqueue(session, A, task_id, "task.sync_conflict", "m1")
            assert again.id == event_id
            await outbox.enqueue(session, A, task_id, "task.sync_conflict", "rolled-back")
            await session.rollback()
            count = select(func.count()).select_from(NotificationOutbox)
            assert await session.scalar(count) == 1
            for user, event in ((B, "task.sync_conflict"), (A, "task.shared"), (A, "x.y")):
                with pytest.raises(AppError):
                    await outbox.enqueue(session, user, task_id, event, "m2")
            with pytest.raises(TypeError):  # no way to pass a recipient
                await outbox.enqueue(  # type: ignore[call-arg]
                    session, A, task_id, "task.sync_conflict", "m3", user_id_to=B
                )

    run(db_url, body)


def test_dispatch_is_disabled_without_contract(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            _, event_id = await _intent(session, "m1")
            srem = Srem()
            for off in (
                outbox.OutboxDispatcher(session, A),
                outbox.OutboxDispatcher(session, A, enabled=True),
                outbox.OutboxDispatcher(session, A, srem),
            ):
                assert await off.dispatch(event_id) == "disabled"
                assert await off.run() == {}
            row = await session.get(NotificationOutbox, event_id)
            assert row is not None and row.status == "pending" and row.attempts == 0
            assert not srem.sent

    run(db_url, body)


@pytest.mark.parametrize(
    ("outcome", "status"),
    [
        ("accepted", "accepted"),
        ("rejected", "rejected"),
        ("transient", "pending"),
        ("uncertain", "uncertain"),
        ("raise", "uncertain"),
    ],
)
def test_dispatch_outcomes_and_replay(db_url: str, outcome: str, status: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task_id, event_id = await _intent(session, "m1")
            srem = Srem(outcome)
            dispatcher = outbox.OutboxDispatcher(session, A, srem, enabled=True)
            assert await dispatcher.dispatch(event_id) == status
            intent = srem.sent[0]
            assert intent.recipient_ref == A and intent.task_uid == task_id
            await dispatcher.dispatch(event_id)
            resent = status == "pending"
            assert len(srem.sent) == (2 if resent else 1)
            assert len({i.idempotency_key for i in srem.sent}) == 1
            with pytest.raises(AppError):
                await outbox.OutboxDispatcher(session, B, srem, enabled=True).dispatch(event_id)

    run(db_url, body)


def test_quarantine_reconcile_and_final_states(db_url: str) -> None:  # noqa: F811
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            _, poison = await _intent(session, "m1")
            dispatcher = outbox.OutboxDispatcher(
                session, A, Srem("transient"), enabled=True, max_attempts=2
            )
            assert await dispatcher.dispatch(poison) == "pending"
            assert await dispatcher.dispatch(poison) == "quarantined"
            assert await dispatcher.acknowledge(poison, "accepted") == "quarantined"

            _, unsure = await _intent(session, "m2")
            srem = Srem("uncertain")
            dispatcher = outbox.OutboxDispatcher(session, A, srem, enabled=True)
            await dispatcher.dispatch(unsure)
            assert await dispatcher.reconcile(unsure) == "uncertain"
            srem.found = "accepted"
            assert await dispatcher.reconcile(unsure) == "accepted"
            row = await session.get(NotificationOutbox, unsure)
            assert row is not None and row.acknowledged_at is not None

            _, old = await _intent(session, "m3")
            row = await session.get(NotificationOutbox, old)
            assert row is not None
            row.schema_version = 99
            await session.commit()
            assert await dispatcher.dispatch(old) == "quarantined"
            assert len(srem.sent) == 1

    run(db_url, body)


# --- real PostgreSQL: FTS, trigram, RLS, migration ----------------------------------------


@pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"), reason="TEST_POSTGRES_URL not set (needs PostgreSQL)"
)
def test_postgres_fuzzy_search_rls_and_outbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = os.environ["TEST_POSTGRES_URL"]
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", url)

    async def statements(items: list[str]) -> None:
        engine = create_async_engine(url)
        async with engine.begin() as connection:
            for item in items:
                await connection.execute(text(item))
        await engine.dispose()

    asyncio.run(statements(STUBS))
    command.upgrade(make_config(), "head")
    asyncio.run(statements([f"INSERT INTO auth.users VALUES ('{USER_A}'), ('{USER_B}')"]))

    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            attach_user_context(session, A)
            tome = TomeService(session, A)
            exact = await tome.create(TaskCreate(title="grocery shopping"), "key-0001")
            await tome.create(TaskCreate(title="pay bill", description="grocery"), "key-0002")
            await tome.create(TaskCreate(title="दूध खरीदना है"), "key-0003")
            doc = await tome.link_google(linked())
            assert await service(session).index_metadata(doc.task_uid, "Quarterly budget")

            page = await find(service(session), q="grocery")
            assert page.total == 2 and page.items[0].task_uid == exact.task_uid
            assert (await find(service(session), q="grocry")).total >= 1  # typo
            assert (await find(service(session), q="shopp")).total == 1  # partial
            assert (await find(service(session), q="budgt")).total == 1
            assert (await find(service(session), q="दूध")).total == 1
            assert (await find(service(session), q="doodh")).total == 0
            assert (await find(service(session, google=False), q="budget")).total == 0

            row = await outbox.enqueue(session, A, exact.task_uid, "task.sync_conflict", "pg")
            await session.commit()
            dispatcher = outbox.OutboxDispatcher(session, A, Srem(), enabled=True)
            assert await dispatcher.dispatch(row.id) == "accepted"
        async with factory() as session:
            attach_user_context(session, B)
            assert (await find(service(session, B), q="grocery")).total == 0
            for table in ("tome_search_metadata", "tome_task_refs", "tome_notification_outbox"):
                assert await session.scalar(text(f"SELECT count(*) FROM {table}")) == 0

    run(url, body)
    command.downgrade(make_config(), "0041")
    command.upgrade(make_config(), "head")
    asyncio.run(statements([f"DELETE FROM auth.users WHERE id = '{USER_A}'"]))


def test_sync_conflict_and_intent_are_one_transaction(
    db_url: str, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task = await TomeService(session, A).link_google(linked())
        engine = SyncEngine(factory, None)  # type: ignore[arg-type]

        async def fail(*args: Any) -> None:
            raise RuntimeError("outbox down")

        async def record() -> None:
            async with factory() as session:
                await engine._conflict(
                    session, A, task.task_uid, "divergent_change", marker="m1"
                )

        async def counts() -> list[int | None]:
            async with factory() as session:
                return [
                    await session.scalar(select(func.count()).select_from(model))
                    for model in (SyncConflict, NotificationOutbox)
                ]

        with monkeypatch.context() as patch:
            patch.setattr(outbox, "enqueue", fail)
            with pytest.raises(RuntimeError):
                await record()
        assert await counts() == [0, 0]
        await record()
        await record()
        assert await counts() == [1, 1]

    run(db_url, body)
