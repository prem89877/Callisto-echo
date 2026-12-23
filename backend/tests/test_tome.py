"""TOME core domain: API lifecycle, sidecars, organization, history and isolation."""

import asyncio
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from app.auth.supabase_client import SupabaseAuthClient
from app.core import config as config_module
from app.db.base import Base
from app.db.models.user_data import Task
from app.db.rls import attach_user_context
from app.main import create_app
from app.tome.models import TOME_TABLES, Category, Tag, TaskHistory, TaskLink
from app.tome.schemas import LinkedTaskCreate, TaskCreate, TaskUpdate
from app.tome.service import TomeService
from app.umcs.identity import uuid7
from tests.auth_helpers import HS_SECRET, ISSUER, PROJECT_URL, make_hs256_token
from tests.helpers import SettingsFactory
from tests.test_migrations import make_config, migration_db  # noqa: F401
from tests.test_rls_postgres import STUBS

USER_A = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
USER_B = "9a1f2b3c-4d5e-4f60-8a7b-0c1d2e3f4a5b"
BASE = "/api/v1/tome"


def auth(user_id: str = USER_A, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_hs256_token(sub=user_id)}", **extra}


class Verifier:
    async def verify(self, user_id: uuid.UUID, data: LinkedTaskCreate) -> bool:
        return data.account_ref == "acct-1"


class Deny:
    async def allows(self, user_id: uuid.UUID, action: str) -> bool:
        return False


async def _create_all(url: str) -> None:
    engine = create_async_engine(url)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    await engine.dispose()


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    url = f"sqlite+aiosqlite:///{(tmp_path / 'tome.db').as_posix()}"
    asyncio.run(_create_all(url))
    return url


@pytest.fixture
def app(make_settings: SettingsFactory, db_url: str) -> FastAPI:
    return create_app(
        make_settings(
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret=HS_SECRET,
            database_url=db_url,
        )
    )


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        app.state.supabase_auth = SupabaseAuthClient(
            ISSUER,
            "anon-key",
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})),
        )
        yield test_client


def new_task(
    client: TestClient, user: str = USER_A, key: str | None = None, **body: Any
) -> dict[str, Any]:
    headers = auth(user, **{"Idempotency-Key": key or str(uuid.uuid4())})
    response = client.post(f"{BASE}/tasks", json={"title": "Buy milk", **body}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


def act(client: TestClient, task: dict[str, Any], action: str) -> dict[str, Any]:
    response = client.post(
        f"{BASE}/tasks/{task['task_uid']}/{action}",
        json={"expected_version": task["version"]},
        headers=auth(),
    )
    assert response.status_code == 200, response.text
    return response.json()


def history(client: TestClient, task: dict[str, Any]) -> list[dict[str, Any]]:
    return client.get(f"{BASE}/tasks/{task['task_uid']}/history", headers=auth()).json()


def named(client: TestClient, path: str, name: str, user: str = USER_A) -> str:
    response = client.post(f"{BASE}/{path}", json={"name": name}, headers=auth(user))
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def linked_body(**extra: Any) -> dict[str, Any]:
    return {"account_ref": "acct-1", "object_kind": "drive_file", "external_id": "f1", **extra}


# --- identity -----------------------------------------------------------------------------


def test_uuid7_is_versioned_and_monotonic() -> None:
    values = [uuid7() for _ in range(2000)]
    assert all(v.version == 7 and v.variant == uuid.RFC_4122 for v in values)
    assert values == sorted(values) and len(set(values)) == len(values)


def test_task_uid_is_uuid7_and_run_or_occurrence_ids_are_rejected(client: TestClient) -> None:
    task = new_task(client)
    assert uuid.UUID(task["task_uid"]).version == 7
    assert not {"run_id", "occurrence_id"} & task.keys()
    for field in ("run_id", "occurrence_id", "user_id", "task_uid"):
        response = client.post(
            f"{BASE}/tasks",
            json={"title": "x", field: str(uuid.uuid4())},
            headers=auth(**{"Idempotency-Key": "key-reject-1"}),
        )
        assert response.status_code == 422, field
    assert not {"run_id", "occurrence_id"} & set(Task.__table__.columns.keys())


# --- lifecycle and history ----------------------------------------------------------------


def test_lifecycle_history_and_versioning(client: TestClient) -> None:
    task = new_task(client, description="secret words")
    url = f"{BASE}/tasks/{task['task_uid']}"
    body = {"expected_version": task["version"], "title": "New title", "priority": "high"}
    updated = client.patch(url, json=body, headers=auth()).json()
    assert updated["version"] == 2 and updated["title"] == "New title"
    # A retried request is a no-op; a stale different change conflicts.
    assert client.patch(url, json=body, headers=auth()).json()["version"] == 2
    stale = client.patch(url, json={"expected_version": 1, "priority": "low"}, headers=auth())
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "version_conflict"

    done = act(client, updated, "complete")
    assert done["status"] == "completed" and done["completed_at"]
    archived = act(client, done, "archive")
    assert client.get(f"{BASE}/tasks", headers=auth()).json()["total"] == 0
    deleted = act(client, act(client, archived, "unarchive"), "delete")
    assert client.patch(
        url, json={"expected_version": deleted["version"], "priority": "low"}, headers=auth()
    ).status_code == 409
    trash = client.get(f"{BASE}/tasks?state=deleted", headers=auth()).json()
    assert trash["total"] == 1
    assert act(client, deleted, "restore")["deleted_at"] is None

    rows = history(client, task)
    assert [r["action"] for r in rows] == [
        "created",
        "updated",
        "completed",
        "archived",
        "unarchived",
        "deleted",
        "restored",
    ]
    assert [r["sequence"] for r in rows] == list(range(1, 8))
    assert rows[0]["event_type"] == "created" and rows[5]["event_type"] == "deleted"
    assert "secret words" not in str(rows) and "New title" not in str(rows)


def test_create_is_idempotent_per_user(client: TestClient) -> None:
    first = new_task(client, key="same-key-123")
    assert new_task(client, key="same-key-123")["task_uid"] == first["task_uid"]
    assert len(history(client, first)) == 1
    other = client.post(
        f"{BASE}/tasks",
        json={"title": "Different"},
        headers=auth(**{"Idempotency-Key": "same-key-123"}),
    )
    assert other.status_code == 409
    assert new_task(client, USER_B, key="same-key-123")["task_uid"] != first["task_uid"]


@pytest.mark.parametrize(
    "body",
    [
        {"title": " "},
        {"title": "x" * 301},
        {"title": "x", "priority": "p0"},
        {"title": "x", "status": "done"},
        {"title": "x", "due_on": "tomorrow"},
        {"title": "x", "domain_ref_type": "grocery_list"},
    ],
)
def test_validation(client: TestClient, body: dict[str, Any]) -> None:
    response = client.post(
        f"{BASE}/tasks", json=body, headers=auth(**{"Idempotency-Key": "validate-key"})
    )
    assert response.status_code == 422


def test_domain_reference_only(client: TestClient, db_url: str) -> None:
    new_task(client, domain_ref_type="grocery_list", domain_ref_id="list-9")

    async def read() -> Any:
        engine = create_async_engine(db_url)
        async with engine.connect() as connection:
            row = (
                await connection.execute(
                    text("SELECT domain_ref_type, domain_ref_id FROM tasks")
                )
            ).one()
        await engine.dispose()
        return row

    assert tuple(asyncio.run(read())) == ("grocery_list", "list-9")


# --- isolation and authorization ----------------------------------------------------------


def test_cross_user_access_is_not_found(client: TestClient) -> None:
    tag = named(client, "tags", "home")
    task = new_task(client, tag_ids=[tag])
    url = f"{BASE}/tasks/{task['task_uid']}"
    other = auth(USER_B)
    assert client.get(url, headers=other).status_code == 404
    assert client.get(f"{url}/history", headers=other).status_code == 404
    assert client.patch(url, json={"expected_version": 1}, headers=other).status_code == 404
    assert client.post(
        f"{url}/delete", json={"expected_version": 1}, headers=other
    ).status_code == 404
    assert client.delete(f"{BASE}/tags/{tag}", headers=other).status_code == 404
    assert client.get(f"{BASE}/tasks", headers=other).json()["total"] == 0
    # A foreign tag cannot be attached.
    mine = new_task(client, USER_B)
    response = client.patch(
        f"{BASE}/tasks/{mine['task_uid']}",
        json={"expected_version": 1, "tag_ids": [tag]},
        headers=other,
    )
    assert response.status_code == 404


def test_requires_auth_and_honours_authorizer(client: TestClient, app: FastAPI) -> None:
    assert client.get(f"{BASE}/tasks").status_code == 401
    app.state.tome_authorizer = Deny()
    assert client.get(f"{BASE}/tasks", headers=auth()).status_code == 403


# --- Google sidecars ----------------------------------------------------------------------


def test_linking_is_refused_without_a_verifier(client: TestClient) -> None:
    response = client.post(f"{BASE}/tasks/linked", json=linked_body(), headers=auth())
    assert response.status_code == 503


def test_sidecar_is_unique_and_stores_no_content(client: TestClient, app: FastAPI) -> None:
    app.state.tome_external_verifier = Verifier()
    url = f"{BASE}/tasks/linked"
    first = client.post(url, json=linked_body(), headers=auth()).json()
    again = client.post(url, json=linked_body(), headers=auth()).json()
    assert first["task_uid"] == again["task_uid"] and len(history(client, first)) == 1
    assert first["kind"] == "google_linked" and first["source_label"] == "Google Drive"
    assert first["title"] is None and "external_id" not in first
    other = client.post(url, json=linked_body(), headers=auth(USER_B)).json()
    assert other["task_uid"] != first["task_uid"]
    assert client.post(url, json=linked_body(title="x"), headers=auth()).status_code == 422
    foreign = linked_body(account_ref="acct-2")
    assert client.post(url, json=foreign, headers=auth()).status_code == 403
    edit = client.patch(
        f"{BASE}/tasks/{first['task_uid']}",
        json={"expected_version": 1, "title": "copy"},
        headers=auth(),
    )
    assert edit.status_code == 422


# --- organization -------------------------------------------------------------------------


def test_organization_filters_sorting_and_pagination(client: TestClient) -> None:
    category = named(client, "categories", "Bills")
    assert named(client, "categories", "bills") == category  # case-insensitive, idempotent
    tag = named(client, "tags", "urgent-home")
    low = new_task(client, title="a", priority="low", due_on="2027-01-05")
    top = new_task(
        client, title="b", priority="urgent", category_id=category, tag_ids=[tag]
    )
    mid = new_task(client, title="c", priority="high", due_on="2027-01-01")

    def ids(query: str) -> list[str]:
        response = client.get(f"{BASE}/tasks?{query}", headers=auth())
        assert response.status_code == 200, response.text
        return [t["task_uid"] for t in response.json()["items"]]

    uid = [low["task_uid"], top["task_uid"], mid["task_uid"]]
    assert ids("sort=priority&order=desc") == [uid[1], uid[2], uid[0]]
    assert ids("sort=due_on&order=asc") == [uid[2], uid[0], uid[1]]  # nulls last
    assert ids("sort=title&order=asc&limit=1&offset=1") == [uid[1]]
    assert ids(f"category_id={category}") == [uid[1]]
    assert ids(f"tag_id={tag}") == [uid[1]]
    assert ids("priority=low&priority=high&sort=title&order=asc") == [uid[0], uid[2]]
    assert ids("due_from=2027-01-02&due_to=2027-01-31") == [uid[0]]

    saved = client.post(
        f"{BASE}/saved-filters",
        json={"name": "Urgent", "criteria": {"priority": ["urgent"]}},
        headers=auth(),
    ).json()
    assert ids(f"saved_filter_id={saved['id']}") == [uid[1]]
    url = f"{BASE}/saved-filters/{saved['id']}"
    changed = client.put(
        url, json={"name": "Low", "criteria": {"priority": ["low"]}}, headers=auth()
    )
    assert changed.json()["criteria"]["priority"] == ["low"]
    assert client.delete(url, headers=auth(USER_B)).status_code == 404
    assert client.delete(url, headers=auth()).status_code == 204
    assert client.get(f"{BASE}/saved-filters", headers=auth()).json() == []

    renamed = client.patch(f"{BASE}/tags/{tag}", json={"name": "Home"}, headers=auth())
    assert renamed.json()["name"] == "Home"
    assert client.delete(f"{BASE}/categories/{category}", headers=auth()).status_code == 204
    assert client.delete(f"{BASE}/tags/{tag}", headers=auth()).status_code == 204
    after = client.get(f"{BASE}/tasks/{top['task_uid']}", headers=auth()).json()
    assert after["category_id"] is None and after["tag_ids"] == []
    assert [r["action"] for r in history(client, top)][1:] == ["organization_changed"] * 2


# --- service: atomicity, sync metadata, database constraints ------------------------------


def run_db(db_url: str, body: Any) -> None:
    async def main() -> None:
        engine: AsyncEngine = create_async_engine(db_url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                await body(session)
        finally:
            await engine.dispose()

    asyncio.run(main())


def test_task_and_history_commit_atomically(db_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("history failed")

    async def body(session: Any) -> None:
        monkeypatch.setattr(TomeService, "_record", boom)
        service = TomeService(session, uuid.UUID(USER_A))
        with pytest.raises(RuntimeError):
            await service.create(TaskCreate(title="t"), "atomic-key-1")
        await session.rollback()
        assert await session.scalar(select(func.count()).select_from(Task)) == 0

    run_db(db_url, body)


def test_external_changes_are_deduplicated_and_ordered(db_url: str) -> None:
    async def body(session: Any) -> None:
        service = TomeService(session, uuid.UUID(USER_A))
        data = LinkedTaskCreate(**linked_body(content_hash="a" * 64))
        task = await service.link_google(data)
        now = datetime.now(UTC)
        apply = service.apply_external_change
        assert await apply(task.task_uid, "updated", "b" * 64, now)
        assert not await apply(task.task_uid, "updated", "b" * 64, now)  # duplicate
        old = now - timedelta(minutes=1)
        assert not await apply(task.task_uid, "updated", "c" * 64, old)  # out of order
        assert await apply(task.task_uid, "deleted", None, now + timedelta(minutes=1))
        rows = list(
            (await session.execute(select(TaskHistory).order_by(TaskHistory.sequence))).scalars()
        )
        assert [r.event_type for r in rows] == ["created", "updated", "deleted"]
        assert [r.content_hash for r in rows] == ["a" * 64, "b" * 64, "b" * 64]
        assert rows[1].external_ref["external_id"] == "f1"
        assert (await service.get(task.task_uid)).source_deleted

    run_db(db_url, body)


def test_database_rejects_stored_content_and_duplicate_links(db_url: str) -> None:
    async def body(session: Any) -> None:
        user = uuid.UUID(USER_A)
        session.add(Task(user_id=user, kind="google_linked", title="copied content"))
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()
        service = TomeService(session, user)
        first = await service.link_google(LinkedTaskCreate(**linked_body()))
        other = Task(user_id=user, kind="google_linked", title=None)
        session.add(other)
        await session.commit()
        other_id = other.id
        session.add(
            TaskLink(
                user_id=user,
                task_id=other_id,
                provider="google",
                account_ref="acct-1",
                object_kind="drive_file",
                external_id="f1",
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()
        assert first.task_uid != other_id

    run_db(db_url, body)


# --- migration ----------------------------------------------------------------------------


def test_migration_keeps_existing_tasks_and_downgrades(migration_db: Path) -> None:  # noqa: F811
    import sqlite3
    from contextlib import closing

    def query(sql: str) -> list[Any]:
        with closing(sqlite3.connect(migration_db)) as connection:
            rows = connection.execute(sql).fetchall()
            connection.commit()
            return rows

    command.upgrade(make_config(), "0039")
    query(
        "INSERT INTO tasks (id, user_id, title, status) "
        f"VALUES ('{uuid.uuid4().hex}', '{uuid.UUID(USER_A).hex}', 'old', 'pending')"
    )
    command.upgrade(make_config(), "head")
    assert query("SELECT title, kind, priority, version FROM tasks") == [
        ("old", "internal", "normal", 1)
    ]
    for table in TOME_TABLES:
        columns = {row[1] for row in query(f"PRAGMA table_info({table})")}
        assert columns == set(Base.metadata.tables[table].columns.keys()), table
    query(
        "INSERT INTO tasks (id, user_id, status, kind) "
        f"VALUES ('{uuid.uuid4().hex}', '{uuid.UUID(USER_A).hex}', 'pending', 'google_linked')"
    )
    command.downgrade(make_config(), "0039")
    assert query("SELECT title FROM tasks ORDER BY title") == [("Linked item",), ("old",)]
    assert not query("SELECT name FROM sqlite_master WHERE name LIKE 'tome_%'")
    command.upgrade(make_config(), "head")


# --- real PostgreSQL: the service under RLS -----------------------------------------------


@pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"), reason="TEST_POSTGRES_URL not set (needs PostgreSQL)"
)
def test_postgres_rls_service_flow_and_round_trip(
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

    async def flow() -> None:
        engine = create_async_engine(url)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        user = uuid.UUID(USER_A)
        async with factory() as session:
            attach_user_context(session, user)
            service = TomeService(session, user)
            category = await service.create_named(Category, "Bills")
            tag = await service.create_named(Tag, "home")
            data = TaskCreate(title="t", category_id=category.id, tag_ids=[tag.id])
            task = await service.create(data, "postgres-key-1")
            await service.update(task.task_uid, TaskUpdate(expected_version=1, priority="high"))
            linked = await service.link_google(LinkedTaskCreate(**linked_body()))
            now = datetime.now(UTC)
            assert await service.apply_external_change(linked.task_uid, "updated", "b" * 64, now)
            await service.delete_named(Category, category.id)
            await service.delete_named(Tag, tag.id)
            assert len(await service.history(task.task_uid, 50, 0)) == 4
            with pytest.raises(DBAPIError):  # history is append-only for the API role
                await session.execute(text("UPDATE tome_task_history SET action = 'x'"))
            await session.rollback()
        async with factory() as session:
            attach_user_context(session, uuid.UUID(USER_B))
            for table in TOME_TABLES:
                assert await session.scalar(text(f"SELECT count(*) FROM {table}")) == 0
        await engine.dispose()

    asyncio.run(flow())
    command.downgrade(make_config(), "0039")
    command.upgrade(make_config(), "head")
    # Account removal still cascades through every TOME table.
    asyncio.run(statements([f"DELETE FROM auth.users WHERE id = '{USER_A}'"]))
