"""G3 end to end on real PostgreSQL: the chat endpoint, the real event sink, RLS and grants.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (never Supabase).
The shared ``migrated`` fixture drops and recreates the ``public``/``auth`` schemas of that
database, so point it at a brand-new database only.
"""

import asyncio
import os
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.auth.supabase_client import SupabaseAuthClient
from app.main import create_app
from tests.auth_helpers import HS_SECRET, ISSUER, PROJECT_URL, make_hs256_token
from tests.helpers import SettingsFactory
from tests.test_aisl_postgres_integration import migrated  # noqa: F401

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

USER_A = str(uuid.uuid4())
USER_B = str(uuid.uuid4())
ENDPOINT = "/api/v1/chat/turns"
MARKER = "kiwi-marker-4410"
BENIGN = f"{MARKER} what is the weather like today?"
SECRET = f"{MARKER} my api_key=sk_live_SECRET999 please remember it"


def auth(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_hs256_token(sub=user_id)}"}


def _run(statement: str, params: dict[str, Any] | None = None) -> list[Any]:
    async def go() -> list[Any]:
        engine = create_async_engine(URL)
        try:
            async with engine.begin() as conn:
                result = await conn.execute(text(statement), params or {})
                return list(result.all()) if result.returns_rows else []
        finally:
            await engine.dispose()

    return asyncio.run(go())


def _allowed_as(role: str, statement: str) -> bool:
    async def go() -> bool:
        engine = create_async_engine(URL)
        try:
            async with engine.connect() as conn:
                tx = await conn.begin()
                try:
                    await conn.execute(text(f"SET LOCAL ROLE {role}"))
                    await conn.execute(text(statement))
                    return True
                except Exception:
                    return False
                finally:
                    await tx.rollback()
        finally:
            await engine.dispose()

    return asyncio.run(go())


@pytest.fixture
def client(migrated: None, make_settings: SettingsFactory) -> Iterator[TestClient]:  # noqa: F811
    assert URL is not None
    for user in (USER_A, USER_B):
        _run("INSERT INTO auth.users (id) VALUES (:u) ON CONFLICT DO NOTHING", {"u": user})
    application = create_app(
        make_settings(
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret=HS_SECRET,
            database_url=URL,
        )
    )
    with TestClient(application) as test_client:
        application.state.supabase_auth = SupabaseAuthClient(
            ISSUER,
            "anon-key",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
        )
        yield test_client


def _events_for(user_id: str) -> list[Any]:
    return _run(
        "SELECT threat_type, user_id, tenant_id, action_taken FROM aisl_security_events "
        "WHERE user_id = :u ORDER BY 1",
        {"u": user_id},
    )


def test_real_sink_is_installed_and_events_persist_with_owner(client: TestClient) -> None:
    assert type(client.app.state.aisl_gate.event_sink).__name__ == "PostgresAISLEventSink"  # type: ignore[attr-defined]

    benign = client.post(ENDPOINT, json={"text": BENIGN}, headers=auth(USER_A))
    secret = client.post(ENDPOINT, json={"text": SECRET}, headers=auth(USER_A))
    assert benign.status_code == secret.status_code == 200
    assert benign.json()["turn_allowed"] is True
    assert secret.json()["turn_allowed"] is False and secret.json()["response_kind"] == "HOLD"

    rows = _events_for(USER_A)
    kinds = {row[0] for row in rows}
    # JAILBREAK_ASSESSMENT is stored as PROMPT_INJECTION, INPUT_DLP_BLOCK as SENSITIVE_DATA_LEAKAGE.
    assert {"PROMPT_INJECTION", "SENSITIVE_DATA_LEAKAGE"} <= kinds
    assert all(row[1] == USER_A and row[2] == USER_A for row in rows)  # tenant == str(user.id)
    assert _events_for(USER_B) == []


def test_user_text_is_not_stored_in_any_event_column(client: TestClient) -> None:
    client.post(ENDPOINT, json={"text": SECRET}, headers=auth(USER_A))
    client.post(ENDPOINT, json={"text": BENIGN}, headers=auth(USER_A))
    dumped = _run(
        "SELECT row_to_json(e)::text FROM aisl_security_events e WHERE user_id = :u", {"u": USER_A}
    )
    assert dumped
    assert all(MARKER not in row[0] and "SECRET999" not in row[0] for row in dumped)


def test_conversation_is_rls_scoped_and_foreign_access_is_404(client: TestClient) -> None:
    created = client.post(ENDPOINT, json={"text": BENIGN}, headers=auth(USER_A)).json()
    conversation_id = created["conversation_id"]
    owner = _run(
        "SELECT user_id::text FROM chat_conversations WHERE id = :c", {"c": conversation_id}
    )
    assert owner == [(USER_A,)]

    before = len(_events_for(USER_B))
    foreign = client.post(
        ENDPOINT, json={"text": BENIGN, "conversation_id": conversation_id}, headers=auth(USER_B)
    )
    assert foreign.status_code == 404
    assert foreign.json()["error"]["code"] == "not_found"
    assert len(_events_for(USER_B)) == before == 0
    again = client.post(
        ENDPOINT, json={"text": BENIGN, "conversation_id": conversation_id}, headers=auth(USER_A)
    )
    assert again.status_code == 200


def test_client_roles_cannot_read_or_write_security_events(client: TestClient) -> None:
    client.post(ENDPOINT, json={"text": BENIGN}, headers=auth(USER_A))
    for role in ("anon", "authenticated"):
        assert not _allowed_as(role, "SELECT user_id FROM aisl_security_events")
        assert not _allowed_as(role, "INSERT INTO aisl_security_events (event_id) VALUES ('x')")
        assert not _allowed_as(role, "UPDATE aisl_security_events SET user_id = 'x'")
        assert not _allowed_as(role, "DELETE FROM aisl_security_events")
