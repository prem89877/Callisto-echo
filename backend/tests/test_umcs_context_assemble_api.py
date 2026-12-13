"""HTTP behaviour of POST /umcs/context/assemble that unit tests on the service cannot see."""

import asyncio
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from app.auth.supabase_client import SupabaseAuthClient
from app.db.base import Base
from app.main import create_app
from tests.auth_helpers import HS_SECRET, ISSUER, PROJECT_URL, make_hs256_token
from tests.helpers import SettingsFactory

USER_A = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
URL = "/api/v1/umcs/context/assemble"
BODY = {"user_command": "hello", "conversation_ref": "conv-1", "model_id": "gemini-2.5-flash"}


def auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {make_hs256_token(sub=USER_A)}"}


@pytest.fixture
def make_client(make_settings: SettingsFactory, tmp_path: Path) -> Iterator[type]:
    clients: list[TestClient] = []

    def build(**overrides: object) -> TestClient:
        db_path = tmp_path / f"api{len(clients)}.db"

        async def create_tables() -> None:
            engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
            async with engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
            await engine.dispose()

        asyncio.run(create_tables())
        app: FastAPI = create_app(
            make_settings(
                supabase_url=PROJECT_URL,
                supabase_jwt_mode="legacy_secret",
                supabase_jwt_secret=HS_SECRET,
                database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
                **overrides,
            )
        )
        client = TestClient(app)
        client.__enter__()
        app.state.supabase_auth = SupabaseAuthClient(
            ISSUER,
            "anon-key",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
        )
        clients.append(client)
        return client

    yield build  # type: ignore[misc]
    for client in clients:
        client.__exit__(None, None, None)


def test_unverified_model_error_code_reaches_the_client(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(umcs_context_require_verified_model=True)
    response = client.post(URL, json=BODY, headers=auth())
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "model_not_verified"
    assert "gemini-2.5-flash" in response.json()["error"]["message"]


def test_unverified_model_is_allowed_when_the_guard_is_off(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    response = client.post(URL, json=BODY, headers=auth())
    assert response.status_code == 200
    assert response.json()["model_verified"] is False
