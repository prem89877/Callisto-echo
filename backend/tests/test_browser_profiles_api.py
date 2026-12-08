"""Browser profile API: ownership, secret rejection, lifecycle, audit, session revocation."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing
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
USER_B = "9a1f2b3c-4d5e-4f60-8a7b-0c1d2e3f4a5b"
BASE = "/api/v1/browser-profiles"
BODY = {"device_id": "device-0001", "label": "My shop", "site_domain": "Shop.Example.com"}


def auth(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_hs256_token(sub=user_id)}"}


class Supabase:
    """Mock Supabase Auth: ``active`` controls what ``GET /user`` answers."""

    def __init__(self) -> None:
        self.active = True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200 if self.active else 401, json={})


@pytest.fixture
def supabase() -> Supabase:
    return Supabase()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "api.db"


@pytest.fixture
def app(make_settings: SettingsFactory, db_path: Path, supabase: Supabase) -> FastAPI:
    import asyncio

    async def create_tables() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(create_tables())
    return create_app(
        make_settings(
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret=HS_SECRET,
            database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        )
    )


@pytest.fixture
def client(app: FastAPI, supabase: Supabase) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        app.state.supabase_auth = SupabaseAuthClient(
            ISSUER, "anon-key", transport=httpx.MockTransport(supabase)
        )
        yield test_client


def create(client: TestClient, user_id: str = USER_A) -> dict[str, object]:
    response = client.post(BASE, json=BODY, headers=auth(user_id))
    assert response.status_code == 201, response.text
    return response.json()


def audit_rows(db_path: Path) -> list[tuple[str, str, str]]:
    with closing(sqlite3.connect(db_path)) as connection:
        return connection.execute(
            "SELECT user_id, action, outcome FROM audit_logs ORDER BY created_at"
        ).fetchall()


def test_unauthenticated_requests_are_rejected(client: TestClient) -> None:
    assert client.get(BASE).status_code == 401
    assert client.post(BASE, json=BODY).status_code == 401
    assert client.delete(f"{BASE}/{USER_A}").status_code == 401


def test_new_profile_requires_manual_login(client: TestClient) -> None:
    profile = create(client)
    assert profile["status"] == "needs_reauth"
    assert profile["reauth_reason"] == "initial_login"
    assert profile["site_domain"] == "shop.example.com"


def test_user_b_cannot_see_or_touch_user_a_profile(client: TestClient) -> None:
    profile = create(client)
    pid = profile["id"]

    assert client.get(BASE, headers=auth(USER_B)).json() == []
    assert client.get(f"{BASE}/{pid}", headers=auth(USER_B)).status_code == 404
    reauth = client.post(
        f"{BASE}/{pid}/reauth", json={"reason": "session_revoked"}, headers=auth(USER_B)
    )
    assert reauth.status_code == 404
    assert client.post(f"{BASE}/{pid}/confirm-login", headers=auth(USER_B)).status_code == 404
    assert client.post(f"{BASE}/{pid}/disconnect", headers=auth(USER_B)).status_code == 404
    assert client.post(f"{BASE}/{pid}/clear-session", headers=auth(USER_B)).status_code == 404
    assert client.delete(f"{BASE}/{pid}", headers=auth(USER_B)).status_code == 404

    untouched = client.get(f"{BASE}/{pid}", headers=auth(USER_A)).json()
    assert untouched["status"] == "needs_reauth"


def test_foreign_access_attempts_are_audited_under_the_attacker(
    client: TestClient, db_path: Path
) -> None:
    pid = create(client)["id"]
    client.get(f"{BASE}/{pid}", headers=auth(USER_B))

    rows = audit_rows(db_path)
    assert (USER_B.replace("-", ""), "browser_profile.read", "denied") in [
        (u.replace("-", ""), a, o) for u, a, o in rows
    ]


def test_secrets_in_request_body_are_rejected_and_not_stored(client: TestClient) -> None:
    forbidden = (
        {"cookies": "sid=1"},
        {"local_storage": {"k": "v"}},
        {"password": "pw"},
        {"otp": "123456"},
    )
    for extra in forbidden:
        response = client.post(BASE, json={**BODY, **extra}, headers=auth(USER_A))
        assert response.status_code == 422
    assert client.get(BASE, headers=auth(USER_A)).json() == []


def test_unsafe_site_domain_is_rejected(client: TestClient) -> None:
    for bad in ("https://example.com/login", "user@example.com", "10.0.0.1"):
        response = client.post(BASE, json={**BODY, "site_domain": bad}, headers=auth(USER_A))
        assert response.status_code == 422


def test_duplicate_registration_conflicts(client: TestClient) -> None:
    create(client)
    assert client.post(BASE, json=BODY, headers=auth(USER_A)).status_code == 409


def test_lifecycle_login_reauth_clear(client: TestClient) -> None:
    pid = create(client)["id"]

    active = client.post(f"{BASE}/{pid}/confirm-login", headers=auth(USER_A)).json()
    assert active["status"] == "active" and active["reauth_reason"] is None

    reauth = client.post(
        f"{BASE}/{pid}/reauth", json={"reason": "device_binding_changed"}, headers=auth(USER_A)
    ).json()
    assert reauth["status"] == "needs_reauth"
    assert reauth["reauth_reason"] == "device_binding_changed"

    cleared = client.post(f"{BASE}/{pid}/clear-session", headers=auth(USER_A)).json()
    assert cleared["profile"]["status"] == "cleared"
    assert cleared["profile"]["cleared_at"] is not None
    assert cleared["local_action"] == "wipe_local_session"

    # A cleared profile is never reactivated without a new manual login.
    assert client.post(f"{BASE}/{pid}/confirm-login", headers=auth(USER_A)).status_code == 409


def test_invalid_reauth_reason_rejected(client: TestClient) -> None:
    pid = create(client)["id"]
    response = client.post(f"{BASE}/{pid}/reauth", json={"reason": "because"}, headers=auth(USER_A))
    assert response.status_code == 422


def test_disconnect_tells_client_to_close_session(client: TestClient) -> None:
    pid = create(client)["id"]
    body = client.post(f"{BASE}/{pid}/disconnect", headers=auth(USER_A)).json()
    assert body["profile"]["status"] == "disconnected"
    assert body["local_action"] == "close_session"


def test_sensitive_actions_fail_when_supabase_session_is_revoked(
    client: TestClient, supabase: Supabase
) -> None:
    pid = create(client)["id"]
    supabase.active = False

    assert client.post(f"{BASE}/{pid}/clear-session", headers=auth(USER_A)).status_code == 401
    assert client.delete(f"{BASE}/{pid}", headers=auth(USER_A)).status_code == 401

    supabase.active = True
    assert client.get(f"{BASE}/{pid}", headers=auth(USER_A)).json()["status"] == "needs_reauth"


def test_sensitive_actions_fail_closed_when_supabase_unavailable(
    client: TestClient, app: FastAPI
) -> None:
    pid = create(client)["id"]
    app.state.supabase_auth = None
    assert client.post(f"{BASE}/{pid}/disconnect", headers=auth(USER_A)).status_code == 503


def test_session_deletion_removes_the_record(client: TestClient, db_path: Path) -> None:
    pid = create(client)["id"]
    assert client.delete(f"{BASE}/{pid}", headers=auth(USER_A)).status_code == 204
    assert client.get(f"{BASE}/{pid}", headers=auth(USER_A)).status_code == 404
    assert ("browser_profile.delete", "success") in [(a, o) for _, a, o in audit_rows(db_path)]


def test_successful_changes_are_audited(client: TestClient, db_path: Path) -> None:
    pid = create(client)["id"]
    client.post(f"{BASE}/{pid}/clear-session", headers=auth(USER_A))
    actions = [a for _, a, o in audit_rows(db_path) if o == "success"]
    assert sorted(actions) == ["browser_profile.clear", "browser_profile.create"]


def test_tokens_never_appear_in_logs(client: TestClient, captured_logs: list[str]) -> None:
    token = make_hs256_token(sub=USER_A)
    client.post(BASE, json=BODY, headers={"Authorization": f"Bearer {token}"})
    client.get(f"{BASE}/00000000-0000-4000-8000-000000000000", headers=auth(USER_B))
    assert token not in "\n".join(captured_logs)


def test_logging_config_installs_redaction_filter(app: FastAPI) -> None:
    import logging

    from app.security.redaction import RedactingFilter

    handlers = logging.getLogger("callisto").handlers
    assert any(isinstance(f, RedactingFilter) for h in handlers for f in h.filters)
