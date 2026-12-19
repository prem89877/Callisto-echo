# ruff: noqa: F401, F811  (fixtures imported from the shared PostgreSQL test module)
"""Admin gate audit rows and Razorpay webhook idempotency on REAL PostgreSQL.

Skipped unless TEST_POSTGRES_URL points at a throw-away database (the shared fixture drops and
recreates ``public``/``auth``, then applies the real migrations).
"""

import asyncio
import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import text

from app.api.admin_gate import require_admin_operation
from app.api.deps import get_db_session
from app.core.config import Settings
from app.main import create_app
from app.security.admin_access import AdminGrant
from tests.helpers import FRONTEND
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures)
    URL,
    _as_role,
    engine,
    factory,
    migrated,
)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

SECRET = "whsec_pg_" + "z" * 24
OP = "view_security_monitoring"


def _grant(actor: uuid.UUID) -> AdminGrant:
    return AdminGrant(
        actor_user_id=actor,
        role="security_admin",
        permitted_operations=frozenset({OP}),
        subject_user_id=None,
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        mfa_verified=True,
    )


def _request(factory, grant):
    class Provider:
        async def grant_for(self, **kw):
            return grant

    state = SimpleNamespace(aasf_admin_policy_provider=Provider(), db_session_factory=factory)
    return SimpleNamespace(app=SimpleNamespace(state=state))


async def _rows(factory, actor: uuid.UUID) -> list[str]:
    async with factory() as s:
        result = await s.execute(
            text(
                "SELECT result FROM administrative_access_events "
                "WHERE actor_user_id=:a ORDER BY occurred_at"
            ),
            {"a": actor},
        )
        return list(result.scalars())


async def _actor(factory) -> uuid.UUID:
    actor = uuid.uuid4()
    async with factory() as s:
        await s.execute(text("INSERT INTO auth.users VALUES (:i)"), {"i": actor})
        await s.commit()
    return actor


@pytest.mark.asyncio
async def test_allowed_and_denied_admin_rows_persist(factory) -> None:
    actor = await _actor(factory)
    user = SimpleNamespace(id=actor, authentication_level="aal2")
    ok = await require_admin_operation(
        _request(factory, _grant(actor)), user, OP, denied_code="admin_required"
    )
    assert ok.actor_user_id == actor
    with pytest.raises(HTTPException) as denied:
        await require_admin_operation(
            _request(factory, None), user, OP, denied_code="admin_required"
        )
    assert denied.value.status_code == 403
    assert await _rows(factory, actor) == ["ALLOWED", "DENIED"]  # DENIED survived the 403


@pytest.mark.asyncio
async def test_api_roles_cannot_touch_audit_or_webhook_tables(engine) -> None:
    for role in ("anon", "authenticated"):
        for table in ("administrative_access_events", "webhook_events"):
            assert not await _as_role(engine, role, f"SELECT 1 FROM {table} LIMIT 1")
            assert not await _as_role(engine, role, f"DELETE FROM {table}")
        assert not await _as_role(
            engine,
            role,
            "INSERT INTO webhook_events (id, provider, event_id, event_type) "
            f"VALUES (gen_random_uuid(), 'razorpay', 'x-{role}', 'payment.captured')",
        )


def _app(factory):
    settings = Settings(
        _env_file=None,
        app_env="test",
        frontend_url=FRONTEND,
        cors_origins=[FRONTEND],
        razorpay_webhook_secret=SECRET,
    )
    app = create_app(settings)
    app.state.settings = settings

    async def override():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db_session] = override
    return app


BODY = json.dumps({"event": "payment.captured", "payload": {}}).encode()


def _headers(event_id: str) -> dict[str, str]:
    sig = hmac.new(SECRET.encode(), BODY, hashlib.sha256).hexdigest()
    return {"x-razorpay-signature": sig, "x-razorpay-event-id": event_id}


async def _count(factory, event_id: str) -> int:
    async with factory() as s:
        return (
            await s.execute(
                text("SELECT count(*) FROM webhook_events WHERE event_id=:e"), {"e": event_id}
            )
        ).scalar_one()


@pytest.mark.asyncio
async def test_same_event_twice_is_one_row(factory) -> None:
    transport = httpx.ASGITransport(app=_app(factory))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        url, eid = "/api/v1/webhooks/razorpay", f"evt_{uuid.uuid4().hex[:12]}"
        first = await client.post(url, content=BODY, headers=_headers(eid))
        second = await client.post(url, content=BODY, headers=_headers(eid))
    assert (first.json(), second.json()) == ({"status": "accepted"}, {"status": "duplicate"})
    assert await _count(factory, eid) == 1


@pytest.mark.asyncio
async def test_twenty_parallel_deliveries_one_accepted(factory) -> None:
    transport = httpx.ASGITransport(app=_app(factory))
    eid = f"evt_{uuid.uuid4().hex[:12]}"
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        responses = await asyncio.gather(
            *[
                client.post("/api/v1/webhooks/razorpay", content=BODY, headers=_headers(eid))
                for _ in range(20)
            ]
        )
    assert [r.status_code for r in responses] == [200] * 20
    statuses = sorted(r.json()["status"] for r in responses)
    assert statuses == ["accepted"] + ["duplicate"] * 19
    assert await _count(factory, eid) == 1
