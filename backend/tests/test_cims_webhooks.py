"""CM9 webhook gateway acceptance tests (throw-away SQLite, synthetic secrets)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.deps import get_db_session
from app.cims.foundation.registry import ProviderRow
from app.cims.redaction import AdminAccessDenied
from app.cims.webhooks import (
    EndpointSpec,
    EnvSecretResolver,
    VerifierRegistry,
    WebhookGateway,
    default_verifiers,
    dispatch_due,
    purge_receipts,
    register_endpoint,
)
from app.cims.webhooks.verifiers import RazorpayVerifier
from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.cims_webhooks_usage import WebhookOutboxRow, WebhookReceiptRow
from app.main import create_app

SECRET = "synthetic-webhook-secret"
REF = "env:CIMS_WEBHOOK_SECRET_TEST"
BODY = (Path(__file__).parent / "fixtures/webhooks/razorpay_payment_captured.json").read_bytes()
NOW = datetime.fromtimestamp(1797900060, tz=UTC)


class Allow:
    async def allowed(self, *, actor_id: str, action: str) -> bool:
        return True


def headers(body: bytes = BODY, event_id: str = "evt_1", secret: str = SECRET) -> dict[str, str]:
    return {
        "content-type": "application/json",
        "x-razorpay-signature": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest(),
        "x-razorpay-event-id": event_id,
    }


def spec(**changes: object) -> EndpointSpec:
    values: dict = {
        "endpoint_id": "rzp",
        "provider_id": "razorpay",
        "verifier": "razorpay_hmac_sha256",
        "target_module": "wore",
        "secret_ref": REF,
        "enabled": True,
        "allowed_event_types": ("payment.captured",),
        "required_fields": ("payload.payment.entity.id",),
        "data_fields": ("payload.payment.entity.status", "payload.payment.entity.email"),
        "max_age_seconds": 3600,
    }
    values.update(changes)
    return EndpointSpec(**values)


def run(
    tmp_path: Path, body: Callable[[async_sessionmaker], Awaitable[None]], **changes: object
) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'w.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            session.add(ProviderRow(id="razorpay", name="Razorpay", category="payments"))
            await session.flush()
            await register_endpoint(
                session,
                spec(**changes),
                actor_id="admin",
                access=Allow(),
                verifiers=default_verifiers(),
            )
            await session.commit()
        try:
            await body(factory)
        finally:
            await engine.dispose()

    asyncio.run(main())


@pytest.fixture(autouse=True)
def secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CIMS_WEBHOOK_SECRET_TEST", SECRET)


async def deliver(factory, body=BODY, hdrs=None, now=NOW, endpoint="rzp"):
    gateway = WebhookGateway(default_verifiers(), EnvSecretResolver())
    async with factory() as session:
        result = await gateway.receive(session, endpoint, hdrs or headers(body), body, now=now)
        await session.commit()
    return result


async def count(factory, model) -> int:
    async with factory() as session:
        return await session.scalar(select(func.count()).select_from(model))


def test_valid_event_is_normalized_redacted_and_dispatched(tmp_path: Path) -> None:
    async def body(factory) -> None:
        assert (await deliver(factory)).outcome == "accepted"
        seen = []

        async def handler(event) -> None:
            seen.append(event)

        assert await dispatch_due(factory, {}, now=NOW) == 0  # not wired: stays pending
        assert await dispatch_due(factory, {"wore": handler}, now=NOW) == 1
        assert await dispatch_due(factory, {"wore": handler}, now=NOW) == 0
        (event,) = seen
        assert (event.event_id, event.event_type) == ("evt_1", "payment.captured")
        assert event.data["payload.payment.entity.status"] == "captured"
        assert event.data["payload.payment.entity.email"] == "[redacted]"
        async with factory() as session:
            row = (await session.execute(select(WebhookReceiptRow))).scalar_one()
            assert row.status == "processed"
            assert "synthetic@" not in json.dumps(row.data)

    run(tmp_path, body)


def test_invalid_signature_and_malformed_are_rejected_and_not_stored(
    tmp_path: Path, captured_logs: list[str]
) -> None:
    async def body(factory) -> None:
        assert (await deliver(factory, hdrs=headers(secret="wrong"))).http_status == 401
        assert (await deliver(factory, body=b"not json")).code == "malformed_payload"
        wrong_type = {**headers(), "content-type": "text/plain"}
        assert (await deliver(factory, hdrs=wrong_type)).http_status == 415
        assert (await deliver(factory, endpoint="nope")).http_status == 404
        assert await count(factory, WebhookReceiptRow) == 0

    run(tmp_path, body)
    logs = "\n".join(captured_logs)
    assert SECRET not in logs and "synthetic@" not in logs


def test_duplicate_replay_and_id_reuse(tmp_path: Path) -> None:
    async def body(factory) -> None:
        await deliver(factory)
        assert (await deliver(factory)).outcome == "duplicate"
        replay = await deliver(factory, hdrs=headers(event_id="evt_forged"))
        assert replay.outcome == "duplicate"  # unsigned id changed, signed bytes did not
        other = BODY.replace(b"0001", b"0002")
        assert (await deliver(factory, body=other)).outcome == "conflict"
        assert await count(factory, WebhookReceiptRow) == 1
        assert await count(factory, WebhookOutboxRow) == 1

    run(tmp_path, body)


def test_concurrent_duplicates_create_one_event(tmp_path: Path) -> None:
    async def body(factory) -> None:
        results = await asyncio.gather(*(deliver(factory) for _ in range(5)))
        assert sorted(r.outcome for r in results) == ["accepted"] + ["duplicate"] * 4
        assert await count(factory, WebhookOutboxRow) == 1

    run(tmp_path, body)


@pytest.mark.parametrize(
    ("changes", "later", "reason"),
    [
        ({}, timedelta(hours=2), "stale_event"),
        ({}, timedelta(hours=-1), "future_event"),
        ({"allowed_event_types": ("refund.created",)}, timedelta(0), "event_type_not_allowed"),
        ({"required_fields": ("payload.refund.id",)}, timedelta(0), "schema_mismatch"),
    ],
)
def test_unusable_events_are_quarantined(
    tmp_path: Path, changes: dict, later: timedelta, reason: str
) -> None:
    async def body(factory) -> None:
        result = await deliver(factory, now=NOW + later)
        assert (result.outcome, result.code) == ("quarantined", reason)
        assert await count(factory, WebhookOutboxRow) == 0

    run(tmp_path, body, **changes)


def test_older_event_is_marked_out_of_order(tmp_path: Path) -> None:
    async def body(factory) -> None:
        await deliver(factory)
        older = BODY.replace(b"1797900000", b"1797899000")
        await deliver(factory, body=older, hdrs=headers(older, "evt_2"))
        async with factory() as session:
            rows = (await session.execute(select(WebhookReceiptRow))).scalars().all()
        assert {r.event_id: r.out_of_order for r in rows} == {"evt_1": False, "evt_2": True}

    run(tmp_path, body)


def test_failed_delivery_retries_then_dies(tmp_path: Path) -> None:
    async def body(factory) -> None:
        await deliver(factory)

        async def broken(event) -> None:
            raise RuntimeError("downstream detail")

        for attempt in range(6):
            now = NOW + timedelta(days=attempt)
            assert await dispatch_due(factory, {"wore": broken}, now=now) == 0
        async with factory() as session:
            row = (await session.execute(select(WebhookOutboxRow))).scalar_one()
            assert (row.status, row.attempts, row.last_error_code) == ("dead", 5, "RuntimeError")
            with pytest.raises(ValueError):
                await purge_receipts(session, retention_days=1)

    run(tmp_path, body)


def test_unconfigured_protocol_and_secret_are_never_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(factory) -> None:
        gateway = WebhookGateway(VerifierRegistry(), EnvSecretResolver())
        async with factory() as session:
            result = await gateway.receive(session, "rzp", headers(), BODY, now=NOW)
        assert result.code == "verifier_unsupported"
        monkeypatch.delenv("CIMS_WEBHOOK_SECRET_TEST")
        assert (await deliver(factory)).code == "secret_unconfigured"
        assert await count(factory, WebhookReceiptRow) == 0

    run(tmp_path, body)


def test_registration_is_fail_closed(tmp_path: Path) -> None:
    class Mock(RazorpayVerifier):
        production = False

    with pytest.raises(ValueError):
        VerifierRegistry(Mock())

    async def body(factory) -> None:
        async with factory() as session:
            common = {"actor_id": "a", "verifiers": default_verifiers()}
            with pytest.raises(AdminAccessDenied):
                await register_endpoint(session, spec(), access=None, **common)
            for bad in (spec(secret_ref="plaintext-secret"), spec(verifier="unknown")):
                with pytest.raises(ValueError):
                    await register_endpoint(session, bad, access=Allow(), **common)

    run(tmp_path, body)


def test_http_route(tmp_path: Path, make_settings) -> None:
    async def body(factory) -> None:
        app = create_app(make_settings())

        async def session_override():
            async with factory() as session:
                yield session

        app.dependency_overrides[get_db_session] = session_override

        def call() -> None:
            with TestClient(app) as client:
                url = "/api/v1/webhooks/cims/rzp"
                # Wall clock here, so the fixture's fixed timestamp may be quarantined.
                first = client.post(url, content=BODY, headers=headers())
                assert first.json()["status"] in ("accepted", "quarantined")
                assert client.post(url, content=BODY, headers=headers()).status_code == 200
                bad = client.post(url, content=BODY, headers=headers(secret="x"))
                assert bad.status_code == 401
                assert client.post(url + "x", content=BODY).status_code == 404

        await asyncio.to_thread(call)

    run(tmp_path, body, max_age_seconds=None)
