"""CIMS Prompt 6: FCM adapter and provider metadata. All FCM traffic here is a MOCK."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import date
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.auth.crypto import AesGcmEncryptionProvider
from app.cims.auth.manager import CentralAuthManager
from app.cims.auth.store import (
    BrowserSessionStore,
    CredentialAudit,
    OAuthGrantStore,
    PlatformCredentialStore,
)
from app.cims.auth.types import Environment, Secret
from app.cims.foundation.domain import (
    GatewayResult,
    IntegrationStatus,
    LegalStatus,
    RouteType,
    TransportOutcome,
)
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.rate_limit import DatabaseRateLimiter
from app.cims.foundation.registry import ACTIVATION_GATES, ProviderRegistryRepository, RouteRow
from app.cims.metadata.models import (
    BrowserPermissionRecord,
    ResidencyMetadata,
    SandboxMetadata,
    read_residency,
    resolve_endpoint,
)
from app.cims.metadata.store import DatabaseBrowserPolicy, ProviderMetadataStore
from app.cims.notifications import fcm
from app.cims.notifications.contract import NotificationDispatch
from app.cims.notifications.dispatcher import FcmNotificationGateway
from app.cims.redaction import AdminAccessDenied
from app.db.base import Base
from app.db.models.cims_registry import LegalEvidenceRefRow
from app.db.models.cims_webhooks_usage import UsageEventRow
from app.shared_types.failures import FailureClass

PROJECT = "demo-sandbox-project"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = _KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
OK = httpx.Response(200, json={"name": f"projects/{PROJECT}/messages/abc"})


class Allow:
    async def authorize(self, **_: Any) -> bool:
        return True


class Admin:
    def __init__(self, allowed: bool = True) -> None:
        self.ok = allowed

    async def allowed(self, **_: Any) -> bool:
        return self.ok


def fcm_error(status: int, code: str, **headers: str) -> httpx.Response:
    detail = {"@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", "errorCode": code}
    return httpx.Response(status, json={"error": {"details": [detail]}}, headers=headers)


class MockFcm:
    """MOCK transport, not a provider sandbox."""

    def __init__(self, *replies: httpx.Response | Exception) -> None:
        self.replies, self.sent = list(replies), []

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.host == "oauth2.googleapis.com":
                return httpx.Response(200, json={"access_token": "tkn", "expires_in": 3600})
            self.sent.append(json.loads(request.content))
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        return httpx.MockTransport(handle)


def note(**over: Any) -> NotificationDispatch:
    values: dict[str, Any] = {
        "dispatch_id": "d-1",
        "notification_ref": "n-1",
        "device_token": Secret("device-token-abc"),
        "correlation_id": str(uuid.uuid4()),
        "subject_id": "user-1",
        "title": "Order update",
        "body": "Your order has shipped",
    }
    return NotificationDispatch(**{**values, **over})


def run(tmp_path: Any, body: Callable[[Any], Awaitable[None]]) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'p6.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        await body(async_sessionmaker(engine, expire_on_commit=False))
        await engine.dispose()

    asyncio.run(main())


async def register(sessions: Any, provider: str, operation: str, kind: RouteType) -> None:
    async with sessions() as session:
        repo = ProviderRegistryRepository(session)
        await repo.create_provider(
            provider_id=provider, name=provider, category="test", supported_route_types=[kind]
        )
        await repo.add_operation(provider, operation, side_effecting=True)
        await repo.add_route(
            provider,
            operation,
            kind,
            available=True,
            authorized=True,
            compatible=True,
            healthy=True,
            credentials_ready=True,
            approval_satisfied=True,
            legal_status="allowed",
        )
        who = {"actor_id": "admin", "correlation_id": "c"}
        for target in (IntegrationStatus.CONFIGURED, IntegrationStatus.VERIFYING):
            await repo.transition_status(provider, target, **who)
        await repo.activate_provider(provider, dict.fromkeys(ACTIVATION_GATES, True), **who)
        await session.commit()


async def fcm_world(
    sessions: Any, mock: MockFcm, *, credential_project: str | None = PROJECT, **config: Any
) -> FcmNotificationGateway:
    await register(sessions, fcm.PROVIDER_ID, fcm.OPERATION_ID, RouteType.API)
    limiter = DatabaseRateLimiter(sessions)
    await limiter.set_limit(fcm.PROVIDER_ID, fcm.OPERATION_ID, max_calls=20, window_seconds=60)
    crypto = AesGcmEncryptionProvider({"k1": b"1" * 32}, "k1")
    platform = PlatformCredentialStore(sessions, crypto)
    if credential_project:
        account = {"client_email": "svc@x.test", "private_key": PEM}
        await platform.put(
            fcm.PROVIDER_ID,
            Environment.SANDBOX,
            Secret(json.dumps({**account, "project_id": credential_project})),
            auth_type=fcm.AUTH_TYPE,
            correlation_id="c",
        )
    auth = CentralAuthManager(
        platform=platform,
        grants=OAuthGrantStore(sessions, crypto),
        browser=BrowserSessionStore(sessions, crypto),
        audit=CredentialAudit(sessions),
        authorization=Allow(),
    )
    transport = mock.transport()

    async def no_sleep(_: float) -> None:
        return None

    return FcmNotificationGateway(
        config=fcm.FcmConfig(**{"project_id": PROJECT, "enabled": True, **config}),
        sessions=sessions,
        auth=auth,
        tokens=fcm.ServiceAccountTokenSource(transport=transport),
        authorization=Allow(),
        rate_limits=limiter,
        adapter_factory=lambda c, t: fcm.FcmAdapter(c, t, transport=transport),
        sleep=no_sleep,
    )


async def usage(sessions: Any) -> list[str]:
    async with sessions() as session:
        rows = await session.scalars(select(UsageEventRow))
        return [f"{r.service_category}:{r.status}:{r.cost_state}" for r in rows]


def test_accepted_is_not_delivery_and_usage_is_recorded(tmp_path: Any) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm(OK)
        gateway = await fcm_world(sessions, mock)
        result = await gateway.dispatch(note())
        assert result.outcome == TransportOutcome.ACCEPTED and result.error is None
        assert result.provider_message_ref == f"projects/{PROJECT}/messages/abc"
        assert result.delivery_confirmed is False
        assert mock.sent[0]["message"]["token"] == "device-token-abc"
        assert await usage(sessions) == ["notification:accepted:unknown"]
        assert (await gateway.health())["route_healthy"] is True

    run(tmp_path, body)


@pytest.mark.parametrize("config", [{"enabled": False}, {"project_id": None}])
def test_disabled_without_config(tmp_path: Any, config: dict[str, Any]) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm()
        result = await (await fcm_world(sessions, mock, **config)).dispatch(note())
        assert result.reason == "provider_not_configured" and not mock.sent

    run(tmp_path, body)
    assert fcm.FcmConfig.from_env({}).ready is False


@pytest.mark.parametrize(
    ("credential_project", "reason"),
    [(None, "credential_not_found"), ("other-production", "credential_project_mismatch")],
)
def test_missing_or_mixed_credentials_send_nothing(
    tmp_path: Any, credential_project: str | None, reason: str
) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm()
        gateway = await fcm_world(sessions, mock, credential_project=credential_project)
        result = await gateway.dispatch(note())
        assert result.reason == reason and not mock.sent
        assert result.outcome == TransportOutcome.REJECTED

    run(tmp_path, body)


@pytest.mark.parametrize(
    ("replies", "outcome", "failure", "attempts"),
    [
        (
            [fcm_error(404, "UNREGISTERED")],
            TransportOutcome.REJECTED,
            FailureClass.PERMANENT,
            1,
        ),
        (
            [fcm_error(429, "QUOTA_EXCEEDED")],
            TransportOutcome.REJECTED,
            FailureClass.RATE_LIMIT,
            1,
        ),
        (
            [fcm_error(503, "UNAVAILABLE")] * 2,
            TransportOutcome.REJECTED,
            FailureClass.DEPENDENCY_UNAVAILABLE,
            2,
        ),
        (
            [httpx.ConnectError("x")] * 2,
            TransportOutcome.FAILED,
            FailureClass.TIMEOUT_BEFORE_DISPATCH,
            2,
        ),
        (
            [httpx.ReadTimeout("x")],
            TransportOutcome.UNCERTAIN,
            FailureClass.OUTCOME_UNCERTAIN,
            1,
        ),
        (
            [fcm_error(500, "INTERNAL")],
            TransportOutcome.UNCERTAIN,
            FailureClass.OUTCOME_UNCERTAIN,
            1,
        ),
    ],
)
def test_failures_never_report_success(
    tmp_path: Any,
    replies: list[Any],
    outcome: TransportOutcome,
    failure: FailureClass,
    attempts: int,
) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm(*replies)
        gateway = await fcm_world(sessions, mock)
        result = await gateway.dispatch(note())
        assert result.outcome == outcome and result.provider_message_ref is None
        assert result.error is not None and result.error.failure == failure
        assert result.provider_attempts == attempts == len(mock.sent)
        assert len(await usage(sessions)) == attempts
        if failure == FailureClass.RATE_LIMIT:
            assert result.retry_after_seconds == fcm.QUOTA_BACKOFF_SECONDS
            again = await gateway.dispatch(note(dispatch_id="d-2"))
            assert again.reason == "rate_limit_unavailable" and len(mock.sent) == 1

    run(tmp_path, body)


def test_bad_success_shape_stops_further_sends(tmp_path: Any) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm(httpx.Response(200, json={}), OK)
        gateway = await fcm_world(sessions, mock)
        first = await gateway.dispatch(note())
        assert first.outcome == TransportOutcome.UNCERTAIN
        assert (await gateway.health())["compatibility"] == "unsafe"
        second = await gateway.dispatch(note(dispatch_id="d-2"))
        assert second.reason == "route_not_permitted" and len(mock.sent) == 1

    run(tmp_path, body)


@pytest.mark.parametrize(
    "over",
    [
        {"body": "Your OTP is 493021"},
        {"body": "Card 4111 1111 1111 1111"},
        {"data": {"cvv": "1"}},
        {"data": {"password": "x"}},
        {"data": {"google.x": "1"}},
        {"body": "x" * 4097},
    ],
)
def test_sensitive_or_invalid_payload_is_not_sent(tmp_path: Any, over: dict[str, Any]) -> None:
    async def body(sessions: Any) -> None:
        mock = MockFcm()
        result = await (await fcm_world(sessions, mock)).dispatch(note(**over))
        assert result.outcome == TransportOutcome.REJECTED and not mock.sent
        assert result.error is not None
        assert result.error.failure == FailureClass.INVALID_REQUEST

    run(tmp_path, body)


def test_sandbox_and_production_stay_separate() -> None:
    with pytest.raises(ValueError):
        fcm.ensure_separated(
            fcm.FcmConfig(Environment.SANDBOX, PROJECT),
            fcm.FcmConfig(Environment.PRODUCTION, PROJECT),
        )
    live = "https://api.example.test"
    with pytest.raises(ValueError):
        resolve_endpoint(Environment.SANDBOX, live, SandboxMetadata())
    with pytest.raises(ValidationError):
        SandboxMetadata(has_sandbox=True, sandbox_base_url="https://s.example.test")
    same = SandboxMetadata(
        has_sandbox=True,
        sandbox_base_url=live + "/",
        sandbox_status="available",
        source_ref="docs",
    )
    with pytest.raises(ValueError):
        resolve_endpoint(Environment.SANDBOX, live, same)


def test_residency_stays_unknown_and_separate() -> None:
    empty = read_residency({"processing_country": "IN"})  # unsourced: ignored
    assert (empty.processing_country, empty.storage_country) == ("unknown", "unknown")
    value = ResidencyMetadata(processing_country="IN", source_ref="contract-ref")
    assert value.storage_country == "unknown" and value.cross_border_transfer == "unknown"


def test_browser_route_needs_reviewed_evidence(tmp_path: Any) -> None:
    class Web:
        route_type = RouteType.BROWSER

        async def invoke(self, **kwargs: Any) -> GatewayResult:
            return GatewayResult(
                TransportOutcome.ACCEPTED,
                "shop",
                kwargs["operation_id"],
                RouteType.BROWSER,
                kwargs["correlation_id"],
            )

    async def body(sessions: Any) -> None:
        await register(sessions, "shop", "order", RouteType.BROWSER)
        limiter = DatabaseRateLimiter(sessions)
        await limiter.set_limit("shop", "order", max_calls=5, window_seconds=60)
        gateway = IntegrationGateway(
            {("shop", RouteType.BROWSER): Web()},
            Allow(),
            limiter,
            browser_policy=DatabaseBrowserPolicy(sessions),
        )
        call: dict[str, Any] = {
            "provider_id": "shop",
            "operation_id": "order",
            "route_type": RouteType.BROWSER,
            "payload": {},
            "correlation_id": "c",
        }
        for status in (LegalStatus.UNKNOWN, LegalStatus.PENDING, LegalStatus.RESTRICTED):
            async with sessions() as session:
                store = ProviderMetadataStore(session, access=Admin())
                await store.set_browser_permission(
                    "shop", "order", BrowserPermissionRecord(status=status), actor_id="a"
                )
                await session.commit()
            with pytest.raises(PermissionError):
                await gateway.invoke(**call)

        with pytest.raises(ValidationError):
            BrowserPermissionRecord(status=LegalStatus.ALLOWED)
        async with sessions() as session:
            evidence = LegalEvidenceRefRow(
                id=uuid.uuid4(),
                provider_id="shop",
                operation_id="order",
                drive_file_id="drive-file-0001",
                evidence_type="terms",
                actor_id="a",
            )
            session.add(evidence)
            await session.flush()
            allowed = BrowserPermissionRecord(
                status=LegalStatus.ALLOWED,
                evidence_ref_ids=(evidence.id,),
                review_status="reviewed",
                review_date=date(2026, 1, 1),
            )
            with pytest.raises(AdminAccessDenied):
                await ProviderMetadataStore(session, access=Admin(False)).set_browser_permission(
                    "shop", "order", allowed, actor_id="a"
                )
            store = ProviderMetadataStore(session, access=Admin())
            with pytest.raises(ValueError):  # evidence is scoped to another operation
                await store.set_browser_permission("shop", "cancel", allowed, actor_id="a")
            await store.set_browser_permission("shop", "order", allowed, actor_id="a")
            await session.commit()
            route = await session.scalar(select(RouteRow))
            assert route is not None and route.browser_permission == "allowed"
        assert (await gateway.invoke(**call)).status == TransportOutcome.ACCEPTED

    run(tmp_path, body)
