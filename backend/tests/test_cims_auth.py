"""Credential isolation, redaction, expiry/revocation, AASF gate and single-flight refresh."""

import asyncio
import base64
import json
import logging
import pickle
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.auth import (
    AccessContext,
    AesGcmEncryptionProvider,
    CentralAuthManager,
    CredentialError,
    EncryptionError,
    Environment,
    Secret,
)
from app.cims.auth.models import CredentialAuditRow, OAuthGrantRow
from app.cims.auth.oauth import Rfc6749Refresher, TokenResponse
from app.cims.auth.store import (
    BrowserSessionStore,
    CredentialAudit,
    OAuthGrantStore,
    PlatformCredentialStore,
)
from app.cims.auth.strategies import ApiKeyStrategy
from app.cims.foundation.registry import ProviderRegistryRepository
from app.db.base import Base
from app.reliability.retry import FailureClass

ENV = Environment.SANDBOX
ALICE, BOB = uuid.uuid4(), uuid.uuid4()
SECRETS = ("plat-KEY-111", "access-AAA-222", "refresh-RRR-333", "client-CCC-444")


class Allow:
    def __init__(self, allowed: bool = True) -> None:
        self.allowed = allowed

    async def authorize(self, **_: Any) -> bool:
        return self.allowed


class Refresher:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls = 0
        self.error = error
        self.during: Callable[[], Awaitable[Any]] | None = None

    async def refresh(self, refresh_token: Secret, client: Secret) -> TokenResponse:
        self.calls += 1
        await asyncio.sleep(0.05)
        if self.during:
            await self.during()
        if self.error:
            raise self.error
        return TokenResponse(Secret("access-NEW-555"), expires_in=3600)


class World:
    def __init__(self, sessions: Any, refresher: Refresher, allowed: bool = True) -> None:
        self.sessions = sessions
        self.crypto = AesGcmEncryptionProvider({"k1": b"1" * 32}, "k1")
        self.platform = PlatformCredentialStore(sessions, self.crypto)
        self.grants = OAuthGrantStore(sessions, self.crypto)
        self.browser = BrowserSessionStore(sessions, self.crypto)
        self.manager = CentralAuthManager(
            platform=self.platform,
            grants=self.grants,
            browser=self.browser,
            audit=CredentialAudit(sessions),
            authorization=Allow(allowed),
            refreshers={"p1": refresher},
        )

    async def grant(self, expires_at: float | None = None, user: uuid.UUID = ALICE) -> None:
        await self.grants.put(
            user,
            "p1",
            ENV,
            access_token=Secret("access-AAA-222"),
            refresh_token=Secret("refresh-RRR-333"),
            scopes=("read",),
            expires_at=expires_at,
            correlation_id="c",
        )


def ctx(user: uuid.UUID | None = ALICE, provider: str = "p1", env: Environment = ENV) -> Any:
    return AccessContext(provider, "search", None if user is None else str(user), "c", env)


def run(tmp_path: Any, body: Any, refresher: Refresher | None = None, allowed: bool = True) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'a.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        async with sessions.begin() as session:
            repo = ProviderRegistryRepository(session)
            for provider in ("p1", "p2"):
                await repo.create_provider(
                    provider_id=provider, name=provider, category="test", supported_route_types=[]
                )
        world = World(sessions, refresher or Refresher(), allowed)
        await world.platform.put("p1", ENV, Secret("plat-KEY-111"), correlation_id="c")
        await world.platform.put_oauth_client(
            "p1", ENV, "cid", Secret("client-CCC-444"), correlation_id="c"
        )
        try:
            await body(world)
        finally:
            await engine.dispose()

    asyncio.run(main())


async def reason(awaitable: Awaitable[Any]) -> str:
    with pytest.raises(CredentialError) as caught:
        await awaitable
    return caught.value.reason


def test_categories_users_providers_environments_are_isolated(tmp_path: Any) -> None:
    async def body(w: World) -> None:
        await w.grant()
        m = w.manager
        assert (await m.oauth_access_token(ctx())).reveal() == "access-AAA-222"
        assert await reason(m.oauth_access_token(ctx(BOB))) == "credential_not_found"
        assert await reason(m.oauth_access_token(ctx(provider="p2"))) == "credential_not_found"
        production = ctx(env=Environment.PRODUCTION)
        assert await reason(m.oauth_access_token(production)) == "credential_not_found"
        assert await reason(m.browser_session_ref(ctx())) == "credential_not_found"
        assert await reason(m.platform_secret(ctx(provider="p2"))) == "credential_not_found"
        assert await reason(m.oauth_access_token(ctx(None))) == "subject_required"
        assert await reason(m.oauth_access_token(ctx(), ("write",))) == "insufficient_scope"

    run(tmp_path, body)


def test_ciphertext_copied_to_another_user_does_not_decrypt(tmp_path: Any) -> None:
    async def body(w: World) -> None:
        await w.grant()
        await w.grant(user=BOB)
        async with w.sessions.begin() as session:
            rows = {r.user_id: r for r in (await session.scalars(select(OAuthGrantRow)))}
            assert "access-AAA" not in rows[ALICE].access_ciphertext
            rows[BOB].access_ciphertext = rows[ALICE].access_ciphertext
        with pytest.raises(EncryptionError):
            await w.manager.oauth_access_token(ctx(BOB))

    run(tmp_path, body)


def test_authentication_never_bypasses_aasf(tmp_path: Any) -> None:
    async def body(w: World) -> None:
        await w.grant()
        m = w.manager
        assert await reason(m.oauth_access_token(ctx())) == "authorization_denied"
        assert await reason(m.platform_secret(ctx())) == "authorization_denied"
        unwired = CentralAuthManager(
            platform=w.platform,
            grants=w.grants,
            browser=w.browser,
            audit=CredentialAudit(w.sessions),
        )
        assert await reason(unwired.platform_secret(ctx())) == "authorization_not_wired"

    run(tmp_path, body, allowed=False)


def test_secrets_never_serialize_or_log(tmp_path: Any, caplog: pytest.LogCaptureFixture) -> None:
    async def body(w: World) -> None:
        await w.grant()
        material = await ApiKeyStrategy("X-Api-Key").authenticate(w.manager, ctx())
        metadata = w.grants.metadata(await w.grants.load(**w.grants.key(ALICE, "p1", ENV)))
        async with w.sessions() as session:
            audit = [
                (r.action, r.outcome, r.reason)
                for r in await session.scalars(select(CredentialAuditRow))
            ]
        text = f"{material!r} {metadata!r} {asdict(metadata)} {audit} {caplog.text}"
        assert not any(secret in text for secret in SECRETS)
        with pytest.raises(TypeError):
            json.dumps(material.headers)
        with pytest.raises(TypeError):
            pickle.dumps(Secret("x"))
        assert ("access", "success", None) in audit

    with caplog.at_level(logging.DEBUG, logger="callisto"):
        run(tmp_path, body)


def test_expired_and_revoked_fail_safely(tmp_path: Any) -> None:
    async def body(w: World) -> None:
        await w.platform.put("p1", ENV, Secret("old"), expires_at=1.0, correlation_id="c")
        assert await reason(w.manager.platform_secret(ctx())) == "credential_expired"
        await w.grant()
        assert await w.grants.revoke(ALICE, "p1", ENV, correlation_id="c")
        assert await reason(w.manager.oauth_access_token(ctx())) == "credential_revoked"
        row = await w.grants.load(**w.grants.key(ALICE, "p1", ENV))
        assert row.access_ciphertext == "" and row.refresh_ciphertext is None

    run(tmp_path, body)


def test_refresh_is_single_flight(tmp_path: Any) -> None:
    refresher = Refresher()

    async def body(w: World) -> None:
        await w.grant(expires_at=1.0)
        tokens = await asyncio.gather(*(w.manager.oauth_access_token(ctx()) for _ in range(8)))
        assert {t.reveal() for t in tokens} == {"access-NEW-555"}
        assert refresher.calls == 1

    run(tmp_path, body, refresher)


def test_revoke_during_refresh_wins(tmp_path: Any) -> None:
    refresher = Refresher()

    async def body(w: World) -> None:
        await w.grant(expires_at=1.0)
        refresher.during = lambda: w.grants.revoke(ALICE, "p1", ENV, correlation_id="c")
        assert await reason(w.manager.oauth_access_token(ctx())) == "credential_revoked"

    run(tmp_path, body, refresher)


@pytest.mark.parametrize(
    ("error", "first", "second"),
    [
        (CredentialError("reauth_required"), "reauth_required", "credential_reauth_required"),
        (RuntimeError("refresh-RRR-333"), "refresh_failed", "refresh_in_progress"),
    ],
)
def test_refresh_failure(tmp_path: Any, error: Exception, first: str, second: str) -> None:
    refresher = Refresher(error)

    async def body(w: World) -> None:
        w.manager._wait_attempts = 3
        await w.grant(expires_at=1.0)
        assert await reason(w.manager.oauth_access_token(ctx())) == first
        assert await reason(w.manager.oauth_access_token(ctx())) == second
        assert refresher.calls == 1

    run(tmp_path, body, refresher)


def test_encryption_fails_closed_and_rotates(tmp_path: Any) -> None:
    with pytest.raises(EncryptionError):
        AesGcmEncryptionProvider.from_env({})
    with pytest.raises(EncryptionError):
        AesGcmEncryptionProvider.from_env({"CIMS_CREDENTIAL_ENCRYPTION_KEY": "c2hvcnQ="})
    old = base64.b64encode(b"1" * 32).decode()
    new = base64.b64encode(b"2" * 32).decode()
    rotated = AesGcmEncryptionProvider.from_env(
        {
            "CIMS_CREDENTIAL_ENCRYPTION_KEY": new,
            "CIMS_CREDENTIAL_ENCRYPTION_KEY_ID": "k2",
            "CIMS_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS": old,
            "CIMS_CREDENTIAL_ENCRYPTION_KEY_ID_PREVIOUS": "k1",
        }
    )

    async def body(w: World) -> None:
        store = PlatformCredentialStore(w.sessions, rotated)
        assert await store.rekey() == 2
        only_new = AesGcmEncryptionProvider({"k2": b"2" * 32}, "k2")
        fresh = PlatformCredentialStore(w.sessions, only_new)
        assert (await fresh.get("p1", ENV)).reveal() == "plat-KEY-111"

    run(tmp_path, body)


def test_browser_store_rejects_session_material(tmp_path: Any) -> None:
    async def body(w: World) -> None:
        with pytest.raises(ValueError):
            await w.browser.put(
                ALICE,
                "p1",
                ENV,
                session_ref=Secret("sid=abc; path=/"),
                expires_at=None,
                correlation_id="c",
            )
        await w.browser.put(
            ALICE,
            "p1",
            ENV,
            session_ref=Secret("vault:profile-0001"),
            expires_at=None,
            correlation_id="c",
        )
        assert (await w.manager.browser_session_ref(ctx())).reveal() == "vault:profile-0001"
        assert await reason(w.manager.browser_session_ref(ctx(BOB))) == "credential_not_found"

    run(tmp_path, body)


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (400, {"error": "invalid_grant"}, FailureClass.AUTHORIZATION),
        (429, {}, FailureClass.RATE_LIMIT),
        (503, {}, FailureClass.DEPENDENCY_UNAVAILABLE),
        (401, {"error": "invalid_client"}, FailureClass.PERMANENT),
        (200, {"nope": 1}, FailureClass.INVALID_RESPONSE),
    ],
)
def test_token_endpoint_errors_are_normalized(status: int, body: Any, expected: Any) -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(status, json=body))
    refresher = Rfc6749Refresher(
        "https://synthetic.invalid/token", "client_secret_post", transport=transport
    )
    client = Secret(json.dumps({"client_id": "a", "client_secret": "b"}))
    with pytest.raises(CredentialError) as caught:
        asyncio.run(refresher.refresh(Secret("refresh-RRR-333"), client))
    assert caught.value.failure_class == expected
    assert "refresh-RRR" not in str(caught.value)


def test_token_endpoint_requires_https() -> None:
    with pytest.raises(ValueError):
        Rfc6749Refresher("http://synthetic.invalid/token", "client_secret_post")
