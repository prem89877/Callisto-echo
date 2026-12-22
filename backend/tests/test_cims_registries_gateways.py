"""CM3, CM4, CM5 tests. Providers, models, scopes and adapters are all synthetic mocks."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.auth.types import CredentialError, Secret
from app.cims.capabilities import CapabilityRegistry, CapabilitySpec, CapabilityStatus
from app.cims.foundation.domain import RouteType, TransportOutcome
from app.cims.foundation.rate_limit import DatabaseRateLimiter
from app.cims.foundation.registry import ProviderRegistryRepository, ProviderRow
from app.cims.google import (
    GoogleGateway,
    GoogleOperation,
    GoogleReply,
    GoogleServiceConfig,
    LegalEvidenceRefs,
)
from app.cims.llm import (
    LlmGateway,
    LlmMessage,
    LlmModelRegistry,
    LlmProviderReply,
    LlmRequest,
    ModelLifecycle,
    ModelSpec,
)
from app.cims.redaction import AdminAccessDenied
from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.cims_registry import CapabilityRow, LlmModelRow
from app.db.models.cims_webhooks_usage import UsageEventRow
from app.shared_types.failures import FailureClass

KEY = "synthetic-key-value-123"


class Allow:
    async def allowed(self, *, actor_id: str, action: str) -> bool:
        return True

    async def authorize(self, **_: object) -> bool:
        return True

    async def model_approved(self, **_: object) -> bool:
        return True


class Auth:
    def __init__(self, error: CredentialError | None = None) -> None:
        self.error, self.scopes = error, None

    async def platform_secret(self, context: object) -> Secret:
        if self.error:
            raise self.error
        return Secret(KEY)

    async def oauth_access_token(self, context: object, required: tuple[str, ...]) -> Secret:
        if self.error:
            raise self.error
        self.scopes = required
        return Secret(KEY)


class Llm:
    def __init__(self, reply: LlmProviderReply | None = None, delay: float = 0) -> None:
        self.reply = reply or LlmProviderReply(
            TransportOutcome.ACCEPTED, text="hi", input_tokens=3, output_tokens=2
        )
        self.delay, self.calls = delay, 0

    async def generate(self, request: LlmRequest, api_key: Secret) -> LlmProviderReply:
        self.calls += 1
        await asyncio.sleep(self.delay)
        return self.reply


REQUEST = LlmRequest("r1", "p", "m", "1", (LlmMessage("user", "hello"),), "c1")
MODEL = ModelSpec("p", "m", "1", ("text",), output_limit=100, limits_source_ref="test")


def run(tmp_path: Path, body: Callable[[async_sessionmaker], Awaitable[None]]) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'r.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        async with sessions.begin() as session:
            repo = ProviderRegistryRepository(session)
            await repo.create_provider(
                provider_id="p", name="P", category="llm", supported_route_types=[RouteType.API]
            )
            await repo.add_operation("p", "llm.generate", side_effecting=False)
            await repo.add_route(
                "p",
                "llm.generate",
                RouteType.API,
                available=True,
                compatible=True,
                healthy=True,
                legal_status="allowed",
            )
            (await session.get(ProviderRow, "p")).status = "active"
            registry = LlmModelRegistry(session, Allow())
            await registry.register(MODEL, actor_id="admin")
            await registry.set_lifecycle(
                ("p", "m", "1"), ModelLifecycle.AVAILABLE, actor_id="admin"
            )
        try:
            await body(sessions)
        finally:
            await engine.dispose()

    asyncio.run(main())


async def limited(sessions: async_sessionmaker, operation: str) -> DatabaseRateLimiter:
    limiter = DatabaseRateLimiter(sessions)
    await limiter.set_limit("p", operation, max_calls=5, window_seconds=60)
    return limiter


async def llm(sessions: async_sessionmaker, adapter: Llm, **kwargs: object) -> LlmGateway:
    options: dict = {
        "sessions": sessions,
        "auth": Auth(),
        "adapters": {"p": adapter},
        "authorization": Allow(),
        "security": Allow(),
        "rate_limits": await limited(sessions, "llm.generate"),
    }
    return LlmGateway(**(options | kwargs))


async def usage(sessions: async_sessionmaker) -> list[UsageEventRow]:
    async with sessions() as session:
        return list(await session.scalars(select(UsageEventRow)))


def test_registries_are_distinct() -> None:
    assert CapabilityRow.__tablename__ != LlmModelRow.__tablename__
    assert not {"model_id", "modalities"} & set(CapabilityRow.__table__.columns.keys())
    assert not {"capability_id", "route_types"} & set(LlmModelRow.__table__.columns.keys())


def test_capability_lifecycle_history_and_device_refusal(tmp_path: Path) -> None:
    spec = CapabilitySpec("cap", "1", "Cap", "p", "llm.generate", "in#1", "out#1", (RouteType.API,))

    async def body(sessions: async_sessionmaker) -> None:
        async with sessions.begin() as session:
            with pytest.raises(AdminAccessDenied):
                await CapabilityRegistry(session).register(spec, actor_id="admin")
            registry = CapabilityRegistry(session, Allow())
            await registry.register(spec, actor_id="admin")
            assert (await registry.resolve("cap", "1")).usable_routes == ()
            await registry.set_status("cap", "1", CapabilityStatus.AVAILABLE, actor_id="admin")
            assert (await registry.resolve("cap", "1")).usable_routes == (RouteType.API,)
            assert len(await registry.history("cap", "1")) == 2
            (await session.get(ProviderRow, "p")).category = "device"
            with pytest.raises(ValueError, match="DREM"):
                await registry.register(
                    CapabilitySpec("d", "1", "D", "p", "llm.generate", "i", "o", (RouteType.API,)),
                    actor_id="admin",
                )

    run(tmp_path, body)


def test_model_limits_need_a_source(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        async with sessions.begin() as session:
            with pytest.raises(ValueError, match="source"):
                await LlmModelRegistry(session, Allow()).register(
                    ModelSpec("p", "x", "1", ("text",), context_limit=10), actor_id="admin"
                )

    run(tmp_path, body)


def test_llm_success_records_usage_with_unknown_cost(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        result = await (await llm(sessions, Llm())).generate(REQUEST)
        assert (result.status, result.text, result.usage_recorded) == (
            TransportOutcome.ACCEPTED,
            "hi",
            True,
        )
        rows = await usage(sessions)
        assert sorted(r.unit for r in rows) == ["input_token", "output_token", "request"]
        assert {r.cost_state for r in rows} == {"unknown"}
        assert KEY not in repr(result) and "hello" not in repr(REQUEST)

    run(tmp_path, body)


@pytest.mark.parametrize(
    ("kwargs", "request_", "reason"),
    [
        ({"adapters": {}}, REQUEST, "provider_not_configured"),
        ({"security": None}, REQUEST, "security_approval_not_wired"),
        ({"authorization": None}, REQUEST, "not_permitted"),
        ({"auth": Auth(CredentialError("authorization_denied"))}, REQUEST, "authorization_denied"),
        ({}, LlmRequest("r2", "p", "nope", "1", REQUEST.messages, "c"), "model_unavailable"),
        (
            {},
            LlmRequest("r3", "p", "m", "1", REQUEST.messages, "c", modalities=("image",)),
            "unsupported_modality",
        ),
        (
            {},
            LlmRequest("r4", "p", "m", "1", REQUEST.messages, "c", max_output_tokens=101),
            "output_limit",
        ),
        (
            {},
            LlmRequest("r5", "p", "m", "1", (LlmMessage("user", f"key {KEY}"),), "c"),
            "credential_in_prompt",
        ),
    ],
)
def test_llm_fails_closed_without_calling(
    tmp_path: Path, kwargs: dict, request_: LlmRequest, reason: str
) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        adapter = Llm()
        options = {"adapters": {"p": adapter}} | kwargs
        result = await (await llm(sessions, adapter, **options)).generate(request_)
        assert (result.status, result.reason) == (TransportOutcome.REJECTED, reason)
        assert adapter.calls == 0 and await usage(sessions) == []

    run(tmp_path, body)


def test_llm_429_and_timeout_are_normalized(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        busy = Llm(
            LlmProviderReply(TransportOutcome.REJECTED, http_status=429, retry_after_seconds=30)
        )
        result = await (await llm(sessions, busy)).generate(REQUEST)
        assert result.error.failure == FailureClass.RATE_LIMIT
        blocked = Llm()
        later = await (await llm(sessions, blocked)).generate(
            LlmRequest("r9", "p", "m", "1", REQUEST.messages, "c")
        )
        assert later.status == TransportOutcome.REJECTED and blocked.calls == 0

    run(tmp_path, body)

    async def slow(sessions: async_sessionmaker) -> None:
        gateway = await llm(sessions, Llm(delay=1))
        result = await gateway.generate(
            LlmRequest("t", "p", "m", "1", REQUEST.messages, "c", timeout_seconds=0.01)
        )
        assert result.status == TransportOutcome.UNCERTAIN
        assert result.error.failure == FailureClass.TRANSIENT
        assert [r.status for r in await usage(sessions)] == ["uncertain"]

    (tmp_path / "b").mkdir()
    run(tmp_path / "b", slow)


class Google:
    async def call(self, **_: object) -> GoogleReply:
        return GoogleReply(TransportOutcome.ACCEPTED, data={"ok": True})


def test_google_is_disabled_until_configured_then_centralized(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        call = {
            "service": "svc",
            "operation_id": "op",
            "subject_id": "u",
            "payload": {},
            "correlation_id": "c",
        }
        bare = GoogleGateway(sessions=sessions, auth=Auth())
        assert (await bare.call(**call)).reason == "service_not_configured"
        auth = Auth()
        config = GoogleServiceConfig(
            "svc",
            "p",
            {"op": GoogleOperation(("test.scope",), side_effecting=True)},
            "test",
            enabled=True,
        )
        gateway = GoogleGateway(
            sessions=sessions,
            auth=auth,
            configs=(config,),
            adapters={"svc": Google()},
            authorization=Allow(),
            rate_limits=await limited(sessions, "op"),
        )
        assert (await gateway.call(**call)).reason == "idempotency_key_required"
        unknown = await gateway.call(**(call | {"operation_id": "other"}))
        assert unknown.reason == "operation_not_verified"
        done = await gateway.call(**call, idempotency_key="k")
        assert (done.status, done.data) == (TransportOutcome.ACCEPTED, {"ok": True})
        assert auth.scopes == ("test.scope",)
        assert [r.service_category for r in await usage(sessions)] == ["google"]

    run(tmp_path, body)


def test_evidence_ref_is_metadata_only_and_needs_drive(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        args = {"provider_id": "p", "evidence_type": "tos", "actor_id": "admin"}
        async with sessions.begin() as session:
            off = LegalEvidenceRefs(session, access=Allow())
            with pytest.raises(ValueError, match="not configured"):
                await off.add(drive_file_id="a" * 20, **args)
            refs = LegalEvidenceRefs(session, access=Allow(), drive_configured=True)
            with pytest.raises(ValueError, match="bare"):
                await refs.add(drive_file_id="https://drive.example/x?k=1", **args)
            await refs.add(drive_file_id="a" * 20, **args)
            assert len(await refs.list_for("p")) == 1

    run(tmp_path, body)
