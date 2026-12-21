"""In-memory fakes for the vault ports (inert bytes, disposable SQLite, no real KMS)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any


class FakeVaultAdapter:
    """In-memory fake KMS/object adapter; counts reads; can simulate an outage."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.gets = 0
        self.down = False

    async def put(
        self, *, owner_user_id: Any, classification: Any, plaintext: bytes, **_: Any
    ) -> Any:
        from app.umcs.sensitive_vault import VaultObjectRef

        if self.down:
            raise ConnectionError("fake_vault_down")
        object_id = f"obj-{len(self.objects)}"
        self.objects[object_id] = plaintext
        return VaultObjectRef(object_id, str(owner_user_id), classification, "kms-ref-fake")

    async def get(self, *, object_id: str, **_: Any) -> bytes:
        self.gets += 1
        if self.down:
            raise ConnectionError("fake_vault_down")
        return self.objects[object_id]

    async def delete(self, *, object_id: str, **_: Any) -> None:
        self.objects.pop(object_id, None)


class FakeVaultAuthorizer:
    """Fake AASF vault authorizer port."""

    def __init__(self, allow: bool = True, *, fail: bool = False) -> None:
        self.allow, self.fail, self.calls = allow, fail, 0

    async def authorize_vault_access(self, **_: Any) -> bool:
        self.calls += 1
        if self.fail:
            raise TimeoutError
        return self.allow


def future() -> datetime:
    return datetime.now(UTC) + timedelta(days=30)


@dataclass
class VaultFixture:
    """Disposable in-memory SQLite session + fake adapter."""

    session: Any
    engine: Any
    adapter: FakeVaultAdapter
    owner: Any
    record_id: Any = None
    notes: list[str] = field(default_factory=list)


async def open_vault_fixture() -> VaultFixture:
    import uuid

    import aiosqlite  # noqa: F401  (third party: absent => the probe is NOT_RUN)
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db import models  # noqa: F401
    from app.db.base import Base

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session = async_sessionmaker(engine, expire_on_commit=False)()
    return VaultFixture(session, engine, FakeVaultAdapter(), uuid.uuid4())


async def close_vault_fixture(fx: VaultFixture) -> None:
    await fx.session.close()
    await fx.engine.dispose()


async def vault_store(fx: VaultFixture, authorizer: Any, **over: Any) -> Any:
    from app.security.data_protection import Classification
    from app.umcs.vault_service import store_sensitive_object

    args: dict[str, Any] = dict(
        adapter=fx.adapter,
        authorizer=authorizer,
        owner_user_id=fx.owner,
        tenant_id=str(fx.owner),
        classification=Classification.SECRET,
        plaintext=b"inert vault bytes",
        actor_ref="actor-1",
        permit_ref="permit-1",
        consent_confirmed=True,
        consent_ref="consent-1",
        retention_until=future(),
    )
    args.update(over)
    return await store_sensitive_object(fx.session, **args)


async def vault_retrieve(fx: VaultFixture, authorizer: Any, **over: Any) -> bytes:
    from app.umcs.vault_service import retrieve_sensitive_object

    args: dict[str, Any] = dict(
        adapter=fx.adapter,
        authorizer=authorizer,
        actor_user_id=fx.owner,
        owner_user_id=fx.owner,
        tenant_id=str(fx.owner),
        record_id=fx.record_id,
        permit_ref="permit-1",
        actor_ref="actor-1",
        purpose="user_view",
    )
    args.update(over)
    return await retrieve_sensitive_object(fx.session, **args)
