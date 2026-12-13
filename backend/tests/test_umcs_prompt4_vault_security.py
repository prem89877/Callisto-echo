"""UMCS Prompt 4: Sensitive Vault service, audit trail, isolation and secret rejection.

SQLite exercises the application layer (ownership filters, AASF gating, audit). PostgreSQL RLS
itself is verified by tests/test_rls_postgres.py style tests against a disposable database.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db import models  # noqa: F401 - register every ORM table
from app.db.base import Base
from app.security.data_protection import Classification
from app.umcs import vault_service as _vault_module
from app.umcs.lifecycle import run_retention_sweep, store_context
from app.umcs.models import (
    ConversationContext,
    MemoryEmbedding,
    SensitiveVaultAudit,
    SensitiveVaultRecord,
)
from app.umcs.repository import create_memory, update_memory
from app.umcs.schemas import ContextCreate, MemoryCreate, MemoryUpdate
from app.umcs.secret_guard import AuthenticationSecretRejected
from app.umcs.sensitive_vault import VaultObjectRef
from app.umcs.vault_service import (
    VaultAccessDeniedError,
    VaultUnavailableError,
    delete_sensitive_object,
    retrieve_sensitive_object,
    store_sensitive_object,
)

FUTURE = lambda: datetime.now(UTC) + timedelta(days=30)  # noqa: E731


class FakeAdapter:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.deleted: list[str] = []
        self.fail_delete = False

    async def put(self, *, owner_user_id, classification, plaintext, retention_until=None):
        object_id = f"obj-{uuid.uuid4().hex}"
        self.objects[object_id] = plaintext
        return VaultObjectRef(object_id, owner_user_id, classification, "kms-key-ref-1")

    async def get(self, *, owner_user_id, object_id, permitted_classification, aasf_permit_ref):
        return self.objects[object_id]

    async def delete(self, *, owner_user_id, object_id):
        if self.fail_delete:
            raise RuntimeError("kms down")
        self.objects.pop(object_id, None)
        self.deleted.append(object_id)


class Authorizer:
    def __init__(self, allow: bool = True) -> None:
        self.allow, self.calls = allow, []

    async def authorize_vault_access(self, **kwargs):
        self.calls.append(kwargs)
        return self.allow


async def _factory() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    pytest.importorskip("aiosqlite")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(engine, expire_on_commit=False)


async def _store(session, owner, adapter, authorizer, **over):
    args = dict(
        adapter=adapter,
        authorizer=authorizer,
        owner_user_id=owner,
        tenant_id=str(owner),
        classification=Classification.SECRET,
        plaintext=b"passport scan bytes",
        actor_ref="actor-1",
        permit_ref="permit-1",
        consent_confirmed=True,
        consent_ref="consent-1",
        retention_until=FUTURE(),
    )
    args.update(over)
    return await store_sensitive_object(session, **args)


async def _audit_rows(session, action=None):
    q = select(SensitiveVaultAudit)
    if action:
        q = q.where(SensitiveVaultAudit.action == action)
    return list((await session.scalars(q)).all())


@pytest.mark.asyncio
async def test_store_requires_aasf_permit_consent_retention_and_adapter() -> None:
    engine, factory = await _factory()
    owner, adapter = uuid.uuid4(), FakeAdapter()
    async with factory() as s:
        with pytest.raises(VaultAccessDeniedError):  # no authorizer -> AASF denial
            await _store(s, owner, adapter, None)
        with pytest.raises(VaultAccessDeniedError):  # AASF says no
            await _store(s, owner, adapter, Authorizer(False))
        with pytest.raises(VaultAccessDeniedError):  # no explicit confirmation
            await _store(s, owner, adapter, Authorizer(), consent_confirmed=False)
        with pytest.raises(VaultAccessDeniedError):  # no consent reference
            await _store(s, owner, adapter, Authorizer(), consent_ref=None)
        with pytest.raises(ValueError):  # no retention
            await _store(s, owner, adapter, Authorizer(), retention_until=None)
        with pytest.raises(ValueError):  # past retention
            await _store(
                s,
                owner,
                adapter,
                Authorizer(),
                retention_until=datetime.now(UTC) - timedelta(days=1),
            )
        with pytest.raises(VaultUnavailableError):  # no KMS adapter -> fail closed
            await _store(s, owner, None, Authorizer())
        assert adapter.objects == {}
        assert (await s.scalar(select(func.count()).select_from(SensitiveVaultRecord))) == 0
        outcomes = {(r.action, r.outcome) for r in await _audit_rows(s)}
        assert ("STORE", "DENIED") in outcomes and ("STORE", "ERROR") in outcomes
    await engine.dispose()


@pytest.mark.asyncio
async def test_store_success_keeps_only_opaque_pointer_and_audits() -> None:
    engine, factory = await _factory()
    owner, adapter = uuid.uuid4(), FakeAdapter()
    async with factory() as s:
        row = await _store(s, owner, adapter, Authorizer())
        assert row.deletion_status == "ACTIVE" and row.consent_reference == "consent-1"
        assert not hasattr(row, "plaintext") and not hasattr(row, "embedding")
        assert row.vault_object_ref in adapter.objects
        audits = await _audit_rows(s, "STORE")
        assert [(a.outcome, a.vault_record_id) for a in audits] == [("SUCCESS", row.id)]
        # Vault pointers are not memory embeddings: nothing is indexed for vector search.
        assert (await s.scalar(select(func.count()).select_from(MemoryEmbedding))) == 0
    await engine.dispose()


@pytest.mark.asyncio
async def test_classification_restricted_to_confidential_or_secret() -> None:
    engine, factory = await _factory()
    owner = uuid.uuid4()
    async with factory() as s:
        for level in (Classification.PUBLIC, Classification.INTERNAL):
            with pytest.raises(ValueError):
                await _store(s, owner, FakeAdapter(), Authorizer(), classification=level)
    await engine.dispose()


@pytest.mark.asyncio
async def test_authentication_secrets_are_rejected_by_vault() -> None:
    engine, factory = await _factory()
    owner, adapter = uuid.uuid4(), FakeAdapter()
    async with factory() as s:
        for payload in (b"upi pin is 482913", b"website password: hunter2xyz", b"cvv=123"):
            with pytest.raises(AuthenticationSecretRejected):
                await _store(s, owner, adapter, Authorizer(), plaintext=payload)
        with pytest.raises(AuthenticationSecretRejected):
            await _store(s, owner, adapter, Authorizer(), field_names=("upi_pin",))
        assert adapter.objects == {}
    await engine.dispose()


@pytest.mark.asyncio
async def test_cross_user_and_cross_tenant_vault_access_denied() -> None:
    engine, factory = await _factory()
    owner, other, adapter, auth = uuid.uuid4(), uuid.uuid4(), FakeAdapter(), Authorizer()
    async with factory() as s:
        row = await _store(s, owner, adapter, auth)
        kw = dict(
            adapter=adapter,
            authorizer=auth,
            record_id=row.id,
            permit_ref="permit-1",
            actor_ref="actor-2",
            purpose="user_view",
        )
        with pytest.raises(VaultAccessDeniedError):  # other user as actor on owner's object
            await retrieve_sensitive_object(
                s, actor_user_id=other, owner_user_id=owner, tenant_id=str(owner), **kw
            )
        with pytest.raises(VaultAccessDeniedError):  # other user claiming ownership
            await retrieve_sensitive_object(
                s, actor_user_id=other, owner_user_id=other, tenant_id=str(other), **kw
            )
        with pytest.raises(VaultAccessDeniedError):  # tenant != owner
            await retrieve_sensitive_object(
                s, actor_user_id=owner, owner_user_id=owner, tenant_id="some-other-tenant", **kw
            )
        with pytest.raises(VaultAccessDeniedError):
            await delete_sensitive_object(
                s,
                adapter=adapter,
                authorizer=auth,
                actor_user_id=other,
                owner_user_id=owner,
                tenant_id=str(owner),
                record_id=row.id,
                permit_ref="permit-1",
                actor_ref="actor-2",
            )
        assert row.vault_object_ref in adapter.objects
    await engine.dispose()


@pytest.mark.asyncio
async def test_unauthorized_retrieval_and_llm_purpose_are_denied_and_audited() -> None:
    engine, factory = await _factory()
    owner, adapter = uuid.uuid4(), FakeAdapter()
    async with factory() as s:
        row = await _store(s, owner, adapter, Authorizer())
        common = dict(
            adapter=adapter,
            actor_user_id=owner,
            owner_user_id=owner,
            tenant_id=str(owner),
            record_id=row.id,
            actor_ref="actor-1",
        )
        with pytest.raises(VaultAccessDeniedError):  # AASF denies
            await retrieve_sensitive_object(
                s, authorizer=Authorizer(False), permit_ref="p1", purpose="user_view", **common
            )
        with pytest.raises(VaultAccessDeniedError):  # missing permit
            await retrieve_sensitive_object(
                s, authorizer=Authorizer(), permit_ref=None, purpose="user_view", **common
            )
        for purpose in ("llm_context", "semantic_search", ""):
            with pytest.raises(VaultAccessDeniedError):
                await retrieve_sensitive_object(
                    s, authorizer=Authorizer(), permit_ref="p1", purpose=purpose, **common
                )
        with pytest.raises(VaultAccessDeniedError):  # no adapter
            await retrieve_sensitive_object(
                s,
                **{**common, "adapter": None},
                authorizer=Authorizer(),
                permit_ref="p1",
                purpose="user_view",
            )
        assert all(a.outcome == "DENIED" for a in await _audit_rows(s, "RETRIEVE"))
    await engine.dispose()


@pytest.mark.asyncio
async def test_authorized_retrieval_succeeds_with_audit_and_never_logs_payload() -> None:
    engine, factory = await _factory()
    owner, adapter, auth = uuid.uuid4(), FakeAdapter(), Authorizer()
    async with factory() as s:
        row = await _store(s, owner, adapter, auth)
        data = await retrieve_sensitive_object(
            s,
            adapter=adapter,
            authorizer=auth,
            actor_user_id=owner,
            owner_user_id=owner,
            tenant_id=str(owner),
            record_id=row.id,
            permit_ref="permit-9",
            actor_ref="actor-1",
            purpose="user_view",
        )
        assert data == b"passport scan bytes"
        audit = (await _audit_rows(s, "RETRIEVE"))[-1]
        assert audit.outcome == "SUCCESS" and audit.authorization_ref == "permit-9"
        for column in ("actor_ref", "authorization_ref", "action", "outcome"):
            assert "passport" not in str(getattr(audit, column))
    await engine.dispose()


@pytest.mark.asyncio
async def test_deleted_pending_and_expired_objects_cannot_be_retrieved() -> None:
    engine, factory = await _factory()
    owner, adapter, auth = uuid.uuid4(), FakeAdapter(), Authorizer()
    common = dict(
        adapter=adapter,
        authorizer=auth,
        actor_user_id=owner,
        owner_user_id=owner,
        tenant_id=str(owner),
        permit_ref="p1",
        actor_ref="actor-1",
        purpose="user_view",
    )
    async with factory() as s:
        pending = await _store(s, owner, adapter, auth)
        pending.deletion_status = "PENDING_DELETE"
        expired = await _store(s, owner, adapter, auth)
        expired.retention_until = datetime.now(UTC) - timedelta(seconds=5)
        await s.commit()
        for row in (pending, expired):
            with pytest.raises(VaultAccessDeniedError):
                await retrieve_sensitive_object(s, record_id=row.id, **common)
        done = await _store(s, owner, adapter, auth)
        await delete_sensitive_object(
            s,
            adapter=adapter,
            authorizer=auth,
            actor_user_id=owner,
            owner_user_id=owner,
            tenant_id=str(owner),
            record_id=done.id,
            permit_ref="p1",
            actor_ref="actor-1",
        )
        with pytest.raises(VaultAccessDeniedError):
            await retrieve_sensitive_object(s, record_id=done.id, **common)
    await engine.dispose()


@pytest.mark.asyncio
async def test_delete_flow_audits_and_failed_adapter_delete_is_never_reported_deleted() -> None:
    engine, factory = await _factory()
    owner, adapter, auth = uuid.uuid4(), FakeAdapter(), Authorizer()
    kw = dict(
        adapter=adapter,
        authorizer=auth,
        actor_user_id=owner,
        owner_user_id=owner,
        tenant_id=str(owner),
        permit_ref="p1",
        actor_ref="actor-1",
    )
    async with factory() as s:
        row = await _store(s, owner, adapter, auth)
        row_id, object_ref = row.id, row.vault_object_ref
        adapter.fail_delete = True
        with pytest.raises(RuntimeError):
            await delete_sensitive_object(s, record_id=row_id, **kw)
        again = await s.scalar(
            select(SensitiveVaultRecord).where(SensitiveVaultRecord.id == row_id)
        )
        assert again.deletion_status == "PENDING_DELETE" and again.deleted_at is None
        adapter.fail_delete = False
        await delete_sensitive_object(s, record_id=row_id, **kw)  # retry completes
        final = await s.scalar(
            select(SensitiveVaultRecord).where(SensitiveVaultRecord.id == row_id)
        )
        assert final.deletion_status == "DELETED" and object_ref in adapter.deleted
        outcomes = [a.outcome for a in await _audit_rows(s, "DELETE")]
        assert "ERROR" in outcomes and outcomes[-1] == "SUCCESS"
    await engine.dispose()


@pytest.mark.asyncio
async def test_retention_sweep_deletes_expired_vault_object_with_audit() -> None:
    engine, factory = await _factory()
    owner, adapter, auth = uuid.uuid4(), FakeAdapter(), Authorizer()
    async with factory() as s:
        row = await _store(s, owner, adapter, auth)
        row_id = row.id
        row.retention_until = datetime.now(UTC) - timedelta(seconds=5)
        await s.commit()
        result = await run_retention_sweep(s, owner_user_id=owner, vault_adapter=adapter)
        assert result["vault_records_deleted"] == 1
        audits = [a for a in await _audit_rows(s, "DELETE") if a.vault_record_id == row_id]
        assert audits and audits[-1].outcome == "SUCCESS"
    await engine.dispose()


@pytest.mark.asyncio
async def test_secrets_never_reach_ordinary_memory_or_context() -> None:
    engine, factory = await _factory()
    owner = uuid.uuid4()
    async with factory() as s:
        with pytest.raises(AuthenticationSecretRejected):
            await create_memory(
                s,
                owner_user_id=owner,
                payload=MemoryCreate(memory_type="FACT", content="my upi pin is 482913"),
            )
        with pytest.raises(AuthenticationSecretRejected):
            await create_memory(
                s,
                owner_user_id=owner,
                payload=MemoryCreate(memory_type="FACT", content="ok", metadata={"password": "x"}),
            )
        good = await create_memory(
            s, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="likes tea")
        )
        with pytest.raises(AuthenticationSecretRejected):
            await update_memory(
                s,
                owner_user_id=owner,
                memory_id=good.memory_id,
                payload=MemoryUpdate(content="cvv = 123", expected_version=1),
            )
        with pytest.raises(AuthenticationSecretRejected):
            await store_context(
                s,
                owner_user_id=owner,
                payload=ContextCreate(
                    conversation_ref="c1",
                    context_type="message",
                    content="website password: hunter2xyz",
                    expires_at=FUTURE(),
                ),
            )
        assert (await s.scalar(select(func.count()).select_from(ConversationContext))) == 0
    await engine.dispose()


@pytest.mark.asyncio
async def test_cross_user_memory_access_is_denied_at_application_layer() -> None:
    from app.umcs.repository import UMCSNotFoundError, get_memory

    engine, factory = await _factory()
    a, b = uuid.uuid4(), uuid.uuid4()
    async with factory() as s:
        rec = await create_memory(
            s, owner_user_id=a, payload=MemoryCreate(memory_type="FACT", content="a-only")
        )
        with pytest.raises(UMCSNotFoundError):
            await get_memory(s, owner_user_id=b, memory_id=rec.memory_id)
    await engine.dispose()


def test_models_and_migration_define_append_only_vault_audit() -> None:
    import pathlib

    sql = (
        pathlib.Path(__file__).resolve().parents[1]
        / "migrations"
        / "versions"
        / "20261211_0021_umcs_sensitive_vault_security.py"
    ).read_text()
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "GRANT SELECT, INSERT ON TABLE" in sql  # no UPDATE/DELETE grant for authenticated
    assert "umcs_internal_write" in sql
    assert "_owner_update" not in sql and "_owner_delete" not in sql


@pytest.fixture(autouse=True)
def _enable_vault_for_adapter_tests():
    _vault_module.configure_vault(enabled=True)
    yield
    _vault_module.configure_vault(enabled=False)


@pytest.mark.asyncio
async def test_vault_is_disabled_by_default_even_with_adapter_and_authorizer() -> None:
    from app.core.config import Settings

    assert Settings(_env_file=None).umcs_vault_enabled is False
    _vault_module.configure_vault(enabled=False)
    with pytest.raises(VaultUnavailableError, match="vault_disabled"):
        await _vault_module.store_sensitive_object(
            None,
            adapter=object(),
            authorizer=object(),
            owner_user_id=uuid.uuid4(),  # type: ignore[arg-type]
            tenant_id="t",
            classification=Classification.SECRET,
            plaintext=b"x",
            actor_ref="a",
            permit_ref=None,
            consent_confirmed=True,
            consent_ref="c",
            retention_until=None,
        )
