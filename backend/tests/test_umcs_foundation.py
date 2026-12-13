"""UMCS foundation tests; SQLite exercises repository contracts, not PostgreSQL RLS/pgvector."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db import models  # noqa: F401 - register every ORM table
from app.db.base import Base
from app.security.data_protection import Classification
from app.umcs.identity import uuid7
from app.umcs.lifecycle import (
    archive_memory,
    assemble_context,
    create_conflict,
    delete_memory,
    register_vault_pointer,
    resolve_conflict,
    run_retention_sweep,
    store_context,
    store_embedding,
)
from app.umcs.models import (
    ConversationContext,
    MemoryAuditReference,
    MemoryConflict,
    MemoryEmbedding,
    MemoryVersion,
    SensitiveVaultRecord,
)
from app.umcs.repository import (
    MemorySecurityAttributes,
    UMCSConflictError,
    UMCSNotFoundError,
    UMCSOwnershipError,
    UMCSQuotaExceededError,
    create_memory,
    create_memory_with_security,
    get_memory,
    list_memories,
    set_memory_security_attributes,
    update_memory,
)
from app.umcs.schemas import (
    ConflictCreate,
    ContextCreate,
    EmbeddingCreate,
    MemoryCreate,
    MemoryUpdate,
)
from app.umcs.sensitive_vault import VaultObjectRef


async def _terminal_task_status(
    task_ref: str | None, run_ref: str | None
) -> tuple[str | None, str | None]:
    """TOME/WORE stand-in: every referenced task/run has reached a terminal state."""
    return ("COMPLETED" if task_ref else None, "COMPLETED" if run_ref else None)


async def _sqlite_factory() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(engine, expire_on_commit=False)


def test_uuid7_has_rfc_version_and_variant_and_is_time_ordered() -> None:
    first, second = uuid7(), uuid7()
    assert first.version == 7
    assert first.variant == uuid.RFC_4122
    assert first.int < second.int


def test_memory_payload_rejects_blank_extra_and_trust_fields() -> None:
    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="   ")
    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="valid", user_id=str(uuid.uuid4()))
    for forbidden in (
        "trust_status",
        "source_trust",
        "content_hash",
        "sensitivity",
        "taint",
        "provenance",
        "content_sha256",
        "assessed_version",
        "is_instruction_like",
        "conflict_status",
        "version_number",
    ):
        with pytest.raises(ValueError):
            MemoryCreate(memory_type="FACT", content="valid", **{forbidden: "x"})
        with pytest.raises(ValueError):
            MemoryUpdate(content="valid", expected_version=1, **{forbidden: "x"})


def test_input_validation_naive_past_dates_metadata_context_type_and_task_refs() -> None:
    naive = datetime(2030, 1, 1, 12, 0, 0)
    past = datetime.now(UTC) - timedelta(minutes=1)
    future = datetime.now(UTC) + timedelta(hours=1)

    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="x", retention_until=naive)
    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="x", retention_until=past)
    with pytest.raises(ValueError):
        ContextCreate(conversation_ref="c1", context_type="message", content="x", expires_at=naive)
    with pytest.raises(ValueError):
        ContextCreate(
            conversation_ref="c1", context_type="invalid_type", content="x", expires_at=future
        )

    deep = {"a": {"b": {"c": {"d": {"e": 1}}}}}
    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="x", metadata=deep)
    huge = {"big": "a" * 9000}
    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="x", metadata=huge)

    with pytest.raises(ValueError):
        MemoryCreate(memory_type="FACT", content="x", task_ref="bad ref with spaces")
    with pytest.raises(ValueError):
        ContextCreate(
            conversation_ref="c1",
            context_type="message",
            content="x",
            expires_at=future,
            run_ref="run\nbad",
        )
    ok = MemoryCreate(memory_type="FACT", content="x", task_ref="tome:task-1", run_ref="wore_run.2")
    assert ok.task_ref == "tome:task-1"
    assert ok.run_ref == "wore_run.2"


@pytest.mark.asyncio
async def test_memory_create_update_and_owner_scoped_read() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner, other = uuid.uuid4(), uuid.uuid4()
    async with factory() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="PREFERENCE", content="Prefers concise answers"),
        )
        assert record.memory_id.version == 7
        assert record.id == record.memory_id
        assert record.user_id == owner
        assert record.version_number == 1
        assert record.content_sha256 is not None
        assert record.trust_status == "UNVERIFIED"
        assert record.embedding_status == "PENDING"

        old_sha = record.content_sha256
        updated = await update_memory(
            session,
            owner_user_id=owner,
            memory_id=record.memory_id,
            payload=MemoryUpdate(
                content="Prefers concise technical answers",
                change_reason="clarified",
                expected_version=1,
            ),
        )
        assert updated.content == "Prefers concise technical answers"
        assert updated.version_number == 2
        assert updated.content_sha256 != old_sha

        with pytest.raises(UMCSNotFoundError):
            await get_memory(session, owner_user_id=other, memory_id=record.memory_id)
    await engine.dispose()


@pytest.mark.asyncio
async def test_missing_owner_is_rejected_before_database_write() -> None:
    pytest.importorskip("aiosqlite")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        with pytest.raises(UMCSOwnershipError):
            await create_memory(
                session,
                owner_user_id=None,
                payload=MemoryCreate(memory_type="FACT", content="not persisted"),
            )
    await engine.dispose()


def test_umcs_schema_registers_all_foundation_tables_and_owner_constraints() -> None:
    from app.db.models.user_data import MemoryRecord

    expected = {
        "memory_records",
        "umcs_memory_versions",
        "umcs_memory_embeddings",
        "umcs_conversation_context",
        "umcs_memory_conflicts",
        "umcs_sensitive_vault_records",
        "umcs_memory_audit_refs",
        "umcs_embedding_migrations",
        "umcs_embedding_migration_items",
        "umcs_active_embedding_spaces",
    }
    assert expected.issubset(Base.metadata.tables)
    assert "fk_umcs_versions_memory_owner" in {c.name for c in MemoryVersion.__table__.constraints}
    assert "fk_umcs_embeddings_memory_owner" in {
        c.name for c in MemoryEmbedding.__table__.constraints
    }
    conflict_constraints = {c.name for c in MemoryConflict.__table__.constraints}
    assert "fk_umcs_conflicts_memory_owner" in conflict_constraints
    assert "fk_umcs_conflicts_resulting_memory_owner" in conflict_constraints
    assert "uq_umcs_memory_conflicts_one_open" in {i.name for i in MemoryConflict.__table__.indexes}
    assert "fk_memory_records_vault_owner" in {c.name for c in MemoryRecord.__table__.constraints}
    assert "ix_memory_records_content_hash_owner" in {
        i.name for i in MemoryRecord.__table__.indexes
    }
    assert "content" not in SensitiveVaultRecord.__table__.columns
    assert "embedding" not in ConversationContext.__table__.columns
    assert "audit_ref" in MemoryAuditReference.__table__.columns
    assert "deletion_status" in SensitiveVaultRecord.__table__.columns


@pytest.mark.asyncio
async def test_umcs_context_lifecycle_conflict_archive_delete_and_tombstone() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Lives in Pune",
                category="location",
                importance=0.9,
                source_ref="chat:1",
                task_ref="tome-1",
                run_ref="wore-1",
                idempotency_key="idem-1",
            ),
        )
        await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="conv-1",
                context_type="message",
                content="Current discussion",
                task_ref="tome-ctx-1",
                run_ref="wore-ctx-1",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            ),
        )
        assembled = await assemble_context(session, owner_user_id=owner, conversation_ref="conv-1")
        assert len(assembled["short_term"]) == 1
        assert assembled["short_term"][0]["task_ref"] == "tome-ctx-1"
        assert len(assembled["long_term"]) == 1
        assert assembled["long_term"][0]["memory_id"] == str(memory.memory_id)
        assert assembled["long_term"][0]["content_sha256"] == memory.content_sha256

        conflict = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=memory.memory_id,
            payload=ConflictCreate(conflicting_content="Lives in Mumbai"),
        )
        resolved = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=conflict.id,
            resolution="User confirmed latest location",
            decision="accept_conflicting",
        )
        assert resolved.status == "RESOLVED"
        assert resolved.resulting_memory_id is not None

        old_record = await get_memory(
            session, owner_user_id=owner, memory_id=memory.memory_id, include_non_active=True
        )
        assert old_record.status == "OUTDATED"
        assert old_record.content == "Lives in Pune"

        replacement = await get_memory(
            session, owner_user_id=owner, memory_id=resolved.resulting_memory_id
        )
        assert replacement.content == "Lives in Mumbai"
        assert replacement.status == "ACTIVE"

        archived = await archive_memory(
            session, owner_user_id=owner, memory_id=replacement.memory_id
        )
        assert archived.status == "ARCHIVED"
        assert (
            await get_memory(session, owner_user_id=owner, memory_id=replacement.memory_id)
        ).status == "ARCHIVED"
        assert len(await list_memories(session, owner_user_id=owner, status="ARCHIVED")) == 1

        await delete_memory(session, owner_user_id=owner, memory_id=memory.memory_id)
        assert (
            await session.scalar(
                select(func.count())
                .select_from(MemoryVersion)
                .where(MemoryVersion.memory_id == memory.memory_id)
            )
            == 0
        )
        tombstone = await session.get(type(memory), memory.memory_id)
        assert tombstone is not None
        assert tombstone.status == "DELETED"
        assert tombstone.content == "[deleted]"
        assert tombstone.content_sha256 is None
        assert tombstone.category is None
        assert tombstone.assessed_version is None
        assert tombstone.is_instruction_like is False
        assert tombstone.embedding_ref is None
        assert tombstone.embedding_model is None
        assert tombstone.embedding_version is None
        assert tombstone.embedding_dimension is None
        assert tombstone.embedded_at is None
        assert tombstone.embedding_status == "PENDING"
        assert tombstone.importance is None
        assert tombstone.conflict_status == "NONE"
        assert tombstone.provenance is None
        assert tombstone.taint is None
        assert tombstone.idempotency_key is None
        assert tombstone.source_ref is None
        assert tombstone.retention_until is None
        assert tombstone.task_ref is None
        assert tombstone.run_ref is None
        with pytest.raises(UMCSNotFoundError):
            await get_memory(session, owner_user_id=owner, memory_id=memory.memory_id)
    await engine.dispose()


@pytest.mark.asyncio
async def test_update_purges_stale_embeddings_and_rejects_version_mismatch() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    vec = [0.01] * 1536
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="v1 content"),
        )
        _c_memory_memory_id = memory.memory_id
        emb = await store_embedding(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=EmbeddingCreate(
                embedding_model="m1",
                embedding_version="1",
                dimensions=1536,
                source_version_number=1,
                embedding=vec,
            ),
        )
        assert emb.source_version_number == 1
        assert emb.status == "READY"
        assert memory.embedding_status == "READY"

        with pytest.raises(UMCSConflictError):
            await update_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryUpdate(content="stale write", expected_version=99),
            )

        updated = await update_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryUpdate(content="v2 content", expected_version=1),
        )
        assert updated.version_number == 2
        assert updated.embedding_status == "PENDING"
        assert updated.embedding_ref is None
        ready_count = await session.scalar(
            select(func.count())
            .select_from(MemoryEmbedding)
            .where(
                MemoryEmbedding.memory_id == _c_memory_memory_id,
                MemoryEmbedding.status == "READY",
            )
        )
        assert ready_count == 0
        await session.refresh(emb)
        assert emb.status == "STALE"

        with pytest.raises(UMCSConflictError):
            await store_embedding(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=EmbeddingCreate(
                    embedding_model="m1",
                    embedding_version="1",
                    dimensions=1536,
                    source_version_number=1,
                    embedding=vec,
                ),
            )
    await engine.dispose()


@pytest.mark.asyncio
async def test_umcs_retention_sweep_expires_active_archived_conflicted_and_vault_pointers() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    now = datetime.now(UTC)

    class _FakeVaultAdapter:
        def __init__(self, should_fail: bool = False) -> None:
            self.should_fail = should_fail
            self.deleted: list[str] = []

        async def delete(self, *, owner_user_id: str, object_id: str) -> None:
            if self.should_fail:
                raise RuntimeError("kms unreachable")
            self.deleted.append(object_id)

    async with factory() as session:
        m_active = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Active expiring",
                category="temp",
                importance=0.4,
                retention_until=now + timedelta(seconds=1),
                task_ref="t1",
                run_ref="r1",
            ),
        )
        _c_m_active_memory_id = m_active.memory_id
        m_active.retention_class = "TEMPORARY"
        await session.commit()
        m_arch = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Archived expiring",
                retention_until=now + timedelta(seconds=1),
            ),
        )
        _c_m_arch_memory_id = m_arch.memory_id
        m_arch.retention_class = "TEMPORARY"
        await session.commit()
        await archive_memory(session, owner_user_id=owner, memory_id=_c_m_arch_memory_id)

        m_conf = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Conflicted expiring",
                retention_until=now + timedelta(seconds=1),
            ),
        )
        _c_m_conf_memory_id = m_conf.memory_id
        m_conf.retention_class = "TEMPORARY"
        await session.commit()
        await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_m_conf_memory_id,
            payload=ConflictCreate(conflicting_content="Other"),
        )

        await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="conv-exp",
                context_type="summary",
                content="Expired context",
                expires_at=now + timedelta(seconds=1),
            ),
        )

        vault_row = SensitiveVaultRecord(
            id=uuid7(),
            user_id=owner,
            tenant_id=str(owner),
            vault_object_ref="vault://obj-1",
            classification="SECRET",
            key_reference="kms://key-1",
            retention_until=now + timedelta(seconds=1),
        )
        vault_row_id = vault_row.id
        session.add(vault_row)
        await session.commit()

        res1 = await run_retention_sweep(
            session,
            owner_user_id=owner,
            now=now + timedelta(seconds=2),
            vault_adapter=_FakeVaultAdapter(should_fail=True),
            task_status_resolver=_terminal_task_status,
        )
        assert res1 == {
            "memories_expired": 3,
            "contexts_expired": 1,
            "vault_records_pending_delete": 1,
            "vault_records_deleted": 0,
        }
        for mid in (_c_m_active_memory_id, _c_m_arch_memory_id, _c_m_conf_memory_id):
            row = await session.get(type(m_active), mid)
            assert row is not None
            assert row.status == "EXPIRED"
            assert (
                row.task_ref is None
                and row.run_ref is None
                and row.content_sha256 is None
                and row.category is None
                and row.assessed_version is None
                and row.importance is None
            )

        refreshed_vault = await session.get(SensitiveVaultRecord, vault_row_id)
        assert refreshed_vault is not None and refreshed_vault.deletion_status == "PENDING_DELETE"

        adapter = _FakeVaultAdapter(should_fail=False)
        res2 = await run_retention_sweep(
            session,
            owner_user_id=owner,
            now=now + timedelta(seconds=3),
            vault_adapter=adapter,
        )
        assert res2["vault_records_deleted"] == 1
        assert adapter.deleted == ["vault://obj-1"]
        refreshed_vault = await session.get(SensitiveVaultRecord, vault_row_id)
        assert refreshed_vault is not None and refreshed_vault.deletion_status == "DELETED"
    await engine.dispose()


@pytest.mark.asyncio
async def test_vault_classification_check_and_sensitive_exclusion_from_retrieval() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        bad_vault = SensitiveVaultRecord(
            id=uuid7(),
            user_id=owner,
            tenant_id=str(owner),
            vault_object_ref="vault://bad",
            classification="SENSITIVE",
            key_reference="kms://key",
        )
        session.add(bad_vault)
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

        good_vault = SensitiveVaultRecord(
            id=uuid7(),
            user_id=owner,
            tenant_id=str(owner),
            vault_object_ref="vault://good",
            classification="CONFIDENTIAL",
            key_reference="kms://key",
        )
        session.add(good_vault)
        await session.commit()

        m_secret = await create_memory_with_security(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Secret token"),
            security=MemorySecurityAttributes(sensitivity="SECRET", trust_status="VERIFIED"),
        )
        _c_m_secret_memory_id = m_secret.memory_id
        m_vault = await create_memory_with_security(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Vault pointer ref"),
            security=MemorySecurityAttributes(
                sensitivity="CONFIDENTIAL",
                vault_record_id=good_vault.id,
            ),
        )
        _c_m_vault_memory_id = m_vault.memory_id
        m_public = await create_memory_with_security(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Public preference"),
            security=MemorySecurityAttributes(sensitivity="INTERNAL", trust_status="VERIFIED"),
        )
        _c_m_public_memory_id = m_public.memory_id

        for restricted_id in (_c_m_secret_memory_id, _c_m_vault_memory_id):
            with pytest.raises(UMCSConflictError):
                await store_embedding(
                    session,
                    owner_user_id=owner,
                    memory_id=restricted_id,
                    payload=EmbeddingCreate(
                        embedding_model="m1",
                        embedding_version="1",
                        dimensions=1536,
                        source_version_number=1,
                        embedding=[0.1] * 1536,
                    ),
                )

        ctx = await assemble_context(session, owner_user_id=owner, conversation_ref="conv-sec")
        returned_ids = {item["memory_id"] for item in ctx["long_term"]}
        assert str(_c_m_public_memory_id) in returned_ids
        assert str(_c_m_secret_memory_id) not in returned_ids
        assert str(_c_m_vault_memory_id) not in returned_ids
        public_item = next(
            item for item in ctx["long_term"] if item["memory_id"] == str(_c_m_public_memory_id)
        )
        assert public_item["sensitivity"] == "INTERNAL"
        assert public_item["trust_status"] == "VERIFIED"
    await engine.dispose()


@pytest.mark.asyncio
async def test_idempotent_create_returns_existing_and_caps_enforce_quota() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        first = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Idempotent fact",
                idempotency_key="req-abc-123",
            ),
            max_memories=1,
        )
        second = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="FACT",
                content="Idempotent fact",
                idempotency_key="req-abc-123",
            ),
            max_memories=1,
        )
        assert second.memory_id == first.memory_id

        with pytest.raises(UMCSConflictError) as reuse:
            await create_memory(
                session,
                owner_user_id=owner,
                payload=MemoryCreate(
                    memory_type="FACT",
                    content="A different request",
                    idempotency_key="req-abc-123",
                ),
                max_memories=1,
            )
        assert reuse.value.code == "idempotency_key_reuse"

        with pytest.raises(UMCSQuotaExceededError):
            await create_memory(
                session,
                owner_user_id=owner,
                payload=MemoryCreate(memory_type="FACT", content="Over cap"),
                max_memories=1,
            )
    await engine.dispose()


@pytest.mark.asyncio
async def test_list_memories_filters_by_status_and_paginates() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        m1 = await create_memory(
            session, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="one")
        )
        m2 = await create_memory(
            session, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="two")
        )
        await archive_memory(session, owner_user_id=owner, memory_id=m2.memory_id)
        active = await list_memories(session, owner_user_id=owner, status="ACTIVE")
        archived = await list_memories(session, owner_user_id=owner, status="ARCHIVED")
        all_rows = await list_memories(session, owner_user_id=owner, limit=1, offset=0)
        assert [row.memory_id for row in active] == [m1.memory_id]
        assert [row.memory_id for row in archived] == [m2.memory_id]
        assert len(all_rows) == 1
    await engine.dispose()


def test_umcs_lifecycle_services_and_routes_are_registered() -> None:
    from app.api.v1.endpoints.umcs import router
    from app.umcs import lifecycle

    required = (
        "archive_memory",
        "assemble_full_context",
        "restore_memory",
        "delete_memory",
        "store_context",
        "assemble_context",
        "store_embedding",
        "retrieve_similar_memories",
        "create_conflict",
        "resolve_conflict",
        "run_retention_sweep",
        "list_memory_versions",
    )
    assert all(callable(getattr(lifecycle, name, None)) for name in required)
    paths = {route.path for route in router.routes}
    assert "/umcs/memories" in paths
    assert "/umcs/memories/{memory_id}/rollback" in paths
    assert "/umcs/memories/{memory_id}/restore" in paths
    assert "/umcs/memories/{memory_id}/embeddings" in paths
    assert "/umcs/contexts" in paths
    assert "/umcs/context/assemble" in paths
    assert "/umcs/memories/search" in paths
    assert "/umcs/maintenance/retention-sweep" in paths


def test_umcs_embedding_contract_rejects_wrong_dimension_and_non_finite_values() -> None:
    with pytest.raises(ValueError):
        EmbeddingCreate(
            embedding_model="model",
            embedding_version="v1",
            dimensions=1536,
            source_version_number=1,
            embedding=[0.1] * 1535,
        )
    with pytest.raises(ValueError):
        EmbeddingCreate(
            embedding_model="model",
            embedding_version="v1",
            dimensions=1536,
            source_version_number=1,
            embedding=[float("nan")] + [0.1] * 1535,
        )


def _ref(
    owner: uuid.UUID, object_id: str, classification: Classification = Classification.SECRET
) -> VaultObjectRef:
    return VaultObjectRef(
        object_id=object_id,
        owner_user_id=str(owner),
        classification=classification,
        key_reference="kms://key-1",
    )


@pytest.mark.asyncio
async def test_register_vault_pointer_validates_classification_and_owner() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner, other = uuid.uuid4(), uuid.uuid4()
    async with factory() as session:
        row = await register_vault_pointer(
            session, owner_user_id=owner, object_ref=_ref(owner, "vault://p1")
        )
        assert row.classification == "SECRET" and row.deletion_status == "ACTIVE"
        with pytest.raises(ValueError):
            await register_vault_pointer(
                session,
                owner_user_id=owner,
                object_ref=_ref(owner, "vault://p2", Classification.PUBLIC),
            )
        with pytest.raises(UMCSOwnershipError):
            await register_vault_pointer(
                session, owner_user_id=owner, object_ref=_ref(other, "vault://p3")
            )
        with pytest.raises(UMCSConflictError):
            await register_vault_pointer(
                session, owner_user_id=owner, object_ref=_ref(owner, "vault://p1")
            )
    await engine.dispose()


@pytest.mark.asyncio
async def test_delete_vault_linked_memory_queues_vault_object_and_clears_link() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        pointer = await register_vault_pointer(
            session, owner_user_id=owner, object_ref=_ref(owner, "vault://v1")
        )
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Has a vault object"),
        )
        await set_memory_security_attributes(
            session,
            owner_user_id=owner,
            memory_id=memory.memory_id,
            security=MemorySecurityAttributes(sensitivity="SECRET", vault_record_id=pointer.id),
        )
        await delete_memory(session, owner_user_id=owner, memory_id=memory.memory_id)
        tomb = await session.get(type(memory), memory.memory_id)
        assert tomb is not None
        assert tomb.vault_record_id is None and tomb.sensitivity is None
        assert tomb.trust_status == "UNVERIFIED"
        assert tomb.source_trust == "UNVERIFIED"
        vault = await session.get(SensitiveVaultRecord, pointer.id)
        assert vault is not None and vault.deletion_status == "PENDING_DELETE"
    await engine.dispose()


@pytest.mark.asyncio
async def test_sweep_adapter_failure_for_one_object_does_not_block_others() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    now = datetime.now(UTC)

    class _Adapter:
        def __init__(self) -> None:
            self.deleted: list[str] = []

        async def delete(self, *, owner_user_id: str, object_id: str) -> None:
            if object_id == "vault://bad":
                raise RuntimeError("kms unreachable")
            self.deleted.append(object_id)

    async with factory() as session:
        bad = await register_vault_pointer(
            session,
            owner_user_id=owner,
            object_ref=_ref(owner, "vault://bad"),
            retention_until=now + timedelta(seconds=1),
        )
        _c_bad_id = bad.id
        good = await register_vault_pointer(
            session,
            owner_user_id=owner,
            object_ref=_ref(owner, "vault://good"),
            retention_until=now + timedelta(seconds=1),
        )
        _c_good_id = good.id
        adapter = _Adapter()
        result = await run_retention_sweep(
            session,
            owner_user_id=owner,
            now=now + timedelta(seconds=2),
            vault_adapter=adapter,
        )
        assert result["vault_records_pending_delete"] == 2
        assert result["vault_records_deleted"] == 1
        assert adapter.deleted == ["vault://good"]
        bad_row = await session.get(SensitiveVaultRecord, _c_bad_id)
        good_row = await session.get(SensitiveVaultRecord, _c_good_id)
        assert bad_row is not None and bad_row.deletion_status == "PENDING_DELETE"
        assert good_row is not None and good_row.deletion_status == "DELETED"
    await engine.dispose()


@pytest.mark.asyncio
async def test_conflicted_memory_is_readable() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Original"),
        )
        await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=memory.memory_id,
            payload=ConflictCreate(conflicting_content="Other"),
        )
        fetched = await get_memory(session, owner_user_id=owner, memory_id=memory.memory_id)
        assert fetched.status == "CONFLICTED"
    await engine.dispose()
