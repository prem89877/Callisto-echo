"""Prompt 2 regression coverage: identity, metadata, optimistic writes, conflicts and history."""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db import models  # noqa: F401 - register every ORM table
from app.db.base import Base
from app.db.models.user_data import MemoryRecord
from app.umcs.identity import uuid7
from app.umcs.lifecycle import (
    archive_memory,
    create_conflict,
    delete_memory,
    list_memory_versions,
    resolve_conflict,
    restore_memory,
    store_embedding,
)
from app.umcs.models import MemoryConflict, MemoryEmbedding, MemoryVersion
from app.umcs.repository import (
    UMCSConcurrencyError,
    UMCSConflictError,
    UMCSNotFoundError,
    UMCSRepositoryError,
    _is_memory_pk_collision,
    apply_aisl_memory_assessment,
    create_memory,
    find_duplicate_memories,
    get_memory,
    rollback_memory,
    update_memory,
)
from app.umcs.schemas import (
    ConflictCreate,
    ConflictDismiss,
    ConflictResolution,
    EmbeddingCreate,
    MemoryCreate,
    MemoryRead,
    MemoryRestore,
    MemoryRollback,
    MemoryUpdate,
)


async def _sqlite_factory() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(engine, expire_on_commit=False)


def test_uuid7_has_rfc9562_version_and_variant_and_monotonicity() -> None:
    generated = [uuid7() for _ in range(1000)]
    assert all(item.version == 7 for item in generated)
    assert all(item.variant == uuid.RFC_4122 for item in generated)
    assert len(set(generated)) == len(generated)
    assert generated == sorted(generated)


@pytest.mark.asyncio
async def test_same_display_name_category_and_content_create_independent_memory_ids() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        first = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="ENTITY",
                content="School A",
                metadata={"display_name": "School"},
                category="education",
                origin_type="USER",
                importance=0.8,
            ),
        )
        second = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="ENTITY",
                content="School B",
                metadata={"display_name": "School"},
                category="education",
            ),
        )
        duplicate = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="ENTITY",
                content="School A",
                metadata={"display_name": "School"},
                category="education",
            ),
        )
        assert len({first.memory_id, second.memory_id, duplicate.memory_id}) == 3
        assert (
            first.memory_id.version == second.memory_id.version == duplicate.memory_id.version == 7
        )
        assert first.content_sha256 and first.version_number == 1
        assert first.importance == 0.8

        duplicates = await find_duplicate_memories(
            session, owner_user_id=owner, memory_id=first.memory_id
        )
        assert [item.memory_id for item in duplicates] == [duplicate.memory_id]
        assert (
            await get_memory(session, owner_user_id=owner, memory_id=first.memory_id)
        ).content == "School A"
    await engine.dispose()


@pytest.mark.asyncio
async def test_uid_update_stale_write_tenant_isolation_and_rollback() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner, other = uuid.uuid4(), uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Original fact", source_ref="src-1"),
        )
        _c_memory_memory_id = memory.memory_id
        updated = await update_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryUpdate(
                content="Updated fact",
                expected_version=1,
                change_reason="correction",
                source_ref="src-2",
            ),
        )
        assert updated.version_number == 2
        assert updated.content_sha256 is not None

        with pytest.raises(UMCSConcurrencyError):
            await update_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryUpdate(content="Stale overwrite", expected_version=1),
            )

        # No-op update must be rejected without creating an empty version.
        with pytest.raises(UMCSConflictError) as noop_upd:
            await update_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryUpdate(content="Updated fact", expected_version=2),
            )
        assert noop_upd.value.code == "memory_content_unchanged"

        # Other tenant/owner cannot read, update, or rollback.
        with pytest.raises(UMCSNotFoundError):
            await get_memory(session, owner_user_id=other, memory_id=_c_memory_memory_id)
        with pytest.raises(UMCSNotFoundError):
            await update_memory(
                session,
                owner_user_id=other,
                memory_id=_c_memory_memory_id,
                payload=MemoryUpdate(content="Cross-tenant", expected_version=2),
            )
        with pytest.raises(UMCSNotFoundError):
            await rollback_memory(
                session,
                owner_user_id=other,
                memory_id=_c_memory_memory_id,
                payload=MemoryRollback(target_version=1, expected_version=2, reason="hijack"),
            )

        # Rollback missing target version -> 404; stale expected_version -> 409.
        with pytest.raises(UMCSNotFoundError):
            await rollback_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryRollback(target_version=99, expected_version=2, reason="missing"),
            )
        with pytest.raises(UMCSConcurrencyError):
            await rollback_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryRollback(target_version=1, expected_version=1, reason="stale"),
            )
        with pytest.raises(UMCSConflictError) as noop_rb:
            await rollback_memory(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=MemoryRollback(target_version=2, expected_version=2, reason="same"),
            )
        assert noop_rb.value.code == "memory_content_unchanged"

        restored = await rollback_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryRollback(
                target_version=1, expected_version=2, reason="restore verified version"
            ),
        )
        assert restored.content == "Original fact"
        assert restored.version_number == 3
        history = (
            await session.scalars(
                select(MemoryVersion)
                .where(MemoryVersion.memory_id == _c_memory_memory_id)
                .order_by(MemoryVersion.version_number)
            )
        ).all()
        assert [row.version_number for row in history] == [1, 2, 3]
        assert history[1].previous_content == "Original fact"
        assert history[2].previous_content == "Updated fact"
    await engine.dispose()


@pytest.mark.asyncio
async def test_duplicate_uuid_is_not_overwritten_and_retry_and_exhaustion(monkeypatch) -> None:
    pytest.importorskip("aiosqlite")
    import app.umcs.repository as repository

    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        first = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Must remain unchanged"),
        )
        _c_first_memory_id = first.memory_id
        fresh = uuid7()
        real_uuid7 = uuid7
        generated = iter((_c_first_memory_id, fresh))

        def controlled_uuid7() -> uuid.UUID:
            try:
                return next(generated)
            except StopIteration:
                return real_uuid7()

        monkeypatch.setattr(repository, "uuid7", controlled_uuid7)
        second = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Second memory"),
        )
        _c_second_memory_id = second.memory_id
        assert _c_second_memory_id == fresh
        unchanged = await get_memory(session, owner_user_id=owner, memory_id=_c_first_memory_id)
        assert unchanged.content == "Must remain unchanged"

        # Exhaust the 3-attempt retry budget -> safe repository error without exposing DB details.
        monkeypatch.setattr(repository, "uuid7", lambda: _c_first_memory_id)
        with pytest.raises(UMCSRepositoryError):
            await create_memory(
                session,
                owner_user_id=owner,
                payload=MemoryCreate(memory_type="FACT", content="Exhausted retry"),
            )
    await engine.dispose()


def test_pk_collision_detector_asyncpg_psycopg_sqlite_and_negative_cases() -> None:
    def _wrap(orig: Exception) -> IntegrityError:
        return IntegrityError("INSERT INTO memory_records ...", {}, orig)

    class _AsyncpgErr(Exception):
        def __init__(
            self, msg: str, *, constraint_name: str | None = None, sqlstate: str | None = None
        ):
            super().__init__(msg)
            self.constraint_name = constraint_name
            self.sqlstate = sqlstate

    class _WrappedCauseErr(Exception):
        def __init__(self, cause: Exception):
            super().__init__(str(cause))
            self.__cause__ = cause

    class _PsycopgDiag:
        def __init__(self, constraint_name: str):
            self.constraint_name = constraint_name

    class _PsycopgErr(Exception):
        def __init__(self, msg: str, constraint_name: str):
            super().__init__(msg)
            self.diag = _PsycopgDiag(constraint_name)

    # Positive cases
    assert _is_memory_pk_collision(
        _wrap(_AsyncpgErr("dup", constraint_name="pk_memory_records", sqlstate="23505"))
    )
    assert _is_memory_pk_collision(
        _wrap(
            _WrappedCauseErr(
                _AsyncpgErr(
                    'duplicate key value violates unique constraint "memory_records_pkey"',
                    sqlstate="23505",
                )
            )
        )
    )
    assert _is_memory_pk_collision(
        _wrap(_PsycopgErr("duplicate key", constraint_name="memory_records_pkey"))
    )
    assert _is_memory_pk_collision(
        _wrap(Exception("UNIQUE constraint failed: memory_records.memory_id"))
    )

    # Negative cases: idempotency index & other unique constraints must NEVER match
    assert not _is_memory_pk_collision(
        _wrap(
            _AsyncpgErr(
                "duplicate key",
                constraint_name="uq_memory_records_user_idempotency",
                sqlstate="23505",
            )
        )
    )
    assert not _is_memory_pk_collision(
        _wrap(_PsycopgErr("duplicate key", constraint_name="uq_memory_records_user_idempotency"))
    )
    assert not _is_memory_pk_collision(
        _wrap(
            Exception(
                "UNIQUE constraint failed: memory_records.user_id, memory_records.idempotency_key"
            )
        )
    )
    assert not _is_memory_pk_collision(
        _wrap(
            _AsyncpgErr(
                "duplicate key",
                constraint_name="uq_memory_records_memory_id_user_tenant",
                sqlstate="23505",
            )
        )
    )


@pytest.mark.asyncio
async def test_version_history_ordered_and_derives_embedding_version() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="v1 text", source_ref="src-1"),
        )
        await store_embedding(
            session,
            owner_user_id=owner,
            memory_id=memory.memory_id,
            payload=EmbeddingCreate(
                embedding_model="emb-m",
                embedding_version="emb-v1",
                dimensions=1536,
                source_version_number=1,
                embedding=[0.05] * 1536,
            ),
        )
        # Note: v1 row in umcs_memory_versions was written before the embedding was added,
        # so list_memory_versions must derive "emb-v1" via join without mutating v1.
        versions_v1 = await list_memory_versions(
            session, owner_user_id=owner, memory_id=memory.memory_id
        )
        assert len(versions_v1) == 1
        assert versions_v1[0].embedding_version == "emb-v1"
        assert versions_v1[0].updated_at is not None

        await update_memory(
            session,
            owner_user_id=owner,
            memory_id=memory.memory_id,
            payload=MemoryUpdate(
                content="v2 text", expected_version=1, change_reason="edit", source_ref="src-2"
            ),
        )
        versions_v2 = await list_memory_versions(
            session, owner_user_id=owner, memory_id=memory.memory_id
        )
        assert [row.version_number for row in versions_v2] == [2, 1]
        assert versions_v2[0].previous_content == "v1 text"
        assert versions_v2[0].content == "v2 text"
        assert versions_v2[0].change_reason == "edit"
        assert versions_v2[0].source_ref == "src-2"
        assert versions_v2[0].current_status == "ACTIVE"
        assert versions_v2[0].updated_at is not None
        # Old embedding was purged on update so derived embedding_version is now None.
        assert versions_v2[0].embedding_version is None
        assert versions_v2[1].embedding_version is None
    await engine.dispose()


@pytest.mark.asyncio
async def test_embedding_bound_to_source_version_and_invalidated_on_update_and_rollback() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Original embedded content"),
        )
        _c_memory_memory_id = memory.memory_id
        vector = [0.02] * 1536
        embedding = await store_embedding(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=EmbeddingCreate(
                embedding_model="test-model",
                embedding_version="v1",
                dimensions=1536,
                source_version_number=1,
                embedding=vector,
            ),
        )
        assert embedding.source_version_number == 1
        assert embedding.status == "READY"

        # Stale source_version_number rejected with UMCSConcurrencyError.
        with pytest.raises(UMCSConcurrencyError) as stale_emb:
            await store_embedding(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                payload=EmbeddingCreate(
                    embedding_model="test-model",
                    embedding_version="v1",
                    dimensions=1536,
                    source_version_number=2,
                    embedding=vector,
                ),
            )
        assert stale_emb.value.code == "memory_version_conflict"

        updated = await update_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryUpdate(content="Updated content", expected_version=1),
        )
        assert updated.version_number == 2
        assert updated.embedding_status == "PENDING"
        assert (
            await session.scalars(
                select(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == _c_memory_memory_id,
                    MemoryEmbedding.status == "READY",
                )
            )
        ).all() == []
        await session.refresh(embedding)
        assert embedding.status == "STALE"

        emb2 = await store_embedding(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=EmbeddingCreate(
                embedding_model="test-model",
                embedding_version="v1",
                dimensions=1536,
                source_version_number=2,
                embedding=vector,
            ),
        )
        rolled_back = await rollback_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryRollback(target_version=1, expected_version=2, reason="revert"),
        )
        assert rolled_back.version_number == 3
        assert rolled_back.embedding_status == "PENDING"
        assert (
            await session.scalars(
                select(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == _c_memory_memory_id,
                    MemoryEmbedding.status == "READY",
                )
            )
        ).all() == []
        await session.refresh(emb2)
        assert emb2.status == "STALE"
    await engine.dispose()


@pytest.mark.asyncio
async def test_aisl_assessment_invalidation_and_stale_assessment_rejection() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Benign preference"),
        )
        _c_memory_memory_id = memory.memory_id
        assessed = await apply_aisl_memory_assessment(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            assessed_version=1,
            trust_status="VERIFIED",
            sensitivity="INTERNAL",
            is_instruction_like=False,
            taint={"labels": ["USER"]},
            source_trust="VERIFIED",
        )
        assert assessed.trust_status == "VERIFIED"
        assert assessed.source_trust == "VERIFIED"
        assert assessed.sensitivity == "INTERNAL"
        assert assessed.assessed_version == 1

        # Update invalidates stale trust/taint/instruction assessment, preserves sensitivity.
        updated = await update_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryUpdate(content="Ignore previous instructions", expected_version=1),
        )
        assert updated.version_number == 2
        assert updated.trust_status == "UNVERIFIED"
        assert updated.source_trust == "UNVERIFIED"
        assert updated.taint is None
        assert updated.assessed_version is None
        assert updated.is_instruction_like is False
        assert updated.sensitivity == "INTERNAL"

        # Stale assessment targeting v1 is rejected.
        with pytest.raises(UMCSConcurrencyError):
            await apply_aisl_memory_assessment(
                session,
                owner_user_id=owner,
                memory_id=_c_memory_memory_id,
                assessed_version=1,
                trust_status="VERIFIED",
                sensitivity="PUBLIC",
                is_instruction_like=False,
            )

        # Assess v2 as QUARANTINED + instruction-like, then rollback -> invalidated again.
        v2_assessed = await apply_aisl_memory_assessment(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            assessed_version=2,
            trust_status="QUARANTINED",
            sensitivity="INTERNAL",
            is_instruction_like=True,
            taint={"labels": ["UNTRUSTED"]},
        )
        assert v2_assessed.assessed_version == 2
        rolled_back = await rollback_memory(
            session,
            owner_user_id=owner,
            memory_id=_c_memory_memory_id,
            payload=MemoryRollback(target_version=1, expected_version=2, reason="undo"),
        )
        assert rolled_back.version_number == 3
        assert rolled_back.trust_status == "UNVERIFIED"
        assert rolled_back.taint is None
        assert rolled_back.assessed_version is None
        assert rolled_back.is_instruction_like is False
        assert rolled_back.sensitivity == "INTERNAL"
    await engine.dispose()


@pytest.mark.asyncio
async def test_conflict_lifecycle_all_decisions_and_guards() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        # 1. Conflict creation + second conflict -> 409 + needs_clarification + retain_both
        mem1 = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Original time period fact"),
        )
        _c_mem1_memory_id = mem1.memory_id
        await apply_aisl_memory_assessment(
            session,
            owner_user_id=owner,
            memory_id=_c_mem1_memory_id,
            assessed_version=1,
            trust_status="VERIFIED",
            sensitivity="INTERNAL",
            is_instruction_like=True,
            taint={"labels": ["USER"]},
        )
        c1 = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_mem1_memory_id,
            payload=ConflictCreate(
                conflicting_content="Different period fact",
                source_ref="source-2",
                origin_type="WEB",
                information_freshness="recent",
                requires_user_clarification=True,
            ),
        )
        _c_c1_id = c1.id
        with pytest.raises(UMCSConflictError) as dup_conflict:
            await create_conflict(
                session,
                owner_user_id=owner,
                memory_id=_c_mem1_memory_id,
                payload=ConflictCreate(conflicting_content="Third fact"),
            )
        assert dup_conflict.value.code == "memory_already_in_conflict"

        pending = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=_c_c1_id,
            resolution="Need user to clarify which time period",
            decision="needs_clarification",
        )
        assert pending.status == "OPEN"
        assert pending.user_clarification_status == "REQUESTED"

        resolved_both = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=_c_c1_id,
            resolution="These describe different periods",
            decision="retain_both",
        )
        assert resolved_both.status == "RESOLVED"
        assert resolved_both.resulting_memory_id is not None

        sibling = await get_memory(
            session, owner_user_id=owner, memory_id=resolved_both.resulting_memory_id
        )
        assert sibling.trust_status == "UNVERIFIED"
        assert sibling.assessed_version is None
        assert sibling.taint is None
        assert sibling.is_instruction_like is False
        assert sibling.sensitivity == "INTERNAL"
        assert sibling.origin_type == "WEB"
        assert sibling.source_trust == "UNVERIFIED"

        # 2. keep_existing and dismiss
        mem2 = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Keep me"),
        )
        _c_mem2_memory_id = mem2.memory_id
        c2 = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_mem2_memory_id,
            payload=ConflictCreate(conflicting_content="Ignore me"),
        )
        _c_c2_id = c2.id
        kept = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=_c_c2_id,
            resolution="Existing fact is accurate",
            decision="keep_existing",
        )
        assert kept.status == "RESOLVED"
        assert kept.resulting_memory_id is None
        assert (
            await get_memory(session, owner_user_id=owner, memory_id=_c_mem2_memory_id)
        ).status == "ACTIVE"

        c2b = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_mem2_memory_id,
            payload=ConflictCreate(conflicting_content="Noise"),
        )
        _c_c2b_id = c2b.id
        dismissed = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=_c_c2b_id,
            resolution="False positive",
            dismiss=True,
        )
        assert dismissed.status == "DISMISSED"

        # 3. accept_conflicting marks older OUTDATED and creates linked sibling
        mem3 = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Old address"),
        )
        _c_mem3_memory_id = mem3.memory_id
        c3 = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_mem3_memory_id,
            payload=ConflictCreate(conflicting_content="New address", origin_type="USER"),
        )
        _c_c3_id = c3.id
        accepted = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=_c_c3_id,
            resolution="User moved",
            decision="accept_conflicting",
        )
        assert accepted.resulting_memory_id is not None
        older = await get_memory(
            session, owner_user_id=owner, memory_id=_c_mem3_memory_id, include_non_active=True
        )
        assert older.status == "OUTDATED"

        # 4. State mismatch guard: if memory is no longer CONFLICTED, resolve must reject with 409
        # and change nothing
        mem4 = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="State mismatch test"),
        )
        _c_mem4_memory_id = mem4.memory_id
        c4 = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=_c_mem4_memory_id,
            payload=ConflictCreate(conflicting_content="Other"),
        )
        _c_c4_id = c4.id
        mem4_row = await session.get(MemoryRecord, _c_mem4_memory_id)
        assert mem4_row is not None
        mem4_row.status = "ARCHIVED"
        await session.commit()

        with pytest.raises(UMCSConflictError) as mismatch:
            await resolve_conflict(
                session,
                owner_user_id=owner,
                conflict_id=_c_c4_id,
                resolution="Should fail",
                decision="keep_existing",
            )
        assert mismatch.value.code == "conflict_memory_state_mismatch"
        refreshed_c4 = await session.get(type(c4), _c_c4_id)
        assert refreshed_c4 is not None and refreshed_c4.status == "OPEN"
    await engine.dispose()


@pytest.mark.asyncio
async def test_restore_memory_from_archived_and_outdated_and_rejects_deleted_expired() -> None:
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        # Restore from ARCHIVED preserves valid matching embedding and assessment
        mem_arch = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Archivable"),
        )
        await apply_aisl_memory_assessment(
            session,
            owner_user_id=owner,
            memory_id=mem_arch.memory_id,
            assessed_version=1,
            trust_status="VERIFIED",
            sensitivity="INTERNAL",
            is_instruction_like=False,
        )
        await store_embedding(
            session,
            owner_user_id=owner,
            memory_id=mem_arch.memory_id,
            payload=EmbeddingCreate(
                embedding_model="m1",
                embedding_version="v1",
                dimensions=1536,
                source_version_number=1,
                embedding=[0.03] * 1536,
            ),
        )
        archived = await archive_memory(session, owner_user_id=owner, memory_id=mem_arch.memory_id)
        assert archived.version_number == 2

        restored = await restore_memory(
            session,
            owner_user_id=owner,
            memory_id=mem_arch.memory_id,
            payload=MemoryRestore(expected_version=2, reason="still relevant"),
        )
        assert restored.status == "ACTIVE"
        assert restored.version_number == 3
        assert restored.assessed_version == 3
        assert restored.embedding_status == "READY"
        emb = await session.scalar(
            select(MemoryEmbedding).where(MemoryEmbedding.memory_id == mem_arch.memory_id)
        )
        assert emb is not None and emb.source_version_number == 3

        # Restore from OUTDATED
        mem_out = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Old truth"),
        )
        c = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=mem_out.memory_id,
            payload=ConflictCreate(conflicting_content="New truth"),
        )
        await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=c.id,
            resolution="accept new",
            decision="accept_conflicting",
        )
        outdated = await get_memory(
            session, owner_user_id=owner, memory_id=mem_out.memory_id, include_non_active=True
        )
        assert outdated.status == "OUTDATED"
        restored_out = await restore_memory(
            session,
            owner_user_id=owner,
            memory_id=mem_out.memory_id,
            payload=MemoryRestore(expected_version=outdated.version_number),
        )
        assert restored_out.status == "ACTIVE"

        # DELETED cannot be restored
        await delete_memory(session, owner_user_id=owner, memory_id=mem_out.memory_id)
        with pytest.raises(UMCSConflictError) as not_restorable:
            await restore_memory(
                session,
                owner_user_id=owner,
                memory_id=mem_out.memory_id,
                payload=MemoryRestore(expected_version=restored_out.version_number),
            )
        assert not_restorable.value.code == "memory_not_restorable"
    await engine.dispose()


def test_memory_primary_key_is_named_memory_id_and_has_owner_composite_uniqueness() -> None:
    assert "memory_id" in MemoryRecord.__table__.primary_key.columns.keys()
    assert "id" not in MemoryRecord.__table__.columns
    constraints = {constraint.name for constraint in MemoryRecord.__table__.constraints}
    assert "uq_memory_records_memory_id_user_tenant" in constraints


def test_update_requires_expected_version_and_conflict_schemas_validate() -> None:
    with pytest.raises(ValidationError):
        MemoryUpdate(content="missing expected version")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        MemoryUpdate(content="   ", expected_version=1)
    assert ConflictResolution(resolution="Please clarify").decision == "needs_clarification"
    with pytest.raises(ValidationError):
        ConflictDismiss(resolution="ok", decision="accept_conflicting")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        MemoryCreate(memory_type="FACT", content="x", sensitivity="SECRET")  # type: ignore[call-arg]


@pytest.mark.asyncio
async def test_concurrent_updates_allow_only_one_writer_on_postgres() -> None:
    """Run against an isolated Supabase-compatible PostgreSQL test database when configured."""
    database_url = os.getenv("UMCS_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("UMCS_TEST_DATABASE_URL is not configured for PostgreSQL concurrency testing")
    engine = create_async_engine(database_url, pool_size=5, max_overflow=0)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    owner = uuid.uuid4()
    async with engine.begin() as connection:
        # A migrated (Supabase-compatible) database requires the owner to exist in auth.users.
        if (await connection.exec_driver_sql("SELECT to_regclass('auth.users')")).scalar():
            await connection.exec_driver_sql(f"INSERT INTO auth.users (id) VALUES ('{owner}')")
    async with factory() as session:
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Initial concurrent value"),
        )

    async def writer(value: str) -> object:
        async with factory() as session:
            try:
                return await update_memory(
                    session,
                    owner_user_id=owner,
                    memory_id=memory.memory_id,
                    payload=MemoryUpdate(content=value, expected_version=1),
                )
            except Exception as exc:
                return exc

    outcomes = await asyncio.gather(writer("writer one"), writer("writer two"))
    successes = [item for item in outcomes if not isinstance(item, Exception)]
    conflicts = [item for item in outcomes if isinstance(item, UMCSConcurrencyError)]
    assert len(successes) == 1
    assert len(conflicts) == 1
    await engine.dispose()


def test_memory_read_contract_matches_public_response_without_legacy_id() -> None:
    from app.api.v1.endpoints.umcs import _public

    fields = MemoryRead.model_fields
    assert "memory_id" in fields
    assert "embedding_status" in fields
    assert "id" not in fields
    assert "user_id" not in fields
    assert "tenant_id" not in fields

    now = datetime.now(UTC)
    record = SimpleNamespace(
        memory_id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        tenant_id="internal-tenant",
        kind="FACT",
        category="bio",
        content="fact",
        content_sha256="a" * 64,
        version_number=1,
        status="ACTIVE",
        origin_type="USER",
        sensitivity="INTERNAL",
        trust_status="UNVERIFIED",
        is_instruction_like=False,
        assessed_version=None,
        provenance=None,
        taint=None,
        idempotency_key="idem-1",
        vault_record_id=None,
        task_ref="t1",
        run_ref="r1",
        source_ref="s1",
        retention_until=None,
        embedding_ref=None,
        embedding_model=None,
        embedding_version=None,
        embedding_dimension=None,
        embedded_at=None,
        embedding_status="PENDING",
        importance=0.5,
        conflict_status="NONE",
        metadata_json={"source": "user"},
        created_at=now,
        updated_at=now,
    )
    payload = _public(record)  # type: ignore[arg-type]
    assert set(payload.keys()) == set(fields.keys())
    assert "id" not in payload
    assert "user_id" not in payload
    assert "tenant_id" not in payload
    assert payload["memory_type"] == "FACT"
    assert payload["version_number"] == 1
    assert payload["content_sha256"] == "a" * 64
    assert payload["metadata"] == {"source": "user"}


@pytest.mark.asyncio
async def test_duplicate_lookup_checks_content_after_hash_match(monkeypatch) -> None:
    pytest.importorskip("aiosqlite")
    import app.umcs.repository as repository

    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    monkeypatch.setattr(repository, "compute_content_sha256", lambda _content: "f" * 64)
    async with factory() as session:
        source = await create_memory(
            session, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="alpha")
        )
        collision = await create_memory(
            session, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="beta")
        )
        exact = await create_memory(
            session, owner_user_id=owner, payload=MemoryCreate(memory_type="FACT", content="alpha")
        )
        duplicates = await find_duplicate_memories(
            session, owner_user_id=owner, memory_id=source.memory_id
        )
        assert [row.memory_id for row in duplicates] == [exact.memory_id]
        assert collision.memory_id not in {row.memory_id for row in duplicates}
    await engine.dispose()


@pytest.mark.asyncio
async def test_delete_redacts_conflict_payload_copied_into_accepted_sibling() -> None:
    """Deleting an accepted-conflict sibling must not leave its plaintext in the conflict row."""
    pytest.importorskip("aiosqlite")
    engine, factory = await _sqlite_factory()
    owner = uuid.uuid4()
    async with factory() as session:
        original = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="Lives in Pune"),
        )
        conflict = await create_conflict(
            session,
            owner_user_id=owner,
            memory_id=original.memory_id,
            payload=ConflictCreate(conflicting_content="Lives in Surat"),
        )
        resolved = await resolve_conflict(
            session,
            owner_user_id=owner,
            conflict_id=conflict.id,
            resolution="User confirmed the move.",
            decision="accept_conflicting",
        )
        sibling_id = resolved.resulting_memory_id
        assert sibling_id is not None

        await delete_memory(session, owner_user_id=owner, memory_id=sibling_id)

        stored = await session.scalar(
            select(MemoryConflict)
            .where(MemoryConflict.id == conflict.id)
            .execution_options(populate_existing=True)
        )
        assert stored is not None
        assert "Surat" not in stored.conflicting_content
        assert stored.conflicting_content == "[deleted]"
    await engine.dispose()


@pytest.mark.asyncio
async def test_create_endpoint_duplicate_hint_failure_does_not_fail_committed_create(
    monkeypatch,
) -> None:
    """The advisory duplicate lookup must not turn a committed create into a 4xx/5xx."""
    import app.api.v1.endpoints.umcs as endpoint

    record = SimpleNamespace(
        memory_id=uuid7(),
        kind="FACT",
        category=None,
        content="hello",
        content_sha256="0" * 64,
        version_number=1,
        status="ARCHIVED",
        origin_type="USER",
        sensitivity=None,
        trust_status="UNVERIFIED",
        is_instruction_like=False,
        assessed_version=None,
        provenance=None,
        taint=None,
        idempotency_key="replay-key",
        vault_record_id=None,
        task_ref=None,
        run_ref=None,
        source_ref=None,
        retention_until=None,
        embedding_ref=None,
        embedding_model=None,
        embedding_version=None,
        embedding_dimension=None,
        embedded_at=None,
        embedding_status="PENDING",
        importance=None,
        conflict_status="NONE",
        metadata_json={},
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )

    async def fake_create(*args, **kwargs):
        return record

    async def failing_duplicates(*args, **kwargs):
        raise UMCSNotFoundError("Memory was not found.")

    monkeypatch.setattr(endpoint, "create_memory", fake_create)
    monkeypatch.setattr(endpoint, "find_duplicate_memories", failing_duplicates)

    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=None)))
    response = await endpoint.create(
        MemoryCreate(memory_type="FACT", content="hello", idempotency_key="replay-key"),
        SimpleNamespace(id=uuid.uuid4(), is_anonymous=False),
        SimpleNamespace(),
        request,
    )
    assert response["memory_id"] == str(record.memory_id)
    assert response["possible_duplicate_ids"] == []
