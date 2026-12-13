"""Real PostgreSQL + pgvector integration tests for UMCS Prompt 5.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database with pgvector
installed (e.g. ``pgvector/pgvector:pg18``). Runs real migrations to head (plus head -> 0021
downgrade/re-upgrade), enforces RLS under the ``authenticated`` role, and validates deterministic
nearest-neighbour ordering, filters, HNSW indexing, and migration activation/rollback.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core import config as config_module
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.umcs.embedding_engine import (
    CIMSVector,
    activate_embedding_migration,
    generate_and_store_embedding,
    process_embedding_migration_batch,
    rollback_embedding_migration,
    start_embedding_migration,
)
from app.umcs.lifecycle import (
    archive_memory,
    delete_memory,
    retrieve_similar_memories,
)
from app.umcs.repository import (
    UMCSConflictError,
    apply_aisl_memory_assessment,
    create_memory,
    update_memory,
)
from app.umcs.schemas import MemoryCreate, MemoryUpdate
from tests.test_migrations import make_config

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(
    not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL with pgvector)"
)

USER_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
USER_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")

STUBS = [
    "DROP SCHEMA IF EXISTS public CASCADE",
    "CREATE SCHEMA public",
    "DROP SCHEMA IF EXISTS auth CASCADE",
    "CREATE SCHEMA auth",
    "CREATE TABLE auth.users (id uuid PRIMARY KEY)",
    "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS "
    "$$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$",
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') "
    "THEN CREATE ROLE authenticated NOLOGIN; END IF; END $$",
    "GRANT USAGE ON SCHEMA public, auth TO authenticated",
    "GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated",
    f"INSERT INTO auth.users VALUES ('{USER_A}'), ('{USER_B}')",
]


def _basis_vector(
    primary_idx: int, primary_val: float, secondary_idx: int = 10, secondary_val: float = 0.0
) -> list[float]:
    vec = [0.0] * 1536
    vec[primary_idx] = primary_val
    vec[secondary_idx] = secondary_val
    return vec


class _DeterministicCIMS:
    def __init__(self, model: str, version: str, mapping: dict[str, list[float]]) -> None:
        self.model = model
        self.version = version
        self.mapping = mapping

    async def generate_embedding(self, **kwargs: Any) -> CIMSVector:
        vec = self.mapping[kwargs["text"]]
        return CIMSVector(
            model=kwargs.get("target_model") or self.model,
            version=kwargs.get("target_version") or self.version,
            dimensions=1536,
            vector=list(vec),
        )


@pytest.fixture
def pg_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> async_sessionmaker[AsyncSession]:
    assert URL is not None
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", URL)

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as connection:
            for statement in STUBS:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    command.downgrade(make_config(), "0021")
    command.upgrade(make_config(), "head")

    engine = create_async_engine(URL)
    return async_sessionmaker(engine, expire_on_commit=False)


def _as_user(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


def test_pgvector_hnsw_index_exists(pg_factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with _as_user(pg_factory, USER_A) as s:
            row = (
                await s.execute(
                    text(
                        "SELECT indexname, indexdef FROM pg_indexes "
                        "WHERE tablename = 'umcs_memory_embeddings' "
                        "AND indexname = 'ix_umcs_embeddings_vector_hnsw'"
                    )
                )
            ).first()
            assert row is not None
            assert "hnsw" in row[1].lower()
            assert "vector_cosine_ops" in row[1].lower()

    asyncio.run(body())


def test_pgvector_nearest_neighbour_rls_and_filters(
    pg_factory: async_sessionmaker[AsyncSession],
) -> None:
    now = datetime.now(UTC)
    vectors = {
        "nearest": _basis_vector(0, 1.0, 1, 0.05),
        "second": _basis_vector(0, 0.7, 1, 0.7),
        "far": _basis_vector(2, 1.0),
        "updated v1": _basis_vector(0, 1.0),
        "confidential": _basis_vector(0, 1.0),
        "expired": _basis_vector(0, 1.0),
        "archived": _basis_vector(0, 1.0),
        "other user": _basis_vector(0, 1.0),
    }
    cims_v1 = _DeterministicCIMS("pg-model", "v1", vectors)

    async def body() -> None:
        async with _as_user(pg_factory, USER_A) as s:
            m_near = await create_memory(
                s, owner_user_id=USER_A, payload=MemoryCreate(memory_type="FACT", content="nearest")
            )
            m_second = await create_memory(
                s, owner_user_id=USER_A, payload=MemoryCreate(memory_type="FACT", content="second")
            )
            m_far = await create_memory(
                s, owner_user_id=USER_A, payload=MemoryCreate(memory_type="FACT", content="far")
            )
            m_stale = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="updated v1"),
            )
            m_conf = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="confidential"),
            )
            m_exp = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(
                    memory_type="FACT",
                    content="expired",
                    retention_class="TEMPORARY",
                ),
            )
            m_exp.retention_until = now + timedelta(
                seconds=3
            )  # Prompt 6: pin deterministic deadline
            await attach_umcs_write_context(s)
            await s.commit()
            m_arch = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="archived"),
            )

            records = (m_near, m_second, m_far, m_stale, m_conf, m_exp, m_arch)
            # The engine rolls back before calling CIMS, which expires loaded ORM rows.
            for memory_id in [rec.memory_id for rec in records]:
                await generate_and_store_embedding(
                    s, owner_user_id=USER_A, memory_id=memory_id, cims=cims_v1
                )
            for rec in records:
                await s.refresh(rec)

            await update_memory(
                s,
                owner_user_id=USER_A,
                memory_id=m_stale.memory_id,
                payload=MemoryUpdate(content="updated v2 without embedding", expected_version=1),
            )
            await apply_aisl_memory_assessment(
                s,
                owner_user_id=USER_A,
                memory_id=m_conf.memory_id,
                assessed_version=1,
                trust_status="VERIFIED",
                sensitivity="CONFIDENTIAL",
                is_instruction_like=False,
            )
            await archive_memory(s, owner_user_id=USER_A, memory_id=m_arch.memory_id)
            await asyncio.sleep(3.5)

        async with _as_user(pg_factory, USER_B) as sb:
            m_b = await create_memory(
                sb,
                owner_user_id=USER_B,
                payload=MemoryCreate(memory_type="FACT", content="other user"),
            )
            await generate_and_store_embedding(
                sb, owner_user_id=USER_B, memory_id=m_b.memory_id, cims=cims_v1
            )

        async with _as_user(pg_factory, USER_A) as s:
            query_vec = _basis_vector(0, 1.0)
            hits = await retrieve_similar_memories(
                s, owner_user_id=USER_A, query_embedding=query_vec, limit=10
            )
            assert [h["content"] for h in hits] == ["nearest", "second", "far"]
            assert hits[0]["similarity"] > hits[1]["similarity"] > hits[2]["similarity"]

            with pytest.raises(UMCSConflictError, match="active embedding space"):
                await retrieve_similar_memories(
                    s, owner_user_id=USER_A, query_embedding=query_vec, model="other", version="v1"
                )

            v2_vectors = {
                "nearest": _basis_vector(2, 1.0),
                "second": _basis_vector(0, 0.7, 1, 0.7),
                "far": _basis_vector(0, 1.0),
                "updated v2 without embedding": _basis_vector(3, 1.0),
            }
            cims_v2 = _DeterministicCIMS("pg-model", "v2", v2_vectors)
            job = await start_embedding_migration(
                s, owner_user_id=USER_A, model="pg-model", version="v2"
            )
            batch = await process_embedding_migration_batch(
                s, owner_user_id=USER_A, migration_id=job.id, cims=cims_v2, batch_size=20
            )
            assert batch["status"] == "COMPLETED"
            await activate_embedding_migration(s, owner_user_id=USER_A, migration_id=job.id)

            hits_v2 = await retrieve_similar_memories(
                s, owner_user_id=USER_A, query_embedding=query_vec, limit=10
            )
            assert hits_v2[0]["content"] == "far"

            await rollback_embedding_migration(s, owner_user_id=USER_A, migration_id=job.id)
            hits_restored = await retrieve_similar_memories(
                s, owner_user_id=USER_A, query_embedding=query_vec, limit=10
            )
            assert [h["content"] for h in hits_restored] == ["nearest", "second", "far"]

            await delete_memory(s, owner_user_id=USER_A, memory_id=m_near.memory_id)
            hits_after_del = await retrieve_similar_memories(
                s, owner_user_id=USER_A, query_embedding=query_vec, limit=10
            )
            assert [h["content"] for h in hits_after_del] == ["second", "far"]

    asyncio.run(body())
