"""SECRET records never reach vector retrieval or LLM-bound context (local PostgreSQL).

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY database (the public schema is dropped).
Scope: UMCS lifecycle/retrieval/context-assembly code paths against a real migrated schema.
Not covered: real embedding provider, other LLM-bound paths outside UMCS context assembly.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core import config as config_module
from app.db.rls import attach_user_context
from app.umcs.context_assembly import ContextAssemblyInput, assemble_full_context
from app.umcs.embedding_engine import CIMSVector, EmbeddingError, generate_and_store_embedding
from app.umcs.lifecycle import assemble_context, retrieve_similar_memories
from app.umcs.repository import apply_aisl_memory_assessment, create_memory
from app.umcs.schemas import MemoryCreate
from tests.test_migrations import make_config
from tests.test_umcs_prompt5_postgres_pgvector import STUBS, USER_A

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

CONTROL = "ordinary control fact kiwi"
CLASSIFIED = "classified later as secret zebra"
KEYLIKE = "my api key is sk-1234567890abcdef12345"
MARKERS = ("zebra", "sk-1234567890abcdef12345")


class _RecordingCIMS:
    model = "pg-model"
    version = "v1"

    def __init__(self) -> None:
        self.seen: list[str] = []

    async def generate_embedding(self, **kwargs: Any) -> CIMSVector:
        self.seen.append(kwargs["text"])
        vec = [0.0] * 1536
        vec[0] = 1.0
        return CIMSVector(
            model=kwargs.get("target_model") or self.model,
            version=kwargs.get("target_version") or self.version,
            dimensions=1536,
            vector=vec,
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
    return async_sessionmaker(create_async_engine(URL), expire_on_commit=False)


def test_secret_records_never_reach_retrieval_or_llm_context(
    pg_factory: async_sessionmaker[AsyncSession],
) -> None:
    cims = _RecordingCIMS()

    async def body() -> None:
        session = pg_factory()
        assert attach_user_context(session, USER_A)
        async with session as s:
            ids: dict[str, uuid.UUID] = {}
            for name, content in (
                ("control", CONTROL),
                ("classified", CLASSIFIED),
                ("keylike", KEYLIKE),
            ):
                rec = await create_memory(
                    s,
                    owner_user_id=USER_A,
                    payload=MemoryCreate(memory_type="FACT", content=content),
                )
                ids[name] = rec.memory_id
            for name in ("control", "classified"):
                await generate_and_store_embedding(
                    s, owner_user_id=USER_A, memory_id=ids[name], cims=cims
                )
            # Key-like text is refused at embedding time (guard), before any provider call.
            with pytest.raises(EmbeddingError, match="excluded_from_embeddings"):
                await generate_and_store_embedding(
                    s, owner_user_id=USER_A, memory_id=ids["keylike"], cims=cims
                )
            # Classified SECRET after it already has a READY embedding: the query filter must
            # still exclude it, independent of the embedding-time guard.
            await apply_aisl_memory_assessment(
                s,
                owner_user_id=USER_A,
                memory_id=ids["classified"],
                assessed_version=1,
                trust_status="VERIFIED",
                sensitivity="SECRET",
                is_instruction_like=False,
            )

            query = [0.0] * 1536
            query[0] = 1.0
            hits = await retrieve_similar_memories(
                s, owner_user_id=USER_A, query_embedding=query, limit=10
            )
            hit_text = json.dumps(hits, default=str)
            assert CONTROL in hit_text  # positive control: retrieval works
            assert not any(m in hit_text for m in MARKERS)

            bundle = await assemble_context(
                s, owner_user_id=USER_A, conversation_ref="conv-secret-1", limit=50
            )
            bundle_text = json.dumps(bundle, default=str)
            assert CONTROL in bundle_text  # positive control
            assert not any(m in bundle_text for m in MARKERS)

            full = await assemble_full_context(
                s,
                owner_user_id=USER_A,
                input=ContextAssemblyInput(user_command="hello", conversation_ref="conv-secret-1"),
            )
            full_text = json.dumps(full.__dict__, default=str)
            assert not any(m in full_text for m in MARKERS)

    asyncio.run(body())
    # The embedding provider must never have been sent the key-like text.
    assert KEYLIKE not in cims.seen
