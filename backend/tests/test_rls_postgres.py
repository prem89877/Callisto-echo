"""Real PostgreSQL Row Level Security tests.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database
(e.g. ``postgresql+asyncpg://postgres:pw@localhost:5432/rls_test``). The database is given
minimal Supabase stand-ins (``auth.users``, ``auth.uid()``, ``authenticated`` role) and the
real migrations are applied. The connecting role must be allowed to ``SET ROLE authenticated``.
"""

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core import config as config_module
from app.db.models.user_data import BrowserProfile, PaymentRecord
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.security.ownership import owned_select
from app.umcs.embedding_engine import (
    CIMSVector,
    activate_embedding_migration,
    process_embedding_migration_batch,
    start_embedding_migration,
)
from app.umcs.extraction import ExtractionStatus, UMCSExtractionPipeline
from app.umcs.idempotency import UMCSDuplicatePaymentGuard
from app.umcs.lifecycle import (
    archive_memory,
    assemble_context,
    create_conflict,
    delete_memory,
    resolve_conflict,
    restore_memory,
    run_retention_sweep,
    store_context,
    store_embedding,
)
from app.umcs.repository import (
    apply_aisl_memory_assessment,
    create_memory,
    get_memory,
    rollback_memory,
    update_memory,
)
from app.umcs.schemas import (
    ConflictCreate,
    ContextCreate,
    EmbeddingCreate,
    MemoryCreate,
    MemoryRestore,
    MemoryRollback,
    MemoryUpdate,
)
from tests.test_migrations import make_config
from tests.test_umcs_prompt3_extraction import (
    FakeConflictDetector,
    FakeEmbedder,
    FakeExtractor,
    candidate,
)

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

USER_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
USER_B = uuid.UUID("22222222-2222-4222-8222-222222222222")

STUBS = [
    "DROP SCHEMA IF EXISTS public CASCADE",
    "CREATE SCHEMA public",
    "DROP SCHEMA IF EXISTS auth CASCADE",
    "CREATE SCHEMA auth",
    "CREATE TABLE auth.users (id uuid PRIMARY KEY)",
    "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS "
    "$$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$",
    # Supabase roles: migrations revoke from ``anon`` and grant to ``service_role``, so a
    # plain PostgreSQL needs all three to exist before ``alembic upgrade head``.
    "DO $$ DECLARE r text; BEGIN FOREACH r IN ARRAY "
    "ARRAY['anon', 'authenticated', 'service_role'] LOOP "
    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) "
    "THEN EXECUTE format('CREATE ROLE %I NOLOGIN', r); END IF; END LOOP; END $$",
    "GRANT USAGE ON SCHEMA public, auth TO anon, authenticated, service_role",
    "GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated, service_role",
    f"INSERT INTO auth.users VALUES ('{USER_A}'), ('{USER_B}')",
]


@pytest.fixture
def factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> async_sessionmaker[AsyncSession]:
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
    engine = create_async_engine(URL)
    return async_sessionmaker(engine, expire_on_commit=False)


def as_user(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


PROFILE = {
    "device_id": "device-0001",
    "label": "L",
    "site_domain": "example.com",
    "status": "active",
}


def test_user_sees_only_own_rows_even_without_application_filter(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            s.add(BrowserProfile(user_id=USER_A, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_B) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            rows = (await s.execute(text("SELECT user_id FROM browser_profiles"))).all()
            assert [r[0] for r in rows] == [USER_A]

    asyncio.run(body())


def test_user_cannot_insert_row_for_another_user(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            with pytest.raises(DBAPIError):
                await s.commit()

    asyncio.run(body())


def test_user_cannot_update_or_delete_other_users_row(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_B) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            updated = await s.execute(text("UPDATE browser_profiles SET label='x'"))
            deleted = await s.execute(text("DELETE FROM browser_profiles"))
            assert updated.rowcount == 0 and deleted.rowcount == 0
            await s.commit()
        async with as_user(factory, USER_B) as s:
            rows = (await s.execute(owned_select(BrowserProfile, USER_B))).scalars().all()
            assert len(rows) == 1 and rows[0].label == "L"

    asyncio.run(body())


def test_audit_log_is_append_only(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            await s.execute(
                text(
                    "INSERT INTO audit_logs (id, user_id, action, resource_type, outcome, details) "
                    "VALUES (gen_random_uuid(), :u, 'a', 'r', 'success', '{}')"
                ),
                {"u": USER_A},
            )
            await s.commit()
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("DELETE FROM audit_logs"))
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("UPDATE audit_logs SET action='x'"))

    asyncio.run(body())


def test_payment_history_cannot_be_deleted_by_user(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            await s.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
            s.add(PaymentRecord(user_id=USER_A, amount_minor=100, currency="USD", status="paid"))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("DELETE FROM payment_records"))

    asyncio.run(body())


def test_financial_records_reject_direct_api_role_writes(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        for statement in (
            "INSERT INTO payment_records (id, user_id, amount_minor, currency, status) "
            "VALUES (gen_random_uuid(), :u, 1, 'USD', 'paid')",
            "INSERT INTO booking_orders (id, user_id, kind, status, total_minor) "
            "VALUES (gen_random_uuid(), :u, 'k', 'confirmed', 1)",
        ):
            async with as_user(factory, USER_A) as s:
                with pytest.raises(DBAPIError, match="trusted backend"):
                    await s.execute(text(statement), {"u": USER_A})

    asyncio.run(body())


def test_role_and_claims_reapplied_after_commit(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            await s.execute(text("SELECT 1"))
            await s.commit()
            role = (await s.execute(text("SELECT current_user"))).scalar_one()
            sub = (await s.execute(text("SELECT auth.uid()"))).scalar_one()
            assert role == "authenticated" and sub == USER_A

    asyncio.run(body())


def test_umcs_uuidv7_postgres_version_variant_and_ordering(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            first = (await s.execute(text("SELECT public.umcs_uuidv7()"))).scalar_one()
            await s.execute(text("SELECT pg_sleep(0.002)"))
            second = (await s.execute(text("SELECT public.umcs_uuidv7()"))).scalar_one()
            assert first.version == 7
            assert first.variant == uuid.RFC_4122
            assert second.version == 7
            assert second.variant == uuid.RFC_4122
            assert first.int < second.int

    asyncio.run(body())


def test_umcs_write_marker_enforced_for_authenticated_writes(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        # 1. Direct INSERT/UPDATE/DELETE without app.umcs_internal_write must fail.
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(
                    text(
                        "INSERT INTO memory_records (user_id, tenant_id, kind, content) "
                        "VALUES (:u, :t, 'FACT', 'direct insert')"
                    ),
                    {"u": USER_A, "t": str(USER_A)},
                )
            await s.rollback()

        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(
                    text(
                        "INSERT INTO umcs_conversation_context "
                        "(user_id, tenant_id, conversation_ref, context_type, content, expires_at) "
                        "VALUES (:u, :t, 'c1', 'message', 'direct', now() + interval '1 hour')"
                    ),
                    {"u": USER_A, "t": str(USER_A)},
                )
            await s.rollback()

        # 2. Backend write with marker & correct owner succeeds.
        async with as_user(factory, USER_A) as s:
            mem = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="backend owned"),
            )
            fetched = await get_memory(s, owner_user_id=USER_A, memory_id=mem.memory_id)
            assert fetched.content == "backend owned"

        # 3. Direct authenticated UPDATE/DELETE without marker is denied even on own row.
        async with as_user(factory, USER_A) as s:
            updated = await s.execute(
                text("UPDATE memory_records SET content='tampered' WHERE memory_id=:id"),
                {"id": mem.memory_id},
            )
            deleted = await s.execute(
                text("DELETE FROM memory_records WHERE memory_id=:id"),
                {"id": mem.memory_id},
            )
            assert updated.rowcount == 0 and deleted.rowcount == 0
            await s.rollback()

        # 4. Cross-user write is denied even WITH the write marker.
        async with as_user(factory, USER_B) as s:
            await attach_umcs_write_context(s)
            with pytest.raises(DBAPIError):
                await s.execute(
                    text(
                        "INSERT INTO memory_records (user_id, tenant_id, kind, content) "
                        "VALUES (:u, :t, 'FACT', 'cross-user')"
                    ),
                    {"u": USER_A, "t": str(USER_A)},
                )
            await s.rollback()

        async with as_user(factory, USER_B) as s:
            await attach_umcs_write_context(s)
            updated_b = await s.execute(
                text("UPDATE memory_records SET content='hijacked' WHERE memory_id=:id"),
                {"id": mem.memory_id},
            )
            deleted_b = await s.execute(
                text("DELETE FROM memory_records WHERE memory_id=:id"),
                {"id": mem.memory_id},
            )
            assert updated_b.rowcount == 0 and deleted_b.rowcount == 0
            await s.rollback()

    asyncio.run(body())


def test_umcs_every_write_path_sets_rls_markers(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        now = datetime.now(UTC)
        async with as_user(factory, USER_A) as s:
            mem = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(
                    memory_type="FACT",
                    content="rls path v1",
                    # TEMPORARY memory always gets the 30-day policy deadline (Prompt 6).
                    retention_class="TEMPORARY",
                ),
            )
            await apply_aisl_memory_assessment(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                assessed_version=1,
                trust_status="VERIFIED",
                sensitivity="INTERNAL",
                is_instruction_like=False,
            )
            await store_embedding(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                payload=EmbeddingCreate(
                    embedding_model="m1",
                    embedding_version="1",
                    dimensions=1536,
                    source_version_number=1,
                    embedding=[0.01] * 1536,
                ),
            )
            mem = await update_memory(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                payload=MemoryUpdate(content="rls path v2", expected_version=1),
            )
            mem = await rollback_memory(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                payload=MemoryRollback(target_version=1, expected_version=2, reason="rls rollback"),
            )
            mem = await archive_memory(s, owner_user_id=USER_A, memory_id=mem.memory_id)
            mem = await restore_memory(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                payload=MemoryRestore(expected_version=mem.version_number),
            )
            conflict = await create_conflict(
                s,
                owner_user_id=USER_A,
                memory_id=mem.memory_id,
                payload=ConflictCreate(conflicting_content="rls conflict"),
            )
            resolved = await resolve_conflict(
                s,
                owner_user_id=USER_A,
                conflict_id=conflict.id,
                resolution="keep existing",
                decision="keep_existing",
            )
            assert resolved.status == "RESOLVED"
            await store_context(
                s,
                owner_user_id=USER_A,
                payload=ContextCreate(
                    conversation_ref="rls-conv",
                    context_type="message",
                    content="ctx",
                    expires_at=now + timedelta(minutes=30),
                ),
            )
            sweep = await run_retention_sweep(
                s,
                owner_user_id=USER_A,
                now=now + timedelta(days=31),
            )
            assert sweep["memories_expired"] == 1
            mem2 = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="to delete"),
            )
            await delete_memory(s, owner_user_id=USER_A, memory_id=mem2.memory_id)

    asyncio.run(body())


def test_umcs_extraction_pipeline_uses_rls_write_marker_and_isolates_owner(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    """Prompt 3/5: pipeline.run() persists through the UMCS repository under real RLS."""

    async def permit(**kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(status="PERMIT", allowed=True)

    async def owned(**kwargs: object) -> bool:
        return True

    async def body() -> None:
        pipeline = UMCSExtractionPipeline(
            extractor=FakeExtractor([candidate(content="Prefers tea over coffee")]),
            cims_embedding_port=FakeEmbedder(),
            aasf_authorize=permit,
            verify_ownership=owned,
            conflict_detector=FakeConflictDetector(None),
        )
        async with as_user(factory, USER_A) as s:
            results = await pipeline.run(session=s, owner=USER_A, user_input="hi")
            assert results[0].status == ExtractionStatus.SAVED
            assert results[0].memory_id is not None
            embeddings = await s.execute(text("SELECT count(*) FROM umcs_memory_embeddings"))
            assert embeddings.scalar_one() == 1
        async with as_user(factory, USER_B) as s:
            assert (await s.execute(text("SELECT count(*) FROM memory_records"))).scalar_one() == 0
            assert (
                await s.execute(text("SELECT count(*) FROM umcs_memory_embeddings"))
            ).scalar_one() == 0
            assert (
                await s.execute(text("SELECT count(*) FROM umcs_active_embedding_spaces"))
            ).scalar_one() == 0

    asyncio.run(body())


def test_umcs_embedding_migrations_and_active_space_enforce_rls(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    """Prompt 5: new 0022 tables enforce write markers and isolate owners under RLS."""

    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(
                    text(
                        "INSERT INTO umcs_active_embedding_spaces "
                        "(id, user_id, tenant_id, active_model, active_version, active_dimensions) "
                        "VALUES (gen_random_uuid(), :u, :t, 'm1', 'v1', 1536)"
                    ),
                    {"u": USER_A, "t": str(USER_A)},
                )
            await s.rollback()

            await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(memory_type="FACT", content="Migrate under RLS"),
            )
            job = await start_embedding_migration(s, owner_user_id=USER_A, model="m2", version="v2")
            batch = await process_embedding_migration_batch(
                s,
                owner_user_id=USER_A,
                migration_id=job.id,
                cims=FakeEmbedder(CIMSVector("m2", "v2", 1536, [0.02] * 1536)),
            )
            assert batch["status"] == "COMPLETED"
            act = await activate_embedding_migration(s, owner_user_id=USER_A, migration_id=job.id)
            assert act["status"] == "ACTIVATED"

        async with as_user(factory, USER_B) as s:
            assert (
                await s.execute(text("SELECT count(*) FROM umcs_embedding_migrations"))
            ).scalar_one() == 0
            assert (
                await s.execute(text("SELECT count(*) FROM umcs_embedding_migration_items"))
            ).scalar_one() == 0
            assert (
                await s.execute(text("SELECT count(*) FROM umcs_active_embedding_spaces"))
            ).scalar_one() == 0

    asyncio.run(body())


def test_umcs_assemble_context_refreshes_contexts_and_temporary_memory_under_rls(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    """The retrieval refresh is a backend write; without the RLS marker it raised StaleDataError."""

    async def body() -> None:
        now = datetime.now(UTC)
        async with as_user(factory, USER_A) as s:
            await store_context(
                s,
                owner_user_id=USER_A,
                payload=ContextCreate(
                    conversation_ref="refresh-conv",
                    context_type="message",
                    content="short-term hello",
                    expires_at=now + timedelta(minutes=30),
                ),
            )
            temp = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(
                    memory_type="FACT", content="temporary fact", retention_class="TEMPORARY"
                ),
            )
            temp_id = temp.memory_id
            before = (
                await s.execute(
                    text("SELECT retention_until FROM memory_records WHERE memory_id = :i"),
                    {"i": temp_id},
                )
            ).scalar_one()
        async with as_user(factory, USER_A) as s:
            bundle = await assemble_context(
                s, owner_user_id=USER_A, conversation_ref="refresh-conv"
            )
            assert [c["content"] for c in bundle["short_term"]] == ["short-term hello"]
            assert any(m["memory_id"] == str(temp_id) for m in bundle["long_term"])
            used = (
                await s.execute(
                    text(
                        "SELECT last_relevant_use_at, expires_at FROM umcs_conversation_context "
                        "WHERE conversation_ref = 'refresh-conv'"
                    )
                )
            ).one()
            assert used[0] is not None and used[1] > now + timedelta(days=29)
            after = (
                await s.execute(
                    text("SELECT retention_until FROM memory_records WHERE memory_id = :i"),
                    {"i": temp_id},
                )
            ).scalar_one()
            assert after >= before
        async with as_user(factory, USER_B) as s:
            other = await assemble_context(s, owner_user_id=USER_B, conversation_ref="refresh-conv")
            assert other["short_term"] == [] and other["long_term"] == []

    asyncio.run(body())


def test_idempotency_claim_concurrency_has_one_winner(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def scenario() -> None:
        guard = UMCSDuplicatePaymentGuard(factory, user_id=USER_A)
        results = await asyncio.gather(
            *(guard.claim(idempotency_key="race", action_fingerprint="a" * 64) for _ in range(10))
        )
        assert sorted(results) == [False] * 9 + [True]
        other = UMCSDuplicatePaymentGuard(factory, user_id=USER_B)
        assert await other.claim(idempotency_key="race", action_fingerprint="a" * 64)

    asyncio.run(scenario())


def test_idempotency_claims_are_owner_scoped_and_insert_select_only(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def scenario() -> None:
        guard = UMCSDuplicatePaymentGuard(factory, user_id=USER_A)
        assert await guard.claim(idempotency_key="rls", action_fingerprint="a" * 64)
        count = text("SELECT count(*) FROM umcs_idempotency_claims")
        async with as_user(factory, USER_A) as session:
            assert (await session.execute(count)).scalar_one() == 1
        async with as_user(factory, USER_B) as session:
            assert (await session.execute(count)).scalar_one() == 0
        forbidden = (
            "UPDATE umcs_idempotency_claims SET action_fingerprint = repeat('b', 64)",
            "DELETE FROM umcs_idempotency_claims",
            "INSERT INTO umcs_idempotency_claims (user_id, idempotency_key, action_fingerprint) "
            f"VALUES ('{USER_B}', 'forged', repeat('a', 64))",
        )
        for statement in forbidden:
            async with as_user(factory, USER_A) as session:
                with pytest.raises(DBAPIError):
                    await session.execute(text(statement))

    asyncio.run(scenario())
